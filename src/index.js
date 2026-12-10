import {
  hashPassword,
  verifyPassword,
  isLockedOut,
  recordAttempt,
  createSession,
  getSessionUser,
  destroySession,
  destroyUserSessions,
  readCookie,
  sessionCookie,
  clearCookie,
  SESSION_HOURS,
} from "./auth.js";
import { diffDocs, baselineEvent } from "./diff.js";

// Roles: "viewer" can read everything but change nothing.
//        "admin"  can change the tracker data, manage users and restore old versions.
// The browser hides edit buttons from viewers, but the real protection is here:
// every endpoint that changes something checks the role on the server.

const MAX_DOC_BYTES = 900_000;   // D1 rows can hold ~2 MB; stay well under it.
const HISTORY_KEEP = 40;
const EDIT_LIMIT = 3;            // a person may edit their own comment this many times...
const EDIT_WINDOW_SEC = 3600;    // ...and only within this long after posting it
const ID_RE = /^[a-z0-9_-]{1,40}$/i;         // how many saved versions to keep for "restore"

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}
const fail = (status, error) => json({ ok: false, error }, status);

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function currentUser(request, env) {
  return getSessionUser(env.DB, readCookie(request, "gcnl_session"));
}

async function appKey(env) {
  try {
    const row = await env.DB.prepare(`SELECT value FROM app_config WHERE key = 'app_key'`).first();
    return row ? row.value : null;
  } catch {
    return null;
  }
}

const TEAM_DOMAIN = "@givanascosmetics.com";
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MSG_NOT_TEAM = "You must be a member of Givanascosmetics NPD team member to have access.";
const MSG_NOT_NPD = "Sorry, you have to be a part of the Givanas Cosmetics NPD team to gain access.";

const cleanEmail = (e) => String(e || "").trim().toLowerCase();
const validEmail = (e) => EMAIL_RE.test(e) && e.length <= 120;
const cleanName = (n) => String(n || "").trim().replace(/\s+/g, " ").replace(/[<>]/g, "");
function validPassword(p, min = 6) {
  return typeof p === "string" && p.length >= min && p.length <= 200;
}
const clientIp = (request) => request.headers.get("CF-Connecting-IP") || "local";

/* ------------------------------------------------------------------ auth */

async function handleLogin(request, env) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const username = String(body.username || "").trim();
  const password = String(body.password || "").trim();
  if (!username || !password) return fail(400, "Enter your email and password.");

  if (await isLockedOut(env.DB, username)) {
    return fail(429, "Too many failed attempts. Try again in a few minutes.");
  }

  const user = await env.DB.prepare(
    `SELECT id, username, display_name, role, password_hash, salt, iterations
       FROM users WHERE username = ? COLLATE NOCASE`
  )
    .bind(username)
    .first();

  const ok = user
    ? await verifyPassword(password, user.password_hash, user.salt, user.iterations)
    : false;
  await recordAttempt(env.DB, username, ok);
  if (!ok) return fail(401, "Incorrect email or password.");

  // Belt and braces: a non-admin whose email is no longer on the list can't get in.
  if (user.role !== "admin") {
    const al = await env.DB.prepare(`SELECT 1 AS x FROM allowed_emails WHERE email = ? COLLATE NOCASE`)
      .bind(user.username).first();
    if (!al) return fail(403, "Your access has been removed. Please contact the admin.");
  }

  const { token } = await createSession(env.DB, user.id);
  await env.DB.prepare(`INSERT INTO login_events (user_id, username, display_name) VALUES (?, ?, ?)`)
    .bind(user.id, user.username, user.display_name || "").run();
  await env.DB.prepare(`DELETE FROM login_events WHERE at < datetime('now', '-400 days')`).run();
  return json(
    { ok: true, username: user.username, name: user.display_name || "", role: user.role || "viewer", key: await appKey(env) },
    200,
    { "Set-Cookie": sessionCookie(token, SESSION_HOURS * 3600) }
  );
}

async function handleLogout(request, env) {
  await destroySession(env.DB, readCookie(request, "gcnl_session"));
  return json({ ok: true }, 200, { "Set-Cookie": clearCookie() });
}

async function handleMe(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ authenticated: false }, 401);
  return json({
    authenticated: true,
    username: user.username,
    name: user.display_name || "",
    role: user.role || "viewer",
    key: await appKey(env),
  });
}

/* ------------------------------------------------------------------ sign-up (public) */

async function handleSignup(request, env) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const ipKey = "ip:" + clientIp(request);
  if (await isLockedOut(env.DB, ipKey)) return fail(429, "Too many tries. Give it a few minutes and try again.");

  const name = cleanName(body.name);
  const email = cleanEmail(body.email);
  const password = String(body.password || "");
  if (!name || name.length > 40) return fail(400, "Tell me what to call you (up to 40 characters).");
  if (!validEmail(email)) return fail(400, "That doesn't look like an email address.");
  if (!validPassword(password)) return fail(400, "Pick a password with at least 6 characters.");

  // Only emails on the admin's list can sign up. Which message they get depends on the domain.
  const allowed = await env.DB.prepare(`SELECT 1 AS x FROM allowed_emails WHERE email = ? COLLATE NOCASE`).bind(email).first();
  if (!allowed) {
    await recordAttempt(env.DB, ipKey, false);
    return fail(403, email.endsWith(TEAM_DOMAIN) ? MSG_NOT_NPD : MSG_NOT_TEAM);
  }
  const exists = await env.DB.prepare(`SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE`).bind(email).first();
  if (exists) return fail(409, "That email already has an account. Just sign in.");
  const h = await hashPassword(password);
  await env.DB.prepare(
    `INSERT INTO users (username, display_name, password_hash, salt, iterations, role) VALUES (?, ?, ?, ?, ?, 'viewer')`
  ).bind(email, name, h.hash, h.salt, h.iterations).run();
  return json({ ok: true, name });
}

async function handleProfile(request, env, user) {
  const body = await readJson(request);
  const name = cleanName(body && body.name);
  if (!name || name.length > 40) return fail(400, "Your name needs 1–40 characters.");
  await env.DB.prepare(`UPDATE users SET display_name = ? WHERE id = ?`).bind(name, user.id).run();
  return json({ ok: true, name });
}

async function handleChangeOwnPassword(request, env, user) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const row = await env.DB.prepare(
    `SELECT password_hash, salt, iterations FROM users WHERE id = ?`
  ).bind(user.id).first();
  const ok = row && (await verifyPassword(String(body.current || ""), row.password_hash, row.salt, row.iterations));
  if (!ok) return fail(403, "Your current password is not correct.");
  if (!validPassword(body.next)) return fail(400, "The new password needs at least 6 characters.");
  const h = await hashPassword(body.next);
  await env.DB.prepare(`UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE id = ?`)
    .bind(h.hash, h.salt, h.iterations, user.id).run();
  // Sign out every other device using this account, keep this one signed in.
  await destroyUserSessions(env.DB, user.id, readCookie(request, "gcnl_session") || "");
  return json({ ok: true });
}

/* ------------------------------------------------------------------ tracker data */

async function handleGetData(env) {
  const row = await env.DB.prepare(
    `SELECT doc, version, updated_at, updated_by FROM tracker_data WHERE id = 1`
  ).first();
  if (!row) return json({ ok: true, doc: null, version: 0 });
  return json({
    ok: true,
    doc: JSON.parse(row.doc),
    version: row.version,
    updated_at: row.updated_at,
    updated_by: row.updated_by,
  });
}

function checkDoc(doc) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return "The data is not in the expected format.";
  if (!Array.isArray(doc.projects)) return "The data has no project list.";
  for (const p of doc.projects) {
    if (!p || typeof p.id !== "string" || !/^[a-z0-9_-]{1,40}$/i.test(p.id)) return "A project has an invalid id.";
    if (!Array.isArray(p.acts)) return `Project "${p.name || p.id}" has no activity list.`;
    const stt = p.acts.find((a) => a && a.id === "stt");
    if (!stt || !stt.e) return `Project "${p.name || p.id}" needs an STT date.`;
  }
  return null;
}

// Saves a new version only if nobody else saved since you loaded the page
// (baseVersion must match). That stops two open tabs from overwriting each other.
// Every save also records "what changed" in project_events (powers the history reports)
// and, when the admin's screen says so, a notification for the whole team.
async function saveDoc(env, doc, baseVersion, user, label, notify) {
  const text = JSON.stringify(doc);
  if (text.length > MAX_DOC_BYTES) return { status: 413, error: "That's too much data to save in one go." };
  const savedBy = user.username;

  let oldDoc = null;
  if (baseVersion) {
    const prev = await env.DB.prepare(`SELECT doc FROM tracker_data WHERE id = 1`).first();
    try { oldDoc = prev ? JSON.parse(prev.doc) : null; } catch { oldDoc = null; }
  }

  let res;
  if (!baseVersion) {
    res = await env.DB.prepare(
      `INSERT INTO tracker_data (id, doc, version, updated_at, updated_by)
       VALUES (1, ?, 1, datetime('now'), ?) ON CONFLICT(id) DO NOTHING`
    ).bind(text, savedBy).run();
  } else {
    res = await env.DB.prepare(
      `UPDATE tracker_data SET doc = ?, version = version + 1, updated_at = datetime('now'), updated_by = ?
       WHERE id = 1 AND version = ?`
    ).bind(text, savedBy, baseVersion).run();
  }
  const changed = res && res.meta ? res.meta.changes : 0;
  if (!changed) {
    return {
      status: 409,
      error: "Someone saved changes after you opened this page. Reload to get the latest version, then try again.",
    };
  }
  const row = await env.DB.prepare(`SELECT version, updated_at FROM tracker_data WHERE id = 1`).first();
  await env.DB.prepare(
    `INSERT INTO tracker_history (version, doc, saved_by, label) VALUES (?, ?, ?, ?)`
  ).bind(row.version, text, savedBy, String(label || "").slice(0, 120)).run();
  await env.DB.prepare(
    `DELETE FROM tracker_history WHERE id NOT IN (SELECT id FROM tracker_history ORDER BY id DESC LIMIT ?)`
  ).bind(HISTORY_KEEP).run();

  // The change log must never block a save, so any problem here is swallowed.
  try {
    const have = new Set(((await env.DB.prepare(`SELECT DISTINCT project_id FROM project_events`).all()).results || []).map((r) => r.project_id));
    const events = [];
    for (const p of (oldDoc || doc).projects || []) if (!have.has(p.id)) events.push(baselineEvent(p));
    events.push(...diffDocs(oldDoc, doc));
    await insertEvents(env, events.slice(0, 300), savedBy);
    await insertNotifications(env, (Array.isArray(notify) ? notify : []).slice(0, 5).map((n) => ({
      kind: "change",
      project_id: n && ID_RE.test(String(n.pid || "")) ? String(n.pid) : null,
      activity_id: n && ID_RE.test(String(n.aid || "")) ? String(n.aid) : null,
      text: String((n && n.text) || "").slice(0, 160),
    })).filter((n) => n.text), user);
  } catch (err) {
    console.error("change log failed", err);
  }
  return { status: 200, version: row.version, updated_at: row.updated_at };
}

// One INSERT for any number of rows (D1 limits queries per request, so we send JSON and unpack it in SQL).
async function insertEvents(env, events, actor) {
  if (!events.length) return;
  const rows = events.map((e) => ({
    p: e.project_id, n: e.project_name || "", k: e.kind, a: e.activity_id || null, an: e.activity_name || null,
    f: e.field || null, o: e.old_value ?? null, v: e.new_value ?? null, d: e.delta ?? null, x: e.detail || null,
  }));
  await env.DB.prepare(
    `INSERT INTO project_events (actor, project_id, project_name, kind, activity_id, activity_name, field, old_value, new_value, delta, detail)
     SELECT ?, json_extract(value,'$.p'), json_extract(value,'$.n'), json_extract(value,'$.k'), json_extract(value,'$.a'),
            json_extract(value,'$.an'), json_extract(value,'$.f'), json_extract(value,'$.o'), json_extract(value,'$.v'),
            json_extract(value,'$.d'), json_extract(value,'$.x')
       FROM json_each(?)`
  ).bind(actor, JSON.stringify(rows)).run();
}

async function insertNotifications(env, items, user) {
  if (!items.length) return;
  await env.DB.prepare(
    `INSERT INTO notifications (kind, project_id, activity_id, actor_id, actor_name, text)
     SELECT json_extract(value,'$.kind'), json_extract(value,'$.project_id'), json_extract(value,'$.activity_id'), ?, ?, json_extract(value,'$.text')
       FROM json_each(?)`
  ).bind(user.id, user.display_name || user.username, JSON.stringify(items)).run();
  await env.DB.prepare(`DELETE FROM notifications WHERE created_at < datetime('now', '-90 days')`).run();
}

async function handlePutData(request, env, user) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const problem = checkDoc(body.doc);
  if (problem) return fail(400, problem);
  const r = await saveDoc(env, body.doc, Number(body.baseVersion) || 0, user, body.label, body.notify);
  if (r.error) return fail(r.status, r.error);
  return json({ ok: true, version: r.version, updated_at: r.updated_at });
}

async function handleHistory(env) {
  const { results } = await env.DB.prepare(
    `SELECT id, version, saved_at, saved_by, label, length(doc) AS size
       FROM tracker_history ORDER BY id DESC LIMIT ?`
  ).bind(HISTORY_KEEP).all();
  return json({ ok: true, items: results || [] });
}

async function handleRestore(request, env, user) {
  const body = await readJson(request);
  if (!body || !body.id) return fail(400, "Bad request");
  const h = await env.DB.prepare(`SELECT version, doc FROM tracker_history WHERE id = ?`).bind(body.id).first();
  if (!h) return fail(404, "That version no longer exists.");
  const cur = await env.DB.prepare(`SELECT version FROM tracker_data WHERE id = 1`).first();
  const r = await saveDoc(env, JSON.parse(h.doc), cur ? cur.version : 0, user, `Restored version ${h.version}`,
    [{ pid: "overview", text: `restored the tracker to an earlier version (v${h.version})` }]);
  if (r.error) return fail(r.status, r.error);
  return json({ ok: true, version: r.version });
}

/* ------------------------------------------------------------------ user management (admin) */

async function countAdmins(env) {
  const r = await env.DB.prepare(`SELECT COUNT(*) AS n FROM users WHERE role = 'admin'`).first();
  return r.n;
}

async function handlePeople(env) {
  const allowed = await env.DB.prepare(`SELECT email, added_at FROM allowed_emails ORDER BY email`).all();
  const users = await env.DB.prepare(
    `SELECT u.id, u.username, u.display_name, u.role, u.created_at,
            (SELECT MAX(at) FROM login_events e WHERE e.user_id = u.id) AS last_login
       FROM users u ORDER BY u.username`
  ).all();
  return json({ ok: true, allowed: allowed.results || [], users: users.results || [] });
}

async function handleLogins(env, url) {
  const days = Math.min(Math.max(Number(url.searchParams.get("days")) || 90, 1), 400);
  const { results } = await env.DB.prepare(
    `SELECT user_id, username, display_name, at FROM login_events
      WHERE at > datetime('now', ?) ORDER BY id DESC LIMIT 4000`
  ).bind(`-${days} days`).all();
  return json({ ok: true, events: results || [] });
}

async function handleAddAllowed(request, env, user) {
  const body = await readJson(request);
  const email = cleanEmail(body && body.email);
  if (!validEmail(email)) return fail(400, "That doesn't look like an email address.");
  const r = await env.DB.prepare(
    `INSERT INTO allowed_emails (email, added_by) VALUES (?, ?) ON CONFLICT(email) DO NOTHING`
  ).bind(email, user.username).run();
  if (!(r.meta && r.meta.changes)) return fail(409, "That email is already on the list.");
  return json({ ok: true });
}

async function handleChangeAllowed(request, env) {
  const body = await readJson(request);
  const oldE = cleanEmail(body && body.email), newE = cleanEmail(body && body.newEmail);
  if (!validEmail(newE)) return fail(400, "That doesn't look like an email address.");
  if (oldE === newE) return fail(400, "That's already their email.");
  const cur = await env.DB.prepare(`SELECT email FROM allowed_emails WHERE email = ?`).bind(oldE).first();
  if (!cur) return fail(404, "That email isn't on the list any more.");
  const taken = (await env.DB.prepare(`SELECT 1 AS x FROM allowed_emails WHERE email = ?`).bind(newE).first()) ||
    (await env.DB.prepare(`SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE`).bind(newE).first());
  if (taken) return fail(409, "That email is already in use.");
  await env.DB.prepare(`UPDATE allowed_emails SET email = ? WHERE email = ?`).bind(newE, oldE).run();
  const u = await env.DB.prepare(`SELECT id FROM users WHERE username = ? COLLATE NOCASE`).bind(oldE).first();
  if (u) {
    await env.DB.prepare(`UPDATE users SET username = ? WHERE id = ?`).bind(newE, u.id).run();
    await destroyUserSessions(env.DB, u.id); // their login name changed, so sign them out
  }
  return json({ ok: true });
}

async function handleDeleteAllowed(env, url) {
  const email = cleanEmail(url.searchParams.get("email"));
  const cur = await env.DB.prepare(`SELECT email FROM allowed_emails WHERE email = ?`).bind(email).first();
  if (!cur) return fail(404, "That email isn't on the list.");
  const u = await env.DB.prepare(`SELECT id, role FROM users WHERE username = ? COLLATE NOCASE`).bind(email).first();
  if (u && u.role === "admin" && (await countAdmins(env)) <= 1) return fail(400, "You can't remove the last admin.");
  await env.DB.prepare(`DELETE FROM allowed_emails WHERE email = ?`).bind(email).run();
  if (u) {
    await destroyUserSessions(env.DB, u.id);
    await env.DB.prepare(`DELETE FROM notif_reads WHERE user_id = ?`).bind(u.id).run();
    await env.DB.prepare(`DELETE FROM users WHERE id = ?`).bind(u.id).run();
  }
  return json({ ok: true });
}

async function handleUpdateUser(request, env, user, id) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const target = await env.DB.prepare(`SELECT id, role FROM users WHERE id = ?`).bind(id).first();
  if (!target) return fail(404, "User not found.");

  if (body.role !== undefined) {
    const role = body.role === "admin" ? "admin" : "viewer";
    if (target.role === "admin" && role !== "admin" && (await countAdmins(env)) <= 1) {
      return fail(400, "You can't remove the last admin — nobody would be able to edit.");
    }
    await env.DB.prepare(`UPDATE users SET role = ? WHERE id = ?`).bind(role, id).run();
  }
  if (body.password !== undefined) {
    if (!validPassword(body.password)) return fail(400, "The password needs at least 6 characters.");
    const h = await hashPassword(body.password);
    await env.DB.prepare(`UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE id = ?`)
      .bind(h.hash, h.salt, h.iterations, id).run();
    // Anyone still signed in with the old password gets signed out (except you, on this device).
    await destroyUserSessions(env.DB, id, id === user.id ? readCookie(request, "gcnl_session") || "" : "");
  }
  return json({ ok: true });
}

/* ------------------------------------------------------------------ team comments */

const AGE_SQL = `CAST((julianday('now') - julianday(c.created_at)) * 86400 AS INTEGER)`;

async function handleListComments(env, user) {
  const { results } = await env.DB.prepare(
    `SELECT c.id, c.project_id, c.activity_id, c.user_id, c.body, c.created_at, c.updated_at, c.edit_count, c.admin_edited,
            COALESCE(u.display_name, c.author_name) AS name, ${AGE_SQL} AS age
       FROM team_comments c LEFT JOIN users u ON u.id = c.user_id
      ORDER BY c.id ASC LIMIT 3000`
  ).all();
  const isAdmin = user.role === "admin";
  const items = (results || []).map((c) => {
    const mine = c.user_id === user.id;
    const left = Math.max(0, EDIT_LIMIT - c.edit_count);
    const secs = Math.max(0, EDIT_WINDOW_SEC - c.age);
    return {
      id: c.id, project_id: c.project_id, activity_id: c.activity_id, name: c.name, body: c.body,
      created_at: c.created_at, updated_at: c.updated_at, edited: c.edit_count > 0 || c.admin_edited === 1,
      mine, edits_left: left, secs_left: secs,
      can_edit: isAdmin || (mine && left > 0 && secs > 0),
    };
  });
  return json({ ok: true, items, limit: EDIT_LIMIT, window_min: EDIT_WINDOW_SEC / 60 });
}

async function handlePostComment(request, env, user) {
  const b = await readJson(request);
  if (!b || !ID_RE.test(String(b.project_id || "")) || !ID_RE.test(String(b.activity_id || ""))) return fail(400, "Bad request");
  const body = String(b.body || "").trim();
  if (!body) return fail(400, "Write something first.");
  if (body.length > 1000) return fail(400, "That's a bit long: keep comments under 1,000 characters.");
  const recent = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM team_comments WHERE user_id = ? AND created_at > datetime('now', '-10 minutes')`
  ).bind(user.id).first();
  if (recent.n >= 20) return fail(429, "Slow down a little. Try again in a few minutes.");
  const r = await env.DB.prepare(
    `INSERT INTO team_comments (project_id, activity_id, user_id, author_name, body) VALUES (?, ?, ?, ?, ?)`
  ).bind(b.project_id, b.activity_id, user.id, user.display_name || user.username, body).run();
  await env.DB.prepare(
    `INSERT INTO notifications (kind, project_id, activity_id, actor_id, actor_name, text) VALUES ('comment', ?, ?, ?, ?, ?)`
  ).bind(b.project_id, b.activity_id, user.id, user.display_name || user.username, body.slice(0, 120)).run();
  return json({ ok: true, id: r.meta && r.meta.last_row_id });
}

async function handleEditComment(request, env, user, id) {
  const b = await readJson(request);
  const body = String((b && b.body) || "").trim();
  if (!body) return fail(400, "A comment can't be empty.");
  if (body.length > 1000) return fail(400, "That's a bit long: keep comments under 1,000 characters.");
  const c = await env.DB.prepare(
    `SELECT c.id, c.user_id, c.body, c.edit_count, ${AGE_SQL} AS age FROM team_comments c WHERE c.id = ?`
  ).bind(id).first();
  if (!c) return fail(404, "That comment no longer exists.");
  if (user.role === "admin") {
    await env.DB.prepare(`UPDATE team_comments SET body = ?, updated_at = datetime('now'), admin_edited = 1 WHERE id = ?`).bind(body, id).run();
    return json({ ok: true });
  }
  if (c.user_id !== user.id) return fail(403, "You can only edit your own comments.");
  if (c.edit_count >= EDIT_LIMIT) return fail(403, `You've used all ${EDIT_LIMIT} edits on this comment. Message the admin if it needs changing.`);
  if (c.age > EDIT_WINDOW_SEC) return fail(403, "The 1-hour edit window has passed. Message the admin if it needs changing.");
  if (body === c.body) return json({ ok: true, unchanged: true });
  await env.DB.prepare(
    `UPDATE team_comments SET body = ?, updated_at = datetime('now'), edit_count = edit_count + 1 WHERE id = ?`
  ).bind(body, id).run();
  return json({ ok: true, edits_left: EDIT_LIMIT - c.edit_count - 1 });
}

async function handleDeleteComment(env, user, id) {
  if (user.role !== "admin") return fail(403, "Only the admin can delete comments.");
  const r = await env.DB.prepare(`DELETE FROM team_comments WHERE id = ?`).bind(id).run();
  if (!(r.meta && r.meta.changes)) return fail(404, "That comment no longer exists.");
  return json({ ok: true });
}

/* ------------------------------------------------------------------ notifications */

// Everyone sees everyone else's activity that happened after they joined. Your own actions aren't shown to you.
const UNREAD_SQL = `
  FROM notifications n
 WHERE n.created_at >= ? AND (n.actor_id IS NULL OR n.actor_id <> ?)
   AND NOT EXISTS (SELECT 1 FROM notif_reads r WHERE r.user_id = ? AND r.notif_id = n.id)`;

async function handleListNotifications(env, user) {
  const { results } = await env.DB.prepare(
    `SELECT n.id, n.kind, n.project_id, n.activity_id, n.actor_name, n.text, n.created_at,
            EXISTS (SELECT 1 FROM notif_reads r WHERE r.user_id = ? AND r.notif_id = n.id) AS read
       FROM notifications n
      WHERE n.created_at >= ? AND (n.actor_id IS NULL OR n.actor_id <> ?)
      ORDER BY n.id DESC LIMIT 40`
  ).bind(user.id, user.created_at, user.id).all();
  const items = (results || []).map((n) => ({ ...n, read: !!n.read }));
  return json({ ok: true, items, unread: items.filter((n) => !n.read).length });
}

async function handleReadNotifications(request, env, user) {
  const b = await readJson(request);
  if (b && b.all) {
    await env.DB.prepare(
      `INSERT OR IGNORE INTO notif_reads (user_id, notif_id)
       SELECT ?, n.id FROM notifications n WHERE n.created_at >= ? AND (n.actor_id IS NULL OR n.actor_id <> ?)`
    ).bind(user.id, user.created_at, user.id).run();
  } else if (b && Array.isArray(b.ids)) {
    const ids = b.ids.map(Number).filter((n) => Number.isInteger(n) && n > 0).slice(0, 50);
    if (ids.length) {
      await env.DB.prepare(`INSERT OR IGNORE INTO notif_reads (user_id, notif_id) SELECT ?, value FROM json_each(?)`)
        .bind(user.id, JSON.stringify(ids)).run();
    }
  }
  return json({ ok: true });
}

// A tiny "has anything changed?" check that every open page makes every 30 seconds.
async function handlePulse(env, user) {
  const r = await env.DB.prepare(
    `SELECT (SELECT version FROM tracker_data WHERE id = 1) AS version,
            (SELECT COUNT(*) ${UNREAD_SQL}) AS unread,
            (SELECT COUNT(*) || ':' || COALESCE(MAX(updated_at), '') || ':' || COALESCE(MAX(id), 0) FROM team_comments) AS cstamp`
  ).bind(user.created_at, user.id, user.id).first();
  return json({ ok: true, version: r.version || 0, unread: r.unread, cstamp: r.cstamp });
}

/* ------------------------------------------------------------------ project history (for the reports) */

async function handleProjectHistory(env, url) {
  const pid = url.searchParams.get("pid") || "";
  if (!ID_RE.test(pid)) return fail(400, "Bad request");
  const { results } = await env.DB.prepare(
    `SELECT id, at, actor, kind, activity_id, activity_name, field, old_value, new_value, delta, detail, project_name
       FROM project_events WHERE project_id = ? ORDER BY id ASC LIMIT 3000`
  ).bind(pid).all();
  return json({ ok: true, events: results || [] });
}

/* ------------------------------------------------------------------ router */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (!path.startsWith("/api/")) return env.ASSETS.fetch(request);

    // Extra protection for anything that changes data: it must come from this site.
    if (method !== "GET" && method !== "HEAD") {
      const origin = request.headers.get("Origin");
      if (origin && origin !== url.origin) return fail(403, "Blocked: request came from another site.");
    }

    try {
      if (path === "/api/login" && method === "POST") return await handleLogin(request, env);
      if (path === "/api/signup" && method === "POST") return await handleSignup(request, env);
      if (path === "/api/logout" && method === "POST") return await handleLogout(request, env);
      if (path === "/api/me" && method === "GET") return await handleMe(request, env);

      // Everything below needs a signed-in user.
      const user = await currentUser(request, env);
      if (!user) return fail(401, "Your session has ended. Please sign in again.");

      if (path === "/api/data" && method === "GET") return await handleGetData(env);
      if (path === "/api/account/password" && method === "POST") return await handleChangeOwnPassword(request, env, user);
      if (path === "/api/account/profile" && method === "PATCH") return await handleProfile(request, env, user);
      if (path === "/api/data/version" && method === "GET") {
        const row = await env.DB.prepare(`SELECT version FROM tracker_data WHERE id = 1`).first();
        return json({ ok: true, version: row ? row.version : 0 });
      }
      if (path === "/api/pulse" && method === "GET") return await handlePulse(env, user);
      if (path === "/api/comments" && method === "GET") return await handleListComments(env, user);
      if (path === "/api/comments" && method === "POST") return await handlePostComment(request, env, user);
      const cm = path.match(/^\/api\/comments\/(\d+)$/);
      if (cm && method === "PATCH") return await handleEditComment(request, env, user, Number(cm[1]));
      if (cm && method === "DELETE") return await handleDeleteComment(env, user, Number(cm[1]));
      if (path === "/api/notifications" && method === "GET") return await handleListNotifications(env, user);
      if (path === "/api/notifications/read" && method === "POST") return await handleReadNotifications(request, env, user);
      if (path === "/api/project-history" && method === "GET") return await handleProjectHistory(env, url);

      // Everything below needs an admin.
      const isAdmin = user.role === "admin";
      const needsAdmin =
        path === "/api/data" || path.startsWith("/api/history") || path.startsWith("/api/admin/");
      if (needsAdmin && !isAdmin) return fail(403, "View-only account: only the admin can make changes.");

      if (path === "/api/data" && method === "PUT") return await handlePutData(request, env, user);
      if (path === "/api/history" && method === "GET") return await handleHistory(env);
      if (path === "/api/history/restore" && method === "POST") return await handleRestore(request, env, user);
      if (path === "/api/admin/people" && method === "GET") return await handlePeople(env);
      if (path === "/api/admin/logins" && method === "GET") return await handleLogins(env, url);
      if (path === "/api/admin/allowed" && method === "POST") return await handleAddAllowed(request, env, user);
      if (path === "/api/admin/allowed" && method === "PATCH") return await handleChangeAllowed(request, env);
      if (path === "/api/admin/allowed" && method === "DELETE") return await handleDeleteAllowed(env, url);
      const m = path.match(/^\/api\/admin\/users\/(\d+)$/);
      if (m && method === "PATCH") return await handleUpdateUser(request, env, user, Number(m[1]));

      return fail(404, "Not found");
    } catch (err) {
      console.error(err);
      return fail(500, "The server hit an error: " + (err && err.message ? err.message : "unknown"));
    }
  },
};
