import {
  hashPassword,
  verifyPassword,
  isLockedOut,
  recordAttempt,
  createSession,
  replaceUserSessions,
  sessionEndInfo,
  deviceLabel,
  getSessionUser,
  destroySession,
  destroyUserSessions,
  readCookie,
  sessionCookie,
  clearCookie,
  SESSION_HOURS,
} from "./auth.js";
import { diffDocs, baselineEvent } from "./diff.js";
import { json, fail, readJson, ID_RE, isGold, ROLES, insertNotifs } from "./util.js";
import * as S from "./social.js";
import * as P from "./push.js";

// Roles: "viewer" can read everything but change nothing.
//        "admin"  can change the tracker data, manage users and restore old versions.
// The browser hides edit buttons from viewers, but the real protection is here:
// every endpoint that changes something checks the role on the server.

const MAX_DOC_BYTES = 900_000;   // D1 rows can hold ~2 MB; stay well under it.
const HISTORY_KEEP = 40;   // how many saved versions to keep for "restore"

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
// What the page needs to know about the signed-in person.
const pub = (u) => ({
  id: u.id, username: u.username, name: u.display_name || "", role: ROLES.includes(u.role) ? u.role : "silver",
  handle: u.handle || "", tour: u.tour || "", email_notify: u.email_notify !== 0, notify_email: u.notify_email || "",
});
const clientIp = (request) => request.headers.get("CF-Connecting-IP") || "local";

/* ------------------------------------------------------------------ auth */

async function handleLogin(request, env, ctx) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const username = String(body.username || "").trim();
  const password = String(body.password || "").trim();
  if (!username || !password) return fail(400, "Enter your email and password.");

  if (await isLockedOut(env.DB, username)) {
    return fail(429, "Too many failed attempts. Try again in a few minutes.");
  }

  const user = await env.DB.prepare(
    `SELECT id, username, display_name, role, handle, tour, email_notify, notify_email, password_hash, salt, iterations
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

  // One live sign-in per person: end every other session before opening this one.
  const device = deviceLabel(request);
  const tookOver = await replaceUserSessions(env.DB, user.id, device);
  if (tookOver) {   // the old device's alert subscription goes too; the new browser signs itself up again
    await env.DB.prepare(`DELETE FROM push_queue WHERE sub_id IN (SELECT id FROM push_subs WHERE user_id = ?)`).bind(user.id).run();
    await env.DB.prepare(`DELETE FROM push_subs WHERE user_id = ?`).bind(user.id).run();
  }
  const { token } = await createSession(env.DB, user.id, { device, country: request.headers.get("CF-IPCountry") || null });
  await env.DB.prepare(`INSERT INTO login_events (user_id, username, display_name, device, took_over) VALUES (?, ?, ?, ?, ?)`)
    .bind(user.id, user.username, user.display_name || "", device, tookOver ? 1 : 0).run();
  if (tookOver) S.securityNotice(env, ctx, user, device, new URL(request.url).origin);
  await env.DB.prepare(`DELETE FROM login_events WHERE at < datetime('now', '-400 days')`).run();
  if (user.role === "admin") {   // remember the site address so the daily cron job can put links in emails
    await env.DB.prepare(`INSERT INTO app_state (key, value) VALUES ('app_url', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`)
      .bind(new URL(request.url).origin).run();
  }
  return json(
    { ok: true, ...pub(user), took_over: tookOver, key: await appKey(env) },
    200,
    { "Set-Cookie": sessionCookie(token, SESSION_HOURS * 3600) }
  );
}

async function handleLogout(request, env) {
  await destroySession(env.DB, readCookie(request, "gcnl_session"));
  return json({ ok: true }, 200, { "Set-Cookie": clearCookie() });
}

// Why a request has no valid session: replaced by a newer sign-in elsewhere, or simply expired.
async function endedResponse(request, env) {
  const i = await sessionEndInfo(env.DB, readCookie(request, "gcnl_session"));
  const replaced = !!(i && i.replaced);
  return json({
    ok: false, authenticated: false, reason: replaced ? "replaced" : "expired", by: replaced ? i.replaced_by : null, at: replaced ? i.replaced_at : null,
    error: replaced ? "You were signed out because your account was signed in on another device or browser." : "Your session has ended. Please sign in again.",
  }, 401);
}

async function handleMe(request, env) {
  const user = await currentUser(request, env);
  if (!user) return await endedResponse(request, env);
  return json({ authenticated: true, ...pub(user), key: await appKey(env) });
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
  const allowed = await env.DB.prepare(`SELECT role FROM allowed_emails WHERE email = ? COLLATE NOCASE`).bind(email).first();
  if (!allowed) {
    await recordAttempt(env.DB, ipKey, false);
    return fail(403, email.endsWith(TEAM_DOMAIN) ? MSG_NOT_NPD : MSG_NOT_TEAM);
  }
  const exists = await env.DB.prepare(`SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE`).bind(email).first();
  if (exists) return fail(409, "That email already has an account. Just sign in.");
  const h = await hashPassword(password);
  const base = email.split("@")[0].replace(/[^a-z0-9._-]/g, "").slice(0, 28) || "user";
  let handle = base;
  for (let n = 2; await env.DB.prepare(`SELECT 1 AS x FROM users WHERE handle = ?`).bind(handle).first(); n++) handle = base + n;
  const role = ROLES.includes(allowed.role) && allowed.role !== "admin" ? allowed.role : "gold";
  await env.DB.prepare(
    `INSERT INTO users (username, display_name, handle, password_hash, salt, iterations, role) VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).bind(email, name, handle, h.hash, h.salt, h.iterations, role).run();
  return json({ ok: true, name });
}

async function handleProfile(request, env, user) {
  const b = (await readJson(request)) || {};
  const sets = [], vals = [], out = {};
  if (b.name !== undefined) {
    const name = cleanName(b.name);
    if (!name || name.length > 40) return fail(400, "Your name needs 1–40 characters.");
    sets.push("display_name = ?"); vals.push(name); out.name = name;
  }
  if (b.email_notify !== undefined) {
    if (!isGold(user)) return fail(403, "Email alerts are always on for Silver access.");
    sets.push("email_notify = ?"); vals.push(b.email_notify ? 1 : 0); out.email_notify = !!b.email_notify;
  }
  if (b.notify_email !== undefined) {
    if (user.role !== "admin") return fail(403, "Only the admin account has a separate notification email.");
    const e = cleanEmail(b.notify_email);
    if (e && !validEmail(e)) return fail(400, "That doesn't look like an email address.");
    sets.push("notify_email = ?"); vals.push(e || null); out.notify_email = e;
  }
  if (!sets.length) return fail(400, "Nothing to save.");
  await env.DB.prepare(`UPDATE users SET ${sets.join(", ")} WHERE id = ?`).bind(...vals, user.id).run();
  return json({ ok: true, ...out });
}

async function handleTour(request, env, user) {
  const b = (await readJson(request)) || {};
  const state = ["done", "declined"].includes(b.state) ? b.state : null;   // anything else resets it
  await env.DB.prepare(`UPDATE users SET tour = ? WHERE id = ?`).bind(state, user.id).run();
  return json({ ok: true, tour: state || "" });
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
async function saveDoc(env, doc, baseVersion, user, label, notify, ctx) {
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
    const nrows = (Array.isArray(notify) ? notify : []).slice(0, 5).map((n) => ({
      kind: "change",
      project_id: n && ID_RE.test(String(n.pid || "")) ? String(n.pid) : null,
      activity_id: n && ID_RE.test(String(n.aid || "")) ? String(n.aid) : null,
      text: String((n && n.text) || "").slice(0, 160),
      actor_id: user.id, actor_name: user.display_name || user.username,
    })).filter((n) => n.text);
    await insertNotifs(env, nrows);
    if (nrows.length) await S.pushForRows(env, ctx, nrows, await S.listUsers(env), "");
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

async function handlePutData(request, env, user, ctx) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const problem = checkDoc(body.doc);
  if (problem) return fail(400, problem);
  const r = await saveDoc(env, body.doc, Number(body.baseVersion) || 0, user, body.label, body.notify, ctx);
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

async function handleRestore(request, env, user, ctx) {
  const body = await readJson(request);
  if (!body || !body.id) return fail(400, "Bad request");
  const h = await env.DB.prepare(`SELECT version, doc FROM tracker_history WHERE id = ?`).bind(body.id).first();
  if (!h) return fail(404, "That version no longer exists.");
  const cur = await env.DB.prepare(`SELECT version FROM tracker_data WHERE id = 1`).first();
  const r = await saveDoc(env, JSON.parse(h.doc), cur ? cur.version : 0, user, `Restored version ${h.version}`,
    [{ pid: "overview", text: `restored the tracker to an earlier version (v${h.version})` }], ctx);
  if (r.error) return fail(r.status, r.error);
  return json({ ok: true, version: r.version });
}

/* ------------------------------------------------------------------ user management (admin) */

async function countAdmins(env) {
  const r = await env.DB.prepare(`SELECT COUNT(*) AS n FROM users WHERE role = 'admin'`).first();
  return r.n;
}

async function handlePeople(env) {
  const allowed = await env.DB.prepare(`SELECT email, added_at, role FROM allowed_emails ORDER BY email`).all();
  const users = await env.DB.prepare(
    `SELECT u.id, u.username, u.display_name, u.role, u.handle, u.email_notify, u.created_at,
            (SELECT MAX(at) FROM login_events e WHERE e.user_id = u.id) AS last_login
       FROM users u ORDER BY u.username`
  ).all();
  return json({ ok: true, allowed: allowed.results || [], users: users.results || [] });
}

async function handleLogins(env, url) {
  const days = Math.min(Math.max(Number(url.searchParams.get("days")) || 90, 1), 400);
  const { results } = await env.DB.prepare(
    `SELECT user_id, username, display_name, at, device, took_over FROM login_events
      WHERE at > datetime('now', ?) ORDER BY id DESC LIMIT 4000`
  ).bind(`-${days} days`).all();
  return json({ ok: true, events: results || [] });
}

async function handleAddAllowed(request, env, user) {
  const body = await readJson(request);
  const email = cleanEmail(body && body.email);
  if (!validEmail(email)) return fail(400, "That doesn't look like an email address.");
  const role = body && body.role === "silver" ? "silver" : "gold";
  const r = await env.DB.prepare(
    `INSERT INTO allowed_emails (email, added_by, role) VALUES (?, ?, ?) ON CONFLICT(email) DO NOTHING`
  ).bind(email, user.username, role).run();
  if (!(r.meta && r.meta.changes)) return fail(409, "That email is already on the list.");
  return json({ ok: true });
}

async function handleChangeAllowed(request, env) {
  const body = await readJson(request);
  const oldE = cleanEmail(body && body.email), newE = cleanEmail(body && body.newEmail);
  if (body && body.role && !body.newEmail) {   // just changing the role they'll get when they sign up
    if (!["silver", "gold"].includes(body.role)) return fail(400, "Pick Silver or Gold.");
    const r = await env.DB.prepare(`UPDATE allowed_emails SET role = ? WHERE email = ?`).bind(body.role, oldE).run();
    return r.meta && r.meta.changes ? json({ ok: true }) : fail(404, "That email isn't on the list any more.");
  }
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
    if (!ROLES.includes(body.role)) return fail(400, "Pick Silver, Gold or Admin.");
    const role = body.role;
    if (target.role === "admin" && role !== "admin" && (await countAdmins(env)) <= 1) {
      return fail(400, "You can't remove the last admin — nobody would be able to edit.");
    }
    await env.DB.prepare(`UPDATE users SET role = ? WHERE id = ?`).bind(role, id).run();
  }
  if (body.handle !== undefined) {
    const hnd = String(body.handle || "").trim().toLowerCase();
    if (!/^[a-z0-9._-]{2,30}$/.test(hnd) || hnd === "all") return fail(400, "A handle needs 2–30 letters, numbers, dots or dashes (and can't be \"all\").");
    const clash = await env.DB.prepare(`SELECT 1 AS x FROM users WHERE handle = ? AND id <> ?`).bind(hnd, id).first();
    if (clash) return fail(409, "Someone else already uses that handle.");
    await env.DB.prepare(`UPDATE users SET handle = ? WHERE id = ?`).bind(hnd, id).run();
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
  async scheduled(event, env, ctx) {
    ctx.waitUntil(S.runDelayDigest(env).catch((e) => console.error("delay digest failed", e)));
  },

  async fetch(request, env, ctx) {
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
      if (path === "/api/login" && method === "POST") return await handleLogin(request, env, ctx);
      if (path === "/api/signup" && method === "POST") return await handleSignup(request, env);
      if (path === "/api/logout" && method === "POST") return await handleLogout(request, env);
      if (path === "/api/me" && method === "GET") return await handleMe(request, env);

      // Everything below needs a signed-in user.
      const user = await currentUser(request, env);
      if (!user) return await endedResponse(request, env);

      if (path === "/api/data" && method === "GET") return await handleGetData(env);
      if (path === "/api/account/password" && method === "POST") return await handleChangeOwnPassword(request, env, user);
      if (path === "/api/account/profile" && method === "PATCH") return await handleProfile(request, env, user);
      if (path === "/api/data/version" && method === "GET") {
        const row = await env.DB.prepare(`SELECT version FROM tracker_data WHERE id = 1`).first();
        return json({ ok: true, version: row ? row.version : 0 });
      }
      if (path === "/api/pulse" && method === "GET") return await S.handlePulse(env, user);
      if (path === "/api/push/key" && method === "GET") return await P.handlePushKey(env);
      if (path === "/api/push/subscribe" && method === "POST") return await P.handleSubscribe(request, env, user);
      if (path === "/api/push/unsubscribe" && method === "POST") return await P.handleUnsubscribe(request, env, user);
      if (path === "/api/push/pending" && method === "POST") return await P.handlePending(request, env, user);
      if (path === "/api/push/test" && method === "POST") return await P.handlePushTest(env, user);
      if (path === "/api/directory" && method === "GET") return await S.handleDirectory(env);
      if (path === "/api/account/tour" && method === "POST") return await handleTour(request, env, user);
      if (path === "/api/comments" && method === "GET") return await S.handleListComments(env, user);
      if (path === "/api/comments" && method === "POST") return await S.handlePostComment(request, env, user, ctx);
      const cm = path.match(/^\/api\/comments\/(\d+)(\/task)?$/);
      if (cm && cm[2] && method === "PATCH") return await S.handleTaskStatus(request, env, user, Number(cm[1]), ctx);
      const tm = path.match(/^\/api\/tasks\/(\d+)$/);
      if (tm && method === "PATCH") return await S.handleTaskMeta(request, env, user, Number(tm[1]), ctx);
      if (cm && !cm[2] && method === "PATCH") return await S.handleEditComment(request, env, user, Number(cm[1]));
      if (cm && !cm[2] && method === "DELETE") return await S.handleDeleteComment(env, user, Number(cm[1]));
      if (path === "/api/notifications" && method === "GET") return await S.handleListNotifications(env, user);
      if (path === "/api/notifications/read" && method === "POST") return await S.handleReadNotifications(request, env, user);
      if (path === "/api/chat/threads" && method === "GET") return await S.handleChatThreads(env, user, url);
      if (path === "/api/chat/messages" && method === "GET") return await S.handleChatMessages(env, user, url);
      if (path === "/api/chat/messages" && method === "POST") return await S.handlePostMessage(request, env, user, ctx);
      if (path === "/api/chat/read" && method === "POST") return await S.handleChatRead(request, env, user);
      const mm = path.match(/^\/api\/chat\/messages\/(\d+)$/);
      if (mm && method === "PATCH") return await S.handleEditMessage(request, env, user, Number(mm[1]));
      if (mm && method === "DELETE") return await S.handleDeleteMessage(env, user, Number(mm[1]));
      if (path === "/api/project-history" && method === "GET") {
        if (!isGold(user)) return fail(403, "Downloading history needs Gold access. Ask the admin.");
        return await handleProjectHistory(env, url);
      }

      // Everything below needs an admin.
      const isAdmin = user.role === "admin";
      const needsAdmin =
        path === "/api/data" || path.startsWith("/api/history") || path.startsWith("/api/admin/");
      if (needsAdmin && !isAdmin) return fail(403, "View-only account: only the admin can make changes.");

      if (path === "/api/data" && method === "PUT") return await handlePutData(request, env, user, ctx);
      if (path === "/api/history" && method === "GET") return await handleHistory(env);
      if (path === "/api/history/restore" && method === "POST") return await handleRestore(request, env, user, ctx);
      if (path === "/api/admin/people" && method === "GET") return await handlePeople(env);
      if (path === "/api/admin/export" && method === "GET") return await S.handleExport(env);
      if (path === "/api/admin/push" && method === "GET") return await P.handlePushStatus(env);
      if (path === "/api/admin/mail" && method === "GET") return await S.handleMailStatus(env);
      if (path === "/api/admin/mail/test" && method === "POST") return await S.handleMailTest(request, env, user);
      if (path === "/api/admin/digest" && method === "POST") return await S.handleDigestNow(request, env);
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
