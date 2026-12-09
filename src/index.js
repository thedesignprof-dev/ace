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

// Roles: "viewer" can read everything but change nothing.
//        "admin"  can change the tracker data, manage users and restore old versions.
// The browser hides edit buttons from viewers, but the real protection is here:
// every endpoint that changes something checks the role on the server.

const MAX_DOC_BYTES = 900_000;   // D1 rows can hold ~2 MB; stay well under it.
const HISTORY_KEEP = 40;         // how many saved versions to keep for "restore"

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

function validUsername(u) {
  return typeof u === "string" && /^[A-Za-z0-9._-]{3,32}$/.test(u);
}
function validPassword(p) {
  return typeof p === "string" && p.length >= 8 && p.length <= 200;
}

/* ------------------------------------------------------------------ auth */

async function handleLogin(request, env) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const username = String(body.username || "").trim();
  const password = String(body.password || "").trim();
  if (!username || !password) return fail(400, "Missing username or password");

  if (await isLockedOut(env.DB, username)) {
    return fail(429, "Too many failed attempts. Try again in a few minutes.");
  }

  const user = await env.DB.prepare(
    `SELECT id, username, role, password_hash, salt, iterations
       FROM users WHERE username = ? COLLATE NOCASE`
  )
    .bind(username)
    .first();

  const ok = user
    ? await verifyPassword(password, user.password_hash, user.salt, user.iterations)
    : false;
  await recordAttempt(env.DB, username, ok);
  if (!ok) return fail(401, "Incorrect username or password.");

  const { token } = await createSession(env.DB, user.id);
  return json(
    { ok: true, username: user.username, role: user.role || "viewer", key: await appKey(env) },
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
    role: user.role || "viewer",
    key: await appKey(env),
  });
}

async function handleChangeOwnPassword(request, env, user) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const row = await env.DB.prepare(
    `SELECT password_hash, salt, iterations FROM users WHERE id = ?`
  ).bind(user.id).first();
  const ok = row && (await verifyPassword(String(body.current || ""), row.password_hash, row.salt, row.iterations));
  if (!ok) return fail(403, "Your current password is not correct.");
  if (!validPassword(body.next)) return fail(400, "The new password needs at least 8 characters.");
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
async function saveDoc(env, doc, baseVersion, savedBy, label) {
  const text = JSON.stringify(doc);
  if (text.length > MAX_DOC_BYTES) return { status: 413, error: "That's too much data to save in one go." };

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
  return { status: 200, version: row.version, updated_at: row.updated_at };
}

async function handlePutData(request, env, user) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const problem = checkDoc(body.doc);
  if (problem) return fail(400, problem);
  const r = await saveDoc(env, body.doc, Number(body.baseVersion) || 0, user.username, body.label);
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
  const r = await saveDoc(env, JSON.parse(h.doc), cur ? cur.version : 0, user.username, `Restored version ${h.version}`);
  if (r.error) return fail(r.status, r.error);
  return json({ ok: true, version: r.version });
}

/* ------------------------------------------------------------------ user management (admin) */

async function countAdmins(env) {
  const r = await env.DB.prepare(`SELECT COUNT(*) AS n FROM users WHERE role = 'admin'`).first();
  return r.n;
}

async function handleListUsers(env) {
  const { results } = await env.DB.prepare(
    `SELECT id, username, role, created_at FROM users ORDER BY role, username`
  ).all();
  return json({ ok: true, users: results || [] });
}

async function handleCreateUser(request, env) {
  const body = await readJson(request);
  if (!body) return fail(400, "Bad request");
  const username = String(body.username || "").trim();
  const role = body.role === "admin" ? "admin" : "viewer";
  if (!validUsername(username)) return fail(400, "Usernames need 3–32 letters, numbers, dots, dashes or underscores.");
  if (!validPassword(body.password)) return fail(400, "The password needs at least 8 characters.");
  const exists = await env.DB.prepare(`SELECT 1 AS x FROM users WHERE username = ? COLLATE NOCASE`).bind(username).first();
  if (exists) return fail(409, "That username is already taken.");
  const h = await hashPassword(body.password);
  await env.DB.prepare(
    `INSERT INTO users (username, password_hash, salt, iterations, role) VALUES (?, ?, ?, ?, ?)`
  ).bind(username, h.hash, h.salt, h.iterations, role).run();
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
    if (!validPassword(body.password)) return fail(400, "The password needs at least 8 characters.");
    const h = await hashPassword(body.password);
    await env.DB.prepare(`UPDATE users SET password_hash = ?, salt = ?, iterations = ? WHERE id = ?`)
      .bind(h.hash, h.salt, h.iterations, id).run();
    // Anyone still signed in with the old password gets signed out (except you, on this device).
    await destroyUserSessions(env.DB, id, id === user.id ? readCookie(request, "gcnl_session") || "" : "");
  }
  return json({ ok: true });
}

async function handleDeleteUser(env, user, id) {
  if (id === user.id) return fail(400, "You can't delete the account you're signed in with.");
  const target = await env.DB.prepare(`SELECT id, role FROM users WHERE id = ?`).bind(id).first();
  if (!target) return fail(404, "User not found.");
  if (target.role === "admin" && (await countAdmins(env)) <= 1) return fail(400, "You can't delete the last admin.");
  await destroyUserSessions(env.DB, id);
  await env.DB.prepare(`DELETE FROM users WHERE id = ?`).bind(id).run();
  return json({ ok: true });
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
      if (path === "/api/logout" && method === "POST") return await handleLogout(request, env);
      if (path === "/api/me" && method === "GET") return await handleMe(request, env);

      // Everything below needs a signed-in user.
      const user = await currentUser(request, env);
      if (!user) return fail(401, "Your session has ended. Please sign in again.");

      if (path === "/api/data" && method === "GET") return await handleGetData(env);
      if (path === "/api/data/version" && method === "GET") {
        const row = await env.DB.prepare(`SELECT version FROM tracker_data WHERE id = 1`).first();
        return json({ ok: true, version: row ? row.version : 0 });
      }

      // Everything below needs an admin.
      const isAdmin = user.role === "admin";
      const needsAdmin =
        path === "/api/data" || path.startsWith("/api/history") || path.startsWith("/api/admin/") ||
        path === "/api/account/password"; // shared viewer logins can't change their own password either
      if (needsAdmin && !isAdmin) return fail(403, "View-only account: only the admin can make changes.");

      if (path === "/api/data" && method === "PUT") return await handlePutData(request, env, user);
      if (path === "/api/account/password" && method === "POST") return await handleChangeOwnPassword(request, env, user);
      if (path === "/api/history" && method === "GET") return await handleHistory(env);
      if (path === "/api/history/restore" && method === "POST") return await handleRestore(request, env, user);
      if (path === "/api/admin/users" && method === "GET") return await handleListUsers(env);
      if (path === "/api/admin/users" && method === "POST") return await handleCreateUser(request, env);
      const m = path.match(/^\/api\/admin\/users\/(\d+)$/);
      if (m && method === "PATCH") return await handleUpdateUser(request, env, user, Number(m[1]));
      if (m && method === "DELETE") return await handleDeleteUser(env, user, Number(m[1]));

      return fail(404, "Not found");
    } catch (err) {
      console.error(err);
      return fail(500, "The server hit an error: " + (err && err.message ? err.message : "unknown"));
    }
  },
};
