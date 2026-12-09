import {
  verifyPassword,
  isLockedOut,
  recordAttempt,
  createSession,
  getSessionUser,
  destroySession,
  readCookie,
  sessionCookie,
  clearCookie,
} from "./auth.js";

const SESSION_HOURS = 12;

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

async function handleLogin(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return json({ error: "Bad request" }, 400);
  }
  const username = (body.username || "").trim();
  const password = (body.password || "").trim();
  if (!username || !password) return json({ error: "Missing username or password" }, 400);

  // Lock out by username, not by IP: this is a small internal team tool behind
  // one shared network in practice, and locking by username is enough to kill
  // offline-style guessing without needing IP tracking.
  if (await isLockedOut(env.DB, username)) {
    return json(
      { error: "Too many failed attempts. Try again in a few minutes." },
      429
    );
  }

  const user = await env.DB.prepare(
    `SELECT id, username, password_hash, salt, iterations FROM users WHERE username = ?`
  )
    .bind(username)
    .first();

  const ok = user
    ? await verifyPassword(password, user.password_hash, user.salt, user.iterations)
    : false;

  await recordAttempt(env.DB, username, ok);

  if (!ok) return json({ error: "Invalid username or password" }, 401);

  const { token } = await createSession(env.DB, user.id);
  return json(
    { ok: true, username: user.username },
    200,
    { "Set-Cookie": sessionCookie(token, SESSION_HOURS * 3600) }
  );
}

async function handleLogout(request, env) {
  const token = readCookie(request, "gcnl_session");
  await destroySession(env.DB, token);
  return json({ ok: true }, 200, { "Set-Cookie": clearCookie() });
}

async function handleMe(request, env) {
  const token = readCookie(request, "gcnl_session");
  const user = await getSessionUser(env.DB, token);
  if (!user) return json({ authenticated: false }, 401);
  return json({ authenticated: true, username: user.username });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/login" && request.method === "POST") {
      return handleLogin(request, env);
    }
    if (url.pathname === "/api/logout" && request.method === "POST") {
      return handleLogout(request, env);
    }
    if (url.pathname === "/api/me" && request.method === "GET") {
      return handleMe(request, env);
    }

    // Everything else: the static tracker page and its assets.
    // (Wired up via the [assets] binding in wrangler.toml — see SETUP.md.)
    return env.ASSETS.fetch(request);
  },
};
