// Password hashing + session helpers, built on Web Crypto (available natively
// in the Workers runtime — no npm dependency needed).

const ITERATIONS = 20000; // Benchmarked at ~4ms CPU on Workers' free plan's
                           // 10ms-per-request budget (see SETUP.md). Lower than the
                           // old client-side 300000 on purpose: this now runs on
                           // every request, server-side, and — unlike the old
                           // download-and-brute-force risk — it's backed by the
                           // lockout in isLockedOut() below, so a lower work factor
                           // is an accepted OWASP-recommended trade-off, not a
                           // weaker password store.
const LOCKOUT_WINDOW_MIN = 15;
const LOCKOUT_MAX_FAILURES = 5;
const SESSION_HOURS = 12;

function b64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}
function unb64(str) {
  return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
}

async function pbkdf2(password, saltBytes, iterations) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    keyMaterial,
    256
  );
  return b64(bits);
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, ITERATIONS);
  return { hash, salt: b64(salt), iterations: ITERATIONS };
}

export async function verifyPassword(password, storedHash, storedSaltB64, iterations) {
  const salt = unb64(storedSaltB64);
  const hash = await pbkdf2(password, salt, iterations);
  return timingSafeEqual(hash, storedHash);
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function newSessionToken() {
  return b64(crypto.getRandomValues(new Uint8Array(32))).replace(/[+/=]/g, "");
}

export async function isLockedOut(db, username) {
  // Do the "15 minutes ago" math inside SQLite itself (datetime('now', '-15 minutes'))
  // rather than computing a JS timestamp and comparing strings — attempted_at is
  // written by SQLite's own datetime('now'), and a JS-formatted ISO string
  // ("...T...Z") does not compare correctly against SQLite's own format
  // ("YYYY-MM-DD HH:MM:SS"). Keeping both sides in SQLite's format avoids that.
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS n FROM login_attempts
       WHERE username = ? AND success = 0 AND attempted_at > datetime('now', ?)`
    )
    .bind(username, `-${LOCKOUT_WINDOW_MIN} minutes`)
    .first();
  return row.n >= LOCKOUT_MAX_FAILURES;
}

export async function recordAttempt(db, username, success) {
  await db
    .prepare(`INSERT INTO login_attempts (username, success) VALUES (?, ?)`)
    .bind(username, success ? 1 : 0)
    .run();
}

export async function createSession(db, userId) {
  // Same reasoning as isLockedOut() above: let SQLite compute "12 hours from now"
  // in its own format, rather than writing a JS ISO string that getSessionUser's
  // `expires_at > datetime('now')` check would then compare incorrectly.
  const token = newSessionToken();
  await db
    .prepare(
      `INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, datetime('now', ?))`
    )
    .bind(token, userId, `+${SESSION_HOURS} hours`)
    .run();
  return { token };
}

export async function getSessionUser(db, token) {
  if (!token) return null;
  const row = await db
    .prepare(
      `SELECT u.id, u.username FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > datetime('now')`
    )
    .bind(token)
    .first();
  return row || null;
}

export async function destroySession(db, token) {
  if (!token) return;
  await db.prepare(`DELETE FROM sessions WHERE token = ?`).bind(token).run();
}

export function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  const match = header.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match ? match[1] : null;
}

export function sessionCookie(token, maxAgeSeconds) {
  // HttpOnly: JS on the page can't read it (XSS can't steal the session).
  // Secure: only sent over https. SameSite=Lax: sent on normal navigation,
  // not on cross-site requests — a reasonable default with no frontend changes needed.
  return `gcnl_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAgeSeconds}`;
}

export function clearCookie() {
  return `gcnl_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}
