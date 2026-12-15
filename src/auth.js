// Password hashing + session helpers, built on Web Crypto (available natively
// in the Workers runtime — no npm dependency needed).

const ITERATIONS = 20000; // ~4ms CPU on Workers' free plan; backed by the lockout below.
const LOCKOUT_WINDOW_MIN = 15;
const LOCKOUT_MAX_FAILURES = 5;
export const SESSION_HOURS = 12;

function b64(buf) {
  return btoa(String.fromCharCode(...new Uint8Array(buf)));
}
function unb64(str) {
  return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
}

async function pbkdf2(password, saltBytes, iterations) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations }, keyMaterial, 256
  );
  return b64(bits);
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await pbkdf2(password, salt, ITERATIONS);
  return { hash, salt: b64(salt), iterations: ITERATIONS };
}

export async function verifyPassword(password, storedHash, storedSaltB64, iterations) {
  const hash = await pbkdf2(password, unb64(storedSaltB64), iterations);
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

// Usernames are case-insensitive ("npdteam" and "NPDTEAM" are the same login),
// so the lockout counter is keyed on the lowercased name.
export async function isLockedOut(db, username) {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS n FROM login_attempts
       WHERE username = ? AND success = 0 AND attempted_at > datetime('now', ?)`
    )
    .bind(username.toLowerCase(), `-${LOCKOUT_WINDOW_MIN} minutes`)
    .first();
  return row.n >= LOCKOUT_MAX_FAILURES;
}

export async function recordAttempt(db, username, success) {
  await db
    .prepare(`INSERT INTO login_attempts (username, success) VALUES (?, ?)`)
    .bind(username.toLowerCase(), success ? 1 : 0)
    .run();
}

export async function createSession(db, userId, info = {}) {
  const token = newSessionToken();
  await db
    .prepare(`INSERT INTO sessions (token, user_id, expires_at, ua, country) VALUES (?, ?, datetime('now', ?), ?, ?)`)
    .bind(token, userId, `+${SESSION_HOURS} hours`, info.device || null, info.country || null)
    .run();
  return { token };
}

// ONE live sign-in per person: signing in somewhere new ends every other session for that person.
// The old sessions are kept (as ended) for a day so that browser can be told why it was signed out.
// Returns how many sessions were ended.
export async function replaceUserSessions(db, userId, byLabel) {
  const r = await db
    .prepare(
      `UPDATE sessions SET replaced = 1, replaced_at = datetime('now'), replaced_by = ?, expires_at = datetime('now', '-1 second')
        WHERE user_id = ? AND expires_at > datetime('now')`
    )
    .bind(byLabel || null, userId)
    .run();
  await db.prepare(`DELETE FROM sessions WHERE expires_at < datetime('now', '-1 day')`).run();
  return r.meta ? r.meta.changes : 0;
}

export async function sessionEndInfo(db, token) {
  if (!token) return null;
  return (await db.prepare(`SELECT replaced, replaced_at, replaced_by FROM sessions WHERE token = ?`).bind(token).first()) || null;
}

// "Chrome on Windows · Nigeria", from the browser's own description and Cloudflare's country header.
export function deviceLabel(request) {
  const ua = request.headers.get("User-Agent") || "";
  const browser = /Edg\//.test(ua) ? "Edge" : /OPR\/|Opera/.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox"
    : /Chrome\/|CriOS/.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "A browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad|iPod/.test(ua) ? "iOS"
    : /Mac OS X|Macintosh/.test(ua) ? "macOS" : /CrOS/.test(ua) ? "ChromeOS" : /Linux/.test(ua) ? "Linux" : "";
  const code = (request.headers.get("CF-IPCountry") || "").toUpperCase();
  let country = "";
  if (/^[A-Z]{2}$/.test(code) && code !== "XX" && code !== "T1") {
    try { country = new Intl.DisplayNames(["en"], { type: "region" }).of(code) || code; } catch { country = code; }
  }
  return browser + (os ? " on " + os : "") + (country ? " · " + country : "");
}

export async function getSessionUser(db, token) {
  if (!token) return null;
  const row = await db
    .prepare(
      `SELECT u.id, u.username, u.display_name, u.role, u.created_at, u.handle, u.tour, u.email_notify, u.notify_email FROM sessions s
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

export async function destroyUserSessions(db, userId, exceptToken = "") {
  await db.prepare(`DELETE FROM sessions WHERE user_id = ? AND token <> ?`).bind(userId, exceptToken).run();
}

export function readCookie(request, name) {
  const header = request.headers.get("Cookie") || "";
  const match = header.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return match ? match[1] : null;
}

export function sessionCookie(token, maxAgeSeconds) {
  // HttpOnly: page JS can't read it. Secure: https only. SameSite=Lax: not sent on cross-site POSTs.
  return `gcnl_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${maxAgeSeconds}`;
}

export function clearCookie() {
  return `gcnl_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0`;
}
