import { makeMockD1 } from "./mock-d1.mjs";

const d1 = makeMockD1();
d1._raw.exec(await (await import("node:fs/promises")).readFile("migrations/0001_init.sql", "utf8"));
d1._raw.exec(await (await import("node:fs/promises")).readFile("migrations/0002_seed.sql", "utf8"));

// bring in the real Worker's fetch handler
const worker = (await import("../src/index.js")).default;
const env = { DB: d1, ASSETS: { fetch: async () => new Response("STATIC PAGE OK") } };

function req(path, opts = {}) {
  return new Request("https://projectduo.gbengathedesignprof.workers.dev" + path, opts);
}

// 1) wrong password
let r = await worker.fetch(req("/api/login", { method: "POST", body: JSON.stringify({ username: "NPDTEAM", password: "wrong" }), headers: { "Content-Type": "application/json" } }), env);
console.log("1) wrong password -> status", r.status, await r.json());

// 2) correct password
r = await worker.fetch(req("/api/login", { method: "POST", body: JSON.stringify({ username: "NPDTEAM", password: "Tracked@2026" }), headers: { "Content-Type": "application/json" } }), env);
const setCookie = r.headers.get("Set-Cookie");
console.log("2) correct password -> status", r.status, await r.json(), "| cookie:", setCookie ? setCookie.slice(0, 40) + "..." : null);
const token = setCookie.match(/gcnl_session=([^;]+)/)[1];

// 3) /api/me with that session cookie
r = await worker.fetch(req("/api/me", { headers: { Cookie: `gcnl_session=${token}` } }), env);
console.log("3) /api/me with valid cookie -> status", r.status, await r.json());

// 4) /api/me with no cookie
r = await worker.fetch(req("/api/me"), env);
console.log("4) /api/me with no cookie -> status", r.status, await r.json());

// 5) logout then /api/me again should be unauthenticated
r = await worker.fetch(req("/api/logout", { method: "POST", headers: { Cookie: `gcnl_session=${token}` } }), env);
console.log("5) logout -> status", r.status);
r = await worker.fetch(req("/api/me", { headers: { Cookie: `gcnl_session=${token}` } }), env);
console.log("6) /api/me after logout -> status", r.status, await r.json());

// 7) lockout: 5 wrong attempts should lock the 6th even with the right password
for (let i = 0; i < 5; i++) {
  await worker.fetch(req("/api/login", { method: "POST", body: JSON.stringify({ username: "NPDTEAM", password: "nope" }), headers: { "Content-Type": "application/json" } }), env);
}
r = await worker.fetch(req("/api/login", { method: "POST", body: JSON.stringify({ username: "NPDTEAM", password: "Tracked@2026" }), headers: { "Content-Type": "application/json" } }), env);
console.log("7) locked out after 5 failures, correct password now blocked -> status", r.status, await r.json());

// 8) static page still served for a normal GET
r = await worker.fetch(req("/"), env);
console.log("8) static passthrough -> status", r.status, await r.text());

// 9) expired session should be rejected
await d1._raw.exec(`
  INSERT INTO sessions (token, user_id, expires_at)
  VALUES ('expired-token-test', 1, datetime('now', '-1 hour'));
`);
r = await worker.fetch(req("/api/me", { headers: { Cookie: `gcnl_session=expired-token-test` } }), env);
console.log("9) expired session -> status", r.status, await r.json());

// 10) lockout should reset after the window passes (simulate by backdating attempts)
await d1._raw.exec(`UPDATE login_attempts SET attempted_at = datetime('now', '-20 minutes') WHERE username = 'NPDTEAM'`);
r = await worker.fetch(req("/api/login", { method: "POST", body: JSON.stringify({ username: "NPDTEAM", password: "Tracked@2026" }), headers: { "Content-Type": "application/json" } }), env);
console.log("10) old failures outside window, should succeed -> status", r.status, await r.json());
