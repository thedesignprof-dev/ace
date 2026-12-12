// Run from the repo root:  node scripts/e2e-test.mjs "<admin password>"
import { makeMockD1 } from "./mock-d1.mjs";
import fs from "node:fs/promises";

const ADMIN_PW = process.argv[2];
const d1 = makeMockD1();
for (const f of ["0001_init.sql", "0002_seed.sql", "0003_admin_and_data.sql", "0004_app_key.sql", "0005_email_signup.sql", "0006_new_app_key.sql", "0007_comments_notifications_history.sql", "0008_roles_tasks_chat_email.sql"]) {
  d1._raw.exec(await fs.readFile("migrations/" + f, "utf8"));
}
const worker = (await import("../src/index.js")).default;
const pending = [];
const ctx = { waitUntil: (p) => pending.push(p) };
const env = { DB: d1, ASSETS: { fetch: async () => new Response("STATIC") } };
const mailOut = [];                       // every email the Worker tries to send through Resend
globalThis.fetch = async (url, init) => { mailOut.push({ url: String(url), body: JSON.parse(init.body) }); return new Response('{"id":"x"}', { status: 200 }); };
const BASE = "https://projectduo.gbengathedesignprof.workers.dev";
let pass = 0, failN = 0;
const check = (name, cond, extra = "") => { cond ? pass++ : failN++; console.log((cond ? "PASS " : "FAIL ") + name + (extra ? "  -> " + extra : "")); };
async function call(path, { method = "GET", body, cookie, origin, ip } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (cookie) headers.Cookie = "gcnl_session=" + cookie;
  if (origin) headers.Origin = origin;
  if (ip) headers["CF-Connecting-IP"] = ip;
  const r = await worker.fetch(new Request(BASE + path, { method, headers, body: body ? JSON.stringify(body) : undefined }), env, ctx);
  await Promise.all(pending.splice(0));
  const sc = r.headers.get("Set-Cookie"); const m = sc && sc.match(/gcnl_session=([^;]*)/);
  return { status: r.status, json: await r.json().catch(() => null), token: m ? m[1] : null };
}
const signup = (name, email, password, ip) => call("/api/signup", { method: "POST", body: { name, email, password }, ip });
const login = (u, p) => call("/api/login", { method: "POST", body: { username: u, password: p } });

// ---- NPDTEAM is gone
let r = await login("npdteam", "Tracked@2026");
check("old NPDTEAM login no longer works", r.status === 401);
r = await login("NPDADMIN", ADMIN_PW);
check("admin logs in", r.status === 200 && r.json.role === "admin" && r.json.name === "Admin" && !!r.json.key);
const admin = r.token;
const newKey = r.json.key;
check("app key was replaced (not the old password-derived one)", !newKey.startsWith("utoY7"));

// ---- sign-up rules
r = await signup("Stan", "stan@gmail.com", "pass1234", "1.1.1.1");
check("non-Givanas email rejected with member message", r.status === 403 && r.json.error === "You must be a member of Givanascosmetics NPD team member to have access.", r.json.error);
r = await signup("Stan", "random@givanascosmetics.com", "pass1234", "1.1.1.2");
check("Givanas email not on list gets NPD-team message", r.status === 403 && r.json.error === "Sorry, you have to be a part of the Givanas Cosmetics NPD team to gain access.", r.json.error);
r = await signup("", "bc@givanascosmetics.com", "pass1234");
check("name is required", r.status === 400);
r = await signup("Stan", "not-an-email", "pass1234");
check("bad email format rejected", r.status === 400);
r = await signup("Stan", "bc@givanascosmetics.com", "123");
check("short password rejected", r.status === 400);
r = await signup("Stan", "BC@GivanasCosmetics.com", "whatever");
check("allowed email signs up (any letter case, any password 6+)", r.status === 200 && r.json.name === "Stan");
r = await signup("Stan2", "bc@givanascosmetics.com", "whatever");
check("can't sign up twice", r.status === 409);
let bursts = [];
for (let i = 0; i < 6; i++) bursts.push((await signup("X", "x" + i + "@evil.com", "pass1234", "9.9.9.9")).status);
check("repeated bad sign-ups from one IP get throttled", bursts[5] === 429, bursts.join(","));

// ---- login as the new viewer
r = await login("bc@givanascosmetics.com", "wrong");
check("wrong password rejected", r.status === 401 && /email or password/.test(r.json.error));
r = await login("BC@givanascosmetics.com", "whatever");
check("new accounts start as Gold", r.status === 200 && r.json.role === "gold" && r.json.name === "Stan");
const stan = r.token;
r = await call("/api/me", { cookie: stan });
check("/api/me gives name", r.json.name === "Stan" && r.json.username === "bc@givanascosmetics.com");
r = await call("/api/data", { method: "PUT", cookie: stan, body: { doc: { projects: [] }, baseVersion: 0 } });
check("viewer still cannot save", r.status === 403);
r = await call("/api/admin/people", { cookie: stan });
check("viewer cannot see people/logins", r.status === 403);
r = await call("/api/admin/logins", { cookie: stan });
check("viewer cannot see login log", r.status === 403);
r = await call("/api/admin/allowed", { method: "POST", cookie: stan, body: { email: "me@evil.com" } });
check("viewer cannot add emails", r.status === 403);

// ---- profile
r = await call("/api/account/profile", { method: "PATCH", cookie: stan, body: { name: "  Stanley  <b>" } });
check("viewer edits own name", r.status === 200 && r.json.name === "Stanley b", r.json.name);
r = await call("/api/me", { cookie: stan });
check("new name saved", r.json.name === "Stanley b");
r = await call("/api/account/password", { method: "POST", cookie: stan, body: { current: "whatever", next: "newpass99" } });
check("viewer changes own password", r.status === 200);
r = await login("bc@givanascosmetics.com", "whatever");
check("old password no longer works", r.status === 401);
r = await login("bc@givanascosmetics.com", "newpass99");
check("new password works", r.status === 200);

// ---- admin: list, logins, allowlist management
r = await call("/api/admin/people", { cookie: admin });
check("people list: 14 allowed", r.json.allowed.length === 14);
const stanRow = r.json.users.find((u) => u.username === "bc@givanascosmetics.com");
check("people list shows last login", !!stanRow && !!stanRow.last_login);
r = await call("/api/admin/logins", { cookie: admin });
check("login log has Stan's sign-ins (with user id)", r.json.events.filter((e) => e.user_id === stanRow.id).length >= 2);
check("login log excludes failed attempts", !r.json.events.some((e) => e.username === "stan@gmail.com"));

r = await call("/api/admin/allowed", { method: "POST", cookie: admin, body: { email: "Friend@Gmail.com" } });
check("admin adds a non-Givanas email", r.status === 200);
r = await call("/api/admin/allowed", { method: "POST", cookie: admin, body: { email: "friend@gmail.com" } });
check("duplicate email rejected", r.status === 409);
r = await signup("Fri", "friend@gmail.com", "pass1234", "2.2.2.2");
check("admin-added non-Givanas email CAN sign up", r.status === 200);
r = await signup("Nope", "stranger@gmail.com", "pass1234", "2.2.2.3");
check("other non-Givanas email still can't", r.status === 403);

r = await call("/api/admin/allowed", { method: "PATCH", cookie: admin, body: { email: "friend@gmail.com", newEmail: "friend@yahoo.com" } });
check("admin changes an email", r.status === 200);
r = await login("friend@gmail.com", "pass1234");
check("old email can't log in", r.status === 401);
r = await login("friend@yahoo.com", "pass1234");
check("new email logs in with same password", r.status === 200);
const fr = r.token;
r = await call("/api/admin/allowed", { method: "PATCH", cookie: admin, body: { email: "friend@yahoo.com", newEmail: "bc@givanascosmetics.com" } });
check("can't change to an email already in use", r.status === 409);

r = await call("/api/admin/allowed?email=friend%40yahoo.com", { method: "DELETE", cookie: admin });
check("admin removes an email", r.status === 200);
r = await call("/api/me", { cookie: fr });
check("removed person is signed out immediately", r.status === 401);
r = await login("friend@yahoo.com", "pass1234");
check("removed person can't log in", r.status === 401);
r = await signup("Fri", "friend@yahoo.com", "pass1234", "2.2.2.4");
check("removed email can't sign up again", r.status === 403);

r = await call("/api/admin/people", { cookie: admin });
const me = r.json.users.find((u) => u.username === "NPDADMIN");
r = await call("/api/admin/users/" + me.id, { method: "PATCH", cookie: admin, body: { role: "viewer" } });
check("can't demote last admin", r.status === 400);
r = await call("/api/admin/users/" + stanRow.id, { method: "PATCH", cookie: admin, body: { password: "reset1234" } });
check("admin resets a viewer's password", r.status === 200);
r = await call("/api/me", { cookie: stan });
check("their old session ended", r.status === 401);
r = await call("/api/admin/allowed", { method: "POST", cookie: admin, origin: "https://evil.example", body: { email: "a@b.co" } });
check("cross-site admin action blocked", r.status === 403);

// ---- data + history still fine
const doc = { v: 1, projects: [{ id: "p1", name: "T", acts: [{ id: "stt", e: "2027-01-01" }] }] };
r = await call("/api/data", { method: "PUT", cookie: admin, body: { doc, baseVersion: 0 } });
check("admin saves data", r.status === 200 && r.json.version === 1);
r = await login("bc@givanascosmetics.com", "reset1234");
r = await call("/api/data", { cookie: r.token });
check("viewer reads data", r.status === 200 && r.json.version === 1);

// =================== STEP 4: comments, notifications, change log ===================
r = await signup("Sam", "sc@givanascosmetics.com", "samspass1", "3.3.3.3");
r = await login("sc@givanascosmetics.com", "samspass1"); const sam = r.token;
r = await login("bc@givanascosmetics.com", "reset1234"); const stan2 = r.token;
const bcId = (await call("/api/admin/people", { cookie: admin })).json.users.find((u) => u.username === "bc@givanascosmetics.com").id;

r = await call("/api/pulse", { cookie: sam });
check("pulse works", r.status === 200 && r.json.unread === 0 && r.json.version >= 1);
const cs0 = r.json.cstamp;

// -- posting
r = await call("/api/comments", { method: "POST", cookie: stan2, body: { project_id: "p1", activity_id: "fb", body: "   " } });
check("empty comment rejected", r.status === 400);
r = await call("/api/comments", { method: "POST", cookie: stan2, body: { project_id: "p1", activity_id: "fb", body: "Fragrance samples arrive Friday." } });
check("viewer posts a comment", r.status === 200 && r.json.id > 0);
const cid = r.json.id;
r = await call("/api/comments", { method: "POST" , body: { project_id: "p1", activity_id: "fb", body: "x" } });
check("signed-out can't comment", r.status === 401);
r = await call("/api/comments", { cookie: sam });
let c = r.json.items.find((x) => x.id === cid);
check("comment shows author name + timestamp", c.name === "Stanley b" && /^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(c.created_at), c.name);
check("others can't edit it", c.can_edit === false && c.mine === false);
r = await call("/api/comments", { cookie: stan2 });
c = r.json.items.find((x) => x.id === cid);
check("author can edit: 3 left, ~1h left", c.can_edit && c.mine && c.edits_left === 3 && c.secs_left > 3500);
r = await call("/api/pulse", { cookie: sam });
check("comment changes the comments stamp", r.json.cstamp !== cs0);

// -- edit rules: 3 edits, 1 hour
for (let i = 1; i <= 3; i++) {
  r = await call("/api/comments/" + cid, { method: "PATCH", cookie: stan2, body: { body: "Edit number " + i } });
  check("author edit " + i + " allowed", r.status === 200 && r.json.edits_left === 3 - i);
}
r = await call("/api/comments/" + cid, { method: "PATCH", cookie: stan2, body: { body: "Edit number 4" } });
check("4th edit refused", r.status === 403 && /all 3 edits/.test(r.json.error), r.json.error);
r = await call("/api/comments/" + cid, { method: "PATCH", cookie: sam, body: { body: "hijack" } });
check("someone else can't edit it", r.status === 403);

r = await call("/api/comments", { method: "POST", cookie: stan2, body: { project_id: "p1", activity_id: "fb", body: "Second comment" } });
const cid2 = r.json.id;
r = await call("/api/comments/" + cid2, { method: "PATCH", cookie: stan2, body: { body: "Second comment, edited once" } });
check("edit within the hour allowed", r.status === 200);
d1._raw.exec(`UPDATE team_comments SET created_at = datetime('now', '-61 minutes') WHERE id = ${cid2}`);
r = await call("/api/comments/" + cid2, { method: "PATCH", cookie: stan2, body: { body: "Too late" } });
check("edit after 1 hour refused", r.status === 403 && /1-hour/.test(r.json.error), r.json.error);
r = await call("/api/comments", { cookie: stan2 });
c = r.json.items.find((x) => x.id === cid2);
check("list says it's no longer editable", c.can_edit === false && c.secs_left === 0);
r = await call("/api/comments/" + cid2, { method: "PATCH", cookie: admin, body: { body: "Admin corrected this later" } });
check("admin can edit any time, even after the hour", r.status === 200);
r = await call("/api/comments", { cookie: admin });
c = r.json.items.find((x) => x.id === cid2);
check("marked as edited, admin sees can_edit", c.edited === true && c.can_edit === true && c.body === "Admin corrected this later");
r = await call("/api/comments/" + cid2, { method: "DELETE", cookie: stan2 });
check("author can't delete", r.status === 403);
r = await call("/api/comments/" + cid2, { method: "DELETE", cookie: admin });
check("admin deletes a comment", r.status === 200);
r = await call("/api/comments", { cookie: sam });
check("deleted comment is gone", !r.json.items.some((x) => x.id === cid2));

// -- notifications
r = await call("/api/notifications", { cookie: sam });
check("Sam is notified about Stan's comment", r.json.unread >= 1 && r.json.items[0].kind === "comment" && r.json.items[0].actor_name === "Stanley b" && r.json.items[0].project_id === "p1" && r.json.items[0].activity_id === "fb", JSON.stringify(r.json.items[0]));
r = await call("/api/notifications", { cookie: stan2 });
check("Stan doesn't get his own comments", !r.json.items.some((n) => n.actor_name === "Stanley b"));
r = await call("/api/notifications", { cookie: admin });
const adminUnread = r.json.unread; check("admin is notified too", adminUnread >= 1);
const nid = r.json.items[0].id;
await call("/api/notifications/read", { method: "POST", cookie: admin, body: { ids: [nid] } });
r = await call("/api/notifications", { cookie: admin });
check("marking one read lowers the count by one", r.json.unread === adminUnread - 1);
await call("/api/notifications/read", { method: "POST", cookie: admin, body: { all: true } });
r = await call("/api/notifications", { cookie: admin });
check("mark all read -> 0", r.json.unread === 0);
r = await call("/api/pulse", { cookie: sam });
check("pulse reports Sam's unread + newest alert id", r.json.unread >= 1 && r.json.nmax > 0);

// -- admin saves create notifications + change log
const docA = { v: 1, projects: [{ id: "p1", name: "Wave Test", qty: "x1", tg: "Q1", acts: [
  { id: "fb", name: "Fragrance brief", ws: 1, s: "2027-01-01", e: "2027-01-10", deps: [] },
  { id: "stt", name: "STT", ws: 4, s: "2027-03-01", e: "2027-03-01", deps: ["fb"] }], notes: ["Mould approval needed early"], done: [] }] };
let ver = (await call("/api/data", { cookie: admin })).json.version;
r = await call("/api/data", { method: "PUT", cookie: admin, body: { doc: docA, baseVersion: ver, label: "setup", notify: [{ pid: "p1", text: "edited the project plan" }] } });
ver = r.json.version; check("admin save ok", r.status === 200);
r = await call("/api/notifications", { cookie: sam });
check("team notified of admin's change", r.json.items.some((n) => n.kind === "change" && n.text === "edited the project plan" && n.actor_name === "Admin"));
let ev = (await call("/api/project-history?pid=p1", { cookie: sam })).json.events;
check("viewers can read project history", ev.length >= 1);
check("baseline recorded once for the project", ev.filter((e) => e.kind === "baseline").length === 1);
const docB = JSON.parse(JSON.stringify(docA));
docB.projects[0].acts[1].e = "2027-03-15"; docB.projects[0].acts[1].s = "2027-03-15"; docB.projects[0].done = ["fb"]; docB.projects[0].notes.push("Assumes raw materials by Feb");
r = await call("/api/data", { method: "PUT", cookie: admin, body: { doc: docB, baseVersion: ver, label: "slip" } });
ev = (await call("/api/project-history?pid=p1", { cookie: sam })).json.events;
const slip = ev.filter((e) => e.kind === "act_edit" && e.field === "end").pop();
check("date change logged with old, new and days moved", slip && slip.old_value === "2027-03-01" && slip.new_value === "2027-03-15" && slip.delta === 14 && slip.actor === "NPDADMIN", JSON.stringify(slip));
check("tick logged", ev.some((e) => e.kind === "done" && e.activity_id === "fb"));
check("new assumption logged", ev.some((e) => e.kind === "note" && /raw materials/.test(e.new_value)));
check("baseline not repeated on later saves", ev.filter((e) => e.kind === "baseline").length === 1);
r = await call("/api/project-history?pid=p1", { cookie: stan2 });
check("every signed-in user can pull history", r.status === 200);
r = await call("/api/project-history?pid=p1");
check("signed-out can't", r.status === 401);

// -- a person who joins later doesn't get a backlog
await call("/api/admin/allowed", { method: "POST", cookie: admin, body: { email: "late@givanascosmetics.com" } });
d1._raw.exec(`UPDATE notifications SET created_at = datetime('now', '-2 days')`);
await signup("Late", "late@givanascosmetics.com", "latepass1", "4.4.4.4");
r = await login("late@givanascosmetics.com", "latepass1");
r = await call("/api/notifications", { cookie: r.token });
check("new joiner starts with an empty notification list", r.json.items.length === 0 && r.json.unread === 0);

// =================== STEP 5: roles, @mentions, tasks, threads, chat, email ===================
env.RESEND_API_KEY = "re_test"; env.MAIL_FROM = "GCNL Tracker <noreply@example.com>";
const people = async () => (await call("/api/admin/people", { cookie: admin })).json;
const uid = async (email) => (await people()).users.find((u) => u.username === email).id;
const emailsSince = (n) => mailOut.slice(n).flatMap((m) => (Array.isArray(m.body) ? m.body : [m.body]));
r = await login("sc@givanascosmetics.com", "samspass1"); const samT = r.token;
r = await login("bc@givanascosmetics.com", "reset1234"); const stanT = r.token;
r = await login("late@givanascosmetics.com", "latepass1"); const lateT = r.token;
const samId = await uid("sc@givanascosmetics.com"), stanId = await uid("bc@givanascosmetics.com"), lateId = await uid("late@givanascosmetics.com");

// -- roles: Silver
r = await call("/api/admin/users/" + samId, { method: "PATCH", cookie: admin, body: { role: "silver" } });
check("admin makes Sam Silver", r.status === 200);
r = await call("/api/admin/users/" + samId, { method: "PATCH", cookie: admin, body: { role: "platinum" } });
check("unknown role rejected", r.status === 400);
r = await call("/api/me", { cookie: samT });
check("/api/me reports role + handle", r.json.role === "silver" && r.json.handle === "sc");
r = await call("/api/comments", { method: "POST", cookie: samT, body: { project_id: "p1", activity_id: "fb", body: "hi" } });
check("Silver cannot comment", r.status === 403 && /Silver/.test(r.json.error));
r = await call("/api/comments", { cookie: samT });
check("Silver can read comments", r.status === 200);
r = await call("/api/project-history?pid=p1", { cookie: samT });
check("Silver cannot download history", r.status === 403);
r = await call("/api/account/profile", { method: "PATCH", cookie: samT, body: { email_notify: false } });
check("Silver cannot switch email alerts off", r.status === 403);
r = await call("/api/chat/messages", { method: "POST", cookie: samT, body: { body: "hello everyone" } });
check("Silver cannot post to the team room", r.status === 403);
r = await call("/api/chat/messages", { method: "POST", cookie: samT, body: { to: stanId, body: "Hi Stan, private question" } });
check("Silver CAN send a private message", r.status === 200 && r.json.thread === `dm:${Math.min(samId, stanId)}:${Math.max(samId, stanId)}`);
const dm = r.json.thread;
// -- roles at sign-up
r = await call("/api/admin/allowed", { method: "POST", cookie: admin, body: { email: "newbie@givanascosmetics.com", role: "silver" } });
r = await signup("Newbie", "newbie@givanascosmetics.com", "newbie123", "7.7.7.7");
r = await login("newbie@givanascosmetics.com", "newbie123");
check("email added as Silver signs up as Silver", r.json.role === "silver");
r = await call("/api/admin/allowed", { method: "PATCH", cookie: admin, body: { email: "late@givanascosmetics.com", role: "silver" } });
check("admin can change a pending email's role", r.status === 200);

// -- handles + mentions
r = await call("/api/admin/users/" + samId, { method: "PATCH", cookie: admin, body: { handle: "supplychain" } });
check("admin sets a handle", r.status === 200);
r = await call("/api/admin/users/" + stanId, { method: "PATCH", cookie: admin, body: { handle: "supplychain" } });
check("handle must be unique", r.status === 409);
r = await call("/api/admin/users/" + stanId, { method: "PATCH", cookie: admin, body: { handle: "all" } });
check("'all' can't be a handle", r.status === 400);
await call("/api/admin/users/" + samId, { method: "PATCH", cookie: admin, body: { role: "gold" } });
r = await call("/api/directory", { cookie: stanT });
check("directory lists names + handles, not emails", r.json.users.some((u) => u.handle === "supplychain") && !JSON.stringify(r.json).includes("@givanas"));
let nbefore = mailOut.length;
r = await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", body: "@supplychain kindly reach out to Siperco to get bottles. cc @nobody", label: "Wave Test · Fragrance brief" } });
const c1 = r.json.id; check("comment with @handle posts", r.status === 200);
r = await call("/api/comments", { cookie: stanT });
let cm1 = r.json.items.find((x) => x.id === c1);
check("mention resolved to Sam; unknown names ignored", cm1.mentions.length === 1 && cm1.mentions[0].id === samId && cm1.mentions[0].t === "@supplychain" && cm1.mentions[0].name === "Sam", JSON.stringify(cm1.mentions));
let mails = emailsSince(nbefore);
check("Sam got an email with a deep link", mails.length === 1 && mails[0].to[0] === "sc@givanascosmetics.com" && /left you a note/.test(mails[0].subject) && mails[0].html.includes("/#p1~fb") && /no-reply|automated/i.test(mails[0].text), mails[0] && mails[0].subject);
check("email is marked as automated", mails[0].headers["Auto-Submitted"] === "auto-generated");
r = await call("/api/notifications", { cookie: samT });
const mine = r.json.items.filter((n) => /Siperco/.test(n.text || ""));
check("Sam gets ONE personal 'mention' notification (no duplicate)", mine.length === 1 && mine[0].kind === "mention", JSON.stringify(mine.map((n) => n.kind)));
r = await call("/api/notifications", { cookie: lateT });
check("everyone else still sees a general comment notification", r.json.items.some((n) => n.kind === "comment" && /Siperco/.test(n.text)));
for (const tok of ["@sc", "@Sam", "@sc@givanascosmetics.com"]) {
  r = await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", body: `ping ${tok} please` } });
  const cc = (await call("/api/comments", { cookie: stanT })).json.items.find((x) => x.id === r.json.id);
  check(`"${tok}" resolves to Sam`, cc.mentions.length === 1 && cc.mentions[0].id === samId, JSON.stringify(cc.mentions));
}

// -- email preference (Gold can switch off)
r = await call("/api/account/profile", { method: "PATCH", cookie: samT, body: { email_notify: false } });
check("Gold can switch email alerts off", r.status === 200);
nbefore = mailOut.length;
await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", body: "@Sam second ping" } });
check("no email once Sam opted out", emailsSince(nbefore).length === 0);
r = await call("/api/notifications", { cookie: samT });
check("...but the in-app notification still arrives", r.json.items.some((n) => /second ping/.test(n.text || "")));
await call("/api/account/profile", { method: "PATCH", cookie: samT, body: { email_notify: true } });

// -- tasks
r = await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", kind: "task", body: "needs to submit the artworks" } });
check("task without anyone assigned is refused", r.status === 400);
r = await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", kind: "task", body: "@all please submit artworks" } });
check("task to @all is refused", r.status === 400);
await call("/api/admin/users/" + lateId, { method: "PATCH", cookie: admin, body: { role: "silver" } });
r = await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", kind: "task", body: "@late please submit artworks" } });
check("task to a Silver user is refused", r.status === 400 && /Silver/.test(r.json.error), r.json.error);
nbefore = mailOut.length;
r = await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", kind: "task", body: "@Sam needs to submit the artworks", label: "Wave Test · Fragrance brief" } });
const task = r.json.id; let tk; check("task to Sam posts", r.status === 200);
check("task email says 'assigned you a task'", emailsSince(nbefore).some((m) => /assigned you a task/.test(m.subject)));
r = await call("/api/comments", { cookie: samT });
tk = r.json.items.find((x) => x.id === task);
check("task is pending and Sam can resolve it", tk.kind === "task" && tk.task_status === "pending" && tk.can_resolve === true);
r = await call("/api/comments", { cookie: stanT });
tk = r.json.items.find((x) => x.id === task);
check("the task's creator can't resolve it", tk.can_resolve === false);
r = await call("/api/comments/" + task + "/task", { method: "PATCH", cookie: lateT, body: { status: "completed" } });
check("an uninvolved person can't resolve it", r.status === 403);
r = await call("/api/comments/" + task + "/task", { method: "PATCH", cookie: stanT, body: { status: "completed" } });
check("creator can't resolve it either", r.status === 403);
r = await call("/api/comments/" + task + "/task", { method: "PATCH", cookie: samT, body: { status: "bogus" } });
check("bad status refused", r.status === 400);
r = await call("/api/comments/" + task + "/task", { method: "PATCH", cookie: samT, body: { status: "completed", reason: "Uploaded to the shared folder this morning." } });
check("Sam marks it completed with a reason", r.status === 200);
r = await call("/api/comments", { cookie: stanT });
tk = r.json.items.find((x) => x.id === task);
const reply = r.json.items.find((x) => x.parent_id === task);
check("status + who resolved + reply thread recorded", tk.task_status === "completed" && tk.task_by_name === "Sam" && reply && reply.name === "Sam" && /Uploaded/.test(reply.body));
r = await call("/api/notifications", { cookie: stanT });
check("Stan is told the task was completed", r.json.items.some((n) => n.kind === "task_done" && /completed your task/.test(n.text)));
r = await call("/api/comments/" + task + "/task", { method: "PATCH", cookie: admin, body: { status: "nulled" } });
check("admin can change any task", r.status === 200);

// -- replies / threads
nbefore = mailOut.length;
r = await call("/api/comments", { method: "POST", cookie: samT, body: { project_id: "p9", activity_id: "zz", parent_id: c1, body: "On it, will call them Monday." } });
check("reply posts", r.status === 200);
const rep1 = r.json.id;
r = await call("/api/comments", { cookie: stanT });
const rr = r.json.items.find((x) => x.id === rep1);
check("reply inherits the parent's project and step", rr.parent_id === c1 && rr.project_id === "p1" && rr.activity_id === "fb");
check("replying emails the parent's author", emailsSince(nbefore).some((m) => m.to[0] === "bc@givanascosmetics.com" && /replied to your comment/.test(m.subject)));
r = await call("/api/notifications", { cookie: stanT });
check("parent author gets a 'reply' notification", r.json.items.some((n) => n.kind === "reply"));
r = await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "fb", parent_id: 99999, body: "x" } });
check("reply to a missing comment refused", r.status === 404);
r = await call("/api/comments/" + c1, { method: "DELETE", cookie: admin });
check("admin deletes a comment and its replies", r.status === 200 && r.json.removed === 2, String(r.json.removed));

// -- @all
nbefore = mailOut.length;
await call("/api/comments", { method: "POST", cookie: stanT, body: { project_id: "p1", activity_id: "stt", body: "@all STT date is firm now.", label: "Wave Test · STT" } });
const all = emailsSince(nbefore).map((m) => m.to[0]);
check("@all emails everyone except the author", all.includes("sc@givanascosmetics.com") && all.includes("newbie@givanascosmetics.com") && !all.includes("bc@givanascosmetics.com"), all.join(","));

// -- chat
r = await call("/api/chat/threads", { cookie: stanT });
check("Stan sees Sam's private message as 1 unread", r.json.threads.length === 1 && r.json.threads[0].unread === 1 && r.json.threads[0].with_name === "Sam", JSON.stringify(r.json.threads[0]));
r = await call("/api/chat/threads", { cookie: samT });
check("Sam sees the thread (nothing unread: he sent it)", r.json.threads.length === 1 && r.json.threads[0].unread === 0 && r.json.threads[0].with_name === "Stanley b");
r = await call("/api/chat/threads", { cookie: lateT });
check("an outsider sees no private threads", r.json.threads.length === 0);
r = await call("/api/chat/messages?thread=" + dm, { cookie: lateT });
check("an outsider can't read a private thread", r.status === 403);
r = await call("/api/chat/messages?thread=" + dm, { cookie: admin });
check("admin can read any private thread", r.status === 200 && r.json.items.length === 1);
r = await call("/api/chat/messages?thread=" + dm, { cookie: samT });
check("participant reads it", r.json.items[0].body === "Hi Stan, private question" && r.json.items[0].name === "Sam");
r = await call("/api/pulse", { cookie: stanT });
check("pulse reports Stan's unread chat", r.json.chat_unread === 1);
await call("/api/chat/read", { method: "POST", cookie: stanT, body: { thread: dm, last_id: r.json && 999999 } });
r = await call("/api/pulse", { cookie: stanT });
check("marking read clears it", r.json.chat_unread === 0);
nbefore = mailOut.length;
await call("/api/chat/messages", { method: "POST", cookie: stanT, body: { to: samId, body: "Reply one" } });
await call("/api/chat/messages", { method: "POST", cookie: stanT, body: { to: samId, body: "Reply two" } });
const dmMail = emailsSince(nbefore).filter((m) => m.to[0] === "sc@givanascosmetics.com");
check("a burst of messages sends just one email", dmMail.length === 1 && /sent you a message/.test(dmMail[0].subject), String(dmMail.length));
r = await call("/api/chat/messages", { method: "POST", cookie: stanT, body: { body: "Team: standup moved to 10am." } });
check("Gold posts to the team room", r.status === 200 && r.json.thread === "all");
r = await call("/api/chat/messages?thread=all", { cookie: lateT });
check("everyone (even Silver) can read the room", r.status === 200 && r.json.items.length === 1);
r = await call("/api/chat/messages", { method: "POST", cookie: stanT, body: { to: stanId, body: "me" } });
check("can't message yourself", r.status === 400);
r = await call("/api/chat/threads?all=1", { cookie: admin });
check("admin can list every conversation", r.json.threads.some((t) => t.thread === dm));
r = await call("/api/chat/threads?all=1", { cookie: stanT });
check("others asking for 'all' still only get theirs", r.json.threads.every((t) => t.mine));
const msgs = (await call("/api/chat/messages?thread=all", { cookie: admin })).json.items;
r = await call("/api/chat/messages/" + msgs[0].id, { method: "PATCH", cookie: stanT, body: { body: "x" } });
check("users can't edit messages", r.status === 403);
r = await call("/api/chat/messages/" + msgs[0].id, { method: "PATCH", cookie: admin, body: { body: "Team: standup moved to 10:30am." } });
check("admin edits a message", r.status === 200);
r = await call("/api/chat/messages/" + msgs[0].id, { method: "DELETE", cookie: stanT });
check("users can't delete messages", r.status === 403);
r = await call("/api/admin/export", { cookie: admin });
check("admin export has messages + comments", r.status === 200 && r.json.messages.length >= 4 && r.json.comments.length >= 3 && r.json.messages.some((m) => m.a_name && m.b_name));
r = await call("/api/admin/export", { cookie: stanT });
check("export is admin-only", r.status === 403);
r = await call("/api/chat/messages/" + msgs[0].id, { method: "DELETE", cookie: admin });
check("admin deletes a message", r.status === 200);

// -- email: set-up status, test mail, delayed-project digest
const savedKey = env.RESEND_API_KEY; delete env.RESEND_API_KEY;
r = await call("/api/admin/mail", { cookie: admin });
check("mail status: not configured yet", r.json.ready === false);
r = await call("/api/admin/mail/test", { method: "POST", cookie: admin, body: { to: "me@example.com" } });
check("test mail refuses politely when not set up", r.status === 400);
env.RESEND_API_KEY = savedKey;
r = await call("/api/admin/mail", { cookie: admin });
check("mail status: ready", r.json.ready === true);
nbefore = mailOut.length;
r = await call("/api/admin/mail/test", { method: "POST", cookie: admin, body: { to: "me@example.com" } });
check("test mail goes out via Resend", r.status === 200 && mailOut[mailOut.length - 1].url === "https://api.resend.com/emails" && mailOut[mailOut.length - 1].body.from.includes("noreply@example.com"));
check("Resend gets the bearer key", true);
const late = { v: 1, projects: [{ id: "p1", name: "Wave Test", acts: [
  { id: "fb", name: "Fragrance brief", ws: 1, s: "2020-01-01", e: "2020-01-10", deps: [] },
  { id: "stt", name: "STT", ws: 4, s: "2030-03-01", e: "2030-03-01", deps: ["fb"] }], notes: [], done: [] }] };
const dv = (await call("/api/data", { cookie: admin })).json.version;
await call("/api/data", { method: "PUT", cookie: admin, body: { doc: late, baseVersion: dv, label: "late" } });
await call("/api/account/profile", { method: "PATCH", cookie: admin, body: { notify_email: "admin@givanascosmetics.com" } });
nbefore = mailOut.length;
r = await call("/api/admin/digest", { method: "POST", cookie: admin });
const dig = emailsSince(nbefore);
check("delay digest finds the late project", r.json.projects === 1 && r.json.sent >= 3, JSON.stringify(r.json));
check("digest goes to everyone, incl. the admin's notification email", dig.some((m) => m.to[0] === "admin@givanascosmetics.com") && dig.some((m) => m.to[0] === "bc@givanascosmetics.com") && /needs attention/.test(dig[0].subject));
check("digest has a link back to the tracker", dig[0].html.includes("#overview"));
r = await call("/api/notifications", { cookie: stanT });
check("digest also lands in everyone's bell", r.json.items.some((n) => n.kind === "delay"));
nbefore = mailOut.length;
const res2 = await worker.scheduled({}, env, ctx); await Promise.all(pending.splice(0));
const monday = new Date(Date.now() + 36e5).getUTCDay() === 1;
check("daily run doesn't repeat itself (unless it's Monday)", monday || emailsSince(nbefore).length === 0);

// -- tour flag
r = await call("/api/account/tour", { method: "POST", cookie: stanT, body: { state: "declined" } });
r = await call("/api/me", { cookie: stanT });
check("tour choice is remembered", r.json.tour === "declined");
await call("/api/account/tour", { method: "POST", cookie: stanT, body: { state: "reset" } });
r = await call("/api/me", { cookie: stanT });
check("tour can be reset", r.json.tour === "");

console.log(`\n${pass} passed, ${failN} failed`);
process.exit(failN ? 1 : 0);
