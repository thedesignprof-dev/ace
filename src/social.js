// Comments (threads, @mentions, tasks), notifications, chat, email alerts and the daily delay check.

import { json, fail, readJson, ID_RE, isGold, insertNotifs, later } from "./util.js";
import { renderMail, sendMail, appUrl, mailReady } from "./mail.js";
import { sendPushes, pushReady } from "./push.js";

const EDIT_LIMIT = 3;            // a person may edit their own comment this many times...
const EDIT_WINDOW_SEC = 3600;    // ...and only within this long after posting it
const AGE_SQL = `CAST((julianday('now') - julianday(c.created_at)) * 86400 AS INTEGER)`;

/* ------------------------------------------------------------------ people + @mentions */

export async function listUsers(env) {
  const { results } = await env.DB.prepare(
    `SELECT id, username, display_name, handle, role, email_notify, notify_email FROM users`
  ).all();
  return results || [];
}

const norm = (s) => String(s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
const MENTION_RE = /(^|[^A-Za-z0-9._%+@-])@([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|[A-Za-z0-9._-]+)/g;

// @handle, @full.email@x.com, @emaillocalpart, @FirstName, @fullname: the first rule that matches exactly one person wins.
function matchUser(users, token) {
  const t = token.toLowerCase();
  const rules = [
    (u) => u.handle && u.handle.toLowerCase() === t,
    (u) => u.username.toLowerCase() === t,
    (u) => u.username.toLowerCase().split("@")[0] === t,
    (u) => norm(t) && norm(u.display_name) === norm(t),
    (u) => norm(t) && norm(String(u.display_name || "").split(" ")[0]) === norm(t),
  ];
  for (const rule of rules) {
    const hits = users.filter(rule);
    if (hits.length === 1) return hits[0];
    if (hits.length > 1) return null; // ambiguous: don't guess
  }
  return null;
}

// "@david, @sam" or "david, Sam" -> the people meant. Anything that can't be matched to exactly one person is reported in `bad`.
export function resolveAssignees(users, text) {
  const list = [], bad = [];
  for (const part of String(text || "").split(/[,;\n]+/)) {
    const t = part.trim().replace(/^@/, "").replace(/[._-]+$/, "");
    if (!t) continue;
    if (t.toLowerCase() === "all") { bad.push("@all"); continue; }
    const u = matchUser(users, t);
    if (!u) { bad.push("@" + t); continue; }
    if (!list.some((x) => x.id === u.id)) list.push({ t: "@" + (u.handle || t), id: u.id, name: u.display_name || u.username });
  }
  return { list, bad };
}
const lagosToday = () => new Date(Date.now() + 36e5).toISOString().slice(0, 10);
function checkDue(v, allowPast) {
  if (v === undefined || v === null || v === "") return { ok: true, value: null };
  const d = String(v);
  if (!/^\d{4}-\d\d-\d\d$/.test(d) || isNaN(Date.parse(d + "T00:00:00Z"))) return { ok: false, error: "That due date isn't valid." };
  if (!allowPast && d < lagosToday()) return { ok: false, error: "The due date can't be in the past." };
  return { ok: true, value: d };
}
const taskNoLabel = (n) => "T-" + String(n).padStart(3, "0");

export function parseMentions(users, body) {
  const out = [], seen = new Set();
  let all = false;
  for (const m of String(body).matchAll(MENTION_RE)) {
    const token = m[2].replace(/[._-]+$/, "");
    if (!token || seen.has(token.toLowerCase())) continue;
    seen.add(token.toLowerCase());
    if (token.toLowerCase() === "all") { all = true; out.push({ t: "@all", all: true }); continue; }
    const u = matchUser(users, token);
    if (u) out.push({ t: "@" + token, id: u.id, name: u.display_name || u.username });
  }
  return { mentions: out, all };
}

const addr = (u) => u.notify_email || (String(u.username).includes("@") ? u.username : null);
const wantsMail = (u) => u.role === "silver" || u.email_notify !== 0;     // Silver can't switch it off
const snippet = (t, n = 280) => (String(t).length > n ? String(t).slice(0, n - 1) + "…" : String(t));

function sendTo(env, ctx, targets, make) {
  if (!mailReady(env)) return;
  const items = [];
  for (const u of targets) {
    const to = addr(u);
    if (!to || !wantsMail(u)) continue;
    const m = make(u), r = renderMail(m);
    items.push({ to, subject: m.subject, html: r.html, text: r.text });
  }
  if (items.length) later(ctx, sendMail(env, items));
}

/* ------------------------------------------------------------------ push alerts (device pop-ups even when the tracker is closed) */

const pushHash = (r) => {
  if (!r.project_id || r.project_id === "overview") return "#overview";
  if (r.task_no && ["task", "task_done", "newtask"].includes(r.kind)) return `#${r.project_id}~task-${r.task_no}`;
  return `#${r.project_id}${r.activity_id && ["comment", "mention", "task", "reply", "task_done", "newtask"].includes(r.kind) ? "~" + r.activity_id : ""}`;
};
function pushText(r, label) {
  const who = r.actor_name || "The admin", txt = String(r.text || "");
  const at = label ? `${label}: ` : "";
  switch (r.kind) {
    case "comment": return { title: `${who} commented`, body: at + txt };
    case "newtask": return { title: `${who} created a task`, body: at + txt };
    case "mention": return { title: `${who} left you a note`, body: at + txt };
    case "task": return { title: `${who} assigned you a task`, body: at + txt };
    case "reply": return { title: `${who} replied to you`, body: at + txt };
    case "task_done": { const i = txt.indexOf(":"); return { title: `${who} ${i > 0 ? txt.slice(0, i) : txt}`, body: i > 0 ? txt.slice(i + 1).trim() : "" }; }
    case "delay": return { title: "Projects need attention", body: txt };
    default: return { title: `${who} updated the tracker`, body: txt };
  }
}
const PERSONAL_KINDS = new Set(["mention", "task", "reply", "task_done"]);

// rows are the same rows saved as in-app notifications. Awaits when there's no ctx (the cron job).
export async function pushForRows(env, ctx, rows, users, label) {
  try {
    if (!rows.length || !(await pushReady(env))) return;
    const personal = new Set(rows.filter((r) => r.target_user_id).map((r) => `${r.target_user_id}:${r.ref_id}`));
    const items = [];
    for (const r of rows) {
      const t = pushText(r, label), base = { ...t, hash: pushHash(r), tag: `nf-${r.ref_id || r.kind}-${r.project_id || ""}` };
      if (r.target_user_id) items.push({ ...base, userId: r.target_user_id, personal: true });
      else for (const u of users) {
        if (u.id === r.actor_id || (r.ref_id && personal.has(`${u.id}:${r.ref_id}`))) continue;
        items.push({ ...base, userId: u.id, personal: PERSONAL_KINDS.has(r.kind) });
      }
    }
    const p = sendPushes(env, items).catch((e) => console.error("push error", e));
    if (ctx) later(ctx, p); else await p;
  } catch (err) { console.error("pushForRows", err); }
}

/* ------------------------------------------------------------------ comments, tasks, threads */

export async function handleListComments(env, user) {
  const { results } = await env.DB.prepare(
    `SELECT c.id, c.project_id, c.activity_id, c.user_id, c.body, c.created_at, c.updated_at, c.edit_count, c.admin_edited,
            c.parent_id, c.kind, c.task_status, c.task_at, c.mentions, c.task_no, c.due_date, c.task_note, c.task_link,
            COALESCE(u.display_name, c.author_name) AS name, COALESCE(tb.display_name, '') AS task_by_name, ${AGE_SQL} AS age
       FROM team_comments c LEFT JOIN users u ON u.id = c.user_id LEFT JOIN users tb ON tb.id = c.task_by
      ORDER BY c.id ASC LIMIT 4000`
  ).all();
  const admin = user.role === "admin", gold = isGold(user);
  const items = (results || []).map((c) => {
    const mine = c.user_id === user.id;
    let mentions = [];
    try { mentions = c.mentions ? JSON.parse(c.mentions) : []; } catch { /* ignore */ }
    const left = Math.max(0, EDIT_LIMIT - c.edit_count);
    const secs = Math.max(0, EDIT_WINDOW_SEC - c.age);
    const assignee = c.kind === "task" && mentions.some((m) => m.id === user.id);
    return {
      id: c.id, project_id: c.project_id, activity_id: c.activity_id, parent_id: c.parent_id, name: c.name, body: c.body,
      created_at: c.created_at, updated_at: c.updated_at, edited: c.edit_count > 0 || c.admin_edited === 1,
      mine, edits_left: left, secs_left: secs, can_edit: admin || (gold && mine && left > 0 && secs > 0),
      kind: c.kind, task_status: c.task_status, task_by_name: c.task_by_name, task_at: c.task_at, mentions,
      task_no: c.task_no, due_date: c.due_date, task_note: c.task_note, task_link: c.task_link,
      can_resolve: c.kind === "task" && (admin || (gold && assignee)),
      can_manage: c.kind === "task" && (admin || (gold && mine)),
    };
  });
  return json({ ok: true, items, limit: EDIT_LIMIT, window_min: EDIT_WINDOW_SEC / 60 });
}

export async function handlePostComment(request, env, user, ctx) {
  if (!isGold(user)) return fail(403, "Silver access can read comments but not post them. Ask the admin for Gold access.");
  const b = await readJson(request);
  if (!b || !ID_RE.test(String(b.project_id || "")) || !ID_RE.test(String(b.activity_id || ""))) return fail(400, "Bad request");
  const body = String(b.body || "").trim();
  if (!body) return fail(400, "Write something first.");
  if (body.length > 1000) return fail(400, "That's a bit long: keep comments under 1,000 characters.");

  let kind = b.kind === "task" ? "task" : "comment";
  let parent = null, pid = b.project_id, aid = b.activity_id;
  if (b.parent_id) {
    parent = await env.DB.prepare(`SELECT id, project_id, activity_id, user_id FROM team_comments WHERE id = ?`).bind(Number(b.parent_id) || 0).first();
    if (!parent) return fail(404, "The comment you're replying to no longer exists.");
    pid = parent.project_id; aid = parent.activity_id; kind = "comment";   // replies are never tasks
  }

  const users = await listUsers(env);
  const { mentions, all } = parseMentions(users, body);
  const byId = new Map(users.map((u) => [u.id, u]));
  let due = null;
  if (kind === "task") {
    if (all) return fail(400, "Tasks go to specific people, not @all.");
    const dd = checkDue(b.due_date, false);
    if (!dd.ok) return fail(400, dd.error);
    due = dd.value;
    if (b.assign_to) {   // the "Assign to" box: "@david, @sam"
      const ra = resolveAssignees(users, b.assign_to);
      if (ra.bad.length) return fail(400, `I couldn't find ${ra.bad.join(", ")}. Pick people from the suggestions.`);
      for (const a of ra.list) if (!mentions.some((m) => m.id === a.id)) mentions.push(a);
    }
    const who = mentions.filter((m) => m.id);
    if (!who.length) return fail(400, "A task needs someone assigned. Type @ and pick a person.");
    const silver = who.find((m) => !isGold(byId.get(m.id)));
    if (silver) return fail(400, `${silver.name} has Silver access, which can't take tasks. Ask the admin to upgrade them first.`);
  }

  const recent = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM team_comments WHERE user_id = ? AND created_at > datetime('now', '-10 minutes')`
  ).bind(user.id).first();
  if (recent.n >= 20) return fail(429, "Slow down a little. Try again in a few minutes.");

  const me = user.display_name || user.username;
  const noExpr = kind === "task" ? "(SELECT COALESCE(MAX(task_no), 0) + 1 FROM team_comments)" : "NULL";
  const r = await env.DB.prepare(
    `INSERT INTO team_comments (project_id, activity_id, user_id, author_name, body, parent_id, kind, task_status, mentions, due_date, task_no)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ${noExpr})`
  ).bind(pid, aid, user.id, me, body, parent ? parent.id : null, kind, kind === "task" ? "pending" : null,
         mentions.length ? JSON.stringify(mentions) : null, due).run();
  const cid = r.meta && r.meta.last_row_id;
  const taskNo = kind === "task" ? ((await env.DB.prepare(`SELECT task_no FROM team_comments WHERE id = ?`).bind(cid).first()) || {}).task_no : null;

  const base = { project_id: pid, activity_id: aid, actor_id: user.id, actor_name: me, ref_id: cid, task_no: taskNo };
  const rows = [{ ...base, kind: kind === "task" ? "newtask" : "comment", text: body.slice(0, 120) }];
  const called = new Map();                                  // who gets a personal alert, and why
  for (const m of mentions) if (m.id && m.id !== user.id) called.set(m.id, kind === "task" ? "task" : "mention");
  if (parent && parent.user_id !== user.id && !called.has(parent.user_id)) called.set(parent.user_id, "reply");
  for (const [uid, why] of called) rows.push({ ...base, kind: why, target_user_id: uid, text: body.slice(0, 120) });
  await insertNotifs(env, rows);
  await pushForRows(env, ctx, rows, users, String(b.label || "").slice(0, 140));

  // email: the people called out (or everyone for @all)
  const label = String(b.label || "").slice(0, 140) || `project ${pid}`;
  const origin = appUrl(env, new URL(request.url).origin);
  const link = kind === "task" && taskNo ? `${origin}/#${pid}~task-${taskNo}` : `${origin}/#${pid}~${aid}`;
  const targets = all ? users.filter((u) => u.id !== user.id) : [...called.keys()].map((id) => byId.get(id)).filter(Boolean);
  sendTo(env, ctx, targets, (u) => {
    const why = called.get(u.id) || "all";
    const heading = why === "task" ? `${me} assigned you task ${taskNoLabel(taskNo)}` : why === "reply" ? `${me} replied to your comment` : why === "all" ? `${me} mentioned everyone` : `${me} left you a note`;
    return { subject: `${heading} · ${label}`, heading, lines: [`On ${label}.`, ...(due && why === "task" ? [`Due ${due}.`] : [])], quote: snippet(body), button: { text: why === "task" ? "Open the task" : "Open in the tracker", url: link } };
  });
  return json({ ok: true, id: cid, task_no: taskNo });
}

export async function handleEditComment(request, env, user, id) {
  const b = await readJson(request);
  const body = String((b && b.body) || "").trim();
  if (!body) return fail(400, "A comment can't be empty.");
  if (body.length > 1000) return fail(400, "That's a bit long: keep comments under 1,000 characters.");
  const c = await env.DB.prepare(
    `SELECT c.id, c.user_id, c.body, c.edit_count, c.kind, ${AGE_SQL} AS age FROM team_comments c WHERE c.id = ?`
  ).bind(id).first();
  if (!c) return fail(404, "That comment no longer exists.");
  const { mentions } = parseMentions(await listUsers(env), body);
  if (c.kind === "task") {   // people already assigned stay assigned; unassigning is done with "Edit details"
    const old = await env.DB.prepare(`SELECT mentions FROM team_comments WHERE id = ?`).bind(id).first();
    let prev = [];
    try { prev = old && old.mentions ? JSON.parse(old.mentions) : []; } catch { /* ignore */ }
    for (const m of prev) if (m.id && !mentions.some((x) => x.id === m.id)) mentions.push(m);
  }
  const ment = mentions.length ? JSON.stringify(mentions) : null;
  if (user.role === "admin") {
    await env.DB.prepare(`UPDATE team_comments SET body = ?, mentions = ?, updated_at = datetime('now'), admin_edited = 1 WHERE id = ?`).bind(body, ment, id).run();
    return json({ ok: true });
  }
  if (!isGold(user) || c.user_id !== user.id) return fail(403, "You can only edit your own comments.");
  if (c.edit_count >= EDIT_LIMIT) return fail(403, `You've used all ${EDIT_LIMIT} edits on this comment. Message the admin if it needs changing.`);
  if (c.age > EDIT_WINDOW_SEC) return fail(403, "The 1-hour edit window has passed. Message the admin if it needs changing.");
  if (body === c.body) return json({ ok: true, unchanged: true });
  if (c.kind === "task" && !mentions.some((m) => m.id)) return fail(400, "A task needs someone assigned.");
  await env.DB.prepare(
    `UPDATE team_comments SET body = ?, mentions = ?, updated_at = datetime('now'), edit_count = edit_count + 1 WHERE id = ?`
  ).bind(body, ment, id).run();
  return json({ ok: true, edits_left: EDIT_LIMIT - c.edit_count - 1 });
}

export async function handleDeleteComment(env, user, id) {
  if (user.role !== "admin") return fail(403, "Only the admin can delete comments.");
  const r = await env.DB.prepare(
    `WITH RECURSIVE d(id) AS (SELECT id FROM team_comments WHERE id = ?1
       UNION SELECT c.id FROM team_comments c JOIN d ON c.parent_id = d.id)
     DELETE FROM team_comments WHERE id IN (SELECT id FROM d)`
  ).bind(id).run();
  if (!(r.meta && r.meta.changes)) return fail(404, "That comment no longer exists.");
  return json({ ok: true, removed: r.meta.changes });
}

// Only the person(s) a task was given to (or the admin) can mark it completed / nulled, and they can leave a reason.
export async function handleTaskStatus(request, env, user, id, ctx) {
  const b = await readJson(request);
  const status = b && b.status;
  if (!["pending", "completed", "nulled", "not_needed"].includes(status)) return fail(400, "Pick completed, nulled or not necessary.");
  const note = String(b.note || "").trim().slice(0, 1500), link = String(b.link || "").trim().slice(0, 500);
  if (link && !/^https?:\/\/\S+$/i.test(link)) return fail(400, "The link needs to start with http:// or https://");
  const c = await env.DB.prepare(
    `SELECT id, kind, project_id, activity_id, user_id, mentions, body, task_no FROM team_comments WHERE id = ?`
  ).bind(id).first();
  if (!c || c.kind !== "task") return fail(404, "That task no longer exists.");
  let ment = [];
  try { ment = c.mentions ? JSON.parse(c.mentions) : []; } catch { /* ignore */ }
  const allowed = user.role === "admin" || (isGold(user) && ment.some((m) => m.id === user.id));
  if (!allowed) return fail(403, "Only the person this task was given to (or the admin) can change it.");
  const reason = String(b.reason || "").trim().slice(0, 1000);
  const me = user.display_name || user.username;
  if (status === "pending") {   // reopening keeps what was written before
    await env.DB.prepare(`UPDATE team_comments SET task_status = 'pending', task_by = ?, task_at = datetime('now') WHERE id = ?`).bind(user.id, id).run();
  } else {
    await env.DB.prepare(`UPDATE team_comments SET task_status = ?, task_by = ?, task_at = datetime('now'), task_note = ?, task_link = ? WHERE id = ?`)
      .bind(status, user.id, note || null, link || null, id).run();
  }
  if (reason) {
    await env.DB.prepare(
      `INSERT INTO team_comments (project_id, activity_id, user_id, author_name, body, parent_id, kind) VALUES (?, ?, ?, ?, ?, ?, 'comment')`
    ).bind(c.project_id, c.activity_id, user.id, me, reason, id).run();
  }
  if (c.user_id !== user.id) {
    const verb = status === "completed" ? "completed" : status === "nulled" ? "nulled" : status === "not_needed" ? "marked as not necessary" : "reopened";
    const row = { kind: "task_done", project_id: c.project_id, activity_id: c.activity_id, actor_id: user.id, actor_name: me,
      target_user_id: c.user_id, ref_id: id, task_no: c.task_no, text: `${verb} your task ${c.task_no ? taskNoLabel(c.task_no) : ""}: ${c.body.slice(0, 90)}` };
    await insertNotifs(env, [row]);
    await pushForRows(env, ctx, [row], [], "");
  }
  return json({ ok: true });
}

export async function handleTaskMeta(request, env, user, id, ctx) {
  const b = (await readJson(request)) || {};
  const c = await env.DB.prepare(
    `SELECT id, kind, user_id, project_id, activity_id, mentions, body, task_no FROM team_comments WHERE id = ?`
  ).bind(id).first();
  if (!c || c.kind !== "task") return fail(404, "That task no longer exists.");
  if (!(isGold(user) && (c.user_id === user.id || user.role === "admin"))) return fail(403, "Only the person who created this task (or the admin) can change its details.");
  const sets = [], vals = [];
  if ("due_date" in b) {
    const dd = checkDue(b.due_date, true);
    if (!dd.ok) return fail(400, dd.error);
    sets.push("due_date = ?"); vals.push(dd.value);
  }
  let aid = c.activity_id;
  if ("activity_id" in b) {
    if (!ID_RE.test(String(b.activity_id || ""))) return fail(400, "Pick a category.");
    aid = String(b.activity_id); sets.push("activity_id = ?"); vals.push(aid);
  }
  let added = [];
  const users = await listUsers(env), byId = new Map(users.map((u) => [u.id, u]));
  if ("assign_to" in b) {
    const ra = resolveAssignees(users, b.assign_to);
    if (ra.bad.length) return fail(400, `I couldn't find ${ra.bad.join(", ")}. Pick people from the suggestions.`);
    if (!ra.list.length) return fail(400, "A task needs someone assigned.");
    const silver = ra.list.find((m) => !isGold(byId.get(m.id)));
    if (silver) return fail(400, `${silver.name} has Silver access, which can't take tasks. Ask the admin to upgrade them first.`);
    let old = [];
    try { old = c.mentions ? JSON.parse(c.mentions) : []; } catch { /* ignore */ }
    const oldIds = new Set(old.filter((m) => m.id).map((m) => m.id));
    added = ra.list.filter((m) => !oldIds.has(m.id) && m.id !== user.id);
    const next = ra.list.map((m) => old.find((o) => o.id === m.id) || m);
    for (const o of old) if (!o.id) next.push(o);            // keep @all-style tokens out of the picture, but not other tokens
    sets.push("mentions = ?"); vals.push(JSON.stringify(next));
  }
  if (!sets.length) return fail(400, "Nothing to change.");
  await env.DB.prepare(`UPDATE team_comments SET ${sets.join(", ")} WHERE id = ?`).bind(...vals, id).run();
  if (added.length) {   // newly added people are told, like a fresh assignment
    const me = user.display_name || user.username;
    const base = { project_id: c.project_id, activity_id: aid, actor_id: user.id, actor_name: me, ref_id: id, task_no: c.task_no, text: c.body.slice(0, 120) };
    const rows = added.map((m) => ({ ...base, kind: "task", target_user_id: m.id }));
    await insertNotifs(env, rows);
    await pushForRows(env, ctx, rows, users, String(b.label || "").slice(0, 140));
    const origin = appUrl(env, new URL(request.url).origin);
    sendTo(env, ctx, added.map((m) => byId.get(m.id)).filter(Boolean), () => ({
      subject: `${me} assigned you task ${taskNoLabel(c.task_no)}`, heading: `${me} assigned you task ${taskNoLabel(c.task_no)}`,
      lines: [`On ${String(b.label || "").slice(0, 140) || "project " + c.project_id}.`], quote: snippet(c.body), button: { text: "Open the task", url: `${origin}/#${c.project_id}~task-${c.task_no}` },
    }));
  }
  return json({ ok: true });
}

/* ------------------------------------------------------------------ notifications */

// What a person sees: things that happened after they joined, aimed at everyone or at them,
// not their own actions, and not the general "X commented" if they already got a personal alert for it.
const VIS = `n.created_at >= ?1 AND (n.actor_id IS NULL OR n.actor_id <> ?2)
  AND (n.target_user_id IS NULL OR n.target_user_id = ?2)
  AND NOT (n.kind IN ('comment','newtask') AND n.ref_id IS NOT NULL AND EXISTS (
        SELECT 1 FROM notifications m WHERE m.ref_id = n.ref_id AND m.target_user_id = ?2 AND m.kind IN ('mention','task','reply')))`;

export async function handleListNotifications(env, user) {
  const { results } = await env.DB.prepare(
    `SELECT n.id, n.kind, n.project_id, n.activity_id, n.actor_name, n.text, n.created_at, n.ref_id,
            EXISTS (SELECT 1 FROM notif_reads r WHERE r.user_id = ?2 AND r.notif_id = n.id) AS read
       FROM notifications n WHERE ${VIS} ORDER BY n.id DESC LIMIT 40`
  ).bind(user.created_at, user.id).all();
  const items = (results || []).map((n) => ({ ...n, read: !!n.read }));
  return json({ ok: true, items, unread: items.filter((n) => !n.read).length });
}

export async function handleReadNotifications(request, env, user) {
  const b = await readJson(request);
  if (b && b.all) {
    await env.DB.prepare(
      `INSERT OR IGNORE INTO notif_reads (user_id, notif_id) SELECT ?2, n.id FROM notifications n WHERE ${VIS}`
    ).bind(user.created_at, user.id).run();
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
export async function handlePulse(env, user) {
  const r = await env.DB.prepare(
    `SELECT (SELECT version FROM tracker_data WHERE id = 1) AS version,
            (SELECT COUNT(*) FROM notifications n WHERE ${VIS}
                AND NOT EXISTS (SELECT 1 FROM notif_reads r WHERE r.user_id = ?2 AND r.notif_id = n.id)) AS unread,
            (SELECT COALESCE(MAX(n.id), 0) FROM notifications n WHERE ${VIS}) AS nmax,
            (SELECT COUNT(*) || ':' || COALESCE(MAX(updated_at), '') || ':' || COALESCE(MAX(id), 0) FROM team_comments) AS cstamp,
            (SELECT COUNT(*) FROM messages m WHERE m.sender_id <> ?2 AND m.created_at >= ?1
                AND (m.thread = 'all' OR m.a_id = ?2 OR m.b_id = ?2)
                AND m.id > COALESCE((SELECT last_id FROM chat_reads cr WHERE cr.user_id = ?2 AND cr.thread = m.thread), 0)) AS chat_unread,
            (SELECT COUNT(*) || ':' || COALESCE(MAX(id), 0) || ':' || COALESCE(SUM(edited), 0) FROM messages) AS mstamp`
  ).bind(user.created_at, user.id).first();
  return json({ ok: true, version: r.version || 0, unread: r.unread, nmax: r.nmax, cstamp: r.cstamp, chat_unread: r.chat_unread, mstamp: r.mstamp });
}

/* ------------------------------------------------------------------ chat (team room + private 1-to-1) */

export const dmKey = (a, b) => `dm:${Math.min(a, b)}:${Math.max(a, b)}`;

export async function handleDirectory(env) {
  const { results } = await env.DB.prepare(
    `SELECT id, COALESCE(display_name, username) AS name, handle, role FROM users ORDER BY name COLLATE NOCASE`
  ).all();
  return json({ ok: true, users: results || [] });
}

async function canSeeThread(env, user, thread) {
  if (thread === "all") return true;
  if (user.role === "admin") return /^dm:\d+:\d+$/.test(thread);
  const m = /^dm:(\d+):(\d+)$/.exec(thread);
  return !!m && (Number(m[1]) === user.id || Number(m[2]) === user.id);
}

export async function handleChatThreads(env, user, url) {
  const all = user.role === "admin" && url.searchParams.get("all") === "1";
  const room = await env.DB.prepare(
    `SELECT (SELECT body FROM messages WHERE thread = 'all' ORDER BY id DESC LIMIT 1) AS last_body,
            (SELECT created_at FROM messages WHERE thread = 'all' ORDER BY id DESC LIMIT 1) AS last_at,
            (SELECT sender_name FROM messages WHERE thread = 'all' ORDER BY id DESC LIMIT 1) AS last_by,
            (SELECT COUNT(*) FROM messages m WHERE m.thread = 'all' AND m.sender_id <> ?1 AND m.created_at >= ?2
               AND m.id > COALESCE((SELECT last_id FROM chat_reads WHERE user_id = ?1 AND thread = 'all'), 0)) AS unread`
  ).bind(user.id, user.created_at).first();
  const { results } = await env.DB.prepare(
    `SELECT m.thread, m.a_id, m.b_id, COALESCE(ua.display_name, ua.username) AS a_name, COALESCE(ub.display_name, ub.username) AS b_name,
            MAX(m.id) AS last_id,
            (SELECT body FROM messages x WHERE x.thread = m.thread ORDER BY x.id DESC LIMIT 1) AS last_body,
            (SELECT created_at FROM messages x WHERE x.thread = m.thread ORDER BY x.id DESC LIMIT 1) AS last_at,
            (SELECT COUNT(*) FROM messages x WHERE x.thread = m.thread AND x.sender_id <> ?1
               AND x.id > COALESCE((SELECT last_id FROM chat_reads r WHERE r.user_id = ?1 AND r.thread = m.thread), 0)) AS unread
       FROM messages m LEFT JOIN users ua ON ua.id = m.a_id LEFT JOIN users ub ON ub.id = m.b_id
      WHERE m.thread <> 'all' AND (?2 = 1 OR m.a_id = ?1 OR m.b_id = ?1)
      GROUP BY m.thread ORDER BY last_id DESC LIMIT 150`
  ).bind(user.id, all ? 1 : 0).all();
  const threads = (results || []).map((t) => {
    const mine = t.a_id === user.id || t.b_id === user.id;
    return {
      thread: t.thread, mine, a_name: t.a_name, b_name: t.b_name,
      with_id: mine ? (t.a_id === user.id ? t.b_id : t.a_id) : null,
      with_name: mine ? (t.a_id === user.id ? t.b_name : t.a_name) : `${t.a_name} ↔ ${t.b_name}`,
      last_body: t.last_body, last_at: t.last_at, unread: mine ? t.unread : 0,
    };
  });
  return json({ ok: true, room, threads, admin_all: all });
}

export async function handleChatMessages(env, user, url) {
  const thread = url.searchParams.get("thread") || "all";
  if (!(await canSeeThread(env, user, thread))) return fail(403, "That conversation is private.");
  const { results } = await env.DB.prepare(
    `SELECT m.id, m.sender_id, COALESCE(u.display_name, m.sender_name) AS name, m.body, m.created_at, m.edited
       FROM messages m LEFT JOIN users u ON u.id = m.sender_id WHERE m.thread = ? ORDER BY m.id DESC LIMIT 300`
  ).bind(thread).all();
  const items = (results || []).reverse().map((m) => ({ ...m, mine: m.sender_id === user.id, edited: m.edited === 1 }));
  return json({ ok: true, thread, items, can_post: thread === "all" ? isGold(user) : isParticipant(user, thread) });
}
const isParticipant = (user, thread) => { const m = /^dm:(\d+):(\d+)$/.exec(thread); return !!m && (Number(m[1]) === user.id || Number(m[2]) === user.id); };

export async function handlePostMessage(request, env, user, ctx) {
  const b = await readJson(request);
  const body = String((b && b.body) || "").trim();
  if (!body) return fail(400, "Write a message first.");
  if (body.length > 2000) return fail(400, "That's a bit long: keep messages under 2,000 characters.");
  const recent = await env.DB.prepare(
    `SELECT COUNT(*) AS n FROM messages WHERE sender_id = ? AND created_at > datetime('now', '-10 minutes')`
  ).bind(user.id).first();
  if (recent.n >= 40) return fail(429, "Slow down a little. Try again in a few minutes.");
  const me = user.display_name || user.username;

  let thread = "all", a = null, bId = null, peer = null;
  if (b.to) {
    peer = await env.DB.prepare(`SELECT id, username, display_name, role, email_notify, notify_email FROM users WHERE id = ?`).bind(Number(b.to) || 0).first();
    if (!peer) return fail(404, "That person doesn't exist any more.");
    if (peer.id === user.id) return fail(400, "You can't message yourself.");
    thread = dmKey(user.id, peer.id); a = Math.min(user.id, peer.id); bId = Math.max(user.id, peer.id);
  } else if (!isGold(user)) {
    return fail(403, "Silver access can send private messages, but not messages to everyone. Ask the admin for Gold access.");
  }

  // Only email the first message of a burst: if they already have unread messages here, they were already told.
  let alreadyUnread = 0;
  if (peer) {
    const u = await env.DB.prepare(
      `SELECT COUNT(*) AS n FROM messages m WHERE m.thread = ?1 AND m.sender_id = ?2
         AND m.id > COALESCE((SELECT last_id FROM chat_reads WHERE user_id = ?3 AND thread = ?1), 0)`
    ).bind(thread, user.id, peer.id).first();
    alreadyUnread = u.n;
  }
  const r = await env.DB.prepare(
    `INSERT INTO messages (thread, a_id, b_id, sender_id, sender_name, body) VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(thread, a, bId, user.id, me, body).run();
  const mid = r.meta && r.meta.last_row_id;
  await env.DB.prepare(
    `INSERT INTO chat_reads (user_id, thread, last_id) VALUES (?, ?, ?) ON CONFLICT(user_id, thread) DO UPDATE SET last_id = MAX(last_id, excluded.last_id)`
  ).bind(user.id, thread, mid).run();

  {   // device pop-ups: a private message goes to that person, a room message to everyone else
    const snippetText = snippet(body, 140);
    if (peer) {
      const p = sendPushes(env, [{ userId: peer.id, title: `${me} sent you a message`, body: snippetText, hash: `#overview~chat:${thread}`, tag: `chat-${thread}`, personal: true }]).catch(() => {});
      later(ctx, p);
    } else {
      const everyone = await listUsers(env);
      later(ctx, sendPushes(env, everyone.filter((u) => u.id !== user.id).map((u) => ({ userId: u.id, title: "New message in Everyone", body: `${me}: ${snippetText}`, hash: "#overview~chat", tag: "chat-all", personal: false }))).catch(() => {}));
    }
  }
  if (peer && !alreadyUnread) {
    const link = `${appUrl(env, new URL(request.url).origin)}/#overview~chat:${thread}`;
    sendTo(env, ctx, [peer], () => ({
      subject: `${me} sent you a message`, heading: `${me} sent you a message`, lines: ["You have a new private message in the tracker."],
      quote: snippet(body), button: { text: "Open the conversation", url: link },
    }));
  }
  return json({ ok: true, id: mid, thread });
}

export async function handleChatRead(request, env, user) {
  const b = await readJson(request);
  const thread = String((b && b.thread) || "");
  if (!(await canSeeThread(env, user, thread)) || !isParticipantOrRoom(user, thread)) return json({ ok: true });
  const last = Number(b.last_id) || 0;
  if (last > 0) {
    await env.DB.prepare(
      `INSERT INTO chat_reads (user_id, thread, last_id) VALUES (?, ?, ?) ON CONFLICT(user_id, thread) DO UPDATE SET last_id = MAX(last_id, excluded.last_id)`
    ).bind(user.id, thread, last).run();
  }
  return json({ ok: true });
}
const isParticipantOrRoom = (user, thread) => thread === "all" || isParticipant(user, thread);

export async function handleEditMessage(request, env, user, id) {
  if (user.role !== "admin") return fail(403, "Only the admin can edit messages.");
  const b = await readJson(request);
  const body = String((b && b.body) || "").trim();
  if (!body || body.length > 2000) return fail(400, "A message needs 1–2,000 characters.");
  const r = await env.DB.prepare(`UPDATE messages SET body = ?, edited = 1 WHERE id = ?`).bind(body, id).run();
  if (!(r.meta && r.meta.changes)) return fail(404, "That message no longer exists.");
  return json({ ok: true });
}

export async function handleDeleteMessage(env, user, id) {
  if (user.role !== "admin") return fail(403, "Only the admin can delete messages.");
  const r = await env.DB.prepare(`DELETE FROM messages WHERE id = ?`).bind(id).run();
  if (!(r.meta && r.meta.changes)) return fail(404, "That message no longer exists.");
  return json({ ok: true });
}

/* ------------------------------------------------------------------ admin: export everything */

export async function handleExport(env) {
  const msgs = await env.DB.prepare(
    `SELECT m.id, m.thread, m.created_at, m.sender_name, m.body, m.edited,
            COALESCE(ua.display_name, ua.username) AS a_name, COALESCE(ub.display_name, ub.username) AS b_name
       FROM messages m LEFT JOIN users ua ON ua.id = m.a_id LEFT JOIN users ub ON ub.id = m.b_id
      ORDER BY m.id ASC LIMIT 20000`
  ).all();
  const comments = await env.DB.prepare(
    `SELECT c.id, c.task_no, c.due_date, c.task_note, c.task_link, c.project_id, c.activity_id, c.parent_id, c.kind, c.task_status, c.task_at, c.body, c.created_at,
            c.edit_count, c.admin_edited, COALESCE(u.display_name, c.author_name) AS name, COALESCE(tb.display_name, '') AS task_by, c.mentions
       FROM team_comments c LEFT JOIN users u ON u.id = c.user_id LEFT JOIN users tb ON tb.id = c.task_by
      ORDER BY c.id ASC LIMIT 20000`
  ).all();
  return json({ ok: true, messages: msgs.results || [], comments: comments.results || [] });
}

/* ------------------------------------------------------------------ delayed-project alerts (daily) */

const dayDiff = (a, b) => Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / 864e5);

export async function delayedProjects(doc, todayIso) {
  const out = [];
  for (const p of (doc && doc.projects) || []) {
    const done = new Set(p.done || []);
    const late = (p.acts || []).filter((a) => a.s && a.e && !a.na && !done.has(a.id) && a.e < todayIso)
      .map((a) => ({ id: a.id, name: a.name, days: dayDiff(a.e, todayIso) + 1 }))
      .sort((x, y) => y.days - x.days);
    if (late.length) out.push({ id: p.id, name: p.name, late });
  }
  return out.sort((x, y) => y.late[0].days - x.late[0].days);
}

// Runs once a day (Cloudflare cron). Emails + notifies everyone when a NEW activity becomes overdue,
// plus a reminder every Monday while anything is still late. `force` is for the admin's "send now" button.
export async function runDelayDigest(env, { force = false, origin = "" } = {}) {
  const row = await env.DB.prepare(`SELECT doc FROM tracker_data WHERE id = 1`).first();
  if (!row) return { ok: true, projects: 0, sent: 0, reason: "No tracker data yet." };
  const nowL = new Date(Date.now() + 36e5), today = nowL.toISOString().slice(0, 10), monday = nowL.getUTCDay() === 1;
  const list = await delayedProjects(JSON.parse(row.doc), today);
  const st = await env.DB.prepare(`SELECT key, value FROM app_state WHERE key IN ('delay_alerted','app_url')`).all();
  const state = Object.fromEntries((st.results || []).map((r) => [r.key, r.value]));
  let before = {};
  try { before = JSON.parse(state.delay_alerted || "{}"); } catch { /* ignore */ }
  const nowKeys = {};
  list.forEach((p) => p.late.forEach((a) => { nowKeys[`${p.id}:${a.id}`] = 1; }));
  const fresh = Object.keys(nowKeys).some((k) => !before[k]);
  const save = () => env.DB.prepare(`INSERT INTO app_state (key, value) VALUES ('delay_alerted', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`).bind(JSON.stringify(nowKeys)).run();
  if (!list.length) { await save(); return { ok: true, projects: 0, sent: 0, reason: "Nothing is overdue." }; }
  if (!force && !fresh && !monday) { await save(); return { ok: true, projects: list.length, sent: 0, reason: "No new delays today." }; }

  const base = appUrl(env, origin || state.app_url);
  const users = await listUsers(env);
  await insertNotifs(env, [{
    kind: "delay", project_id: "overview", actor_id: null, actor_name: "Tracker",
    text: `${list.length} project${list.length === 1 ? "" : "s"} need attention: ${list.slice(0, 3).map((p) => p.name).join(", ")}${list.length > 3 ? "…" : ""}`,
  }]);
  await pushForRows(env, null, [{ kind: "delay", project_id: "overview", actor_id: null, actor_name: "Tracker",
    text: `${list.length} project${list.length === 1 ? "" : "s"} need attention: ${list.slice(0, 3).map((p) => p.name).join(", ")}${list.length > 3 ? "…" : ""}` }], users, "");
  let sent = 0, error = null;
  if (mailReady(env)) {
    const m = {
      subject: `${list.length} project${list.length === 1 ? " needs" : "s need"} attention · overdue activities`,
      heading: `${list.length} project${list.length === 1 ? " is" : "s are"} running late`,
      lines: ["These projects have activities past their planned end date and not yet ticked off."],
      list: list.slice(0, 8).map((p) => ({ title: p.name, detail: `${p.late.length} overdue · longest: ${p.late[0].name} (${p.late[0].days} day${p.late[0].days === 1 ? "" : "s"} late)` })),
      button: { text: "Open the tracker", url: base ? `${base}/#overview` : "#" },
    };
    const r = renderMail(m);
    const res = await sendMail(env, users.filter((u) => addr(u)).map((u) => ({ to: addr(u), subject: m.subject, html: r.html, text: r.text })));
    sent = res.sent || 0; error = res.ok ? null : res.error;
  }
  await save();
  return { ok: true, projects: list.length, sent, error, mail: mailReady(env) };
}

// Security email: someone just signed in to this account while it was signed in elsewhere.
export function securityNotice(env, ctx, user, device, origin) {
  if (!mailReady(env)) return;
  const to = addr(user);
  if (!to) return;
  const m = {
    heading: "Your tracker account was signed in somewhere else",
    lines: [
      `A new sign-in to your account just happened on ${device}.`,
      "Only one sign-in is allowed at a time, so any other browser or device was signed out.",
      "If this was you, there's nothing to do. If it wasn't, sign in, change your password (Profile → Password) and tell the admin straight away.",
    ],
    button: { text: "Open the tracker", url: appUrl(env, origin) },
  };
  const r = renderMail(m);
  later(ctx, sendMail(env, [{ to, subject: "Security notice · new sign-in to your tracker account", html: r.html, text: r.text }]));
}

export async function handleMailStatus(env) {
  return json({ ok: true, ready: mailReady(env), from: env.MAIL_FROM || "", has_url: !!env.APP_URL });
}
export async function handleMailTest(request, env, user) {
  if (!mailReady(env)) return fail(400, "Email isn't set up yet. Add RESEND_API_KEY and MAIL_FROM in Cloudflare (see SETUP-STEP5.md).");
  const b = await readJson(request);
  const to = String((b && b.to) || "").trim().toLowerCase() || (user.notify_email || (user.username.includes("@") ? user.username : ""));
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) return fail(400, "Type the email address to send the test to.");
  const m = { heading: "Test email from the tracker", lines: ["If you can read this, email alerts are working."], button: { text: "Open the tracker", url: appUrl(env, new URL(request.url).origin) } };
  const r = renderMail(m);
  const res = await sendMail(env, [{ to, subject: "Test email · GCNL Project Tracker", html: r.html, text: r.text }]);
  return res.ok ? json({ ok: true, to }) : fail(502, res.error || "The email service refused the message.");
}
export async function handleDigestNow(request, env) {
  const res = await runDelayDigest(env, { force: true, origin: new URL(request.url).origin });
  return json(res);
}
