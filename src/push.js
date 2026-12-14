// Web Push: lets the browser's own push service wake the tracker's helper (service worker) even when the
// tracker isn't open, so the device can play its notification sound and show a pop-up.
// We send EMPTY pings (no encryption needed). The helper then collects the real message from our own server,
// so message text never passes through Google/Apple/Mozilla.

import { json, fail, readJson } from "./util.js";

const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const enc = (o) => b64u(new TextEncoder().encode(JSON.stringify(o)));

let CACHE = null;
async function loadKeys(env) {
  if (CACHE) return CACHE;
  let pub = env.VAPID_PUBLIC_KEY, priv = env.VAPID_PRIVATE_KEY, subject = env.VAPID_SUBJECT;
  if (!pub || !priv) {
    const { results } = await env.DB.prepare(`SELECT key, value FROM app_config WHERE key IN ('vapid_public','vapid_private','vapid_subject')`).all();
    const m = Object.fromEntries((results || []).map((r) => [r.key, r.value]));
    pub = pub || m.vapid_public; priv = priv || m.vapid_private; subject = subject || m.vapid_subject;
  }
  if (!pub || !priv) return null;
  try {
    const raw = unb64u(pub);                                   // 0x04 | X (32 bytes) | Y (32 bytes)
    const key = await crypto.subtle.importKey(
      "jwk", { kty: "EC", crv: "P-256", x: b64u(raw.slice(1, 33)), y: b64u(raw.slice(33, 65)), d: priv, ext: true },
      { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    CACHE = { pub, key, subject: subject || "mailto:admin@givanascosmetics.com" };
    return CACHE;
  } catch (err) {
    console.error("bad VAPID keys", err);
    return null;
  }
}
export const __resetPushCache = () => { CACHE = null; };

async function makeJwt(keys, audience) {
  const head = enc({ typ: "JWT", alg: "ES256" });
  const claims = enc({ aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: keys.subject });
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.key, new TextEncoder().encode(`${head}.${claims}`));
  return `${head}.${claims}.${b64u(sig)}`;
}

export async function pushReady(env) { return !!(await loadKeys(env)); }

// items: [{ userId, title, body, hash, tag, personal }]  -> queue the text, then ping each device once.
export async function sendPushes(env, items) {
  const out = { devices: 0, sent: 0 };
  items = (items || []).filter((i) => i && i.userId);
  if (!items.length) return out;
  const keys = await loadKeys(env);
  if (!keys) return { ...out, skipped: true };

  const ids = [...new Set(items.map((i) => i.userId))];
  const { results } = await env.DB.prepare(
    `SELECT id, user_id, endpoint, mode, sound FROM push_subs WHERE user_id IN (SELECT value FROM json_each(?))`
  ).bind(JSON.stringify(ids)).all();
  const subs = (results || []).slice(0, 40);
  if (!subs.length) return out;

  const rows = [];
  const targets = [];
  for (const s of subs) {
    let any = false;
    for (const it of items) {
      if (it.userId !== s.user_id) continue;
      if (s.mode === "mine" && !it.personal) continue;
      rows.push({ s: s.id, t: String(it.title || "").slice(0, 120), b: String(it.body || "").slice(0, 200), h: String(it.hash || "").slice(0, 120), g: String(it.tag || "").slice(0, 80), q: s.sound ? 0 : 1 });
      any = true;
    }
    if (any) targets.push(s);
  }
  if (!rows.length) return out;
  await env.DB.prepare(
    `INSERT INTO push_queue (sub_id, title, body, hash, tag, silent)
     SELECT json_extract(value,'$.s'), json_extract(value,'$.t'), json_extract(value,'$.b'), json_extract(value,'$.h'), json_extract(value,'$.g'), json_extract(value,'$.q')
       FROM json_each(?)`
  ).bind(JSON.stringify(rows.slice(0, 200))).run();

  const tokens = {};
  const gone = [];
  await Promise.all(targets.map(async (s) => {
    try {
      const aud = new URL(s.endpoint).origin;
      tokens[aud] = tokens[aud] || (await makeJwt(keys, aud));
      const r = await fetch(s.endpoint, {
        method: "POST",
        headers: { TTL: "7200", Urgency: "high", "Content-Length": "0", Authorization: `vapid t=${tokens[aud]}, k=${keys.pub}` },
      });
      out.devices++;
      if (r.status === 404 || r.status === 410) gone.push(s.id);
      else if (r.ok) out.sent++;
      else console.error("push refused", r.status, aud);
    } catch (err) { console.error("push failed", err); }
  }));
  if (gone.length) {
    await env.DB.prepare(`DELETE FROM push_queue WHERE sub_id IN (SELECT value FROM json_each(?))`).bind(JSON.stringify(gone)).run();
    await env.DB.prepare(`DELETE FROM push_subs WHERE id IN (SELECT value FROM json_each(?))`).bind(JSON.stringify(gone)).run();
  }
  return out;
}

/* ------------------------------------------------------------------ endpoints */

export async function handlePushKey(env) {
  const k = await loadKeys(env);
  return k ? json({ ok: true, key: k.pub }) : fail(404, "Background alerts aren't set up on the server yet.");
}

export async function handleSubscribe(request, env, user) {
  const b = await readJson(request);
  const endpoint = String((b && b.endpoint) || "");
  if (!/^https:\/\/[^\s]{10,580}$/.test(endpoint)) return fail(400, "That isn't a valid push address.");
  const mode = b.mode === "mine" ? "mine" : "all";
  await env.DB.prepare(
    `INSERT INTO push_subs (user_id, endpoint, mode, sound, ua) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, mode = excluded.mode, sound = excluded.sound, ua = excluded.ua`
  ).bind(user.id, endpoint, mode, b.sound === false || b.sound === 0 ? 0 : 1, String(b.ua || "").slice(0, 120)).run();
  // keep at most 8 devices per person (oldest go first)
  await env.DB.prepare(
    `DELETE FROM push_subs WHERE user_id = ?1 AND id NOT IN (SELECT id FROM push_subs WHERE user_id = ?1 ORDER BY id DESC LIMIT 8)`
  ).bind(user.id).run();
  return json({ ok: true });
}

export async function handleUnsubscribe(request, env, user) {
  const b = await readJson(request);
  const sub = await env.DB.prepare(`SELECT id FROM push_subs WHERE endpoint = ? AND user_id = ?`).bind(String((b && b.endpoint) || ""), user.id).first();
  if (sub) {
    await env.DB.prepare(`DELETE FROM push_queue WHERE sub_id = ?`).bind(sub.id).run();
    await env.DB.prepare(`DELETE FROM push_subs WHERE id = ?`).bind(sub.id).run();
  }
  return json({ ok: true });
}

// The device's helper calls this when it is woken up, to collect what it should show (newest first).
export async function handlePending(request, env, user) {
  const b = await readJson(request);
  const sub = await env.DB.prepare(`SELECT id FROM push_subs WHERE endpoint = ? AND user_id = ?`).bind(String((b && b.endpoint) || ""), user.id).first();
  if (!sub) return json({ ok: true, items: [] });
  const { results } = await env.DB.prepare(
    `SELECT title, body, hash, tag, silent FROM push_queue WHERE sub_id = ? ORDER BY id DESC LIMIT 20`
  ).bind(sub.id).all();
  await env.DB.prepare(`DELETE FROM push_queue WHERE sub_id = ?`).bind(sub.id).run();
  await env.DB.prepare(`DELETE FROM push_queue WHERE created_at < datetime('now', '-1 day')`).run();
  return json({ ok: true, items: (results || []).map((r) => ({ ...r, silent: r.silent === 1 })) });
}

export async function handlePushTest(env, user) {
  if (!(await pushReady(env))) return fail(400, "Background alerts aren't set up on the server yet. Ask the admin.");
  const r = await sendPushes(env, [{ userId: user.id, title: "Test alert", body: "If you can see this, alerts will reach you even when the tracker is closed.", hash: "#overview", tag: "gcnl-test", personal: true }]);
  if (!r.devices) return fail(400, "This device isn't signed up for background alerts yet. Turn them on first.");
  return json({ ok: true, devices: r.devices });
}

export async function handlePushStatus(env) {
  const ready = await pushReady(env);
  const d = await env.DB.prepare(`SELECT COUNT(*) AS devices, COUNT(DISTINCT user_id) AS people FROM push_subs`).first();
  return json({ ok: true, ready, devices: d.devices, people: d.people });
}
