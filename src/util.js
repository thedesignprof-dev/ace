// Small helpers shared by the Worker's modules.

export function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extraHeaders },
  });
}
export const fail = (status, error) => json({ ok: false, error }, status);

export async function readJson(request) {
  try { return await request.json(); } catch { return null; }
}

export const ID_RE = /^[a-z0-9_-]{1,40}$/i;
export const isGold = (u) => !!u && (u.role === "gold" || u.role === "admin");
export const ROLES = ["silver", "gold", "admin"];

// One INSERT for any number of notification rows (D1 limits how many queries a request may make).
export async function insertNotifs(env, rows) {
  rows = (rows || []).filter((r) => r && r.kind);
  if (!rows.length) return;
  await env.DB.prepare(
    `INSERT INTO notifications (kind, project_id, activity_id, actor_id, actor_name, text, target_user_id, ref_id)
     SELECT json_extract(value,'$.kind'), json_extract(value,'$.project_id'), json_extract(value,'$.activity_id'),
            json_extract(value,'$.actor_id'), json_extract(value,'$.actor_name'), json_extract(value,'$.text'),
            json_extract(value,'$.target_user_id'), json_extract(value,'$.ref_id')
       FROM json_each(?)`
  ).bind(JSON.stringify(rows)).run();
  await env.DB.prepare(`DELETE FROM notifications WHERE created_at < datetime('now', '-90 days')`).run();
}

export const later = (ctx, promise) => {
  try { ctx.waitUntil(promise); } catch { promise.catch(() => {}); }
};
