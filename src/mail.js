// Email through Resend (https://resend.com). Everything here is optional: if the two secrets
// (RESEND_API_KEY, MAIL_FROM) aren't set, nothing is sent and nothing breaks.
// All mail is "no-reply": people are told to respond inside the tracker.

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export const mailReady = (env) => !!(env.RESEND_API_KEY && env.MAIL_FROM);
export const appUrl = (env, fallback) => String(env.APP_URL || fallback || "").replace(/\/+$/, "");

// heading, paragraphs[], quote (optional), button {text,url}, list [{title,detail}] (optional)
export function renderMail({ heading, lines = [], quote, button, list }) {
  const p = (t) => `<p style="margin:0 0 14px;font-size:15px;line-height:1.55;color:#33262a">${t}</p>`;
  const html = `<!doctype html><html><body style="margin:0;background:#f6efeb;font-family:Segoe UI,Helvetica,Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f6efeb;padding:24px 12px"><tr><td align="center">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#ffffff;border-radius:16px;overflow:hidden">
<tr><td style="background:#2b1b1f;padding:18px 26px;color:#e8cf9f;font-size:12px;font-weight:700;letter-spacing:.08em">GCNL PROJECT TRACKER</td></tr>
<tr><td style="padding:26px 26px 8px"><h1 style="margin:0 0 14px;font-size:21px;line-height:1.3;color:#2b1b1f">${esc(heading)}</h1>
${lines.map((l) => p(esc(l))).join("")}
${quote ? `<div style="margin:0 0 16px;padding:12px 16px;border-left:4px solid #e4572e;background:#faf3ef;border-radius:8px;font-size:14px;line-height:1.5;color:#33262a">${esc(quote)}</div>` : ""}
${list && list.length ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="margin:0 0 16px">${list.map((i) => `<tr><td style="padding:8px 0;border-bottom:1px solid #eee3dd;font-size:14px;color:#33262a"><b>${esc(i.title)}</b><br><span style="color:#7a6a66">${esc(i.detail || "")}</span></td></tr>`).join("")}</table>` : ""}
${button ? `<p style="margin:6px 0 22px"><a href="${esc(button.url)}" style="display:inline-block;background:#e4572e;color:#ffffff;text-decoration:none;font-weight:700;font-size:15px;padding:12px 24px;border-radius:999px">${esc(button.text)}</a></p>` : ""}
</td></tr>
<tr><td style="padding:14px 26px 22px;border-top:1px solid #eee3dd;font-size:12px;line-height:1.5;color:#8a7a74">This is an automated message from a no-reply address, so please don't reply to this email. Open the tracker with the button above to respond.</td></tr>
</table></td></tr></table></body></html>`;
  const text = [heading, "", ...lines, quote ? `\n"${quote}"` : "", ...(list || []).map((i) => `- ${i.title}${i.detail ? ": " + i.detail : ""}`), button ? `\n${button.text}: ${button.url}` : "", "\n-- Automated no-reply message. Please respond inside the tracker."].join("\n");
  return { html, text };
}

// items: [{ to, subject, html, text }]. Returns { ok, sent, skipped?, error? }. Never throws.
export async function sendMail(env, items) {
  items = (items || []).filter((i) => i && i.to && /@/.test(i.to));
  if (!items.length) return { ok: true, sent: 0 };
  if (!mailReady(env)) return { ok: false, sent: 0, skipped: true, error: "Email isn't set up yet" };
  let sent = 0;
  try {
    for (let i = 0; i < items.length; i += 100) {
      const chunk = items.slice(i, i + 100).map((m) => ({
        from: env.MAIL_FROM, to: [m.to], subject: m.subject, html: m.html, text: m.text,
        headers: { "Auto-Submitted": "auto-generated", "X-Auto-Response-Suppress": "All" },
      }));
      const single = chunk.length === 1;
      const r = await fetch(single ? "https://api.resend.com/emails" : "https://api.resend.com/emails/batch", {
        method: "POST",
        headers: { Authorization: "Bearer " + env.RESEND_API_KEY, "Content-Type": "application/json" },
        body: JSON.stringify(single ? chunk[0] : chunk),
      });
      if (!r.ok) {
        const detail = (await r.text().catch(() => "")).slice(0, 300);
        console.error("Resend error", r.status, detail);
        return { ok: false, sent, error: `Resend said ${r.status}: ${detail}` };
      }
      sent += chunk.length;
    }
    return { ok: true, sent };
  } catch (err) {
    console.error("mail failed", err);
    return { ok: false, sent, error: String(err && err.message || err) };
  }
}
