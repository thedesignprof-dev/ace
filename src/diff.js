// Works out "what changed" between two saved versions of the tracker data.
// Used on every admin save to build the permanent change log behind the history reports.

const dayDiff = (a, b) => Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / 864e5);
const clip = (v, n = 300) => (v === null || v === undefined ? "" : String(v)).slice(0, n);
const FLAGS = [["crit", "critical path"], ["as", "assumed dates"], ["og", "ongoing"], ["na", "not required"]];

export function planSummary(p) {
  const acts = p.acts || [];
  const starts = acts.map((a) => a.s).filter(Boolean).sort();
  const stt = acts.find((a) => a.id === "stt");
  return {
    start: starts[0] || null,
    stt: stt ? stt.e : null,
    acts: acts.length,
    done: (p.done || []).length,
  };
}

export function baselineEvent(p) {
  return { project_id: p.id, project_name: clip(p.name), kind: "baseline", detail: JSON.stringify(planSummary(p)) };
}

export function diffDocs(oldDoc, newDoc) {
  const ev = [];
  if (!oldDoc || !newDoc) return ev;
  const oldP = new Map((oldDoc.projects || []).map((p) => [p.id, p]));
  const newP = new Map((newDoc.projects || []).map((p) => [p.id, p]));

  for (const [id, o] of oldP) {
    if (!newP.has(id)) ev.push({ project_id: id, project_name: clip(o.name), kind: "project_removed" });
  }
  for (const [id, p] of newP) {
    const o = oldP.get(id);
    const base = { project_id: id, project_name: clip(p.name) };
    if (!o) {
      ev.push({ ...base, kind: "project_added", detail: JSON.stringify(planSummary(p)) });
      continue;
    }
    for (const [f, label] of [["name", "project name"], ["qty", "quantity"], ["tg", "target"]]) {
      if ((o[f] || "") !== (p[f] || "")) {
        ev.push({ ...base, kind: "project_edit", field: label, old_value: clip(o[f]), new_value: clip(p[f]) });
      }
    }

    const oa = new Map((o.acts || []).map((a) => [a.id, a]));
    const na = new Map((p.acts || []).map((a) => [a.id, a]));
    const nameOf = (m, id) => (m.get(id) ? m.get(id).name : id);
    const oldDone = new Set(o.done || []), newDone = new Set(p.done || []);

    for (const [aid, a] of oa) {
      if (!na.has(aid)) {
        ev.push({ ...base, kind: "act_removed", activity_id: aid, activity_name: clip(a.name), old_value: `${a.s || "TBC"} to ${a.e || "TBC"}` });
      }
    }
    for (const [aid, a] of na) {
      const b = { ...base, activity_id: aid, activity_name: clip(a.name) };
      const prev = oa.get(aid);
      if (!prev) {
        ev.push({ ...b, kind: "act_added", new_value: `${a.s || "TBC"} to ${a.e || "TBC"}` });
        continue;
      }
      if (prev.name !== a.name) ev.push({ ...b, kind: "act_edit", field: "name", old_value: clip(prev.name), new_value: clip(a.name) });
      if ((prev.ws || 1) !== (a.ws || 1)) ev.push({ ...b, kind: "act_edit", field: "workstream", old_value: "WS" + prev.ws, new_value: "WS" + a.ws });
      for (const [f, label] of [["s", "start"], ["e", "end"]]) {
        if ((prev[f] || null) !== (a[f] || null)) {
          ev.push({
            ...b, kind: "act_edit", field: label, old_value: prev[f] || "TBC", new_value: a[f] || "TBC",
            delta: prev[f] && a[f] ? dayDiff(prev[f], a[f]) : null,
          });
        }
      }
      for (const [f, label] of FLAGS) {
        if (!!prev[f] !== !!a[f]) ev.push({ ...b, kind: "act_edit", field: label, old_value: prev[f] ? "yes" : "no", new_value: a[f] ? "yes" : "no" });
      }
      const pd = (prev.deps || []).slice().sort().join(","), nd = (a.deps || []).slice().sort().join(",");
      if (pd !== nd) {
        ev.push({
          ...b, kind: "act_edit", field: "depends on",
          old_value: clip((prev.deps || []).map((d) => nameOf(oa, d)).join(", ") || "nothing"),
          new_value: clip((a.deps || []).map((d) => nameOf(na, d)).join(", ") || "nothing"),
        });
      }
      if (!oldDone.has(aid) && newDone.has(aid)) ev.push({ ...b, kind: "done", field: "status", old_value: "open", new_value: "done" });
      if (oldDone.has(aid) && !newDone.has(aid)) ev.push({ ...b, kind: "undone", field: "status", old_value: "done", new_value: "open" });
    }

    const on = o.notes || [], nn = p.notes || [];
    for (const t of on) if (!nn.includes(t)) ev.push({ ...base, kind: "note", field: "assumption / note", old_value: clip(t), new_value: "" });
    for (const t of nn) if (!on.includes(t)) ev.push({ ...base, kind: "note", field: "assumption / note", old_value: "", new_value: clip(t) });
  }
  return ev;
}
