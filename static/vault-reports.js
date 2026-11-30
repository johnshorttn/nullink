/* Nullink Vault -> Reports (2026-11-30, John: "The reports needs a spot on nullvault with a way to delete with
   confirmation"; "Keep reports viewable on the web too"). Lists GET /api/reports (portal reports, bot work reports,
   Page snapshots) for the owner session. View opens the sandboxed /api/reports/view?id=… in a new tab. Delete asks
   first, naming the report, then POSTs {id, title} to /api/reports/delete; the server moves it to a trash it can be
   restored from (POST /api/reports/restore {trash_id}). Same-origin cookie only, never an Authorization header.
   0.14 (John 1:45/1:46 PM ET): tag chips are view filters ("only show those reports from tags, such as bots or
   server"): the bar at the top (#vault-reports-tags) lists every tag with its count, built-ins "bots" and "server"
   first; picking tags shows only the reports carrying any of them; Clear shows all. Select mode
   (#vault-reports-batch) adds a checkbox per shown report and Select all (shown only); one confirm with the count,
   then ONE POST /api/reports/delete-batch {items:[{id,title}]}; per-item results are listed, failures kept.
   UMD: window.NLVaultReports in the page, require() in tests. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.NLVaultReports = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  const ID_RE = /^(?:portal\.[A-Za-z0-9._-]{1,120}\.html|(?:bot|page)\.[0-9a-f]{12})$/;
  const TRASH_RE = /^t[0-9a-f]{16}$/;
  const KIND = { portal: "Portal report", bot: "Bot work report", page: "Page snapshot" };

  function fmtET(sec) {
    const t = Number(sec) * 1000;
    if (!t) return "";
    return new Intl.DateTimeFormat("en-US", { timeZone: "America/New_York", month: "short", day: "numeric",
      year: "numeric", hour: "numeric", minute: "2-digit" }).format(new Date(t)) + " ET";
  }
  const confirmText = (r) => `Delete “${r.title}”? It moves to the Reports trash, and you can restore it from there.`;

  function errorText(status, js) {
    const e = (js && js.error) || "";
    if (e === "unauthorized" || status === 401) return "Your session ended. Sign in again, then retry.";
    if (e === "guest_forbidden") return "Guests can't change reports.";
    if (e === "bad_origin" || e === "forbidden") return "Refused: open Nullink at its own address and retry.";
    if (e === "not_found") return "That report is gone (refresh the list).";
    if (e === "title_mismatch") return "The report changed since you confirmed. Refresh and try again.";
    if (e === "portal_read_only") return "Portal reports can't be moved yet: the server can't write the reports folder.";
    if (e === "name_taken") return "A report with the same file name is back in place; rename or delete it first.";
    return `Failed (${e || "HTTP " + status}).`;
  }

  function viewUrl(id) { if (!ID_RE.test(id)) throw new Error("bad report id"); return "/api/reports/view?id=" + encodeURIComponent(id); }
  function post(url, body) {
    return [url, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }];
  }
  const BATCH_MAX = 50;
  function filterByTags(items, picked) {
    const want = new Set(picked || []);
    return want.size ? (items || []).filter((r) => (r.tags || []).some((t) => want.has(t))) : (items || []).slice();
  }
  const batchConfirmText = (n) => `Delete ${n} report${n === 1 ? "" : "s"}? They move to the Reports trash, and you can restore them from there.`;
  function batchRequest(items) {
    if (!items.length || items.length > BATCH_MAX) throw new Error("bad batch size");
    items.forEach((r) => { if (!ID_RE.test(r.id)) throw new Error("bad report id"); });
    return post("/api/reports/delete-batch", { items: items.map((r) => ({ id: r.id, title: r.title })) });
  }
  function tagsRequest(id, tags) { if (!ID_RE.test(id)) throw new Error("bad report id"); return post("/api/reports/tags", { id, tags }); }
  function deleteRequest(r) { if (!ID_RE.test(r.id)) throw new Error("bad report id"); return post("/api/reports/delete", { id: r.id, title: r.title }); }
  function restoreRequest(tid) { if (!TRASH_RE.test(tid)) throw new Error("bad trash id"); return post("/api/reports/restore", { trash_id: tid }); }

  async function readJson(r) { try { return await r.json(); } catch (_) { return {}; } }
  function el(doc, tag, cls, text) { const e = doc.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

  function mount(deps) {
    const doc = deps.doc, f = deps.fetch, open = deps.open || (() => {});
    const section = doc.getElementById("vault-reports");
    const list = doc.getElementById("vault-reports-list");
    const trash = doc.getElementById("vault-reports-trash");
    const statusEl = doc.getElementById("vault-reports-status");
    const refreshBtn = doc.getElementById("vault-reports-refresh");
    const tagBar = doc.getElementById("vault-reports-tags");
    const batchBar = doc.getElementById("vault-reports-batch");
    if (!section || !list) return null;
    let reports = [], trashed = [], busy = false, confirming = null;
    let tagCounts = [], picked = [], selecting = false, selected = new Set(), batchConfirm = false;
    const shown = () => filterByTags(reports, picked);
    const setStatus = (text, kind) => { statusEl.textContent = text || ""; statusEl.className = "vault-reports-status" + (kind ? " " + kind : ""); };

    function row(r) {
      const li = el(doc, "li", "vault-report");
      if (selecting) {
        const cb = el(doc, "input", "vault-device-check"); cb.type = "checkbox"; cb.checked = selected.has(r.id);
        cb.setAttribute("aria-label", "Select " + r.title);
        cb.addEventListener("change", () => { if (cb.checked) selected.add(r.id); else selected.delete(r.id); render(); });
        li.appendChild(cb);
      }
      li.appendChild(el(doc, "div", "vault-report-title", r.title));
      li.appendChild(el(doc, "div", "vault-report-meta", [KIND[r.kind] || r.kind, fmtET(r.modified)].filter(Boolean).join(" · ")));
      if ((r.tags || []).length) {
        const chips = el(doc, "div", "vault-report-tags");
        r.tags.forEach((t) => chips.appendChild(el(doc, "span", "chip" + (picked.includes(t) ? " active" : ""), t)));
        li.appendChild(chips);
      }
      const actions = el(doc, "div", "vault-report-actions");
      if (confirming === r.id) {
        const box = el(doc, "div", "vault-report-confirm");
        box.setAttribute("role", "alertdialog");
        box.appendChild(el(doc, "p", "vault-report-confirm-text", confirmText(r)));
        const yes = el(doc, "button", "ghost tiny fm-danger", "Delete"); yes.type = "button";
        const no = el(doc, "button", "ghost tiny", "Cancel"); no.type = "button";
        yes.disabled = busy;
        yes.addEventListener("click", () => doDelete(r));
        no.addEventListener("click", () => { confirming = null; setStatus("Not deleted."); render(); });
        box.appendChild(yes); box.appendChild(no);
        li.appendChild(box);
      } else {
        const view = el(doc, "button", "ghost tiny", "View"); view.type = "button";
        view.addEventListener("click", () => open(viewUrl(r.id)));
        const del = el(doc, "button", "ghost tiny fm-danger", "Delete…"); del.type = "button"; del.disabled = busy;
        del.setAttribute("aria-label", "Delete " + r.title);
        del.addEventListener("click", () => { confirming = r.id; setStatus(""); render(); });
        actions.appendChild(view); actions.appendChild(del);
        li.appendChild(actions);
      }
      return li;
    }
    function trashRow(t) {
      const li = el(doc, "li", "vault-report trashed");
      li.appendChild(el(doc, "div", "vault-report-title", t.title));
      li.appendChild(el(doc, "div", "vault-report-meta", ["Deleted " + fmtET(t.deleted_at), KIND[t.kind] || t.kind].join(" · ")));
      const b = el(doc, "button", "ghost tiny", "Restore"); b.type = "button"; b.disabled = busy;
      b.addEventListener("click", () => doRestore(t));
      li.appendChild(b);
      return li;
    }
    function renderTags() {
      if (!tagBar) return;
      tagBar.textContent = "";
      tagCounts.forEach((tc) => {
        const b = el(doc, "button", "chip" + (picked.includes(tc.tag) ? " active" : ""), `${tc.tag} (${tc.count})`);
        b.type = "button"; b.setAttribute("aria-pressed", picked.includes(tc.tag) ? "true" : "false");
        b.addEventListener("click", () => {
          picked = picked.includes(tc.tag) ? picked.filter((x) => x !== tc.tag) : [...picked, tc.tag];
          selected = new Set([...selected].filter((id) => shown().some((r) => r.id === id))); render();
        });
        tagBar.appendChild(b);
      });
      if (picked.length) {
        const c = el(doc, "button", "ghost tiny", "Clear"); c.type = "button";
        c.addEventListener("click", () => { picked = []; render(); });
        tagBar.appendChild(c);
      }
    }
    function renderBatch() {
      if (!batchBar) return;
      batchBar.textContent = "";
      const mk = (text, fn, dis) => { const b = el(doc, "button", "ghost tiny", text); b.type = "button"; b.disabled = !!dis || busy; b.addEventListener("click", fn); batchBar.appendChild(b); return b; };
      if (!selecting) { mk("Select", () => { selecting = true; selected = new Set(); render(); }, !reports.length); return; }
      const vis = shown();
      const all = vis.length > 0 && vis.every((r) => selected.has(r.id));
      mk(all ? "Select none" : "Select all", () => { selected = all ? new Set() : new Set(vis.slice(0, BATCH_MAX).map((r) => r.id)); render(); }, !vis.length);
      const n = selected.size;
      mk(`Delete selected (${n})…`, () => { batchConfirm = true; setStatus(""); render(); }, !n || n > BATCH_MAX).classList.add("fm-danger");
      mk("Done", () => { selecting = false; selected = new Set(); batchConfirm = false; render(); });
      if (batchConfirm && n) {
        const box = el(doc, "div", "vault-devices-confirm");
        box.setAttribute("role", "alertdialog");
        box.appendChild(el(doc, "p", "vault-report-confirm-text", batchConfirmText(n)));
        const yes = el(doc, "button", "ghost tiny fm-danger", `Delete ${n}`); yes.type = "button"; yes.disabled = busy;
        yes.addEventListener("click", () => doBatch());
        const no = el(doc, "button", "ghost tiny", "Keep them"); no.type = "button";
        no.addEventListener("click", () => { batchConfirm = false; setStatus("Not deleted."); render(); });
        box.appendChild(yes); box.appendChild(no);
        batchBar.appendChild(box);
      }
    }
    function render() {
      renderTags(); renderBatch();
      list.textContent = "";
      const vis = shown();
      if (!reports.length) list.appendChild(el(doc, "li", "status-note", "No reports yet."));
      else if (!vis.length) list.appendChild(el(doc, "li", "status-note", "No report has those tags."));
      vis.forEach((r) => list.appendChild(row(r)));
      if (trash) { trash.textContent = ""; trashed.forEach((t) => trash.appendChild(trashRow(t))); }
    }
    async function refresh() {
      const r = await f("/api/reports", { credentials: "same-origin", cache: "no-store" });
      const js = await readJson(r);
      if (!r.ok) { section.classList.add("hidden"); return; }
      reports = js.reports || []; trashed = js.trash || []; tagCounts = js.tags || [];
      const known = new Set(tagCounts.map((t) => t.tag)); picked = picked.filter((t) => known.has(t));
      selected = new Set([...selected].filter((id) => reports.some((r) => r.id === id)));
      section.classList.remove("hidden");
      render();
    }
    async function doDelete(r) {
      if (busy) return;
      busy = true; render();
      try {
        const [u, o] = deleteRequest(r);
        const res = await f(u, o); const js = await readJson(res);
        confirming = null;
        if (res.ok && js.ok) setStatus(`Deleted “${r.title}”. It's in the trash below; Restore brings it back.`, "ok");
        else setStatus(errorText(res.status, js), "err");
      } finally { busy = false; }
      await refresh();
    }
    async function doRestore(t) {
      if (busy) return;
      busy = true; render();
      try {
        const [u, o] = restoreRequest(t.trash_id);
        const res = await f(u, o); const js = await readJson(res);
        if (res.ok && js.ok) setStatus(`Restored “${t.title}”.`, "ok");
        else setStatus(errorText(res.status, js), "err");
      } finally { busy = false; }
      await refresh();
    }
    async function doBatch() {
      if (busy) return;
      const items = reports.filter((r) => selected.has(r.id));
      if (!items.length) return;
      busy = true; render();
      try {
        const [u, o] = batchRequest(items);
        const res = await f(u, o); const js = await readJson(res);
        batchConfirm = false;
        if (res.ok && Array.isArray(js.results)) {
          const bad = js.results.filter((x) => !x.ok);
          selected = new Set(bad.map((x) => x.id));
          if (!bad.length) { selecting = false; setStatus(`Deleted ${js.deleted} report${js.deleted === 1 ? "" : "s"}. They're in the trash below; Restore brings them back.`, "ok"); }
          else {
            const title = (id) => (items.find((r) => r.id === id) || { title: id }).title;
            setStatus(`Deleted ${js.deleted}; ${bad.length} not deleted: ` + bad.map((x) => `“${title(x.id)}” (${errorText(409, { error: x.error })})`).join("; "), "err");
          }
        } else setStatus(errorText(res.status, js), "err");
      } finally { busy = false; }
      await refresh();
    }
    if (refreshBtn) refreshBtn.addEventListener("click", () => refresh());
    return { refresh, _state: () => ({ reports, trashed, confirming, picked, selecting, selected: [...selected] }) };
  }

  return { mount, fmtET, errorText, confirmText, viewUrl, deleteRequest, restoreRequest, batchRequest, tagsRequest,
    filterByTags, batchConfirmText, BATCH_MAX, ID_RE, TRASH_RE };
});
