// Run: node tests/js/vault_reports_test.js  (driven by tests/test_nullvault_reports.py)
"use strict";
const assert = require("assert");
const V = require("../../static/vault-reports.js");
const tests = [];
const t = (name, fn) => tests.push([name, fn]);

class CL { constructor() { this.s = new Set(); } add(c) { this.s.add(c); } remove(c) { this.s.delete(c); } contains(c) { return this.s.has(c); } }
class El {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.classList = new CL(); this._text = ""; this.disabled = false; this.l = {}; }
  set className(v) { this.classList = new CL(); String(v).split(/\s+/).filter(Boolean).forEach((c) => this.classList.add(c)); }
  get className() { return [...this.classList.s].join(" "); }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  appendChild(c) { this.children.push(c); return c; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  addEventListener(ev, fn) { (this.l[ev] = this.l[ev] || []).push(fn); }
  click() { if (!this.disabled) (this.l.click || []).forEach((fn) => fn({})); }
  all(pred, out = []) { if (pred(this)) out.push(this); this.children.forEach((c) => c.all(pred, out)); return out; }
}
function makeDoc() {
  const ids = {};
  const mk = (id, tag = "div") => { const e = new El(tag); ids[id] = e; return e; };
  mk("vault-reports", "details").classList.add("hidden");
  ["vault-reports-list", "vault-reports-trash", "vault-reports-status", "vault-reports-tags", "vault-reports-batch"].forEach((i) => mk(i));
  mk("vault-reports-refresh", "button");
  return { getElementById: (i) => ids[i] || null, createElement: (tag) => new El(tag), ids };
}
const resp = (status, js) => ({ status, ok: status >= 200 && status < 300, json: async () => js });
const P = { id: "portal.powertoys-0.102-utilities.html", kind: "portal", title: "PowerToys 0.102 utilities", modified: 1764000000, tags: ["portal", "tools"] };
const B = { id: "bot.0123456789ab", kind: "bot", title: "ANVIL report", modified: 1764100000, tags: ["bots", "bot:anvil"] };
const H = { id: "portal.vps-health.html", kind: "portal", title: "VPS health", modified: 1763900000, tags: ["server", "portal"] };
function counts(reps) {
  const c = { bots: 0, server: 0 }; reps.forEach((r) => (r.tags || []).forEach((t) => { c[t] = (c[t] || 0) + 1; }));
  return Object.entries(c).map(([tag, count]) => ({ tag, count }));
}
function server(initial, failIds) {
  const calls = []; let reps = (initial || [B, P]).slice(), trash = []; const fail = new Set(failIds || []);
  const f = async (url, o = {}) => {
    calls.push({ url, o });
    if (url === "/api/reports") return resp(200, { reports: reps, trash, tags: counts(reps) });
    const body = JSON.parse(o.body || "{}");
    if (url === "/api/reports/delete") {
      const r = reps.find((x) => x.id === body.id);
      if (!r || r.title !== body.title) return resp(409, { error: "title_mismatch" });
      reps = reps.filter((x) => x !== r); trash = [{ ...r, trash_id: "t0123456789abcdef", deleted_at: 1764200000 }];
      return resp(200, { ok: true, trash_id: "t0123456789abcdef" });
    }
    if (url === "/api/reports/delete-batch") {
      const results = body.items.map((it) => {
        const r = reps.find((x) => x.id === it.id);
        if (!r || fail.has(it.id)) return { id: it.id, ok: false, error: r ? "title_mismatch" : "not_found" };
        reps = reps.filter((x) => x !== r); trash.push({ ...r, trash_id: "t" + String(trash.length).padStart(16, "0"), deleted_at: 1 });
        return { id: it.id, ok: true, trash_id: "t0" };
      });
      const n = results.filter((x) => x.ok).length;
      return resp(200, { ok: n === results.length, deleted: n, failed: results.length - n, results });
    }
    if (url === "/api/reports/restore") { const x = trash.find((y) => y.trash_id === body.trash_id); trash = []; reps = [x, ...reps]; return resp(200, { ok: true }); }
    return resp(404, {});
  };
  return { f, calls };
}
const btn = (doc, id, text) => doc.ids[id].all((e) => e.tagName === "BUTTON" && e.textContent === text);
const tick = () => new Promise((r) => setTimeout(r, 0));

t("helpers: confirm names the report, requests carry the title, no Authorization header", () => {
  assert.ok(V.confirmText(P).includes("“PowerToys 0.102 utilities”"));
  const [u, o] = V.deleteRequest(P);
  assert.strictEqual(u, "/api/reports/delete"); assert.strictEqual(o.credentials, "same-origin");
  assert.deepStrictEqual(JSON.parse(o.body), { id: P.id, title: P.title });
  assert.ok(!("Authorization" in o.headers));
  assert.throws(() => V.deleteRequest({ id: "../x", title: "x" }));
  assert.throws(() => V.restoreRequest("t1"));
  assert.strictEqual(V.viewUrl(P.id), "/api/reports/view?id=portal.powertoys-0.102-utilities.html");
});
t("list renders both sources and shows the section", async () => {
  const doc = makeDoc(), s = server();
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  assert.ok(!doc.ids["vault-reports"].classList.contains("hidden"));
  assert.ok(doc.ids["vault-reports-list"].textContent.includes("Bot work report"));
  assert.strictEqual(btn(doc, "vault-reports-list", "Delete…").length, 2);
});
t("Delete… only opens the confirmation; nothing is sent", async () => {
  const doc = makeDoc(), s = server();
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  btn(doc, "vault-reports-list", "Delete…")[1].click();
  assert.ok(doc.ids["vault-reports-list"].textContent.includes("Delete “PowerToys 0.102 utilities”?"));
  assert.strictEqual(s.calls.filter((c) => c.url === "/api/reports/delete").length, 0);
});
t("Cancel keeps the report", async () => {
  const doc = makeDoc(), s = server();
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  btn(doc, "vault-reports-list", "Delete…")[0].click();
  btn(doc, "vault-reports-list", "Cancel")[0].click();
  assert.strictEqual(doc.ids["vault-reports-status"].textContent, "Not deleted.");
  assert.strictEqual(s.calls.filter((c) => c.url === "/api/reports/delete").length, 0);
  assert.strictEqual(btn(doc, "vault-reports-list", "Delete…").length, 2);
});
t("confirmed delete moves it to the trash; Restore brings it back", async () => {
  const doc = makeDoc(), s = server();
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  btn(doc, "vault-reports-list", "Delete…")[1].click();
  btn(doc, "vault-reports-list", "Delete")[0].click(); await tick(); await tick(); await tick();
  assert.ok(doc.ids["vault-reports-status"].textContent.startsWith("Deleted “PowerToys 0.102 utilities”"));
  assert.strictEqual(btn(doc, "vault-reports-list", "Delete…").length, 1);
  btn(doc, "vault-reports-trash", "Restore")[0].click(); await tick(); await tick(); await tick();
  assert.strictEqual(doc.ids["vault-reports-status"].textContent, "Restored “PowerToys 0.102 utilities”.");
  assert.strictEqual(btn(doc, "vault-reports-list", "Delete…").length, 2);
});
t("errors are explained; a non-owner hides the section", async () => {
  assert.ok(V.errorText(503, { error: "portal_read_only" }).includes("can't write the reports folder"));
  assert.ok(V.errorText(409, { error: "title_mismatch" }).includes("changed since you confirmed"));
  const doc = makeDoc();
  const ui = V.mount({ doc, fetch: async () => resp(403, { error: "guest_forbidden" }) }); await ui.refresh();
  assert.ok(doc.ids["vault-reports"].classList.contains("hidden"));
});

const settle = async () => { for (let i = 0; i < 6; i++) await tick(); };
const chip = (doc, prefix) => doc.ids["vault-reports-tags"].all((e) => e.tagName === "BUTTON" && e.textContent.startsWith(prefix + " ("))[0];
const titles = (doc) => doc.ids["vault-reports-list"].all((e) => e.className === "vault-report-title").map((e) => e.textContent);
const change = (cb, v) => { cb.checked = v; (cb.l.change || []).forEach((fn) => fn({})); };

t("tag chips at the top filter the list (any picked tag); Clear shows all", async () => {
  const doc = makeDoc(), s = server([B, P, H]);
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  const bar = doc.ids["vault-reports-tags"].all((e) => e.tagName === "BUTTON").map((e) => e.textContent);
  assert.deepStrictEqual(bar.slice(0, 2), ["bots (1)", "server (1)"]);
  chip(doc, "bots").click();
  assert.deepStrictEqual(titles(doc), ["ANVIL report"]);
  chip(doc, "server").click();
  assert.deepStrictEqual(titles(doc), ["ANVIL report", "VPS health"]);
  doc.ids["vault-reports-tags"].all((e) => e.tagName === "BUTTON" && e.textContent === "Clear")[0].click();
  assert.strictEqual(titles(doc).length, 3);
  assert.ok(doc.ids["vault-reports-list"].textContent.includes("bot:anvil"));
  assert.deepStrictEqual(V.filterByTags([B, P, H], ["tools"]).map((r) => r.id), [P.id]);
});
t("select all covers only the filtered list; one confirm with the count, then ONE batch request", async () => {
  const doc = makeDoc(), s = server([B, P, H]);
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  chip(doc, "portal").click();
  btn(doc, "vault-reports-batch", "Select")[0].click();
  btn(doc, "vault-reports-batch", "Select all")[0].click();
  assert.deepStrictEqual(ui._state().selected.sort(), [H.id, P.id].sort());
  btn(doc, "vault-reports-batch", "Delete selected (2)…")[0].click();
  assert.ok(doc.ids["vault-reports-batch"].textContent.includes("Delete 2 reports?"));
  assert.strictEqual(s.calls.filter((c) => c.url === "/api/reports/delete-batch").length, 0);
  btn(doc, "vault-reports-batch", "Delete 2")[0].click(); await settle();
  const sent = s.calls.filter((c) => c.url === "/api/reports/delete-batch");
  assert.strictEqual(sent.length, 1);
  assert.deepStrictEqual(JSON.parse(sent[0].o.body).items.map((x) => x.id).sort(), [H.id, P.id].sort());
  assert.ok(doc.ids["vault-reports-status"].textContent.startsWith("Deleted 2 reports."));
  assert.strictEqual(s.calls.filter((c) => c.url === "/api/reports/delete").length, 0);
});
t("checkboxes pick single reports; Keep them sends nothing", async () => {
  const doc = makeDoc(), s = server([B, P, H]);
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  btn(doc, "vault-reports-batch", "Select")[0].click();
  const cbs = doc.ids["vault-reports-list"].all((e) => e.tagName === "INPUT");
  assert.strictEqual(cbs.length, 3);
  change(cbs[0], true);
  btn(doc, "vault-reports-batch", "Delete selected (1)…")[0].click();
  assert.ok(doc.ids["vault-reports-batch"].textContent.includes("Delete 1 report?"));
  btn(doc, "vault-reports-batch", "Keep them")[0].click();
  assert.strictEqual(doc.ids["vault-reports-status"].textContent, "Not deleted.");
  assert.strictEqual(s.calls.filter((c) => c.url.startsWith("/api/reports/delete")).length, 0);
});
t("partial failures are listed and stay selected", async () => {
  const doc = makeDoc(), s = server([B, P, H], [P.id]);
  const ui = V.mount({ doc, fetch: s.f }); await ui.refresh();
  btn(doc, "vault-reports-batch", "Select")[0].click();
  btn(doc, "vault-reports-batch", "Select all")[0].click();
  btn(doc, "vault-reports-batch", "Delete selected (3)…")[0].click();
  btn(doc, "vault-reports-batch", "Delete 3")[0].click(); await settle();
  const st = doc.ids["vault-reports-status"].textContent;
  assert.ok(st.startsWith("Deleted 2; 1 not deleted:"), st);
  assert.ok(st.includes("“PowerToys 0.102 utilities”"));
  assert.deepStrictEqual(ui._state().selected, [P.id]);
  assert.throws(() => V.batchRequest([]));
  assert.throws(() => V.batchRequest(Array(V.BATCH_MAX + 1).fill(B)));
});

(async () => {
  let n = 0;
  for (const [name, fn] of tests) { try { await fn(); n++; } catch (e) { console.error("FAIL", name, e); process.exit(1); } }
  console.log("OK " + n);
})();
