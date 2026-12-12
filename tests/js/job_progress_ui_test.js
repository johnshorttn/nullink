// Drives the real board script (job-switch.js + job-progress.js) in a tiny DOM harness.
// Run: node tests/js/job_progress_ui_test.js  (driven by tests/test_job_switch.py)
"use strict";
const assert = require("assert"), fs = require("fs"), vm = require("vm");
class El {
  constructor(tag) { this.tagName = (tag || "div").toUpperCase(); this.children = []; this.handlers = {}; this.attrs = {}; this.style = {};
    this.hidden = false; this.disabled = false; this._text = ""; this.className = ""; this.scrollWidth = 0; this.clientWidth = 0; this.value = "0"; }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  appendChild(c) { this.children.push(c); return c; }
  addEventListener(k, f) { this.handlers[k] = f; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  click() { if (!this.disabled && this.handlers.click) this.handlers.click({ preventDefault() {} }); }
}
const els = new Map(); const get = (id) => { if (!els.has(id)) els.set(id, new El()); return els.get(id); };
const tbody = new El("tbody"), hs = new El();
let now = 1_000_000_000_000, fetches = [], feed = null, timers = [];
const store = {}; const localStorage = { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const loc = { pathname: "/progress/nbis", search: "", href: "" };
const docHandlers = {};
const ctx = {
  document: { getElementById: get, querySelector: (s) => (s === "#recent tbody" ? tbody : hs), createElement: (t) => new El(t),
              addEventListener: (k, f) => { docHandlers[k] = f; }, hidden: false, title: "" },
  location: loc, history: { replaceState: (_s, _t, url) => { const q = url.indexOf("?"); loc.search = q < 0 ? "" : url.slice(q); } },
  localStorage, Intl, URLSearchParams, Math, Number, String, JSON, Error, console,
  Date: class extends Date { constructor(...a) { a.length ? super(...a) : super(now); } static now() { return now; } },
  setTimeout: (f, ms) => { timers.push(f); return timers.length; }, clearTimeout() {}, setInterval() {},
  addEventListener() {},
  fetch: async (url, opts) => { fetches.push([url, opts && opts.method]); return { status: 200, json: async () => JSON.parse(JSON.stringify(feed)) }; },
};
ctx.window = ctx; ctx.self = ctx;
const S = 1_000_000_000;
const job = (id, state, started, terminal) => ({ id, short_id: id.slice(0, 8), state, terminal: !!terminal, created_at: started - 5, started_at: state === "held" || state === "queued" ? null : started,
  finished_at: terminal ? started + 60 : null, updated_at: started, elapsed_s: 60, seconds_since_update: 1, stale: false, current_stage: null,
  stages: [{ key: "started", label: "Started", observed_at: started }], progress: { kind: terminal ? "complete" : "indeterminate" }, activity: null,
  tests: {}, counts: { commands: 0, file_changes: 0 }, lock_token: null, blocked: null, evidence_complete: true, queue: null });
feed = { active: [job("run1aaaa", "running", S + 300)], recent: [job("old1aaaa", "succeeded", S + 100, true), job("old2aaaa", "failed", S + 200, true)], feed: {} };
const tick = () => new Promise((r) => setImmediate(r));
const counter = () => get("job-count").textContent;
const shown = () => get("active").children.map((c) => c.textContent).join("|");
(async () => {
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync("static/job-switch.js", "utf8"), ctx);
  vm.runInContext(fs.readFileSync("static/job-progress.js", "utf8"), ctx);
  await tick(); await tick();
  assert.strictEqual(counter(), "Job 1 of 3");
  assert.ok(shown().includes("run1aaaa"));
  assert.strictEqual(get("job-prev").disabled, true);
  // Next / arrow keys; URL keeps the pick
  get("job-next").click();
  assert.strictEqual(counter(), "Job 2 of 3"); assert.strictEqual(loc.search, "?job=old2aaaa");
  docHandlers.keydown({ key: "ArrowRight", target: { tagName: "BODY" }, preventDefault() {} });
  assert.strictEqual(loc.search, "?job=old1aaaa"); assert.strictEqual(get("job-next").disabled, true);
  docHandlers.keydown({ key: "ArrowLeft", target: { tagName: "BODY" }, preventDefault() {} });
  assert.strictEqual(loc.search, "?job=old2aaaa");
  // picker: id, state, time only; tap selects
  get("job-pick").click();
  assert.strictEqual(get("job-list").hidden, false);
  assert.strictEqual(get("job-list").children.length, 3);
  get("job-list").children[2].click();
  assert.strictEqual(loc.search, "?job=old1aaaa"); assert.strictEqual(get("job-list").hidden, true);
  // refresh 10 s after the manual pick, with a new job: stays put
  now += 10_000; feed.active.unshift(job("new1aaaa", "running", S + 900));
  timers.pop()(); await tick(); await tick();
  assert.strictEqual(loc.search, "?job=old1aaaa"); assert.ok(shown().includes("old1aaaa"));
  assert.strictEqual(counter(), "Job 4 of 4");
  // a later new job after the 30 s hold: auto-switches with a notice
  now += 40_000; feed.active.unshift(job("new2aaaa", "running", S + 950));
  timers.pop()(); await tick(); await tick();
  assert.strictEqual(loc.search, "?job=new2aaaa"); assert.strictEqual(get("switch-note").hidden, false);
  assert.ok(get("switch-note").textContent.includes("Switched to new job new2aaaa"));
  // pause: frozen, no refresh, badge, persisted
  const before = fetches.length;
  get("pause-toggle").click();
  assert.strictEqual(store["nl.progress.paused"], "1"); assert.strictEqual(get("paused-badge").hidden, false);
  assert.ok(get("pause-toggle").textContent.includes("Resume"));
  feed.active.unshift(job("new3aaaa", "running", S + 990)); now += 60_000;
  while (timers.length) timers.pop()();
  docHandlers.visibilitychange();
  await tick(); await tick();
  assert.strictEqual(fetches.length, before); assert.strictEqual(loc.search, "?job=new2aaaa");
  // resume refreshes at once and catches up with the new job
  get("pause-toggle").click(); await tick(); await tick();
  assert.strictEqual(fetches.length, before + 1); assert.strictEqual(store["nl.progress.paused"], "0");
  assert.strictEqual(get("paused-badge").hidden, true); assert.strictEqual(loc.search, "?job=new3aaaa");
  // auto-switch off: new jobs don't move the view
  get("auto-switch").click(); assert.strictEqual(store["nl.progress.autoswitch"], "0");
  now += 60_000; feed.active.unshift(job("new4aaaa", "running", S + 999));
  timers.pop()(); await tick(); await tick();
  assert.strictEqual(loc.search, "?job=new3aaaa");
  // only ever GET the read-only progress API
  assert.ok(fetches.every(([u, m]) => u === "/api/progress/nbis" && m === undefined));
  console.log("OK board");
})().catch((e) => { console.error(e); process.exit(1); });
