// Run: node --test tests/js/app_scratch_chat_test.js  (also driven by tests/test_scratch_chat_approvals.py)
// Loads the real static/app.js against a small fake DOM and a mock server.
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const SRC = fs.readFileSync(process.env.APP_JS || path.join(__dirname, "../../static/app.js"), "utf8");

class El {
  constructor(tag) {
    this.tagName = String(tag || "div").toUpperCase();
    this.children = []; this.parentElement = null; this.dataset = {}; this.style = { setProperty() {}, removeProperty() {} };
    this.attrs = {}; this.on = {}; this.value = ""; this.disabled = false; this._text = ""; this._cls = new Set();
    this.scrollTop = 0; this.scrollHeight = 0; this.clientHeight = 0;
    const c = this._cls;
    this.classList = {
      add: (...n) => n.forEach((x) => c.add(x)), remove: (...n) => n.forEach((x) => c.delete(x)), contains: (n) => c.has(n),
      toggle: (n, f) => { const want = f === undefined ? !c.has(n) : !!f; if (want) c.add(n); else c.delete(n); return want; },
    };
  }
  get className() { return [...this._cls].join(" "); }
  set className(v) { this._cls.clear(); String(v).split(/\s+/).filter(Boolean).forEach((x) => this._cls.add(x)); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  set textContent(v) { this.children = []; this._text = String(v); }
  get innerHTML() { return this._text; }
  set innerHTML(v) { this.textContent = v; }
  get lastElementChild() { return this.children[this.children.length - 1] || null; }
  get firstElementChild() { return this.children[0] || null; }
  get previousElementSibling() { const s = this.parentElement.children; return s[s.indexOf(this) - 1] || null; }
  insertBefore(n, ref) {
    const at = ref ? this.children.indexOf(ref) : this.children.length;
    assert.ok(at >= 0, "insertBefore reference is not a child");
    this.children.splice(at, 0, n); n.parentElement = this; return n;
  }
  appendChild(n) { return this.insertBefore(n, null); }
  append(...n) { n.forEach((x) => this.appendChild(typeof x === "string" ? Object.assign(new El("span"), { _text: x }) : x)); }
  insertAdjacentElement() {}
  remove() {}
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(t, f) { (this.on[t] = this.on[t] || []).push(f); }
  removeEventListener() {}
  dispatchEvent() { return true; }
  fire(t) { return Promise.all((this.on[t] || []).map((f) => f({ preventDefault() {}, stopPropagation() {}, target: this }))); }
  matches() { return false; }
  closest() { return null; }
  contains() { return false; }
  getBoundingClientRect() { return { width: 0, height: 0, left: 0, top: 0 }; }
  focus() {} blur() {} click() { return this.fire("click"); }
  querySelectorAll(sel) { return sel === ".bubble-row" ? this.children.filter((c) => c._cls.has("bubble-row")) : []; }
  querySelector(sel) {
    const m = /^\.bubble-row\[data-id="(\d+)"\]$/.exec(sel);
    return (m && this.children.find((c) => String(c.dataset.id) === m[1])) || null;
  }
}

const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);

// Mock server: `rooms` maps room -> messages; `routes` maps "METHOD path" -> (body) => json.
async function boot({ rooms = {}, files = [], routes = {} } = {}) {
  const els = {}; const calls = []; const hold = {}; const socket = {};
  const $ = (id) => els[id] || (els[id] = new El());
  ["btn-pull", "btn-accept", "btn-reject", "btn-diff"].forEach((id) => { $(id).disabled = true; });
  const doc = Object.assign(new El(), {
    getElementById: $, createElement: (t) => new El(t), createTextNode: (t) => Object.assign(new El(), { _text: t }),
    body: new El(), documentElement: new El(), visibilityState: "visible", cookie: "",
  });
  async function fetch(url, opts = {}) {
    const u = new URL(url, "https://x.test"); const method = opts.method || "GET";
    const body = opts.body && typeof opts.body === "string" ? JSON.parse(opts.body) : null;
    calls.push({ method, path: u.pathname, query: u.searchParams, body });
    const key = `${method} ${u.pathname}`;
    let status = 200; let js = {};
    if (key === "GET /api/messages") {
      const after = Number(u.searchParams.get("after")); const limit = Number(u.searchParams.get("limit") || 50);
      const all = (rooms[u.searchParams.get("session")] || []).filter((m) => m.id > after);
      const page = all.slice(0, limit);
      js = { messages: page, has_more: all.length > limit, next_after: page.length ? page[page.length - 1].id : after };
    } else if (key === "GET /api/files") js = { files };
    else if (routes[key]) js = routes[key](body);
    else if (key === "GET /api/me" || key.startsWith("GET /api/auth")) js = { ok: true, authenticated: true };
    if (hold[key]) await hold[key];
    return { status, ok: status < 400, json: async () => js, text: async () => JSON.stringify(js), headers: { get: () => null } };
  }
  const store = { getItem: () => null, setItem() {}, removeItem() {} };
  const win = Object.assign(new El(), {
    document: doc, fetch, localStorage: store, sessionStorage: store, URL, URLSearchParams, FormData, console,
    location: { hostname: "x.test", search: "", hash: "", pathname: "/", href: "https://x.test/", origin: "https://x.test", replace() {} },
    history: { replaceState() {}, pushState() {} }, navigator: { userAgent: "" }, innerWidth: 1200, innerHeight: 800,
    matchMedia: () => ({ matches: false, addEventListener() {}, addListener() {} }),
    setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {}, requestAnimationFrame: () => 0,
    getSelection: () => null, alert: (m) => { throw new Error("alert: " + m); }, confirm: () => true, prompt: () => null, open() {},
    CustomEvent: class { constructor(t, o) { this.type = t; Object.assign(this, o); } }, Event: class {},
    io: () => Object.assign(socket, {
      connected: false, active: true, h: {}, on(e, f) { this.h[e] = f; }, emit() {}, connect() {}, disconnect() {}, timeout() { return this; },
    }),
  });
  win.window = win; win.self = win; win.globalThis = win;
  vm.runInNewContext(SRC, win, { filename: "app.js" });
  await settle();
  return { $, calls, hold, socket, rooms, win,
    ids: () => $("messages").children.map((c) => Number(c.dataset.id)),
    last: (p) => calls.filter((c) => c.path === p).pop(),
    open: async (id) => { await $("file-list").children.find((li) => li.dataset.id === id).click(); await settle(); } };
}
module.exports = { boot, settle };

const msgs = (a, b) => range(a, b).map((id) => ({ id, role: "assistant", text: "m" + id, ts: "" }));
const FILES = [{ id: "A", name: "a.txt", size: 1 }, { id: "B", name: "b.txt", size: 1 }, { id: "P", name: "p.png", size: 1 }];
const fileRoutes = () => {
  let n = 0;
  return {
    "GET /api/files/A/content": () => ({ name: "a.txt", content: "AAA", sha256: "a" }),
    "GET /api/files/B/content": () => ({ name: "b.txt", content: "BBB", sha256: "b" }),
    "POST /api/files/preview": (b) => ({ scratch: { scratch_id: b.scratch_id || "s" + (++n), path: "p", line_count: 1 } }),
    "POST /api/files/accept-scratch": () => ({ ok: true, content: "AAA", file: { id: "A", name: "a.txt" } }),
  };
};
const BTNS = ["btn-pull", "btn-accept", "btn-reject", "btn-diff"];
const disabled = (app) => BTNS.map((b) => app.$(b).disabled);

test("13: opening another file drops the scratch; accept cannot send A's scratch for B", async () => {
  const app = await boot({ files: FILES, routes: fileRoutes() });
  await app.open("A");
  await app.$("btn-preview").click(); await settle();
  assert.deepStrictEqual(disabled(app), [false, false, false, false]);
  await app.open("B");
  assert.strictEqual(app.$("editor").value, "BBB");
  assert.deepStrictEqual(disabled(app), [true, true, true, true]);
  await app.$("btn-accept").click(); await settle();
  assert.strictEqual(app.last("/api/files/accept-scratch"), undefined);
  await app.$("btn-preview").click(); await settle();
  const p = app.last("/api/files/preview").body;
  assert.strictEqual(p.file_id, "B");
  assert.strictEqual(p.scratch_id, undefined, "B must not reuse A's scratch");
});

test("13: scratch survives reopening the same file, and accept sends the matching pair", async () => {
  const app = await boot({ files: FILES, routes: fileRoutes() });
  await app.open("A");
  await app.$("btn-preview").click(); await settle();
  await app.open("A");
  await app.$("btn-accept").click(); await settle();
  const b = app.last("/api/files/accept-scratch").body;
  assert.deepStrictEqual([b.scratch_id, b.file_id], ["s1", "A"]);
});

test("13: a preview response that lands after switching files is ignored", async () => {
  const app = await boot({ files: FILES, routes: fileRoutes() });
  await app.open("A");
  let release; app.hold["POST /api/files/preview"] = new Promise((r) => { release = r; });
  app.$("btn-preview").click();
  await app.open("B");
  release(); await settle();
  assert.deepStrictEqual(disabled(app), [true, true, true, true]);
});

test("13: clicking a binary file does not retarget the open text file", async () => {
  const app = await boot({ files: FILES, routes: fileRoutes() });
  await app.open("A");
  await app.open("P");
  await app.$("btn-preview").click(); await settle();
  assert.strictEqual(app.last("/api/files/preview").body.file_id, "A");
});

test("14: a long room loads every page in order", async () => {
  const app = await boot({ rooms: { morc: msgs(1, 230) } });
  assert.deepStrictEqual(app.ids(), range(1, 230));
});

test("14: a pushed message does not move the cursor past unloaded messages", async () => {
  const app = await boot({ rooms: { morc: msgs(1, 5) } });
  app.rooms.morc = msgs(1, 9);
  app.socket.h.message({ session: "morc", messages: msgs(9, 9) });
  assert.deepStrictEqual(app.ids(), [1, 2, 3, 4, 5, 9]);
  assert.strictEqual(app.win.__nlRt.lastId, 5);
  await app.win.fire("focus"); await settle();
  assert.deepStrictEqual(app.ids(), range(1, 9));
  assert.strictEqual(app.win.__nlRt.lastId, 9);
});

test("14: a reply that lands just before a send is still loaded, above the sent message", async () => {
  const app = await boot({ rooms: { morc: msgs(1, 5) },
    routes: { "POST /api/messages": () => ({ message: { id: 7, role: "user", text: "hi", ts: "" } }) } });
  app.rooms.morc = msgs(1, 7);
  app.$("compose-input").value = "hi";
  await app.$("compose").fire("submit"); await settle();
  assert.deepStrictEqual(app.ids(), [1, 2, 3, 4, 5, 7]);
  await app.win.fire("focus"); await settle();
  assert.deepStrictEqual(app.ids(), range(1, 7));
});
