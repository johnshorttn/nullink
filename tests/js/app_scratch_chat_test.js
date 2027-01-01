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
    if (m) return this.children.find((c) => String(c.dataset.id) === m[1]) || null;
    // innerHTML is not parsed; hand out a stand-in for a class that appears in it.
    return sel[0] === "." && this._text.includes(`"${sel.slice(1)}"`) ? new El() : null;
  }
}

const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const range = (a, b) => Array.from({ length: b - a + 1 }, (_, i) => a + i);

// Mock server: `rooms` maps room -> messages; `routes` maps "METHOD path" -> (body) => json.
async function boot({ rooms = {}, files = [], routes = {} } = {}) {
  const els = {}; const calls = []; const hold = {}; const socket = {}; const nav = []; const timers = []; const clock = { now: 1e12 };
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
    if (js.__status) { status = js.__status; delete js.__status; }
    if (hold[key]) await hold[key];
    return { status, ok: status < 400, json: async () => js, text: async () => JSON.stringify(js), headers: { get: () => null } };
  }
  const store = { getItem: () => null, setItem() {}, removeItem() {} };
  const win = Object.assign(new El(), {
    document: doc, fetch, localStorage: store, sessionStorage: store, URL, URLSearchParams, FormData, console,
    location: { hostname: "x.test", search: "", hash: "", pathname: "/", href: "https://x.test/", origin: "https://x.test", replace(u) { nav.push(u); } },
    history: { replaceState() {}, pushState() {} }, navigator: { userAgent: "" }, innerWidth: 1200, innerHeight: 800,
    matchMedia: () => ({ matches: false, addEventListener() {}, addListener() {} }),
    Date: class extends Date { static now() { return clock.now; } }, setTimeout: (f, ms) => timers.push({ f, at: clock.now + (ms || 0) }), clearTimeout(id) { if (timers[id - 1]) timers[id - 1].f = null; }, setInterval: () => 0, clearInterval() {}, requestAnimationFrame: () => 0,
    getSelection: () => null, alert: (m) => { throw new Error("alert: " + m); }, confirm: () => true, prompt: () => null, open() {},
    CustomEvent: class { constructor(t, o) { this.type = t; Object.assign(this, o); } }, Event: class {},
    io: () => Object.assign(socket, {
      connected: false, active: true, h: {}, on(e, f) { this.h[e] = f; }, emit() {}, connect() {}, disconnect() {}, timeout() { return this; },
    }),
  });
  win.window = win; win.self = win; win.globalThis = win;
  vm.runInNewContext(SRC, win, { filename: "app.js" });
  await settle();
  // Move the clock forward, running due timers in order.
  const advance = async (sec) => {
    const end = clock.now + sec * 1000;
    for (;;) {
      const t = timers.filter((x) => x.f && x.at <= end).sort((a, b) => a.at - b.at)[0];
      if (!t) break;
      const f = t.f; t.f = null; clock.now = Math.max(clock.now, t.at); f(); await settle();
    }
    clock.now = end;
  };
  return { $, calls, hold, socket, rooms, win, nav, advance,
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

// ---- medium review findings 132-136, 139, 140 ----
const gate = (app, key) => { let release; app.hold[key] = new Promise((r) => { release = r; }); return async () => { delete app.hold[key]; release(); await settle(); }; };
const type = (app, id, v) => { app.$(id).value = v; return app.$(id).fire("input"); };
const signedOut = (app) => app.$("chat-view").classList.contains("hidden");

test("132: recovery codes survive typing and are submitted; PIN mode stays numeric", async () => {
  const app = await boot({ routes: {
    "GET /api/me": () => ({ authenticated: false }), "GET /api/auth/method": () => ({ totp_enabled: true }),
    "POST /api/auth/verify": () => ({ ok: true }) } });
  const pin = app.$("pin-input");
  assert.deepStrictEqual([pin.getAttribute("inputmode"), pin.getAttribute("pattern")], ["text", null]);
  await type(app, "pin-input", " ghxyz-27qrs\n");
  assert.strictEqual(pin.value, "GHXYZ-27QRS");
  await app.$("pin-form").fire("submit"); await settle();
  assert.strictEqual(app.last("/api/auth/verify").body.code, "GHXYZ-27QRS");
  await app.$("auth-method-pin").click();
  assert.deepStrictEqual([pin.getAttribute("inputmode"), pin.getAttribute("pattern")], ["numeric", "[0-9]*"]);
  await type(app, "pin-input", "12ab34567");
  assert.strictEqual(pin.value, "123456");
});

const vaultRoutes = (extra) => Object.assign(fileRoutes(), {
  "GET /api/vault": () => ({ items: [{ id: "v1", title: "Bank", tags: [] }] }),
  "GET /api/vault/v1": () => ({ item: { id: "v1", title: "Bank", tags: [], body: "hunter2", locked: false }, unlocked_for_sec: 300 }),
}, extra);
async function openVault(app) {
  await type(app, "vault-search", ""); await app.advance(1); await settle();
  await app.$("vault-list").children[0].click(); await settle();
  assert.strictEqual(app.$("vault-body-input").value, "hunter2");
}

test("133: sign out clears private data and replaces the page", async () => {
  const app = await boot({ files: FILES, rooms: { morc: msgs(1, 3) }, routes: vaultRoutes({ "POST /api/auth/logout": () => ({ ok: true }) }) });
  await app.open("A"); await openVault(app);
  app.$("recovery-codes").textContent = "ABCDE-FGHIJ";
  await app.$("logout-btn").click(); await settle();
  assert.ok(signedOut(app));
  assert.deepStrictEqual(app.nav, ["/"]);
  ["vault-body-input", "vault-title-input", "editor"].forEach((id) => assert.strictEqual(app.$(id).value, "", id));
  ["vault-list", "messages", "recovery-codes", "file-list"].forEach((id) => assert.strictEqual(app.$(id).textContent, "", id));
});

test("133: session expiry clears private data, including a response that lands late", async () => {
  const routes = vaultRoutes();
  const app = await boot({ files: FILES, rooms: { morc: msgs(1, 3) }, routes });
  await app.open("A"); await openVault(app);
  const release = gate(app, "GET /api/vault/v1");
  app.$("vault-list").children[0].click();
  const file = gate(app, "GET /api/files/B/content");
  app.open("B");
  routes["POST /api/files/preview"] = () => ({ __status: 401 });
  await app.$("btn-preview").click(); await settle();
  assert.ok(signedOut(app));
  await release(); await file();
  assert.deepStrictEqual([app.$("vault-body-input").value, app.$("editor").value, app.$("messages").children.length], ["", "", 0]);
  assert.deepStrictEqual(app.nav, []);
});

test("133: signing in again on the Vault tab reloads the list but not the old body", async () => {
  const routes = vaultRoutes({ "POST /api/auth/verify": () => ({ ok: true }) });
  const app = await boot({ routes });
  await app.$("tab-vault").click(); await settle();
  await app.$("vault-list").children[0].click(); await settle();
  assert.strictEqual(app.$("vault-body-input").value, "hunter2");
  app.win.NL.showAuth(); await settle();
  assert.strictEqual(app.$("vault-list").children.length, 0);
  app.$("pin-input").value = "123456";
  await app.$("pin-form").fire("submit"); await settle();
  assert.strictEqual(app.$("vault-list").children.length, 1);
  assert.strictEqual(app.$("vault-body-input").value, "");
});

test("133: the vault body is masked when the unlock window ends", async () => {
  const app = await boot({ routes: vaultRoutes({ "PATCH /api/vault/v1": (b) => ({ item: { id: "v1", title: b.title, locked: true, body: "x" } }) }) });
  await openVault(app);
  await type(app, "vault-title-input", "Bank 2");
  await app.advance(250);
  assert.match(app.$("toast").textContent, /locks in under a minute/);
  assert.strictEqual(app.$("vault-body-input").value, "hunter2");
  await app.advance(51);
  assert.strictEqual(app.$("vault-body-input").value, "•".repeat(12));
  assert.strictEqual(app.$("vault-body-input").readOnly, true);
  await app.$("vault-save-btn").click(); await settle();
  const sent = app.last("/api/vault/v1").body;
  assert.strictEqual(sent.title, "Bank 2");
  assert.ok(!("body" in sent), "the mask must never be saved as the body");
});

for (const [btn, url] of [["logout-btn", "/api/auth/logout"], ["logout-all-btn", "/api/auth/logout-all"]]) {
  test(`134: ${url} failure keeps the app open and says so; 401 counts as signed out`, async () => {
    const routes = {};
    const app = await boot({ routes });
    for (const fail of [() => ({ __status: 502 }), () => { throw new Error("offline"); }]) {
      routes["POST " + url] = fail;
      app.$("toast").textContent = "";
      await app.$(btn).click(); await settle();
      assert.ok(!signedOut(app));
      assert.match(app.$("toast").textContent, /still signed in/);
      assert.strictEqual(app.$(btn).disabled, false);
      assert.deepStrictEqual(app.nav, []);
    }
    routes["POST " + url] = () => ({ __status: 401 });
    await app.$(btn).click(); await settle();
    assert.ok(signedOut(app));
  });
}

const saveRoutes = () => Object.assign(fileRoutes(), { "POST /api/files/save": (b) => ({ file: { id: b.id, name: b.name }, sha256: "a2" }) });

test("135: text typed while a save is in flight stays unsaved", async () => {
  const app = await boot({ files: FILES, routes: saveRoutes() });
  await app.open("A");
  await type(app, "editor", "AAA1");
  const release = gate(app, "POST /api/files/save");
  app.$("btn-save").click();
  await type(app, "editor", "AAA12");
  await release();
  assert.ok(app.win.NL.isEditorDirty());
  await app.$("btn-save").click(); await settle();
  assert.ok(!app.win.NL.isEditorDirty());
  assert.strictEqual(app.last("/api/files/save").body.base_sha256, "a2");
});

test("135: a save that finishes after switching files does not retarget the editor", async () => {
  const app = await boot({ files: FILES, routes: saveRoutes() });
  await app.open("A");
  await type(app, "editor", "AAA1");
  const release = gate(app, "POST /api/files/save");
  app.$("btn-save").click();
  await app.open("B");
  await release();
  assert.strictEqual(app.$("editor-filename").textContent, "b.txt");
  await type(app, "editor", "BBB1");
  await app.$("btn-save").click(); await settle();
  const b = app.last("/api/files/save").body;
  assert.deepStrictEqual([b.id, b.base_sha256, b.content], ["B", "b", "BBB1"]);
});

test("136: a failed send restores the text and shows the reason", async () => {
  const routes = {};
  const app = await boot({ routes });
  const box = app.$("compose-input");
  routes["POST /api/messages"] = () => ({ __status: 400, message: "Message too long." });
  box.value = "hello"; await app.$("compose").fire("submit"); await settle();
  assert.strictEqual(box.value, "hello");
  assert.match(app.$("toast").textContent, /Message too long/);
  routes["POST /api/messages"] = () => { throw new Error("offline"); };
  await app.$("compose").fire("submit"); await settle();
  assert.strictEqual(box.value, "hello");
  assert.match(app.$("toast").textContent, /network error/);
  routes["POST /api/messages"] = () => ({ __status: 503 });
  const release = gate(app, "POST /api/messages");
  app.$("compose").fire("submit"); box.value = "next";
  await release();
  assert.strictEqual(box.value, "hello\n\nnext");
  routes["POST /api/messages"] = () => ({ message: { id: 1, role: "user", text: "ok", ts: "" } });
  await app.$("compose").fire("submit"); await settle();
  assert.strictEqual(box.value, "");
});

const SESSIONS = { sessions: [{ id: "morc", title: "Morc" }, { id: "jinx", title: "Jinx" }],
  categories: [{ id: "c", title: "C", bots: [{ id: "morc", title: "Morc" }, { id: "jinx", title: "Jinx" }] }] };
async function pickRoom(app, id) {
  app.$("roster-root").children[0].children[1].children.find((li) => li.dataset.id === id).click(); await settle();
}

test("139: a poll or send answered after a room switch does not touch the new room", async () => {
  const app = await boot({ rooms: { morc: msgs(1, 5), jinx: msgs(20, 21) },
    routes: { "GET /api/sessions": () => SESSIONS, "POST /api/messages": () => ({ message: { id: 7, role: "user", text: "hi", ts: "" } }) } });
  app.rooms.morc = msgs(1, 50);
  const poll = gate(app, "GET /api/messages"); app.win.fire("focus");
  delete app.hold["GET /api/messages"];
  const send = gate(app, "POST /api/messages");
  app.$("compose-input").value = "hi"; app.$("compose").fire("submit");
  await pickRoom(app, "jinx");
  await poll(); await send();
  assert.deepStrictEqual(app.ids(), [20, 21]);
  assert.strictEqual(app.win.__nlRt.lastId, 21);
});

test("139: falling back to another default room drops the first room's messages", async () => {
  const only = { sessions: [SESSIONS.sessions[1]], categories: [{ id: "c", title: "C", bots: [SESSIONS.sessions[1]] }] };
  const app = await boot({ rooms: { morc: msgs(1, 5), jinx: msgs(20, 21) }, routes: { "GET /api/sessions": () => only } });
  assert.deepStrictEqual(app.ids(), [20, 21]);
});

test("140: a slow or failed brief never lands in, or overwrites, another room", async () => {
  const routes = { "GET /api/sessions": () => SESSIONS,
    "GET /api/session-memory/morc": () => ({ memory: { goal: "morc goal" } }),
    "GET /api/session-memory/jinx": () => ({ memory: { goal: "jinx goal" } }),
    "PUT /api/session-memory/jinx": (b) => ({ memory: b }) };
  const app = await boot({ routes });
  const goal = app.$("sm-goal"), save = app.$("session-memory-save");
  assert.deepStrictEqual([goal.value, save.disabled], ["morc goal", false]);
  const slow = gate(app, "GET /api/session-memory/morc");
  await pickRoom(app, "morc");
  await pickRoom(app, "jinx");
  await slow();
  assert.deepStrictEqual([goal.value, save.disabled], ["jinx goal", false]);
  await save.click(); await settle();
  assert.strictEqual(app.last("/api/session-memory/jinx").method, "PUT");
  for (const fail of [() => ({ __status: 500 }), () => { throw new Error("offline"); }]) {
    routes["GET /api/session-memory/morc"] = fail;
    await pickRoom(app, "morc");
    assert.deepStrictEqual([goal.value, save.disabled], ["", true]);
    assert.match(app.$("session-memory-updated").textContent, /Could not load/);
    await save.click(); await settle();
    assert.ok(!app.calls.some((c) => c.method === "PUT" && c.path.endsWith("/morc")));
  }
});
