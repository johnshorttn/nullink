/* Auto-login settings for nullwin1 VNC. The password is posted once to the
   server and is not kept in the page, a URL, or localStorage. */
(function () {
  const STYLE_ID = "nullwin1-settings-style";
  const CSS = `
#nullwin1-settings { position: fixed; inset: 0; z-index: 20000; display: flex; align-items: center; justify-content: center; padding: 16px; background: rgba(0,0,0,.72); }
#nullwin1-settings.hidden { display: none; }
#nullwin1-settings .card { width: min(440px, 100%); max-height: min(90vh, 640px); overflow: auto; background: #121821; color: #e6edf3; border: 1px solid #2a3442; border-radius: 16px; padding: 18px 18px 16px; box-shadow: 0 24px 80px rgba(0,0,0,.45); }
#nullwin1-settings h2 { margin: 0; font-size: 1.15rem; }
#nullwin1-settings .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
#nullwin1-settings p { color: #8b98a5; font-size: .9rem; }
#nullwin1-settings label { display: grid; gap: 6px; margin: 12px 0; color: #8b98a5; font-size: .9rem; }
#nullwin1-settings input { min-height: 44px; padding: 10px 12px; border-radius: 10px; border: 1px solid #2a3442; background: #0e141b; color: #e6edf3; font: inherit; }
#nullwin1-settings .row { display: flex; flex-wrap: wrap; gap: 8px; }
#nullwin1-settings button { min-height: 44px; padding: 8px 14px; border-radius: 10px; border: 1px solid #2a3442; background: #1a2330; color: #e6edf3; font: inherit; cursor: pointer; }
#nullwin1-settings button.primary { background: #2a4f86; border-color: #6ea8fe; }
#nullwin1-settings .err { color: #f07178; min-height: 1.2em; }
#nullwin1-settings .hscroll { overflow-x: scroll; scrollbar-width: auto; scrollbar-color: #8b98a5 #121821; }
#nullwin1-settings .hscroll::-webkit-scrollbar { height: 14px; display: block; }
#nullwin1-settings .hscroll::-webkit-scrollbar-thumb { background: #8b98a5; border-radius: 7px; min-width: 48px; }
#nullwin1-settings .hscroll::-webkit-scrollbar-track { background: #121821; }
`;

  function ensureStyle() {
    if (document.getElementById(STYLE_ID)) return;
    const style = document.createElement("style");
    style.id = STYLE_ID;
    style.textContent = CSS;
    document.head.appendChild(style);
  }

  function ensureModal() {
    let root = document.getElementById("nullwin1-settings");
    if (root) return root;
    ensureStyle();
    root = document.createElement("div");
    root.id = "nullwin1-settings";
    root.className = "hidden";
    root.setAttribute("role", "dialog");
    root.setAttribute("aria-modal", "true");
    root.setAttribute("aria-labelledby", "nullwin1-settings-title");
    root.innerHTML = `
      <div class="card">
        <div class="head">
          <h2 id="nullwin1-settings-title">Auto-login settings</h2>
          <button type="button" id="nullwin1-settings-close" aria-label="Close">Close</button>
        </div>
        <p id="nullwin1-settings-lead">The VNC password is encrypted on the server. It is not shown again and is not sent to the browser after you save it.</p>
        <p id="nullwin1-settings-state" role="status">Checking…</p>
        <label>VNC password (8 characters max)
          <input id="nullwin1-settings-pw" type="password" maxlength="8" autocomplete="new-password" spellcheck="false" />
        </label>
        <label>Authenticator code
          <input id="nullwin1-settings-code" type="text" inputmode="numeric" maxlength="14" autocomplete="one-time-code" spellcheck="false" />
        </label>
        <p id="nullwin1-settings-err" class="err" role="alert"></p>
        <div class="row hscroll">
          <button type="button" class="primary" id="nullwin1-settings-save">Save and connect</button>
          <button type="button" id="nullwin1-settings-clear">Clear saved password</button>
        </div>
      </div>`;
    document.body.appendChild(root);
    root.addEventListener("click", (ev) => {
      if (ev.target === root) close();
    });
    root.querySelector("#nullwin1-settings-close").addEventListener("click", close);
    root.querySelector("#nullwin1-settings-save").addEventListener("click", save);
    root.querySelector("#nullwin1-settings-clear").addEventListener("click", clear);
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !root.classList.contains("hidden")) close();
    });
    return root;
  }

  let onChange = null;

  function close() {
    const root = document.getElementById("nullwin1-settings");
    if (root) root.classList.add("hidden");
    const pw = document.getElementById("nullwin1-settings-pw");
    if (pw) pw.value = "";
  }

  function setErr(text) {
    const el = document.getElementById("nullwin1-settings-err");
    if (el) el.textContent = text || "";
  }

  function paint(data) {
    const el = document.getElementById("nullwin1-settings-state");
    if (!el) return;
    if (!data || !data.configured) {
      el.textContent = "No VNC password saved.";
      return;
    }
    el.textContent = data.updated_at
      ? "Password saved · updated " + data.updated_at
      : "Password saved.";
  }

  async function fetchStatus() {
    const r = await fetch("/api/vnc/nullwin1", { credentials: "include" });
    const data = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, data: data };
  }

  function codeValue() {
    const raw = (document.getElementById("nullwin1-settings-code").value || "").trim();
    return /[a-z]/i.test(raw) ? raw.toUpperCase() : raw;
  }

  async function stepUp(code) {
    const r = await fetch("/api/auth/stepup", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: code }),
    });
    const data = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, data: data };
  }

  async function refresh() {
    setErr("");
    const res = await fetchStatus();
    if (!res.ok) {
      paint(null);
      setErr(res.data.message || res.data.error || "Could not load Auto-login settings.");
      return res;
    }
    paint(res.data);
    return res;
  }

  async function save() {
    setErr("");
    const password = document.getElementById("nullwin1-settings-pw").value;
    const code = codeValue();
    if (!password) {
      setErr("Enter the VNC password.");
      return;
    }
    if (!code) {
      setErr("Enter the code from your authenticator app.");
      return;
    }
    const stepped = await stepUp(code);
    if (!stepped.ok) {
      setErr(stepped.data.message || "Authenticator code was not accepted.");
      return;
    }
    const r = await fetch("/api/vnc/nullwin1", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: password }),
    });
    const data = await r.json().catch(() => ({}));
    document.getElementById("nullwin1-settings-pw").value = "";
    document.getElementById("nullwin1-settings-code").value = "";
    if (!r.ok) {
      setErr(data.message || data.error || "Could not save the password.");
      return;
    }
    paint(data);
    const cb = onChange;
    close();
    if (cb) cb(data);
  }

  async function clear() {
    setErr("");
    const code = codeValue();
    if (!code) {
      setErr("Enter the code from your authenticator app to clear the saved password.");
      return;
    }
    if (!window.confirm("Clear the saved nullwin1 VNC password?")) return;
    const stepped = await stepUp(code);
    if (!stepped.ok) {
      setErr(stepped.data.message || "Authenticator code was not accepted.");
      return;
    }
    const r = await fetch("/api/vnc/nullwin1", { method: "DELETE", credentials: "include" });
    const data = await r.json().catch(() => ({}));
    document.getElementById("nullwin1-settings-code").value = "";
    if (!r.ok) {
      setErr(data.message || data.error || "Could not clear the password.");
      return;
    }
    paint(data);
    const cb = onChange;
    close();
    if (cb) cb(data);
  }

  function open(opts) {
    const root = ensureModal();
    onChange = opts && opts.onChange;
    const lead = document.getElementById("nullwin1-settings-lead");
    if (opts && opts.required) {
      lead.textContent = "nullwin1 needs a VNC password before it can connect. It is encrypted on the server and is not kept in the browser.";
    }
    root.classList.remove("hidden");
    refresh();
    const pw = document.getElementById("nullwin1-settings-pw");
    if (opts && opts.required && pw) pw.focus();
  }

  window.NullinkVncSettings = { open: open, fetchStatus: fetchStatus, close: close };
})();
