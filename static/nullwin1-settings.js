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
#nullwin1-settings input, #nullwin1-settings select { min-height: 44px; padding: 10px 12px; border-radius: 10px; border: 1px solid #2a3442; background: #0e141b; color: #e6edf3; font: inherit; }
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
        <p id="nullwin1-settings-lead">Passwords are encrypted on the server. Leave a password blank to keep the one already saved. They are not shown again.</p>
        <p id="nullwin1-settings-state" role="status">Checking…</p>
        <label>VNC password (8 characters max)
          <input id="nullwin1-settings-pw" type="password" maxlength="8" autocomplete="new-password" spellcheck="false" />
        </label>
        <label>Windows password
          <input id="nullwin1-settings-win" type="password" maxlength="127" autocomplete="new-password" spellcheck="false" />
        </label>
        <label>Lock-screen wake
          <select id="nullwin1-settings-wake">
            <option value="ctrl_alt_del">Ctrl+Alt+Del (Windows Server)</option>
            <option value="space">Space (Windows 10/11 lock curtain)</option>
            <option value="none">None (password box already focused)</option>
          </select>
        </label>
        <label>Authenticator code
          <input id="nullwin1-settings-code" type="text" inputmode="numeric" maxlength="14" autocomplete="one-time-code" spellcheck="false" />
        </label>
        <p id="nullwin1-settings-err" class="err" role="alert"></p>
        <div class="row hscroll">
          <button type="button" class="primary" id="nullwin1-settings-save">Save</button>
          <button type="button" id="nullwin1-settings-clear-vnc">Clear VNC password</button>
          <button type="button" id="nullwin1-settings-clear-win">Clear Windows password</button>
        </div>
      </div>`;
    document.body.appendChild(root);
    root.addEventListener("click", (ev) => {
      if (ev.target === root) close();
    });
    root.querySelector("#nullwin1-settings-close").addEventListener("click", close);
    root.querySelector("#nullwin1-settings-save").addEventListener("click", save);
    root.querySelector("#nullwin1-settings-clear-vnc").addEventListener("click", () => clearField("vnc"));
    root.querySelector("#nullwin1-settings-clear-win").addEventListener("click", () => clearField("windows"));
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
    const win = document.getElementById("nullwin1-settings-win");
    if (pw) pw.value = "";
    if (win) win.value = "";
  }

  function setErr(text) {
    const el = document.getElementById("nullwin1-settings-err");
    if (el) el.textContent = text || "";
  }

  function paint(data) {
    const el = document.getElementById("nullwin1-settings-state");
    const wake = document.getElementById("nullwin1-settings-wake");
    if (!el) return;
    const vncOn = !!(data && (data.vnc_password_configured || data.configured));
    const winOn = !!(data && data.windows_password_configured);
    const mode = (data && data.windows_wake) || "ctrl_alt_del";
    if (wake && wake.value !== mode) wake.value = mode;
    const when = data && data.updated_at ? " · updated " + data.updated_at : "";
    el.textContent = (vncOn ? "VNC password saved" : "No VNC password saved")
      + " · " + (winOn ? "Windows password saved" : "No Windows password saved")
      + when;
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
    const vnc = document.getElementById("nullwin1-settings-pw").value;
    const win = document.getElementById("nullwin1-settings-win").value;
    const wake = document.getElementById("nullwin1-settings-wake").value;
    const code = codeValue();
    if (!code) {
      setErr("Enter the code from your authenticator app.");
      return;
    }
    const stepped = await stepUp(code);
    if (!stepped.ok) {
      setErr(stepped.data.message || "Authenticator code was not accepted.");
      return;
    }
    const body = { windows_wake: wake };
    if (vnc) body.vnc_password = vnc;
    if (win) body.windows_password = win;
    const r = await fetch("/api/vnc/nullwin1", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    document.getElementById("nullwin1-settings-pw").value = "";
    document.getElementById("nullwin1-settings-win").value = "";
    document.getElementById("nullwin1-settings-code").value = "";
    if (!r.ok) {
      setErr(data.message || data.error || "Could not save.");
      return;
    }
    paint(data);
    const cb = onChange;
    close();
    if (cb) cb(data);
  }

  async function clearField(which) {
    setErr("");
    const code = codeValue();
    if (!code) {
      setErr("Enter the code from your authenticator app to clear a saved password.");
      return;
    }
    const label = which === "windows" ? "Windows" : "VNC";
    if (!window.confirm("Clear the saved " + label + " password?")) return;
    const stepped = await stepUp(code);
    if (!stepped.ok) {
      setErr(stepped.data.message || "Authenticator code was not accepted.");
      return;
    }
    const body = which === "windows" ? { clear_windows_password: true } : { clear_vnc_password: true };
    const r = await fetch("/api/vnc/nullwin1", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    document.getElementById("nullwin1-settings-code").value = "";
    if (!r.ok) {
      setErr(data.message || data.error || "Could not clear the password.");
      return;
    }
    paint(data);
    const cb = onChange;
    if (cb) cb(data);
  }

  function open(opts) {
    const root = ensureModal();
    onChange = opts && opts.onChange;
    const lead = document.getElementById("nullwin1-settings-lead");
    if (opts && opts.required) {
      lead.textContent = "nullwin1 needs a VNC password before it can connect. It is encrypted on the server and is not kept in the browser.";
    } else if (opts && opts.focus === "windows") {
      lead.textContent = "Save the Windows password to use Windows Sign-In. Leave the VNC password blank to keep the one already saved.";
    }
    root.classList.remove("hidden");
    refresh().then(() => {
      const target = opts && opts.focus === "windows"
        ? document.getElementById("nullwin1-settings-win")
        : (opts && opts.required ? document.getElementById("nullwin1-settings-pw") : null);
      if (target) target.focus();
    });
  }

  window.NullinkVncSettings = { open: open, fetchStatus: fetchStatus, close: close };
})();
