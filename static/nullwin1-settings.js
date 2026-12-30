/* Auto-login settings for nullwin1 VNC. The password is posted once to the
   server and is not kept in the page, a URL, or localStorage. */
(function () {
  const STYLE_ID = "nullwin1-settings-style";
  const CSS = `
#nullwin1-settings { position: fixed; inset: 0; z-index: 20000; display: flex; align-items: center; justify-content: center; padding: 16px; background: rgba(0,0,0,.72); }
#nullwin1-settings.hidden { display: none; }
#nullwin1-settings .card { width: min(440px, 100%); max-height: min(90vh, 640px); overflow: auto; background: #121821; color: #e6edf3; border: 1px solid #2a3442; border-radius: 16px; padding: 18px 18px 16px; box-shadow: 0 24px 80px rgba(0,0,0,.45); }
#nullwin1-settings h2 { margin: 0; font-size: 1.15rem; }
#nullwin1-settings h3 { margin: 16px 0 6px; font-size: .95rem; }
#nullwin1-settings .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
#nullwin1-settings p { color: #8b98a5; font-size: .9rem; }
#nullwin1-settings label { display: grid; gap: 6px; margin: 12px 0; color: #8b98a5; font-size: .9rem; }
#nullwin1-settings input, #nullwin1-settings select { min-height: 44px; padding: 10px 12px; border-radius: 10px; border: 1px solid #2a3442; background: #0e141b; color: #e6edf3; font: inherit; }
#nullwin1-settings .row { display: flex; flex-wrap: nowrap; gap: 8px; align-items: center; }
#nullwin1-settings .acct { border: 1px solid #2a3442; border-radius: 12px; padding: 10px; margin: 8px 0; }
#nullwin1-settings .acct-name { font-weight: 650; color: #e6edf3; }
#nullwin1-settings .acct-meta { color: #8b98a5; font-size: .85rem; margin: 4px 0 8px; }
#nullwin1-settings .check { display: flex; align-items: center; gap: 8px; margin: 8px 0; color: #e6edf3; }
#nullwin1-settings .check input { min-height: 0; width: 18px; height: 18px; }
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
        <p id="nullwin1-settings-lead">Passwords stay on the server. This screen shows whether each one is saved, and the Windows username, never the password itself.</p>
        <p id="nullwin1-settings-state" role="status">Checking…</p>
        <h3>VNC</h3>
        <p id="nullwin1-vnc-status">VNC password: Not set</p>
        <label>New VNC password (8 characters max)
          <input id="nullwin1-settings-pw" type="password" maxlength="8" autocomplete="new-password" spellcheck="false" placeholder="Leave blank to keep the saved password" />
        </label>
        <div class="row hscroll">
          <button type="button" id="nullwin1-settings-save-vnc">Update VNC password</button>
          <button type="button" id="nullwin1-settings-clear-vnc">Clear VNC password</button>
        </div>
        <h3>Windows accounts</h3>
        <label>Lock-screen wake
          <select id="nullwin1-settings-wake">
            <option value="ctrl_alt_del">Ctrl+Alt+Del (Windows Server)</option>
            <option value="space">Space (Windows 10/11 lock curtain)</option>
            <option value="none">None (password box already focused)</option>
          </select>
        </label>
        <div class="row hscroll"><button type="button" id="nullwin1-settings-save-wake">Save wake</button></div>
        <div id="nullwin1-accounts"></div>
        <h3 id="nullwin1-account-heading">Add Windows account</h3>
        <label>Username
          <input id="nullwin1-settings-user" type="text" maxlength="64" autocomplete="off" spellcheck="false" />
        </label>
        <label>Password
          <input id="nullwin1-settings-win" type="password" maxlength="127" autocomplete="new-password" spellcheck="false" placeholder="Leave blank when editing to keep the saved password" />
        </label>
        <label class="check"><input id="nullwin1-settings-typeuser" type="checkbox" /> Type username, Tab, then password</label>
        <label class="check"><input id="nullwin1-settings-default" type="checkbox" checked /> Use as the 1-click default</label>
        <div class="row hscroll">
          <button type="button" class="primary" id="nullwin1-settings-save-account">Add account</button>
          <button type="button" id="nullwin1-settings-cancel-edit" class="hidden">Cancel edit</button>
        </div>
        <label>Authenticator code
          <input id="nullwin1-settings-code" type="text" inputmode="numeric" maxlength="14" autocomplete="one-time-code" spellcheck="false" />
        </label>
        <p id="nullwin1-settings-err" class="err" role="alert"></p>
      </div>`;
    document.body.appendChild(root);
    root.addEventListener("click", (ev) => {
      if (ev.target === root) close();
    });
    root.querySelector("#nullwin1-settings-close").addEventListener("click", close);
    root.querySelector("#nullwin1-settings-save-vnc").addEventListener("click", saveVnc);
    root.querySelector("#nullwin1-settings-clear-vnc").addEventListener("click", () => clearField("vnc"));
    root.querySelector("#nullwin1-settings-save-wake").addEventListener("click", saveWake);
    root.querySelector("#nullwin1-settings-save-account").addEventListener("click", saveAccount);
    root.querySelector("#nullwin1-settings-cancel-edit").addEventListener("click", cancelEdit);
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && !root.classList.contains("hidden")) close();
    });
    return root;
  }

  let onChange = null;

  function close() {
    const root = document.getElementById("nullwin1-settings");
    if (root) root.classList.add("hidden");
    ["nullwin1-settings-pw", "nullwin1-settings-win", "nullwin1-settings-user"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.value = "";
    });
    cancelEdit();
  }

  let editingId = "";

  function cancelEdit() {
    editingId = "";
    const heading = document.getElementById("nullwin1-account-heading");
    const button = document.getElementById("nullwin1-settings-save-account");
    const cancel = document.getElementById("nullwin1-settings-cancel-edit");
    if (heading) heading.textContent = "Add Windows account";
    if (button) button.textContent = "Add account";
    if (cancel) cancel.classList.add("hidden");
  }

  function setErr(text) {
    const el = document.getElementById("nullwin1-settings-err");
    if (el) el.textContent = text || "";
  }

  function paint(data) {
    const el = document.getElementById("nullwin1-settings-state");
    const vncStatus = document.getElementById("nullwin1-vnc-status");
    const wake = document.getElementById("nullwin1-settings-wake");
    const list = document.getElementById("nullwin1-accounts");
    if (!el) return;
    const vncOn = !!(data && (data.vnc_password_configured || data.configured));
    const accounts = (data && data.windows_accounts) || [];
    const mode = (data && data.windows_wake) || "ctrl_alt_del";
    if (wake && document.activeElement !== wake) wake.value = mode;
    if (vncStatus) vncStatus.textContent = vncOn ? "VNC password: Saved" : "VNC password: Not set";
    el.textContent = accounts.length
      ? accounts.length + " Windows account" + (accounts.length === 1 ? "" : "s")
      : "No Windows accounts saved";
    if (!list) return;
    list.replaceChildren();
    if (!accounts.length) {
      const empty = document.createElement("p");
      empty.textContent = "No Windows accounts yet.";
      list.appendChild(empty);
      return;
    }
    for (const account of accounts) {
      const card = document.createElement("div");
      card.className = "acct";
      const name = document.createElement("div");
      name.className = "acct-name";
      name.textContent = account.username || "Saved account";
      const meta = document.createElement("div");
      meta.className = "acct-meta";
      const bits = [
        account.password_configured ? "Password: Saved" : "Password: Not set",
        account.is_default ? "Default" : "",
        account.type_username ? "Types username, Tab, password" : "Password only",
      ].filter(Boolean);
      meta.textContent = bits.join(" · ");
      const row = document.createElement("div");
      row.className = "row hscroll";
      const edit = document.createElement("button");
      edit.type = "button";
      edit.textContent = "Edit";
      edit.addEventListener("click", () => beginEdit(account));
      const makeDefault = document.createElement("button");
      makeDefault.type = "button";
      makeDefault.textContent = "Set default";
      makeDefault.disabled = !!account.is_default;
      makeDefault.addEventListener("click", () => postBody({ default_account_id: account.id }));
      if (account.is_default) {
        const clearDefault = document.createElement("button");
        clearDefault.type = "button";
        clearDefault.textContent = "Clear default";
        clearDefault.addEventListener("click", () => postBody({ clear_default_account: true }));
        row.append(edit, makeDefault, clearDefault);
      } else {
        row.append(edit, makeDefault);
      }
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = "Remove";
      remove.addEventListener("click", () => removeAccount(account));
      row.append(remove);
      card.append(name, meta, row);
      list.appendChild(card);
    }
  }

  function beginEdit(account) {
    editingId = account.id;
    document.getElementById("nullwin1-account-heading").textContent = "Edit " + (account.username || "account");
    document.getElementById("nullwin1-settings-save-account").textContent = "Save account";
    document.getElementById("nullwin1-settings-cancel-edit").classList.remove("hidden");
    document.getElementById("nullwin1-settings-user").value = account.username || "";
    document.getElementById("nullwin1-settings-win").value = "";
    document.getElementById("nullwin1-settings-typeuser").checked = !!account.type_username;
    document.getElementById("nullwin1-settings-default").checked = !!account.is_default;
    document.getElementById("nullwin1-settings-user").focus();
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

  async function postBody(body, keepOpen) {
    setErr("");
    const code = codeValue();
    if (!code) {
      setErr("Enter the code from your authenticator app.");
      return null;
    }
    const stepped = await stepUp(code);
    if (!stepped.ok) {
      setErr(stepped.data.message || "Authenticator code was not accepted.");
      return null;
    }
    const r = await fetch("/api/vnc/nullwin1", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    document.getElementById("nullwin1-settings-code").value = "";
    if (!r.ok) {
      setErr(data.message || data.error || "Could not save.");
      return null;
    }
    paint(data);
    if (onChange) onChange(data);
    if (!keepOpen) close();
    return data;
  }

  async function saveVnc() {
    const vnc = document.getElementById("nullwin1-settings-pw").value;
    if (!vnc) {
      setErr("Enter a new VNC password, or use Clear.");
      return;
    }
    const data = await postBody({ vnc_password: vnc }, true);
    if (data) document.getElementById("nullwin1-settings-pw").value = "";
  }

  async function saveWake() {
    await postBody({ windows_wake: document.getElementById("nullwin1-settings-wake").value }, true);
  }

  async function saveAccount() {
    const username = document.getElementById("nullwin1-settings-user").value;
    const password = document.getElementById("nullwin1-settings-win").value;
    if (!editingId && !password) {
      setErr("Enter the Windows password.");
      return;
    }
    const account = {
      username: username,
      type_username: document.getElementById("nullwin1-settings-typeuser").checked,
      make_default: document.getElementById("nullwin1-settings-default").checked,
    };
    if (password) account.password = password;
    if (editingId) account.id = editingId;
    const data = await postBody({ account: account }, true);
    if (!data) return;
    document.getElementById("nullwin1-settings-user").value = "";
    document.getElementById("nullwin1-settings-win").value = "";
    cancelEdit();
  }

  async function removeAccount(account) {
    const label = account.username || "this account";
    if (!window.confirm("Remove " + label + "?")) return;
    await postBody({ remove_account_id: account.id }, true);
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
      lead.textContent = "Add a Windows username and password. The password is stored on the server and is not shown again.";
    }
    root.classList.remove("hidden");
    refresh().then(() => {
      const target = opts && opts.focus === "windows"
        ? document.getElementById("nullwin1-settings-user")
        : (opts && opts.required ? document.getElementById("nullwin1-settings-pw") : null);
      if (target) target.focus();
    });
  }

  window.NullinkVncSettings = { open: open, fetchStatus: fetchStatus, close: close };
})();
