import RFB from "/vendor/novnc/core/rfb.js";
import KeyTable from "/vendor/novnc/core/input/keysym.js";
import keysyms from "/vendor/novnc/core/input/keysymdef.js";
import Keyboard from "/vendor/novnc/core/input/keyboard.js";

const screen = document.getElementById("vnc-screen");
const statusEl = document.getElementById("vnc-status");
const fitBtn = document.getElementById("vnc-fit");
const kbBtn = document.getElementById("vnc-keyboard");
const cadBtn = document.getElementById("vnc-cad");
const connBtn = document.getElementById("vnc-conn");
const fullBtn = document.getElementById("vnc-full");
const settingsBtn = document.getElementById("vnc-settings");
const winBtn = document.getElementById("vnc-win-login");
const accountSel = document.getElementById("vnc-account");
const extra = document.getElementById("vnc-extra");
const kbWrap = document.getElementById("vnc-kb-wrap");
const kbInput = document.getElementById("vnc-kb");

let rfb = null;
let scale = true;
let wantConnect = false;
let windowsAccounts = [];
let connId = "";
const sticky = { ControlLeft: false, AltLeft: false };
const KB_PAD = 32;

const EXTRAS = [
  ["Esc", KeyTable.XK_Escape, "Escape"],
  ["Tab", KeyTable.XK_Tab, "Tab"],
  ["Ctrl", KeyTable.XK_Control_L, "ControlLeft"],
  ["Alt", KeyTable.XK_Alt_L, "AltLeft"],
  ["Del", KeyTable.XK_Delete, "Delete"],
  ["←", KeyTable.XK_Left, "ArrowLeft"],
  ["↑", KeyTable.XK_Up, "ArrowUp"],
  ["↓", KeyTable.XK_Down, "ArrowDown"],
  ["→", KeyTable.XK_Right, "ArrowRight"],
];

function setStatus(text) {
  statusEl.textContent = text;
}

function newConnId() {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const b of bytes) out += alphabet[b % alphabet.length];
  return out;
}

function wsUrl() {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  connId = newConnId();
  return proto + "//" + location.host + "/vnc/nullwin1/ws?c=" + connId;
}

function applyScale() {
  fitBtn.setAttribute("aria-pressed", scale ? "true" : "false");
  fitBtn.textContent = scale ? "Fit" : "1:1";
  if (rfb) {
    rfb.scaleViewport = scale;
    rfb.clipViewport = false;
  }
}

function setConnected(on) {
  cadBtn.disabled = !on;
  if (winBtn) winBtn.disabled = !on;
  connBtn.textContent = on ? "Disconnect" : "Reconnect";
}

function disconnect() {
  const current = rfb;
  rfb = null;
  setConnected(false);
  if (current) {
    try { current.disconnect(); } catch (_) { /* already closed */ }
  }
}

function connect() {
  disconnect();
  wantConnect = true;
  setStatus("Connecting…");
  const session = new RFB(screen, wsUrl(), { shared: true });
  rfb = session;
  session.scaleViewport = scale;
  session.clipViewport = false;
  session.qualityLevel = 6;
  session.addEventListener("connect", () => {
    if (rfb !== session) return;
    setConnected(true);
    setStatus("Connected");
    applyScale();
  });
  session.addEventListener("disconnect", (ev) => {
    if (rfb === session) rfb = null;
    setConnected(false);
    const clean = ev.detail && ev.detail.clean;
    if (wantConnect) setStatus(clean ? "Disconnected" : "Connection closed");
  });
  session.addEventListener("securityfailure", (ev) => {
    const reason = (ev.detail && ev.detail.reason) || "Sign-in failed";
    setStatus(reason + ". Open Auto-login settings to update the password.");
  });
  session.addEventListener("credentialsrequired", () => {
    setStatus("This desktop needs a password saved in Auto-login settings.");
    openSettings(true);
  });
  session.focus({ preventScroll: true });
}

function accountLabel(account) {
  return (account && account.username) || "Saved account";
}

let defaultAccountId = "";

function selectedAccount() {
  if (windowsAccounts.length === 1) return windowsAccounts[0];
  if (accountSel && windowsAccounts.length > 1 && defaultAccountId) {
    return windowsAccounts.find((a) => a.id === accountSel.value)
      || windowsAccounts.find((a) => a.is_default)
      || null;
  }
  return windowsAccounts.find((a) => a.is_default) || null;
}

function needsChooser() {
  return windowsAccounts.length > 1 && !defaultAccountId;
}

function noteWindows(data) {
  windowsAccounts = (data && data.windows_accounts) || [];
  defaultAccountId = (data && data.default_account_id) || "";
  if (accountSel) {
    const previous = accountSel.value;
    accountSel.replaceChildren();
    const several = windowsAccounts.length > 1;
    accountSel.classList.toggle("hidden", !several);
    for (const account of windowsAccounts) {
      const opt = document.createElement("option");
      opt.value = account.id;
      opt.textContent = accountLabel(account);
      opt.selected = account.is_default || account.id === previous;
      accountSel.appendChild(opt);
    }
    if (previous && [...accountSel.options].some((opt) => opt.value === previous)) {
      accountSel.value = previous;
    }
  }
  const chosen = selectedAccount();
  if (winBtn) {
    if (needsChooser()) winBtn.textContent = "Windows Sign-In";
    else winBtn.textContent = chosen && chosen.username ? "Sign in: " + chosen.username : "Windows Sign-In";
  }
}

function openSettings(required, focus) {
  const api = window.NullinkVncSettings;
  if (!api) return;
  api.open({
    required: !!required,
    focus: focus || (required ? "vnc" : ""),
    onChange(data) {
      noteWindows(data);
      if (data && data.configured) {
        if (!rfb) connect();
      } else if (!data || !data.configured) {
        disconnect();
        wantConnect = false;
        setStatus("VNC password cleared. Auto-login settings can save a new one.");
      }
    },
  });
}

if (accountSel) {
  accountSel.addEventListener("change", () => {
    const chosen = selectedAccount();
    if (winBtn) winBtn.textContent = chosen && chosen.username ? "Sign in: " + chosen.username : "Windows Sign-In";
  });
}

let signInBusy = false;

async function sendWindowsLogin(account) {
  if (signInBusy) return;
  if (!account || !account.password_configured) {
    setStatus("Save a Windows account, then press Windows Sign-In.");
    openSettings(false, "windows");
    return;
  }
  signInBusy = true;
  setStatus("Checking the signed-in user...");
  winBtn.disabled = true;
  try {
    const r = await fetch("/api/vnc/nullwin1/windows-login", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ connection: connId, account_id: account.id }),
    });
    const data = await r.json().catch(() => ({}));
    if (r.ok) {
      setStatus("Sent");
    } else if (data.error === "windows_password_required" || data.error === "no_account") {
      setStatus("Save a Windows account, then press Windows Sign-In.");
      openSettings(false, "windows");
    } else if (data.error === "choose_account") {
      openChooser(data.accounts || windowsAccounts);
    } else {
      setStatus(data.message || data.error || "Windows sign-in failed");
    }
  } catch (_) {
    setStatus("Windows sign-in failed");
  } finally {
    signInBusy = false;
    if (rfb) winBtn.disabled = false;
  }
}

function openChooser(accounts) {
  const box = document.getElementById("vnc-chooser");
  const list = document.getElementById("vnc-chooser-list");
  if (!box || !list) return;
  list.replaceChildren();
  for (const account of accounts) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pick";
    btn.textContent = account.username || "Saved account";
    btn.addEventListener("click", () => {
      box.classList.add("hidden");
      sendWindowsLogin(windowsAccounts.find((a) => a.id === account.id) || account);
    });
    list.appendChild(btn);
  }
  box.classList.remove("hidden");
  setStatus("Choose which Windows user to sign in.");
}

const chooserCancel = document.getElementById("vnc-chooser-cancel");
if (chooserCancel) {
  chooserCancel.addEventListener("click", () => {
    document.getElementById("vnc-chooser").classList.add("hidden");
    setStatus("Sign-in cancelled.");
  });
}

if (winBtn) {
  winBtn.addEventListener("click", async () => {
    if (!windowsAccounts.length) {
      setStatus("Save a Windows account, then press Windows Sign-In.");
      openSettings(false, "windows");
      return;
    }
    if (needsChooser()) {
      openChooser(windowsAccounts);
      return;
    }
    await sendWindowsLogin(selectedAccount());
  });
}

fitBtn.addEventListener("click", () => {
  scale = !scale;
  applyScale();
});

kbBtn.addEventListener("click", () => {
  const on = kbWrap.classList.contains("hidden");
  kbWrap.classList.toggle("hidden", !on);
  extra.classList.toggle("hidden", !on);
  kbBtn.setAttribute("aria-pressed", on ? "true" : "false");
  if (on) {
    resetKb();
    kbInput.focus();
  } else if (rfb) {
    rfb.focus({ preventScroll: true });
  }
});

cadBtn.addEventListener("click", () => {
  if (rfb) rfb.sendCtrlAltDel();
});

connBtn.addEventListener("click", () => {
  if (rfb) {
    wantConnect = false;
    disconnect();
    setStatus("Disconnected");
  } else {
    connect();
  }
});

fullBtn.addEventListener("click", () => {
  const root = document.getElementById("vnc-root");
  if (!document.fullscreenElement) {
    const req = root.requestFullscreen || root.webkitRequestFullscreen;
    if (req) req.call(root);
  } else if (document.exitFullscreen) {
    document.exitFullscreen();
  }
});

settingsBtn.addEventListener("click", () => openSettings(false));

for (const [label, keysym, code] of EXTRAS) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = label;
  btn.addEventListener("click", () => sendExtra(btn, keysym, code));
  extra.appendChild(btn);
}

function sendExtra(btn, keysym, code) {
  if (!rfb) return;
  if (code === "ControlLeft" || code === "AltLeft") {
    sticky[code] = !sticky[code];
    btn.setAttribute("aria-pressed", sticky[code] ? "true" : "false");
    rfb.sendKey(keysym, code, sticky[code]);
    return;
  }
  rfb.sendKey(keysym, code, true);
  rfb.sendKey(keysym, code, false);
}

const touchKb = new Keyboard(kbInput);
touchKb.onkeyevent = (keysym, code, down) => {
  if (rfb) rfb.sendKey(keysym, code, down);
};
touchKb.grab();

let lastKb = "";
function resetKb() {
  kbInput.value = "_".repeat(KB_PAD);
  lastKb = kbInput.value;
  try { kbInput.setSelectionRange(kbInput.value.length, kbInput.value.length); } catch (_) { /* older webviews */ }
}
resetKb();

kbInput.addEventListener("input", (ev) => {
  if (!rfb) return;
  const next = ev.target.value;
  const prev = lastKb || "";
  let newLen;
  try {
    newLen = Math.max(ev.target.selectionStart || 0, next.length);
  } catch (_) {
    newLen = next.length;
  }
  const oldLen = prev.length;
  let inputs = newLen - oldLen;
  let backspaces = inputs < 0 ? -inputs : 0;
  const limit = Math.min(oldLen, newLen);
  for (let i = 0; i < limit; i++) {
    if (next.charAt(i) !== prev.charAt(i)) {
      inputs = newLen - i;
      backspaces = oldLen - i;
      break;
    }
  }
  for (let i = 0; i < backspaces; i++) rfb.sendKey(KeyTable.XK_BackSpace, "Backspace");
  for (let i = newLen - inputs; i < newLen; i++) {
    const sym = keysyms.lookup(next.charCodeAt(i));
    if (sym) rfb.sendKey(sym);
  }
  if (newLen > KB_PAD * 2 || newLen < 1) {
    resetKb();
    if (newLen < 1) {
      ev.target.blur();
      setTimeout(() => ev.target.focus(), 0);
    }
  } else {
    lastKb = next;
  }
});

async function boot() {
  const api = window.NullinkVncSettings;
  if (!api) {
    setStatus("Auto-login settings did not load.");
    return;
  }
  let res;
  try {
    res = await api.fetchStatus();
  } catch (_) {
    setStatus("Could not check Auto-login settings.");
    return;
  }
  if (res.status === 401 || res.status === 403) {
    location.replace("/");
    return;
  }
  if (!res.ok) {
    setStatus((res.data && (res.data.message || res.data.error)) || "Could not check Auto-login settings.");
    openSettings(true);
    return;
  }
  noteWindows(res.data);
  if (!res.data.configured) {
    setStatus("Save the VNC password to connect.");
    connBtn.textContent = "Reconnect";
    openSettings(true);
    return;
  }
  connect();
}

applyScale();
boot();
