(() => {
  const authView = document.getElementById("auth-view");
  const chatView = document.getElementById("chat-view");
  const pinForm = document.getElementById("pin-form");
  const pinInput = document.getElementById("pin-input");
  const authError = document.getElementById("auth-error");
  const authHelp = document.getElementById("auth-help");
  const authMethods = document.getElementById("auth-methods");
  const authMethodTotp = document.getElementById("auth-method-totp");
  const authMethodPin = document.getElementById("auth-method-pin");
  const messagesEl = document.getElementById("messages");
  const compose = document.getElementById("compose");
  const composeInput = document.getElementById("compose-input");
  const rosterRoot = document.getElementById("roster-root");
  const logoutBtn = document.getElementById("logout-btn");
  const logoutAllBtn = document.getElementById("logout-all-btn");
  const securityBtn = document.getElementById("security-btn");
  const securityModal = document.getElementById("security-modal");
  const securityClose = document.getElementById("security-close");
  const securityStatus = document.getElementById("security-status");
  const securityStart = document.getElementById("security-start");
  const securityEnroll = document.getElementById("security-enroll");
  const securityRecovery = document.getElementById("security-recovery");
  const securityDisable = document.getElementById("security-disable");
  const securityError = document.getElementById("security-error");
  const totpStart = document.getElementById("totp-start");
  const totpAccount = document.getElementById("totp-account");
  const totpSecret = document.getElementById("totp-secret");
  const totpConfirmCode = document.getElementById("totp-confirm-code");
  const totpConfirm = document.getElementById("totp-confirm");
  const totpDisableCode = document.getElementById("totp-disable-code");
  const totpDisable = document.getElementById("totp-disable");
  const recoveryCodes = document.getElementById("recovery-codes");
  const recoveryCopy = document.getElementById("recovery-copy");
  const chatTitle = document.getElementById("chat-title");
  const statusDot = document.getElementById("status-dot");
  const searchInput = document.getElementById("search-input");
  const jumpStart = document.getElementById("jump-start");
  const jumpEnd = document.getElementById("jump-end");

  const tabChat = document.getElementById("tab-chat");
  const tabFiles = document.getElementById("tab-files");
  const tabApps = document.getElementById("tab-apps");
  const tabVault = document.getElementById("tab-vault");
  const tabMail = document.getElementById("tab-mail");
  const chromeTabMail = document.getElementById("chrome-tab-mail");
  const chromeTabChat = document.getElementById("chrome-tab-chat");
  const chromeTabFiles = document.getElementById("chrome-tab-files");
  const chromeTabApps = document.getElementById("chrome-tab-apps");
  const chromeTabVault = document.getElementById("chrome-tab-vault");
  const btnNav = document.getElementById("btn-nav");
  const sidebarBackdrop = document.getElementById("sidebar-backdrop");
  /* Fluid Slice 2 — Pixel nav */
  const bottomNav = document.getElementById("nl-bottom-nav");
  const btnRosterClose = document.getElementById("btn-roster-close");
  const rosterSearch = document.getElementById("roster-search");
  const btnChatBack = document.getElementById("btn-chat-back");
  const toolsSheet = document.getElementById("nl-tools-sheet");
  const toolsBackdrop = document.getElementById("nl-tools-backdrop");
  const btnToolsClose = document.getElementById("btn-tools-close");
  const btnSplit = document.getElementById("btn-split");
  const btnSecFiles = document.getElementById("btn-sec-files");
  const btnSecApps = document.getElementById("btn-sec-apps");
  const sidebarEl = document.querySelector(".sidebar");
  const mainEl = document.querySelector(".main");
  const panelChat = document.getElementById("panel-chat");
  const panelFiles = document.getElementById("panel-files");
  const panelApps = document.getElementById("panel-apps");
  const panelVault = document.getElementById("panel-vault");
  const panelMail = document.getElementById("panel-mail");
  const mailFrame = document.getElementById("mail-frame");
  const mailMeta = document.getElementById("mail-meta");
  const btnMailReload = document.getElementById("btn-mail-reload");
  const btnMailOpen = document.getElementById("btn-mail-open");
  function nullmailUrl() {
    const h = location.hostname || "";
    if (/\.216\.158\.238\.236\.sslip\.io$/.test(h)) return "https://nullmail.216.158.238.236.sslip.io/";
    return "https://nullmail.nullverse.cloud/";
  }
  function ensureMailLoaded(force) {
    if (!mailFrame) return;
    const url = nullmailUrl();
    if (btnMailOpen) btnMailOpen.href = url;
    if (mailMeta) mailMeta.textContent = url.replace(/^https:\/\//, "").replace(/\/$/, "");
    if (force || !mailFrame.getAttribute("src")) mailFrame.src = url;
  }
  const chatSidebar = document.getElementById("chat-sidebar");
  const filesSidebar = document.getElementById("files-sidebar");
  const appsSidebar = document.getElementById("apps-sidebar");
  const vaultSidebar = document.getElementById("vault-sidebar");
  const appsList = document.getElementById("apps-list");
  const appsTitle = document.getElementById("apps-title");
  const appsMeta = document.getElementById("apps-meta");
  const appsEmpty = document.getElementById("apps-empty");
  const appsFrameWrap = document.getElementById("apps-frame-wrap");
  const appsFrame = document.getElementById("apps-frame");
  const btnAppsRefresh = document.getElementById("btn-apps-refresh");
  const btnAppsOpen = document.getElementById("btn-apps-open");
  const labelChips = document.getElementById("label-chips");
  const fileList = document.getElementById("file-list");
  const newLabelForm = document.getElementById("new-label-form");
  const newLabelName = document.getElementById("new-label-name");
  const uploadInput = document.getElementById("upload-input");

  const editor = document.getElementById("editor");
  const gutter = document.getElementById("gutter");
  const editorWrap = document.getElementById("editor-wrap");
  const editorEmpty = document.getElementById("editor-empty");
  const editorFilename = document.getElementById("editor-filename");
  const editorDirty = document.getElementById("editor-dirty");
  const editorMeta = document.getElementById("editor-meta");
  const scratchStatus = document.getElementById("scratch-status");
  const askBox = document.getElementById("ask-box");
  const askMessage = document.getElementById("ask-message");

  const btnSave = document.getElementById("btn-save");
  const btnPreview = document.getElementById("btn-preview");
  const btnAsk = document.getElementById("btn-ask");
  const btnPull = document.getElementById("btn-pull");
  const btnAccept = document.getElementById("btn-accept");
  const btnReject = document.getElementById("btn-reject");
  const btnDiff = document.getElementById("btn-diff");
  const btnDownload = document.getElementById("btn-download");
  const btnNewFile = document.getElementById("btn-new-file");
  const askSend = document.getElementById("ask-send");
  const askCancel = document.getElementById("ask-cancel");
  const diffPanel = document.getElementById("diff-panel");
  const diffView = document.getElementById("diff-view");
  const diffMeta = document.getElementById("diff-meta");
  const diffAccept = document.getElementById("diff-accept");
  const diffReject = document.getElementById("diff-reject");
  const diffAsk = document.getElementById("diff-ask");
  const diffClose = document.getElementById("diff-close");
  const smGoal = document.getElementById("sm-goal");
  const smLastDecision = document.getElementById("sm-last-decision");
  const smBlockers = document.getElementById("sm-blockers");
  const smNotes = document.getElementById("sm-notes");
  const smUpdated = document.getElementById("session-memory-updated");
  const smSaveBtn = document.getElementById("session-memory-save");

  let lastId = 0; // fetch cursor: every message up to here was loaded over REST (pushes and sends don't move it)
  let chatEpoch = 0; // bumped on each room (re)load so late responses can't touch the new view
  let activeSession = "morc";
  let pollTimer = null;
  let eventSource = null;
  let sending = false;
  let searchQuery = "";
  let mode = "chat"; // chat | files | apps | vault

  const LAYOUT_KEY = "nullink.layout";
  const CHAT_MIN_KEY = "nullink.chatMinimized";
  const btnChatMin = document.getElementById("btn-chat-minimize");
  const btnChatMinHdr = document.getElementById("btn-chat-minimize-hdr");
  const chatRestoreBar = document.getElementById("chat-restore-bar");
  function readChatMinimized() {
    try { return localStorage.getItem(CHAT_MIN_KEY) === "1"; } catch (_) { return false; }
  }
  function writeChatMinimized(v) {
    try { localStorage.setItem(CHAT_MIN_KEY, v ? "1" : "0"); } catch (_) {}
  }
  let chatMinimized = readChatMinimized();
  function applyChatMinimized() {
    if (mainEl) mainEl.classList.toggle("chat-minimized", !!chatMinimized);
    if (btnChatMin) {
      btnChatMin.setAttribute("aria-pressed", chatMinimized ? "true" : "false");
      btnChatMin.textContent = chatMinimized ? "Show chat" : "Min chat";
      btnChatMin.title = chatMinimized ? "Restore chat panel" : "Minimize chat panel";
    }
    if (btnChatMinHdr) {
      btnChatMinHdr.setAttribute("aria-pressed", chatMinimized ? "true" : "false");
      btnChatMinHdr.title = chatMinimized ? "Chat minimized" : "Minimize chat";
    }
    if (chatRestoreBar) chatRestoreBar.classList.toggle("hidden", !chatMinimized);
  }
  function setChatMinimized(v) {
    chatMinimized = !!v;
    writeChatMinimized(chatMinimized);
    applyChatMinimized();
  }
  function toggleChatMinimized() { setChatMinimized(!chatMinimized); }

  const SPLIT_MIN_WIDTH = 1100;
  const NARROW_MAX_WIDTH = 767; /* Fluid Slice 1 bp-mobile */

  function defaultFluidLayout() {
    return {
      split: false,
      secondary: "files",
      rosterOpen: true,
      workspaceOpen: true, /* preferred at ≥1400; applied only when wide */
      rosterWidth: 260,
      workspaceWidth: 360,
    };
  }

  function readLayout() {
    try {
      const raw = localStorage.getItem(LAYOUT_KEY);
      const base = defaultFluidLayout();
      if (!raw) return base;
      const parsed = JSON.parse(raw);
      const secondary = parsed && (parsed.secondary === "apps" || parsed.secondary === "files")
        ? parsed.secondary
        : "files";
      const rw = Number(parsed && parsed.rosterWidth);
      const ww = Number(parsed && parsed.workspaceWidth);
      return {
        split: !!(parsed && parsed.split),
        secondary,
        rosterOpen: parsed && typeof parsed.rosterOpen === "boolean" ? parsed.rosterOpen : true,
        workspaceOpen: parsed && typeof parsed.workspaceOpen === "boolean" ? parsed.workspaceOpen : true,
        rosterWidth: Number.isFinite(rw) ? Math.min(320, Math.max(220, rw)) : 260,
        workspaceWidth: Number.isFinite(ww) ? Math.min(480, Math.max(280, ww)) : 360,
      };
    } catch {
      return defaultFluidLayout();
    }
  }

  function writeLayout() {
    try {
      localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout));
    } catch { /* ignore */ }
  }

  let layout = readLayout();

  /* ---- Fluid Slice 4: desktop adaptive panels ---- */
  const BP_TABLET = 768;
  const BP_DESKTOP = 1100;
  const BP_WIDE = 1400;
  const ROSTER_MIN = 220;
  const ROSTER_MAX = 320;
  const WORKSPACE_MIN = 280;
  const WORKSPACE_MAX = 480;
  const CHAT_MIN = 280;

  const btnRosterToggle = document.getElementById("btn-roster-toggle");
  const btnWorkspaceToggle = document.getElementById("btn-workspace-toggle");
  const btnWorkspaceCollapse = document.getElementById("btn-workspace-collapse");
  const rosterRail = document.getElementById("nl-roster-rail");
  const workspaceRail = document.getElementById("nl-workspace-rail");
  const workspaceSlot = document.getElementById("nl-workspace-slot");
  const resizeRoster = document.getElementById("nl-resize-roster");
  const resizeWorkspace = document.getElementById("nl-resize-workspace");

  function viewportW() {
    return window.innerWidth || document.documentElement.clientWidth || 0;
  }
  function isWide3Pane() {
    return viewportW() >= BP_WIDE;
  }
  function isDesktopBand() {
    return viewportW() >= BP_DESKTOP && viewportW() < BP_WIDE;
  }
  function isTabletBand() {
    return viewportW() >= BP_TABLET && viewportW() < BP_DESKTOP;
  }

  function clampRosterW(n) {
    return Math.min(ROSTER_MAX, Math.max(ROSTER_MIN, Math.round(n)));
  }
  function clampWorkspaceW(n) {
    return Math.min(WORKSPACE_MAX, Math.max(WORKSPACE_MIN, Math.round(n)));
  }

  /** Ensure chat keeps ≥ CHAT_MIN when both side panels open */
  function fitPanelWidths() {
    if (!isWide3Pane() || !layout.rosterOpen || !layout.workspaceOpen) return;
    const avail = viewportW();
    let rw = clampRosterW(layout.rosterWidth);
    let ww = clampWorkspaceW(layout.workspaceWidth);
    const chrome = 12; /* handles/borders fudge */
    if (rw + ww + CHAT_MIN + chrome > avail) {
      const overflow = rw + ww + CHAT_MIN + chrome - avail;
      // Shrink workspace first, then roster
      const cutW = Math.min(overflow, ww - WORKSPACE_MIN);
      ww -= cutW;
      const rest = overflow - cutW;
      if (rest > 0) rw = Math.max(ROSTER_MIN, rw - rest);
    }
    layout.rosterWidth = rw;
    layout.workspaceWidth = ww;
  }

  function applyFluidPanels() {
    if (!chatView) return;
    const narrow = isNarrow();
    const wide = isWide3Pane();

    // Widths on shell
    chatView.style.setProperty("--nl-roster-w", clampRosterW(layout.rosterWidth) + "px");
    chatView.style.setProperty("--nl-workspace-w", clampWorkspaceW(layout.workspaceWidth) + "px");

    // Roster collapse (desktop/tablet only)
    const rosterCollapsed = !narrow && !layout.rosterOpen;
    chatView.classList.toggle("nl-roster-collapsed", rosterCollapsed);
    if (rosterRail) {
      rosterRail.classList.toggle("hidden", !rosterCollapsed);
    }
    if (btnRosterToggle) {
      btnRosterToggle.setAttribute("aria-pressed", layout.rosterOpen ? "true" : "false");
      btnRosterToggle.textContent = layout.rosterOpen ? "Roster ‹" : "› Roster";
      btnRosterToggle.title = layout.rosterOpen ? "Collapse roster" : "Expand roster";
    }
    if (resizeRoster) {
      resizeRoster.classList.toggle("hidden", narrow || rosterCollapsed);
    }

    // Workspace 3-pane only at ≥1400; restore preferred open when entering wide
    const wantWorkspace = wide && layout.workspaceOpen;
    const workspaceCollapsed = wide && layout.workspaceOpen === false;
    chatView.classList.toggle("nl-shell--workspace-open", wantWorkspace || workspaceCollapsed);
    chatView.classList.toggle("nl-workspace-collapsed", workspaceCollapsed);

    if (workspaceSlot) {
      const show = wantWorkspace;
      workspaceSlot.hidden = !show;
      workspaceSlot.setAttribute("aria-hidden", show ? "false" : "true");
      if (show) workspaceSlot.removeAttribute("hidden");
      else workspaceSlot.setAttribute("hidden", "");
    }
    if (workspaceRail) {
      workspaceRail.classList.toggle("hidden", !workspaceCollapsed);
    }
    if (resizeWorkspace) {
      resizeWorkspace.classList.toggle("hidden", !wantWorkspace);
    }
    if (btnWorkspaceToggle) {
      const pressed = wide && layout.workspaceOpen;
      btnWorkspaceToggle.setAttribute("aria-pressed", pressed ? "true" : "false");
      btnWorkspaceToggle.textContent = pressed ? "Workspace ›" : "› Workspace";
      btnWorkspaceToggle.title = pressed ? "Collapse workspace" : "Open workspace (wide)";
      btnWorkspaceToggle.style.display = viewportW() >= BP_DESKTOP ? "" : "none";
    }
  }

  function setRosterOpen(open) {
    layout.rosterOpen = !!open;
    writeLayout();
    applyFluidPanels();
  }
  function setWorkspaceOpen(open) {
    layout.workspaceOpen = !!open;
    writeLayout();
    applyFluidPanels();
  }

  function bindResizeHandle(el, which) {
    if (!el) return;
    let startX = 0;
    let startW = 0;
    function onMove(ev) {
      const x = ev.touches ? ev.touches[0].clientX : ev.clientX;
      const dx = x - startX;
      if (which === "roster") {
        layout.rosterWidth = clampRosterW(startW + dx);
      } else {
        layout.workspaceWidth = clampWorkspaceW(startW - dx);
      }
      fitPanelWidths();
      chatView.style.setProperty("--nl-roster-w", layout.rosterWidth + "px");
      chatView.style.setProperty("--nl-workspace-w", layout.workspaceWidth + "px");
    }
    function onUp() {
      chatView.classList.remove("nl-resizing");
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("touchmove", onMove);
      window.removeEventListener("touchend", onUp);
      writeLayout();
      applyFluidPanels();
    }
    function onDown(ev) {
      if (isNarrow()) return;
      ev.preventDefault();
      startX = ev.touches ? ev.touches[0].clientX : ev.clientX;
      startW = which === "roster" ? layout.rosterWidth : layout.workspaceWidth;
      chatView.classList.add("nl-resizing");
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("touchmove", onMove, { passive: false });
      window.addEventListener("touchend", onUp);
    }
    el.addEventListener("pointerdown", onDown);
    el.addEventListener("touchstart", onDown, { passive: false });
  }

  bindResizeHandle(resizeRoster, "roster");
  bindResizeHandle(resizeWorkspace, "workspace");

  if (btnRosterToggle) {
    btnRosterToggle.addEventListener("click", () => setRosterOpen(!layout.rosterOpen));
  }
  if (btnWorkspaceToggle) {
    btnWorkspaceToggle.addEventListener("click", () => {
      if (!isWide3Pane()) {
        // Under 1400: opening workspace means navigate tools via existing modes
        if (typeof openToolTarget === "function") openToolTarget("files");
        else if (typeof setMode === "function") setMode("files");
        return;
      }
      setWorkspaceOpen(!layout.workspaceOpen);
    });
  }
  if (btnWorkspaceCollapse) {
    btnWorkspaceCollapse.addEventListener("click", () => setWorkspaceOpen(false));
  }
  if (rosterRail) {
    rosterRail.addEventListener("click", () => setRosterOpen(true));
  }
  if (workspaceRail) {
    workspaceRail.addEventListener("click", () => setWorkspaceOpen(true));
  }
  // Workspace tiles → reuse Slice 2 openToolTarget
  document.querySelectorAll("#nl-workspace-slot .nl-workspace-tile").forEach((btn) => {
    btn.addEventListener("click", () => {
      const tool = btn.getAttribute("data-tool");
      if (tool && typeof openToolTarget === "function") openToolTarget(tool);
    });
  });

  let _fluidResizeTimer = null;
  let _lastBand = null;
  function fluidBand() {
    const w = viewportW();
    if (w < BP_TABLET) return "mobile";
    if (w < BP_DESKTOP) return "tablet";
    if (w < BP_WIDE) return "desktop";
    return "wide";
  }
  function onFluidResize() {
    clearTimeout(_fluidResizeTimer);
    _fluidResizeTimer = setTimeout(() => {
      const band = fluidBand();
      const prev = _lastBand;
      _lastBand = band;
      // Entering wide: auto-restore 3-pane from saved preference (default open)
      if (band === "wide" && prev && prev !== "wide") {
        fitPanelWidths();
      }
      // Leaving wide: do not permanently flip workspaceOpen false — keep preference
      if (band !== "wide") {
        // ensure shell class cleaned for mid widths
      }
      fitPanelWidths();
      applyFluidPanels();
      if (typeof applyLayout === "function") applyLayout();
    }, 80);
  }
  window.addEventListener("resize", onFluidResize);
  _lastBand = fluidBand();
  fitPanelWidths();
  applyFluidPanels();

  function isWideSplit() {
    return window.matchMedia(`(min-width: ${SPLIT_MIN_WIDTH}px)`).matches;
  }

  function isNarrow() {
    return window.matchMedia(`(max-width: ${NARROW_MAX_WIDTH}px)`).matches;
  }

  function setNavOpen(open) {
    const wasOpen = chatView.classList.contains("nav-open");
    chatView.classList.toggle("nav-open", !!open);
    if (sidebarBackdrop) {
      sidebarBackdrop.classList.toggle("hidden", !open);
      sidebarBackdrop.setAttribute("aria-hidden", open ? "false" : "true");
    }
    if (btnNav) btnNav.setAttribute("aria-expanded", open ? "true" : "false");
    // Restore mode-owned sidebar sections after roster-only drawer close
    if (wasOpen && !open && isNarrow() && typeof applyLayout === "function") {
      applyLayout();
    } else {
      syncBottomNav();
    }
  }

  function closeNav() { setNavOpen(false); }

  /* ---- Fluid Slice 2: Pixel bottom nav + tools sheet ---- */
  let toolsSheetOpen = false;

  function setToolsOpen(open) {
    toolsSheetOpen = !!open;
    if (toolsSheet) {
      toolsSheet.classList.toggle("hidden", !open);
      toolsSheet.setAttribute("aria-hidden", open ? "false" : "true");
    }
    if (toolsBackdrop) {
      toolsBackdrop.classList.toggle("hidden", !open);
      toolsBackdrop.setAttribute("aria-hidden", open ? "false" : "true");
    }
    if (chatView) chatView.classList.toggle("tools-open", !!open);
    syncBottomNav();
  }

  function closeTools() { setToolsOpen(false); }


  // Fluid Slice 3 — session brief collapse (Pixel default collapsed)
  (function initSessionBriefCollapse() {
    const root = document.getElementById("session-memory");
    const toggle = document.getElementById("session-memory-toggle");
    if (!root || !toggle) return;
    const KEY = "nl.sessionBriefExpanded";
    function isNarrow() {
      return window.matchMedia && window.matchMedia("(max-width: 767px)").matches;
    }
    function apply(expanded) {
      root.classList.toggle("is-collapsed", !expanded);
      toggle.setAttribute("aria-expanded", expanded ? "true" : "false");
    }
    let expanded;
    try {
      const saved = localStorage.getItem(KEY);
      if (saved === "1") expanded = true;
      else if (saved === "0") expanded = false;
      else expanded = !isNarrow(); // Pixel default collapsed; desktop open
    } catch (_) {
      expanded = !isNarrow();
    }
    apply(expanded);
    toggle.addEventListener("click", (e) => {
      e.preventDefault();
      expanded = !expanded;
      apply(expanded);
      try { localStorage.setItem(KEY, expanded ? "1" : "0"); } catch (_) {}
    });
    // Also allow clicking head chrome (not Save)
    const head = document.getElementById("session-memory-head");
    if (head) {
      head.addEventListener("click", (e) => {
        if (e.target.closest("#session-memory-save")) return;
        if (e.target.closest("#session-memory-toggle")) return;
        toggle.click();
      });
    }
  })();

  function openRosterDrawer() {
    closeTools();
    // Show roster list in drawer even if another mode owns the sidebar sections
    if (chatSidebar) chatSidebar.classList.remove("hidden");
    if (filesSidebar) filesSidebar.classList.add("hidden");
    if (appsSidebar) appsSidebar.classList.add("hidden");
    if (vaultSidebar) vaultSidebar.classList.add("hidden");
    setNavOpen(true);
    if (rosterSearch && isNarrow()) {
      try { rosterSearch.focus(); } catch { /* ignore */ }
    }
    syncBottomNav();
  }

  function goChatHome(opts) {
    const options = opts || {};
    closeTools();
    closeNav();
    setMode("chat", { keepNav: true, skipFocus: !!options.skipFocus });
    if (!options.skipFocus && composeInput) {
      try { composeInput.focus(); } catch { /* ignore */ }
    }
    syncBottomNav();
  }

  function syncBottomNav() {
    if (!bottomNav) return;
    const items = bottomNav.querySelectorAll(".nl-bottom-nav__item");
    const rosterOpen = !!(chatView && chatView.classList.contains("nav-open"));
    let dest = "chat";
    if (toolsSheetOpen || (isNarrow() && mode !== "chat" && !rosterOpen)) {
      dest = "tools";
    } else if (rosterOpen) {
      dest = "roster";
    } else {
      dest = "chat";
    }
    items.forEach((btn) => {
      const on = btn.getAttribute("data-nav") === dest;
      btn.classList.toggle("is-selected", on);
      if (on) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    });
  }

  function filterRoster(query) {
    const q = (query || "").trim().toLowerCase();
    if (!rosterRoot) return;
    rosterRoot.querySelectorAll(".roster-category").forEach((cat) => {
      let any = false;
      cat.querySelectorAll(".roster-bot").forEach((li) => {
        const text = (li.textContent || "").toLowerCase();
        const match = !q || text.includes(q);
        li.classList.toggle("nl-roster-hidden", !match);
        if (match) any = true;
      });
      const empty = cat.querySelector(".roster-empty");
      if (empty) {
        empty.classList.toggle("nl-roster-hidden", !!q);
        if (!q) any = true;
      }
      cat.classList.toggle("nl-roster-hidden", q && !any);
      if (q && any) cat.open = true;
    });
  }

  function openToolTarget(tool) {
    closeTools();
    closeNav();
    if (tool === "files") {
      goMode("files");
    } else if (tool === "apps") {
      goMode("apps");
    } else if (tool === "vault") {
      goMode("vault");
    } else if (tool === "bots") {
      if (window.NullinkBots) window.NullinkBots.open();
    } else if (tool === "mail") {
      goMode("mail");
    } else if (tool === "desktop") {
      goMode("apps");
      loadApps().then(() => {
        const desk = (appsCatalog || []).find((a) => a.id === "desktop")
          || (appsCatalog || []).find((a) => /desktop/i.test(a.id || "") || /desktop/i.test(a.title || ""));
        if (desk) openApp(desk.id);
        else if (appsCatalog && appsCatalog[0]) openApp(appsCatalog[0].id);
      });
    } else if (tool === "messages") {
      goMode("apps");
      loadApps().then(() => {
        const messages = (appsCatalog || []).find((a) => a.id === "messages");
        if (messages) openApp(messages.id);
        else {
          if (appsTitle) appsTitle.textContent = "Google Messages";
          if (appsMeta) appsMeta.textContent = "VPS Desktop is not configured in the Nullink app list.";
          if (appsFrameWrap) appsFrameWrap.classList.add("hidden");
          if (appsEmpty) {
            appsEmpty.classList.remove("hidden");
            appsEmpty.querySelector("p").textContent = "Add the allowlisted VPS Desktop app to enable Google Messages.";
          }
        }
      });
    } else if (tool === "phone-drive") {
      goMode("apps");
      activeAppId = null;
      if (appsTitle) appsTitle.textContent = "Phone Drive";
      if (appsMeta) appsMeta.textContent = "Read-only · live access · temporary downloads";
      if (appsFrame) appsFrame.src = "/phone-drive/";
      if (appsFrameWrap) appsFrameWrap.classList.remove("hidden");
      if (appsEmpty) appsEmpty.classList.add("hidden");
      if (btnAppsOpen) btnAppsOpen.disabled = true;
    } else if (tool === "android") {
      goMode("apps");
      loadApps().then(() => {
        const andr = (appsCatalog || []).find((a) => /android/i.test(a.id || "") || /android/i.test(a.title || ""));
        if (andr) {
          openApp(andr.id);
        } else {
          // Fallback: open /android/ in apps iframe if no catalog entry
          setMode("apps");
          if (appsFrame) {
            appsFrame.src = "/android/";
            if (appsFrameWrap) appsFrameWrap.classList.remove("hidden");
            if (appsEmpty) appsEmpty.classList.add("hidden");
            if (appsTitle) appsTitle.textContent = "Android";
            if (appsMeta) appsMeta.textContent = "/android/";
          }
        }
      });
    } else if (tool === "terminal") {
      // SSH terminal (2026-10-19): own full-screen page, owner session + authenticator code
      const w = window.open("/ssh/", "_blank");
      if (w) { try { w.opener = null; } catch (e) { /* ignore */ } } else window.location.href = "/ssh/";
    } else if (tool === "playground") {
      goMode("files");
      labelFilterSet.clear();
      labelFilterSet.add("chatgpt-playground");
      activeLabelFilter = "chatgpt-playground";
      try { renderLabels(); } catch { /* ignore */ }
      loadFiles();
    }
    syncBottomNav();
  }

  function syncChromeTabs() {
    // When split: highlight secondary on files/apps chrome tabs if those are secondary
    const mark = (el, on) => { if (el) el.classList.toggle("active", !!on); };
    if (layout.split && isWideSplit()) {
      mark(tabChat, true);
      mark(tabFiles, layout.secondary === "files");
      mark(tabApps, layout.secondary === "apps");
      mark(tabVault, false);
      mark(tabMail, false);
      mark(chromeTabMail, false);
      mark(chromeTabChat, true);
      mark(chromeTabFiles, layout.secondary === "files");
      mark(chromeTabApps, layout.secondary === "apps");
      mark(chromeTabVault, false);
    } else {
      mark(tabChat, mode === "chat");
      mark(tabFiles, mode === "files");
      mark(tabApps, mode === "apps");
      mark(tabVault, mode === "vault");
      mark(chromeTabChat, mode === "chat");
      mark(chromeTabFiles, mode === "files");
      mark(chromeTabApps, mode === "apps");
      mark(chromeTabVault, mode === "vault");
      mark(tabMail, mode === "mail");
      mark(chromeTabMail, mode === "mail");
    }
    if (btnSplit) {
      const splitLive = !!(layout.split && isWideSplit());
      btnSplit.setAttribute("aria-pressed", layout.split ? "true" : "false");
      btnSplit.classList.toggle("active", !!layout.split);
      btnSplit.textContent = layout.split ? "Split on" : "Split";
      btnSplit.title = isWideSplit()
        ? (layout.split ? "Turn off split view" : "Chat | secondary side-by-side")
        : "Split needs a wide screen";
    }
    if (btnSecFiles) {
      btnSecFiles.setAttribute("aria-pressed", layout.secondary === "files" ? "true" : "false");
      btnSecFiles.title = "Show Files beside Chat (enables Split)";
    }
    if (btnSecApps) {
      btnSecApps.setAttribute("aria-pressed", layout.secondary === "apps" ? "true" : "false");
      btnSecApps.title = "Show Apps beside Chat (enables Split)";
    }
  }

  function applyLayout() {
    const splitLive = !!(layout.split && isWideSplit());
    if (mainEl) mainEl.classList.toggle("split-on", splitLive);
    if (sidebarEl) sidebarEl.classList.toggle("split-secondary", splitLive);

    if (splitLive) {
      panelChat.classList.remove("hidden");
      panelFiles.classList.toggle("hidden", layout.secondary !== "files");
      panelApps.classList.toggle("hidden", layout.secondary !== "apps");
      if (panelVault) panelVault.classList.add("hidden");
      if (panelMail) panelMail.classList.add("hidden");
      chatSidebar.classList.remove("hidden");
      filesSidebar.classList.toggle("hidden", layout.secondary !== "files");
      appsSidebar.classList.toggle("hidden", layout.secondary !== "apps");
      if (vaultSidebar) vaultSidebar.classList.add("hidden");
      // Keep mode aligned with secondary for loaders / unload logic
      mode = layout.secondary === "apps" ? "apps" : "files";
      // Unload apps iframe if secondary is files
      if (layout.secondary !== "apps" && appsFrame) {
        appsFrame.removeAttribute("src");
        appsFrameWrap.classList.add("hidden");
        appsEmpty.classList.remove("hidden");
      }
    } else {
      if (mainEl) mainEl.classList.remove("split-on");
      panelChat.classList.toggle("hidden", mode !== "chat");
      panelFiles.classList.toggle("hidden", mode !== "files");
      panelApps.classList.toggle("hidden", mode !== "apps");
      if (panelVault) panelVault.classList.toggle("hidden", mode !== "vault");
      if (panelMail) panelMail.classList.toggle("hidden", mode !== "mail");
      chatSidebar.classList.toggle("hidden", mode !== "chat");
      filesSidebar.classList.toggle("hidden", mode !== "files");
      appsSidebar.classList.toggle("hidden", mode !== "apps");
      if (vaultSidebar) vaultSidebar.classList.toggle("hidden", mode !== "vault");
      if (mode !== "apps" && appsFrame) {
        appsFrame.removeAttribute("src");
        appsFrameWrap.classList.add("hidden");
        appsEmpty.classList.remove("hidden");
      }
    }
    syncChromeTabs();
    syncBottomNav();
  }

  let labels = [];
  let files = [];
  let activeLabelFilter = null; // null = all; string id; multi via Set
  let labelFilterSet = new Set();
  let activeFileId = null;
  let editorOpen = false;
  let savedContent = "";
  let scratchId = null;
  let scratchMtime = null;
  let editorGen = 0; // bumped whenever the editor shows another document; stale responses compare it
  let appsCatalog = [];
  let activeAppId = null;
  let presenceTimer = null;
  let inboxOpen = false;
  let inboxItems = [];

  const presenceChip = document.getElementById("presence-chip");
  const presenceLabel = document.getElementById("presence-label");
  const inboxToggle = document.getElementById("inbox-toggle");
  const inboxBadge = document.getElementById("inbox-badge");
  const inboxPanel = document.getElementById("inbox-panel");
  const inboxList = document.getElementById("inbox-list");
  const inboxEmpty = document.getElementById("inbox-empty");
  const inboxRefresh = document.getElementById("inbox-refresh");

  function showAuth() {
    const wasSignedIn = !chatView.classList.contains("hidden");
    authView.classList.remove("hidden");
    chatView.classList.add("hidden");
    stopRealtime();
    if (rtSocket) { try { rtSocket.disconnect(); } catch (_) {} rtSocket = null; }
    clearPrivateData();
    if (wasSignedIn) updateAuthMethod();
  }

  // The session is over: hiding the workspace is not enough, its contents must leave the page.
  function clearPrivateData() {
    resetChat();
    composeInput.value = "";
    searchInput.value = "";
    searchQuery = "";
    clearSessionMemory();
    inboxItems = [];
    if (inboxList) inboxList.innerHTML = "";

    editorGen++; // drop late responses for the document that was open
    editorOpen = false;
    activeFileId = null;
    editorVersion = null;
    savedContent = "";
    editor.value = "";
    editorFilename.textContent = "";
    editorMeta.textContent = "";
    editorDirty.classList.add("hidden");
    gutter.textContent = "";
    editorWrap.classList.add("hidden");
    editorEmpty.classList.remove("hidden");
    [btnSave, btnPreview, btnAsk, btnDownload].forEach((b) => { b.disabled = true; });
    setScratch(null);
    scratchStatus.textContent = "";
    hideDiffPanel();
    askMessage.value = "";
    askBox.classList.add("hidden");
    panelFiles.classList.remove("fm-editing");
    files = [];
    fileList.innerHTML = "";

    clearVault();
    selText = "";
    hideSelToolbar();

    totpSecret.textContent = "";
    recoveryCodes.textContent = "";
    totpConfirmCode.value = "";
    totpDisableCode.value = "";
    securityEnroll.classList.add("hidden");
    securityRecovery.classList.add("hidden");
    securityModal.classList.add("hidden");

    // Embedded apps (desktop, mail) keep running while hidden; unload them.
    [appsFrame, mailFrame].forEach((f) => {
      if (!f || !f.getAttribute("src")) return;
      f.src = "about:blank";
      f.removeAttribute("src");
    });
    if (appsFrameWrap) appsFrameWrap.classList.add("hidden");
    if (appsEmpty) appsEmpty.classList.remove("hidden");
    // editor.js and github-drive.js hold their own copies of open documents.
    document.dispatchEvent(new CustomEvent("nl:signed-out"));
  }

  function showApp() {
    if (location.hostname === "nullverse.cloud" ||
        location.hostname === "nullverse.216.158.238.236.sslip.io") {
      // Return to a requested short path (/link, /mail...) after sign-in.
      // Same-origin relative only; the server re-validates against the map.
      const next = new URLSearchParams(location.search).get("next") || "";
      location.replace(/^\/[a-z0-9][a-z0-9-]{0,31}$/.test(next) ? next : "/projects");
      return;
    }
    authView.classList.add("hidden");
    chatView.classList.remove("hidden");
    loadSessions();
    loadLabels().then(() => loadFiles());
    resetChat();
    fetchMessages(true).then(() => {
      messagesEl.scrollTop = messagesEl.scrollHeight;
    });
    startRealtime();
    startPresencePoll();
    refreshPresenceAndInbox();
    applyLayout();
    if (layout.split && isWideSplit()) {
      if (layout.secondary === "files") loadFiles();
      if (layout.secondary === "apps") {
        loadApps().then(() => { if (activeAppId) openApp(activeAppId); });
      }
    } else if (mode === "vault" || mode === "mail" || mode === "apps") {
      goMode(mode); // reload the pane: showAuth() emptied it
    } else {
      setMode(mode, { keepNav: true });
    }
    if (mode === "chat" || (layout.split && isWideSplit())) composeInput.focus();
  }

  function setMode(next, opts) {
    const options = opts || {};
    if (next !== "chat" && next !== "files" && next !== "apps" && next !== "vault" && next !== "mail") return;

    if (layout.split && isWideSplit()) {
      if (next === "files" || next === "apps") {
        layout.secondary = next;
        writeLayout();
        mode = next;
        applyLayout();
        if (!options.skipLoad) {
          if (next === "files") loadFiles();
          if (next === "apps") {
            loadApps().then(() => { if (activeAppId) openApp(activeAppId); });
          }
        }
      } else {
        // Chat click while split: keep side-by-side, focus compose
        applyLayout();
        if (!options.skipFocus) composeInput.focus();
      }
      if (!options.keepNav) closeNav();
      return;
    }

    mode = next;
    applyLayout();
    if (!options.keepNav) closeNav();
  }

  function goMode(next) {
    if (layout.split && isWideSplit() && next !== "vault" && next !== "mail") {
      setMode(next);
      return;
    }
    if (next === "files") {
      setMode("files");
      loadFiles();
    } else if (next === "apps") {
      setMode("apps");
      loadApps().then(() => {
        if (activeAppId) openApp(activeAppId);
      });
    } else if (next === "vault") {
      // Vault is full-mode only (not a split secondary)
      if (layout.split) {
        layout.split = false;
        writeLayout();
      }
      setMode("vault");
      loadVaultList();
      loadVaultDevices();
      loadVaultReports();
    } else if (next === "mail") {
      // Nullmail is full-mode only (not a split secondary)
      if (layout.split) {
        layout.split = false;
        writeLayout();
      }
      setMode("mail");
      ensureMailLoaded(false);
    } else {
      setMode("chat");
      composeInput.focus();
    }
  }

  tabChat.addEventListener("click", () => goMode("chat"));
  tabFiles.addEventListener("click", () => goMode("files"));
  tabApps.addEventListener("click", () => goMode("apps"));
  if (tabVault) tabVault.addEventListener("click", () => goMode("vault"));
  if (chromeTabChat) chromeTabChat.addEventListener("click", () => goMode("chat"));
  if (chromeTabFiles) chromeTabFiles.addEventListener("click", () => goMode("files"));
  if (chromeTabApps) chromeTabApps.addEventListener("click", () => goMode("apps"));
  if (chromeTabVault) chromeTabVault.addEventListener("click", () => goMode("vault"));
  if (tabMail) tabMail.addEventListener("click", () => goMode("mail"));
  if (chromeTabMail) chromeTabMail.addEventListener("click", () => goMode("mail"));
  if (btnMailReload) btnMailReload.addEventListener("click", () => ensureMailLoaded(true));

  if (btnNav) {
    btnNav.addEventListener("click", () => {
      const open = !chatView.classList.contains("nav-open");
      setNavOpen(open);
    });
  }
  if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener("click", closeNav);
  }

  /* Fluid Slice 2 listeners */
  if (bottomNav) {
    bottomNav.addEventListener("click", (e) => {
      const btn = e.target.closest(".nl-bottom-nav__item");
      if (!btn || !bottomNav.contains(btn)) return;
      const dest = btn.getAttribute("data-nav");
      if (dest === "roster") {
        if (chatView.classList.contains("nav-open")) closeNav();
        else openRosterDrawer();
      } else if (dest === "chat") {
        goChatHome();
      } else if (dest === "tools") {
        closeNav();
        if (toolsSheetOpen) closeTools();
        else setToolsOpen(true);
      }
    });
  }
  if (btnRosterClose) btnRosterClose.addEventListener("click", closeNav);
  if (btnChatBack) btnChatBack.addEventListener("click", openRosterDrawer);
  if (btnToolsClose) btnToolsClose.addEventListener("click", closeTools);
  if (toolsBackdrop) toolsBackdrop.addEventListener("click", closeTools);
  if (toolsSheet) {
    toolsSheet.addEventListener("click", (e) => {
      const tile = e.target.closest(".nl-tools-tile");
      if (!tile || !toolsSheet.contains(tile)) return;
      openToolTarget(tile.getAttribute("data-tool"));
    });
  }
  if (rosterSearch) {
    rosterSearch.addEventListener("input", () => filterRoster(rosterSearch.value));
  }
  window.addEventListener("resize", () => {
    if (!isNarrow()) {
      closeTools();
      // desktop: leave nav state alone (sidebar is persistent)
    }
    syncBottomNav();
  });
  if (btnSplit) {

  if (btnChatMin) btnChatMin.addEventListener("click", toggleChatMinimized);
  if (btnChatMinHdr) btnChatMinHdr.addEventListener("click", toggleChatMinimized);
  if (chatRestoreBar) chatRestoreBar.addEventListener("click", () => setChatMinimized(false));
  applyChatMinimized();
btnSplit.addEventListener("click", () => {
      layout.split = !layout.split;
      writeLayout();
      if (layout.split) {
        // Ensure secondary panel has content
        if (layout.secondary === "files") loadFiles();
        if (layout.secondary === "apps") {
          loadApps().then(() => { if (activeAppId) openApp(activeAppId); });
        }
      } else {
        mode = "chat";
      }
      applyLayout();
    });
  }
  if (btnSecFiles) {
    btnSecFiles.addEventListener("click", () => {
      if (!layout.split) {
        layout.split = true;
      }
      layout.secondary = "files";
      writeLayout();
      mode = "files";
      applyLayout();
      loadFiles();
    });
  }
  if (btnSecApps) {
    btnSecApps.addEventListener("click", () => {
      if (!layout.split) {
        layout.split = true;
      }
      layout.secondary = "apps";
      writeLayout();
      mode = "apps";
      applyLayout();
      loadApps().then(() => { if (activeAppId) openApp(activeAppId); });
    });
  }

  window.addEventListener("resize", () => {
    applyLayout();
    if (!isNarrow()) closeNav();
  });

  // ---- Realtime: Socket.IO push (2026-10-14) with HTTP polling fallback ----
  let rtSocket = null;
  let rtJoined = null;
  const POLL_FAST = 1500, POLL_SLOW = 30000;
  function setPoll(ms) {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(() => fetchMessages(false), ms);
  }
  function rtJoin() {
    if (!rtSocket || !rtSocket.connected) return;
    const session = activeSession;
    rtSocket.timeout(8000).emit("join", { session, after: lastId }, (err, ack) => {
      if (err || !ack || !ack.ok) {
        rtJoined = null; setPoll(POLL_FAST);
        statusDot.title = "Live (poll; socket join failed)";
        return;
      }
      if (session !== activeSession) return;
      rtJoined = session;
      if (ack.messages && ack.messages.length) ingestMessages(ack.messages, false);
      if (!ack.history_hidden) fetchMessages(false); // close any gap with the initial page load
      setPoll(POLL_SLOW); // safety net only
      statusDot.style.color = "var(--ok)";
      statusDot.title = "Live (socket)";
    });
  }
  function ensureSocket() {
    if (rtSocket || typeof window.io !== "function") return rtSocket;
    rtSocket = window.io({
      path: "/socket.io", withCredentials: true, transports: ["websocket", "polling"],
      reconnection: true, reconnectionDelay: 1000, reconnectionDelayMax: 15000,
      randomizationFactor: 0.5, timeout: 10000,
    });
    rtSocket.on("connect", () => rtJoin());
    rtSocket.on("disconnect", () => {
      rtJoined = null;
      if (!chatView.classList.contains("hidden")) setPoll(POLL_FAST);
      statusDot.style.color = "var(--warn, #f5a524)";
      statusDot.title = "Socket reconnecting (poll on)";
    });
    rtSocket.on("connect_error", () => {
      rtJoined = null;
      if (!chatView.classList.contains("hidden")) setPoll(POLL_FAST);
      statusDot.title = "Live (poll; socket unavailable)";
    });
    rtSocket.on("message", (d) => {
      if (!d || d.session !== activeSession) return;
      ingestMessages(d.messages || [], false);
    });
    rtSocket.on("status", (d) => {
      if (d && d.session === "replit" && activeSession === "replit" && typeof renderReplitStatus === "function") {
        renderReplitStatus(d.data || {});
      }
    });
    rtSocket.on("auth_expired", () => { try { rtSocket.disconnect(); } catch (_) {} fetchMessages(false); });
    window.__nlRt = { get socket() { return rtSocket; }, get joined() { return rtJoined; }, get lastId() { return lastId; } };
    return rtSocket;
  }

  function stopRealtime() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
    if (presenceTimer) clearInterval(presenceTimer);
    presenceTimer = null;
    if (eventSource) {
      try { eventSource.close(); } catch (_) {}
      eventSource = null;
    }
    if (rtSocket && rtSocket.connected && rtJoined) { try { rtSocket.emit("leave", {}); } catch (_) {} }
    rtJoined = null;
  }

  function startRealtime() {
    stopRealtime();
    setPoll(POLL_FAST); // until the socket confirms the join
    statusDot.title = "Live (poll)";
    const s = ensureSocket();
    if (s) {
      if (s.connected) rtJoin(); else if (!s.active) s.connect();
    }
  }

  function rtWake() {
    if (chatView.classList.contains("hidden")) return;
    fetchMessages(false);
    if (rtSocket && !rtSocket.connected) { try { rtSocket.connect(); } catch (_) {} }
  }
  // Phone woke / app reopened / network back: reconnect now instead of waiting out backoff.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") rtWake();
  });
  window.addEventListener("focus", rtWake);
  window.addEventListener("online", rtWake);
  window.addEventListener("pageshow", rtWake);

  function formatWakeTs(ts) {
    if (!ts) return "never";
    try {
      const d = new Date(ts);
      if (Number.isNaN(d.getTime())) return String(ts);
      return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
    } catch (_) {
      return String(ts);
    }
  }

  function mapPresenceUi(p) {
    const raw = (p && p.status) || "offline";
    const q = (p && typeof p.queue_depth === "number") ? p.queue_depth : 0;
    const wakeTs = p && p.last_wake_ts;
    let ageMs = Infinity;
    if (wakeTs) {
      const t = Date.parse(wakeTs);
      if (!Number.isNaN(t)) ageMs = Date.now() - t;
    }
    // Spec §12: Online / Working / Idle / Waking / Offline — derive from API without changing it
    let ui = "offline";
    if (raw === "offline") ui = "offline";
    else if (ageMs < 15000 && q === 0) ui = "waking";
    else if (q > 0 || raw === "degraded") ui = "working";
    else if (raw === "online") ui = "online";
    else ui = "idle";
    return { ui, q, wake: formatWakeTs(wakeTs), raw };
  }

  function renderPresence(p) {
    if (!presenceChip || !presenceLabel) return;
    const mapped = mapPresenceUi(p);
    const ui = mapped.ui;
    presenceChip.classList.remove(
      "status-online", "status-degraded", "status-offline",
      "status-working", "status-waking", "status-idle"
    );
    presenceChip.classList.add("status-" + ui);
    const short = {
      online: "Online",
      working: "Working",
      waking: "Waking",
      idle: "Idle",
      offline: "Offline",
    }[ui] || "Offline";
    const narrow = typeof window !== "undefined" && window.matchMedia && window.matchMedia("(max-width: 767px)").matches;
    presenceLabel.textContent = narrow
      ? short
      : `Morc · ${short}` + (mapped.q ? ` · q${mapped.q}` : "");
    presenceChip.title = (p && p.detail)
      ? String(p.detail)
      : `Morc ${short}` + (mapped.wake ? ` · wake ${mapped.wake}` : "") + (mapped.q ? ` · q${mapped.q}` : "");
    if (statusDot) {
      statusDot.dataset.presence = ui;
      statusDot.textContent = ui === "offline" ? "×" : ui === "waking" ? "◌" : ui === "idle" ? "○" : "●";
      statusDot.title = presenceChip.title;
    }
    // Reflect Morc presence onto matching roster row if present
    try {
      document.querySelectorAll(".roster-bot").forEach((el) => {
        el.classList.remove("status-online", "status-working", "status-waking", "status-idle", "status-offline", "status-degraded");
        const id = (el.dataset.id || "").toLowerCase();
        if (id.includes("morc") || id === "chief" || id.includes("chief")) {
          el.classList.add("status-" + ui);
          const st = el.querySelector(".roster-bot__state");
          if (st && !el.classList.contains("active")) st.textContent = short;
          else if (st && el.classList.contains("active")) st.textContent = short;
        }
      });
    } catch (_) { /* ignore */ }
  }

  function kindLabel(kind) {
    const map = {
      "pending.notify": "Notify",
      "pending.ask": "Ask pending",
      "pending.upload": "Upload",
      unanswered_ask: "Ask Morc",
      scratch_accept: "Accept scratch",
      wake_failure: "Wake fail",
      task: "Task",
    };
    return map[kind] || kind || "Item";
  }

  function renderInbox(items) {
    inboxItems = Array.isArray(items) ? items : [];
    const count = inboxItems.length;
    if (inboxBadge) {
      inboxBadge.textContent = String(count);
      inboxBadge.classList.toggle("hidden", false);
      inboxBadge.classList.toggle("zero", count === 0);
    }
    if (!inboxList) return;
    inboxList.innerHTML = "";
    if (inboxEmpty) inboxEmpty.classList.toggle("hidden", count > 0);
    inboxItems.forEach((it) => {
      const li = document.createElement("li");
      li.className = "inbox-item";
      li.dataset.id = it.id || "";
      const title = document.createElement("p");
      title.className = "inbox-item-title";
      title.textContent = it.title || "(no title)";
      const meta = document.createElement("p");
      meta.className = "inbox-item-meta";
      meta.textContent = `${kindLabel(it.kind)} · ${formatWakeTs(it.ts)}`;
      const actions = document.createElement("div");
      actions.className = "inbox-item-actions";

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "ghost";
      openBtn.textContent = "Open";
      openBtn.addEventListener("click", () => openInboxItem(it));

      const handledBtn = document.createElement("button");
      handledBtn.type = "button";
      handledBtn.className = "accent-btn";
      handledBtn.textContent = "Handled";
      handledBtn.addEventListener("click", () => mutateInbox(it.id, "handled"));

      const dismissBtn = document.createElement("button");
      dismissBtn.type = "button";
      dismissBtn.className = "ghost";
      dismissBtn.textContent = "Dismiss";
      dismissBtn.addEventListener("click", () => mutateInbox(it.id, "dismiss"));

      actions.appendChild(openBtn);
      if (it.kind === "unanswered_ask" || it.kind === "pending.ask" || it.kind === "scratch_accept") {
        const askBtn = document.createElement("button");
        askBtn.type = "button";
        askBtn.className = "ghost";
        askBtn.textContent = "Ask Morc";
        askBtn.addEventListener("click", () => {
          openInboxItem(it);
          if (typeof btnAsk !== "undefined" && btnAsk && !btnAsk.disabled) {
            setMode("files");
            askBox.classList.remove("hidden");
            askMessage.focus();
          } else {
            setMode("chat");
            if (activeSession !== "morc") openRoom("morc");
            composeInput.focus();
          }
        });
        actions.appendChild(askBtn);
      }
      actions.appendChild(handledBtn);
      actions.appendChild(dismissBtn);

      li.appendChild(title);
      li.appendChild(meta);
      li.appendChild(actions);
      inboxList.appendChild(li);
    });
  }

  async function openInboxItem(it) {
    const href = String((it && it.href) || "");
    if (href.startsWith("#files/")) {
      const fid = href.slice("#files/".length);
      setMode("files");
      await loadFiles();
      const f = files.find((x) => x.id === fid);
      if (f) openFile(f);
      return;
    }
    if (href.startsWith("#task/")) {
      const tid = href.slice("#task/".length);
      try {
        const r = await fetch(`/api/tasks/${encodeURIComponent(tid)}`, { credentials: "include" });
        if (r.status === 401) return showAuth();
        if (r.ok) {
          const d = await r.json();
          const t = d.task || {};
          showToast(`Task: ${(t.title || tid).slice(0, 80)}`);
          if (t.body) {
            // surface body in compose for quick follow-up
            setMode("chat");
            composeInput.value = `Re: task — ${t.title || ""}\n\n${t.body || ""}`.slice(0, 4000);
            composeInput.focus();
          }
        }
      } catch (_) {}
      return;
    }
    if (href.startsWith("#scratch/")) {
      const sid = href.slice("#scratch/".length);
      setMode("files");
      try {
        const r = await fetch(`/api/scratch/${encodeURIComponent(sid)}`, { credentials: "include" });
        if (r.ok) {
          const d = await r.json();
          const meta = d.meta || {};
          const content = d.content != null ? d.content : (d.preview || "");
          const name = meta.name || sid;
          showEditor(name, content, meta.file_id || null, sid);
          setScratchStatus(`Opened scratch ${sid}`);
          loadScratchDiff({ autoShow: true });
        }
      } catch (_) {}
      return;
    }
    setMode("chat");
    openRoom((it && it.session_id) || "morc");
  }

  // Every room change goes through selectBot so messages, cursor, socket and brief switch together.
  function openRoom(id) {
    selectBot(rosterBotsById[id] || { id, title: id === "morc" ? "Chief of Staff (Morc)" : id });
    startPresencePoll(); // selectBot's realtime restart stops it
  }

  async function mutateInbox(id, action) {
    if (!id) return;
    try {
      const endpoint = action === "handled" ? "/api/inbox/handled" : "/api/inbox/dismiss";
      const r = await fetch(endpoint, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      if (r.status === 401) return showAuth();
      await refreshPresenceAndInbox();
    } catch (_) {}
  }

  async function refreshPresenceAndInbox() {
    try {
      const [pr, ir] = await Promise.all([
        fetch("/api/presence", { credentials: "include" }),
        fetch("/api/inbox", { credentials: "include" }),
      ]);
      if (pr.status === 401 || ir.status === 401) return showAuth();
      if (pr.ok) renderPresence(await pr.json());
      if (ir.ok) {
        const d = await ir.json();
        renderInbox(d.items || []);
      }
    } catch (_) {
      renderPresence({ status: "offline", last_wake_ts: null, queue_depth: 0, detail: "Presence unreachable" });
    }
  }

  function startPresencePoll() {
    if (presenceTimer) clearInterval(presenceTimer);
    presenceTimer = setInterval(refreshPresenceAndInbox, 8000);
  }

  if (inboxToggle) {
    inboxToggle.addEventListener("click", () => {
      inboxOpen = !inboxOpen;
      inboxPanel.classList.toggle("hidden", !inboxOpen);
      inboxToggle.classList.toggle("open", inboxOpen);
      if (inboxOpen) refreshPresenceAndInbox();
    });
  }
  if (inboxRefresh) {
    inboxRefresh.addEventListener("click", () => refreshPresenceAndInbox());
  }

  async function checkAuth() {
    try {
      const r = await fetch("/api/me", { credentials: "include" });
      const d = await r.json();
      if (d.authenticated) showApp();
      else {
        showAuth();
        updateAuthMethod();
      }
    } catch {
      showAuth();
      authError.textContent = "Cannot reach bridge server.";
    }
  }

  async function updateAuthMethod() {
    try {
      const r = await fetch("/api/auth/method", { credentials: "include" });
      const d = await r.json();
      const enabled = !!d.totp_enabled;
      authMethods.classList.toggle("hidden", !enabled);
      // Keep a method the user picked by hand (e.g. PIN) across re-renders of the sign-in view.
      const picked = window.__nlAuthPicked;
      selectAuthMethod(enabled ? (picked || "totp") : "pin");
    } catch (_) {}
  }

  function selectAuthMethod(method) {
    const useTotp = method === "totp";
    pinInput.dataset.method = useTotp ? "totp" : "pin";
    pinInput.value = "";
    pinInput.maxLength = useTotp ? 12 : 6;
    // Recovery codes contain letters, so the numeric keypad/pattern only fits PIN mode.
    pinInput.setAttribute("inputmode", useTotp ? "text" : "numeric");
    if (useTotp) pinInput.removeAttribute("pattern");
    else pinInput.setAttribute("pattern", "[0-9]*");
    pinInput.placeholder = useTotp ? "Authenticator code" : "6-digit PIN";
    authHelp.textContent = useTotp
      ? "Enter the code from Google, LastPass, or another authenticator app. A recovery code also works."
      : "Enter the temporary 6-digit PIN from Nullink chat.";
    authMethodTotp.classList.toggle("active", useTotp);
    authMethodPin.classList.toggle("active", !useTotp);
    authMethodTotp.setAttribute("aria-selected", String(useTotp));
    authMethodPin.setAttribute("aria-selected", String(!useTotp));
    authError.textContent = "";
    pinInput.focus();
  }

  authMethodTotp.addEventListener("click", () => { window.__nlAuthPicked = "totp"; selectAuthMethod("totp"); });
  authMethodPin.addEventListener("click", () => { window.__nlAuthPicked = "pin"; selectAuthMethod("pin"); });

  pinInput.addEventListener("input", () => {
    if (pinInput.dataset.method === "totp") {
      pinInput.value = pinInput.value.replace(/[^0-9A-Za-z-]/g, "").slice(0, 12).toUpperCase();
    } else {
      pinInput.value = pinInput.value.replace(/\D/g, "").slice(0, 6);
    }
    authError.textContent = "";
  });

  pinForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const pin = pinInput.value.trim();
    const isRecovery = /^[A-Z2-7]{5}-[A-Z2-7]{5}$/i.test(pin);
    if (!(/^\d{6}$/.test(pin) || (pinInput.dataset.method === "totp" && isRecovery))) {
      authError.textContent = pinInput.dataset.method === "totp"
        ? "Enter a 6-digit authenticator code or recovery code."
        : "Enter a 6-digit PIN.";
      return;
    }
    authError.textContent = "";
    try {
      const r = await fetch("/api/auth/verify", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: pin }),
      });
      const d = await r.json();
      if (!r.ok) {
        authError.textContent = d.message || "Login failed.";
        return;
      }
      pinInput.value = "";
      showApp();
    } catch {
      authError.textContent = "Network error.";
    }
  });

  function hasUnsavedWork() {
    const vaultDraft = vaultDirty && !!(vaultTitleInput.value.trim() || vaultBodyInput.value.trim());
    const gh = window.NLGitHub;
    return (editorOpen && editor.value !== savedContent) || vaultDraft || !!(gh && gh.dirty && gh.dirty());
  }

  async function signOut(url, btn) {
    if (hasUnsavedWork() && !window.confirm("You have unsaved changes. Sign out and discard them?")) return;
    btn.disabled = true;
    try {
      const r = await fetch(url, { method: "POST", credentials: "include" });
      if (!r.ok && r.status !== 401) { // 401: already signed out
        const d = await r.json().catch(() => ({}));
        throw new Error(d.message || d.error || `HTTP ${r.status}`);
      }
    } catch (e) {
      showToast(`Sign out failed (${(e && e.message) || "network error"}). You are still signed in. Please try again.`, 8000);
      return;
    } finally {
      btn.disabled = false;
    }
    showAuth();
    location.replace("/"); // a fresh page keeps nothing from the old session
  }

  logoutBtn.addEventListener("click", () => signOut("/api/auth/logout", logoutBtn));

  if (logoutAllBtn) {
    logoutAllBtn.addEventListener("click", () => {
      if (!window.confirm("Sign out of Nullink on every device and browser?")) return;
      return signOut("/api/auth/logout-all", logoutAllBtn);
    });
  }

  // Sensitive actions need a fresh code (step-up) if login was > 5 minutes ago.
  async function stepUpFetch(url, opts) {
    let r = await fetch(url, opts);
    if (r.status !== 403) return r;
    const d = await r.clone().json().catch(() => ({}));
    if (d.error !== "step_up_required") return r;
    const code = (window.prompt("Confirm it's you: enter your authenticator code, a recovery code, or a fresh PIN.") || "").trim();
    if (!code) return r;
    const s = await fetch("/api/auth/stepup", {
      method: "POST", credentials: "include", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: code.toUpperCase() }),
    });
    if (!s.ok) return s;
    return fetch(url, opts);
  }

  async function refreshSecurity() {
    securityError.textContent = "";
    const r = await fetch("/api/auth/method", { credentials: "include" });
    const d = await r.json();
    securityStatus.textContent = d.totp_enabled
      ? `Authenticator and PIN login enabled · ${d.recovery_codes_remaining} recovery codes remaining`
      : "Authenticator login is not enabled.";
    securityStart.classList.toggle("hidden", !!d.totp_enabled);
    securityDisable.classList.toggle("hidden", !d.totp_enabled);
    securityEnroll.classList.add("hidden");
    securityRecovery.classList.add("hidden");
  }

  securityBtn.addEventListener("click", async () => {
    securityModal.classList.remove("hidden");
    try { await refreshSecurity(); } catch (_) { securityError.textContent = "Could not load security settings."; }
  });
  securityClose.addEventListener("click", () => securityModal.classList.add("hidden"));
  securityModal.addEventListener("click", (e) => {
    if (e.target === securityModal) securityModal.classList.add("hidden");
  });

  totpStart.addEventListener("click", async () => {
    securityError.textContent = "";
    const r = await stepUpFetch("/api/auth/totp/setup", {
      method: "POST", credentials: "include", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ account: "owner" }),
    });
    const d = await r.json();
    if (!r.ok) return securityError.textContent = d.message || "Could not start setup.";
    totpAccount.textContent = d.account;
    totpSecret.textContent = d.secret.match(/.{1,4}/g).join(" ");
    securityStart.classList.add("hidden");
    securityEnroll.classList.remove("hidden");
    totpConfirmCode.focus();
  });

  totpConfirmCode.addEventListener("input", () => {
    totpConfirmCode.value = totpConfirmCode.value.replace(/\D/g, "").slice(0, 6);
  });
  totpConfirm.addEventListener("click", async () => {
    securityError.textContent = "";
    const r = await stepUpFetch("/api/auth/totp/confirm", {
      method: "POST", credentials: "include", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: totpConfirmCode.value }),
    });
    const d = await r.json();
    if (!r.ok) return securityError.textContent = d.message || "Code did not match.";
    recoveryCodes.textContent = d.recovery_codes.join("\n");
    securityEnroll.classList.add("hidden");
    securityRecovery.classList.remove("hidden");
    securityStatus.textContent = "Authenticator login enabled alongside PIN login.";
  });

  recoveryCopy.addEventListener("click", async () => {
    await navigator.clipboard.writeText(recoveryCodes.textContent);
    recoveryCopy.textContent = "Copied";
  });

  totpDisableCode.addEventListener("input", () => {
    totpDisableCode.value = totpDisableCode.value.replace(/\D/g, "").slice(0, 6);
  });
  totpDisable.addEventListener("click", async () => {
    securityError.textContent = "";
    const r = await stepUpFetch("/api/auth/totp/disable", {
      method: "POST", credentials: "include", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: totpDisableCode.value }),
    });
    const d = await r.json();
    if (!r.ok) return securityError.textContent = d.message || "Could not disable authenticator login.";
    totpDisableCode.value = "";
    await refreshSecurity();
  });

  const ROSTER_COLLAPSE_KEY = "nullink.roster.collapsed";

  function readCollapsedMap() {
    try {
      const raw = localStorage.getItem(ROSTER_COLLAPSE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }

  function writeCollapsedMap(map) {
    try {
      localStorage.setItem(ROSTER_COLLAPSE_KEY, JSON.stringify(map));
    } catch { /* ignore */ }
  }

  const rosterBotsById = {};
  function updateSiteLink(id) {
    const a = document.getElementById("chat-site-link");
    if (!a) return;
    const b = rosterBotsById[id];
    const ok = b && b.site_link && /^https:\/\//i.test(String(b.url || ""));
    a.classList.toggle("hidden", !ok);
    if (ok) {
      a.href = b.url;
      a.textContent = b.site_label || `Open ${b.title || b.id} site ↗`;
      a.title = b.url;
    }
  }

  function selectBot(bot) {
    if (!bot || !bot.id) return;
    activeSession = bot.id;
    chatTitle.textContent = bot.title || bot.id;
    updateSiteLink(bot.id);
    syncReplitStatus();
    rosterRoot.querySelectorAll(".roster-bot").forEach((el) => {
      el.classList.toggle("active", el.dataset.id === bot.id);
    });
    resetChat();
    fetchMessages(true).then(() => { messagesEl.scrollTop = messagesEl.scrollHeight; });
    startRealtime();
    loadSessionMemory(bot.id);
    if (isNarrow()) {
      closeTools();
      if (mode !== "chat") setMode("chat", { keepNav: true, skipFocus: true });
      closeNav();
      syncBottomNav();
    }
  }

  function renderRoster(categories) {
    const collapsedMap = readCollapsedMap();
    rosterRoot.innerHTML = "";
    (categories || []).forEach((cat) => {
      const details = document.createElement("details");
      details.className = "roster-category";
      details.dataset.catId = cat.id;
      const preferCollapsed = Object.prototype.hasOwnProperty.call(collapsedMap, cat.id)
        ? !!collapsedMap[cat.id]
        : (isNarrow() ? true : !!cat.collapsed);
      details.open = !preferCollapsed;

      const summary = document.createElement("summary");
      summary.className = "roster-cat-header";
      summary.innerHTML = `<span class="roster-chevron" aria-hidden="true"></span><span class="roster-cat-title"></span>`;
      summary.querySelector(".roster-cat-title").textContent = cat.title || cat.id;
      details.appendChild(summary);

      const list = document.createElement("ul");
      list.className = "roster-bots";
      const bots = cat.bots || [];
      if (!bots.length) {
        const empty = document.createElement("li");
        empty.className = "roster-empty";
        empty.textContent = cat.id === "third-party"
          ? "No 3rd-party AIs linked yet"
          : "No bots in this category";
        list.appendChild(empty);
      } else {
        bots.forEach((bot) => {
          if (bot && bot.id) rosterBotsById[bot.id] = bot;
          const li = document.createElement("li");
          li.className = "roster-bot";
          li.dataset.id = bot.id;
          const dot = document.createElement("span");
          dot.className = "roster-bot__dot";
          dot.setAttribute("aria-hidden", "true");
          const text = document.createElement("span");
          text.className = "roster-bot__text";
          const name = document.createElement("span");
          name.className = "roster-bot__name";
          name.textContent = bot.title || bot.id;
          const state = document.createElement("span");
          state.className = "roster-bot__state";
          const isActive = bot.id === activeSession;
          state.textContent = isActive ? "Active" : (bot.subtitle || bot.state || "Session");
          text.appendChild(name);
          text.appendChild(state);
          li.appendChild(dot);
          li.appendChild(text);
          if (isActive) li.classList.add("active");
          li.addEventListener("click", () => selectBot(bot));
          list.appendChild(li);
        });
      }
      details.appendChild(list);

      details.addEventListener("toggle", () => {
        const map = readCollapsedMap();
        map[cat.id] = !details.open;
        writeCollapsedMap(map);
      });

      rosterRoot.appendChild(details);
    });
  }

  async function loadSessions() {
    try {
      const r = await fetch("/api/sessions", { credentials: "include" });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (d.default_session && !activeSession) {
        activeSession = d.default_session;
      }
      const categories = d.categories || [];
      if (categories.length) {
        renderRoster(categories);
        const flat = d.sessions || [];
        const cur = flat.find((s) => s.id === activeSession) || flat[0];
        if (cur) {
          chatTitle.textContent = cur.title || cur.id;
          if (cur.id !== activeSession) {
            activeSession = cur.id;
            resetChat(); // messages already requested belong to the previous room
            fetchMessages(true);
            startRealtime();
            startPresencePoll();
          }
          updateSiteLink(activeSession);
          syncReplitStatus();
        }
      } else {
        // backward compat: flat sessions only
        renderRoster([{
          id: "sessions",
          title: "Sessions",
          collapsed: false,
          bots: (d.sessions || []).map((s) => ({ id: s.id, title: s.title })),
        }]);
      }
      loadSessionMemory(activeSession);
    } catch { /* ignore */ }
  }

  // ---- Labels ----
  async function loadLabels() {
    try {
      const r = await fetch("/api/labels", { credentials: "include" });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      labels = d.labels || [];
      renderLabels();
    } catch { /* ignore */ }
  }

  function renderLabels() {
    labelChips.innerHTML = "";
    const all = document.createElement("button");
    all.type = "button";
    all.className = "chip all" + (labelFilterSet.size === 0 ? " active" : "");
    all.textContent = "All";
    all.addEventListener("click", () => {
      labelFilterSet.clear();
      renderLabels();
      loadFiles();
    });
    labelChips.appendChild(all);

    labels.forEach((l) => {
      const b = document.createElement("button");
      b.type = "button";
      b.dataset.id = l.id;
      b.className = "chip" + (labelFilterSet.has(l.id) ? " active" : "");
      b.title = "Click to filter (multi-select). Right-click to delete.";
      const dot = document.createElement("span");
      dot.className = "dot";
      if (l.color) dot.style.background = l.color;
      b.appendChild(dot);
      b.appendChild(document.createTextNode(l.name));
      b.addEventListener("click", () => {
        if (labelFilterSet.has(l.id)) labelFilterSet.delete(l.id);
        else labelFilterSet.add(l.id);
        renderLabels();
        loadFiles();
      });
      b.addEventListener("contextmenu", async (ev) => {
        ev.preventDefault();
        if (!confirm(`Delete label "${l.name}"?`)) return;
        const r = await fetch(`/api/labels/${encodeURIComponent(l.id)}`, {
          method: "DELETE",
          credentials: "include",
        });
        if (r.ok) {
          labelFilterSet.delete(l.id);
          await loadLabels();
          await loadFiles();
        }
      });
      labelChips.appendChild(b);
    });
  }

  newLabelForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = newLabelName.value.trim();
    if (!name) return;
    const colors = ["#6ea8fe", "#8b7cf7", "#3dd68c", "#f5a524", "#ff6b7a", "#45d1e6"];
    const color = colors[labels.length % colors.length];
    const r = await fetch("/api/labels", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, color }),
    });
    if (r.status === 401) return showAuth();
    if (r.ok) {
      newLabelName.value = "";
      await loadLabels();
    }
  });

  // ---- Files ----
  async function loadFiles() {
    try {
      let url = "/api/files";
      // server filters single label; client intersects multi
      const r = await fetch(url, { credentials: "include" });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      files = d.files || [];
      if (labelFilterSet.size > 0) {
        files = files.filter((f) => {
          const labs = f.labels || [];
          for (const id of labelFilterSet) {
            if (labs.includes(id)) return true;
          }
          return false;
        });
      }
      renderFiles();
      // Flag for scripts that load after this first fetch completes (files-manager.js checks it at init).
      if (window.NL) window.NL.filesLoaded = true;
      document.dispatchEvent(new CustomEvent("nl:files-loaded"));
    } catch { /* ignore */ }
  }

  function formatSize(n) {
    if (n == null) return "";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(1) + " MB";
  }

  function renderFiles() {
    fileList.innerHTML = "";
    if (!files.length) {
      const li = document.createElement("li");
      li.style.cursor = "default";
      li.textContent = "No files yet";
      fileList.appendChild(li);
      return;
    }
    files
      .slice()
      .sort((a, b) => (b.updated_at || "").localeCompare(a.updated_at || ""))
      .forEach((f) => {
        const li = document.createElement("li");
        li.dataset.id = f.id;
        if (f.id === activeFileId) li.classList.add("active");
        const name = document.createElement("span");
        name.className = "fname";
        name.textContent = f.name;
        const meta = document.createElement("span");
        meta.className = "fmeta";
        meta.textContent = formatSize(f.size);
        li.appendChild(name);
        li.appendChild(meta);
        li.addEventListener("click", () => openFile(f));
        fileList.appendChild(li);
      });
  }

  function isProbablyText(name) {
    const n = String(name || "").toLowerCase();
    return /\.(txt|md|markdown|csv|json|jsonl|ya?ml|toml|ini|cfg|conf|log|html?|css|jsx?|tsx?|py|sh|bash|zsh|sql|xml|rst|ps1|psm1|psd1|vb|vbs|bas|cls|frm|bat|cmd|c|h|cpp|hpp|cs|java|go|rs|rb|php|pl|pm|r|lua|kt|swift|m|mm|vue|svelte|scss|sass|less|tf|proto|gradle|cmake|mk|dockerfile|gitignore|dockerignore|svg)$/.test(n)
      || !n.includes(".");
  }

  async function openFile(f) {
    setMode("files");
    if (isNarrow()) closeNav();
    if (!isProbablyText(f.name)) {
      // download binary
      window.open(`/api/files/${encodeURIComponent(f.id)}/download`, "_blank");
      return;
    }
    const gen = editorGen;
    try {
      const r = await fetch(`/api/files/${encodeURIComponent(f.id)}/content`, { credentials: "include" });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (gen !== editorGen) return; // another document was opened, or the session ended
      if (!r.ok) {
        alert(d.message || d.error || "Cannot open file");
        return;
      }
      // Reloading the same file keeps its scratch; any other file starts without one.
      showEditor(d.name || f.name, d.content || "", f.id, f.id === activeFileId ? scratchId : null);
      editorVersion = d.sha256 || null;
      renderFiles();
    } catch {
      alert("Failed to load file");
    }
  }

  // Changed-since-open check (ed1): sha256 of the file as it was when opened / last saved.
  let editorVersion = null;

  function setScratch(sid) {
    scratchId = sid || null;
    if (!scratchId) scratchMtime = null;
    [btnPull, btnAccept, btnReject, btnDiff].forEach((b) => { if (b) b.disabled = !scratchId; });
  }

  // sid: the scratch that belongs to this document, if any. Anything else is dropped.
  function showEditor(name, content, fileId, sid) {
    editorGen++;
    document.dispatchEvent(new CustomEvent("nl:editor-open", { detail: { fileId: fileId || null } }));
    editorOpen = true;
    activeFileId = fileId || null;
    editorVersion = null;
    savedContent = content;
    editor.value = content;
    editorFilename.textContent = name || "untitled.txt";
    editorEmpty.classList.add("hidden");
    editorWrap.classList.remove("hidden");
    btnSave.disabled = false;
    btnPreview.disabled = false;
    btnAsk.disabled = false;
    btnDownload.disabled = !fileId;
    setScratch(sid);
    updateDirty();
    updateGutter();
    editorMeta.textContent = `${lineCount(content)} lines`;
    scratchStatus.classList.add("hidden");
    hideDiffPanel();
  }

  function lineCount(text) {
    if (!text) return 0;
    return text.split("\n").length;
  }

  function updateGutter() {
    const n = lineCount(editor.value);
    let s = "";
    for (let i = 1; i <= Math.max(n, 1); i++) s += i + "\n";
    gutter.textContent = s;
    gutter.scrollTop = editor.scrollTop;
  }

  function updateDirty() {
    const dirty = editor.value !== savedContent;
    editorDirty.classList.toggle("hidden", !dirty);
    editorMeta.textContent = `${lineCount(editor.value)} lines` + (dirty ? " · unsaved" : "");
  }

  editor.addEventListener("input", () => {
    updateGutter();
    updateDirty();
  });
  editor.addEventListener("scroll", () => {
    gutter.scrollTop = editor.scrollTop;
  });
  editor.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "s") {
      e.preventDefault();
      saveFile();
    }
    if (e.key === "Tab") {
      e.preventDefault();
      const start = editor.selectionStart;
      const end = editor.selectionEnd;
      const v = editor.value;
      editor.value = v.slice(0, start) + "  " + v.slice(end);
      editor.selectionStart = editor.selectionEnd = start + 2;
      updateGutter();
      updateDirty();
    }
  });

  async function saveFile() {
    if (!editorOpen) return;
    const gen = editorGen;
    const body = {
      content: editor.value,
      name: editorFilename.textContent,
    };
    if (activeFileId) {
      body.id = activeFileId;
      if (editorVersion) body.base_sha256 = editorVersion;
    } else {
      const labs = labelFilterSet.size ? [...labelFilterSet] : ["inbox"];
      body.labels = labs;
      if (scratchId) body.scratch_id = scratchId; // link the scratch to the file being created
    }
    const post = () => fetch("/api/files/save", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    let r = await post();
    if (r.status === 401) return showAuth();
    if (r.status === 409) {
      const other = gen !== editorGen; // the editor has moved on to another document
      const overwrite = confirm(`${other ? `"${body.name}"` : "This file"} changed on the server since you opened it.\n\n` +
        "OK: overwrite it with your version.\nCancel: " + (other ? "leave the server version as it is." : "choose whether to reload the server version."));
      if (overwrite) {
        body.force = true;
        r = await post();
      } else {
        if (!other && confirm("Reload the server version? Your unsaved edits will be discarded.\n\nCancel keeps editing (nothing is saved).")) {
          const keepId = activeFileId;
          await openFile({ id: keepId, name: editorFilename.textContent });
          setScratchStatus("Reloaded the server version.");
        }
        return;
      }
    }
    const d = await r.json();
    if (!r.ok) {
      alert(d.message || d.error || "Save failed");
      return;
    }
    if (gen !== editorGen) { // the editor shows another document now; leave its state alone
      showToast(`Saved ${d.file.name}.`);
      await loadFiles();
      return;
    }
    activeFileId = d.file.id;
    editorVersion = d.sha256 || null;
    savedContent = body.content; // not editor.value: text typed during the request was not sent
    editorFilename.textContent = d.file.name;
    btnDownload.disabled = false;
    updateDirty();
    await loadFiles();
    setScratchStatus("Saved.");
  }

  btnSave.addEventListener("click", saveFile);

  btnNewFile.addEventListener("click", () => {
    const name = prompt("New file name", "untitled.txt");
    if (!name) return;
    showEditor(name, "", null);
    setMode("files");
  });

  btnDownload.addEventListener("click", () => {
    if (!activeFileId) return;
    window.open(`/api/files/${encodeURIComponent(activeFileId)}/download`, "_blank");
  });

  uploadInput.addEventListener("change", async () => {
    const list = uploadInput.files ? Array.from(uploadInput.files) : [];
    uploadInput.value = "";
    if (!list.length) return;
    const fd = new FormData();
    for (const f of list) fd.append("file", f);
    fd.append("last_modified", list.map((f) => f.lastModified || "").join(","));
    const labs = labelFilterSet.size ? [...labelFilterSet] : ["inbox"];
    fd.append("labels", labs.join(","));
    try {
      setScratchStatus(`Uploading ${list.length} file(s)…`);
      const r = await fetch("/api/files/upload", {
        method: "POST",
        credentials: "include",
        body: fd,
      });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (!r.ok) {
        alert(d.message || d.error || "Upload failed");
        return;
      }
      setMode("files");
      await loadFiles();
      const saved = d.files || (d.file ? [d.file] : []);
      const n = d.count || saved.length || list.length;
      let msg = `Uploaded ${n} file(s)`;
      if (d.errors && d.errors.length) msg += ` (${d.errors.length} skipped)`;
      setScratchStatus(msg);
      if (saved.length === 1 && isProbablyText(saved[0].name)) openFile(saved[0]);
    } catch {
      alert("Upload network error");
    }
  });

  function setScratchStatus(msg) {
    scratchStatus.textContent = msg;
    scratchStatus.classList.remove("hidden");
  }

  async function doPreview() {
    if (!editorOpen) return null;
    const gen = editorGen;
    const r = await fetch("/api/files/preview", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        content: editor.value,
        file_id: activeFileId,
        name: editorFilename.textContent,
        scratch_id: scratchId || undefined,
      }),
    });
    if (r.status === 401) { showAuth(); return null; }
    const d = await r.json();
    if (!r.ok) {
      alert(d.message || d.error || "Preview failed");
      return null;
    }
    if (gen !== editorGen) return null; // another document was opened meanwhile
    setScratch(d.scratch.scratch_id);
    setScratchStatus(`Preview scratch: ${d.scratch.path} (${d.scratch.line_count} lines) — Morc not notified`);
    loadScratchDiff({ autoShow: true });
    return d.scratch;
  }

  btnPreview.addEventListener("click", () => doPreview());

  btnAsk.addEventListener("click", () => {
    askBox.classList.remove("hidden");
    askMessage.focus();
  });
  askCancel.addEventListener("click", () => {
    askBox.classList.add("hidden");
  });
  askSend.addEventListener("click", async () => {
    if (!editorOpen) return;
    // ensure preview first
    const prev = await doPreview();
    if (!prev) return;
    const gen = editorGen;
    const r = await fetch("/api/files/ask-morc", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scratch_id: scratchId,
        content: editor.value,
        file_id: activeFileId,
        name: editorFilename.textContent,
        message: askMessage.value.trim(),
        labels: labelFilterSet.size ? [...labelFilterSet] : undefined,
      }),
    });
    if (r.status === 401) return showAuth();
    const d = await r.json();
    if (!r.ok) {
      alert(d.message || d.error || "Ask Morc failed");
      return;
    }
    if (gen === editorGen) setScratch(d.scratch.scratch_id);
    askBox.classList.add("hidden");
    askMessage.value = "";
    setScratchStatus(`Asked Morc · scratch ${d.scratch.path} (${d.scratch.line_count} lines)`);
    loadScratchDiff({ autoShow: false });
    // jump to chat so John sees the ask
    setMode("chat");
  });

  btnPull.addEventListener("click", async () => {
    if (!scratchId) return;
    const gen = editorGen;
    const r = await fetch("/api/files/pull-scratch", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scratch_id: scratchId }),
    });
    if (r.status === 401) return showAuth();
    const d = await r.json();
    if (!r.ok) {
      alert(d.message || d.error || "Pull failed");
      return;
    }
    if (gen !== editorGen) return;
    const changed = d.content !== editor.value;
    editor.value = d.content;
    updateGutter();
    updateDirty();
    scratchMtime = d.mtime;
    setScratchStatus(changed
      ? `Pulled updates from scratch/${scratchId}-preview.txt`
      : "Scratch unchanged");
    btnReject.disabled = false;
    btnDiff.disabled = false;
    loadScratchDiff({ autoShow: true });
  });

  function hideDiffPanel() {
    if (diffPanel) diffPanel.classList.add("hidden");
    if (diffView) diffView.textContent = "";
    if (diffMeta) diffMeta.textContent = "";
  }

  function renderDiffText(diff) {
    if (!diffView) return;
    diffView.textContent = "";
    const lines = String(diff || "").split("\n");
    lines.forEach((line, idx) => {
      const span = document.createElement("span");
      span.className = "diff-line";
      if (line.startsWith("+") && !line.startsWith("+++")) span.classList.add("diff-add");
      else if (line.startsWith("-") && !line.startsWith("---")) span.classList.add("diff-del");
      else if (line.startsWith("@@")) span.classList.add("diff-hunk");
      span.textContent = line + (idx < lines.length - 1 ? "\n" : "");
      diffView.appendChild(span);
    });
  }

  async function loadScratchDiff(opts) {
    const autoShow = !!(opts && opts.autoShow);
    if (!scratchId) return null;
    const sid = scratchId;
    try {
      const r = await fetch(`/api/scratch/${encodeURIComponent(sid)}/diff`, { credentials: "include" });
      if (r.status === 401) { showAuth(); return null; }
      const d = await r.json();
      if (sid !== scratchId) return null;
      if (!r.ok) {
        if (autoShow) setScratchStatus(d.message || d.error || "Diff unavailable");
        return null;
      }
      const identical = !!d.identical;
      const summary = identical
        ? "No changes vs vault"
        : `Diff vs ${d.base_label || "vault"}`;
      if (diffMeta) diffMeta.textContent = summary;
      renderDiffText(d.diff || "(empty diff)\n");
      if (autoShow && diffPanel) diffPanel.classList.remove("hidden");
      btnDiff.disabled = false;
      btnReject.disabled = false;
      btnAccept.disabled = false;
      return d;
    } catch {
      return null;
    }
  }

  async function doAcceptScratch() {
    if (!scratchId) return;
    const gen = editorGen;
    const r = await fetch("/api/files/accept-scratch", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scratch_id: scratchId,
        write_through: true,
        file_id: activeFileId || undefined,
        name: editorFilename.textContent,
      }),
    });
    if (r.status === 401) return showAuth();
    const d = await r.json();
    if (!r.ok) {
      alert(d.message || d.error || "Accept failed");
      return;
    }
    if (gen !== editorGen) { await loadFiles(); return; }
    editor.value = d.content;
    if (d.file && d.file.id) {
      activeFileId = d.file.id;
      savedContent = d.content;
      btnDownload.disabled = false;
      await loadFiles();
    } else if (activeFileId) {
      savedContent = d.content;
    }
    updateGutter();
    updateDirty();
    setScratchStatus(d.file
      ? `Accepted · wrote through to ${d.file.path || d.file.name}`
      : "Accepted scratch into editor (no linked file — hit Save to persist)");
    hideDiffPanel();
  }

  async function doRejectScratch() {
    if (!scratchId) return;
    if (!confirm("Reject and discard this scratch?")) return;
    const sid = scratchId;
    const gen = editorGen;
    const r = await fetch("/api/files/reject-scratch", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scratch_id: sid }),
    });
    if (r.status === 401) return showAuth();
    const d = await r.json();
    if (!r.ok) {
      alert(d.message || d.error || "Reject failed");
      return;
    }
    if (gen !== editorGen) return;
    setScratch(null);
    hideDiffPanel();
    setScratchStatus(`Rejected · discarded scratch ${sid}`);
  }

  btnAccept.addEventListener("click", () => doAcceptScratch());
  if (btnReject) btnReject.addEventListener("click", () => doRejectScratch());
  if (btnDiff) btnDiff.addEventListener("click", async () => {
    const d = await loadScratchDiff({ autoShow: true });
    if (d && diffPanel) diffPanel.classList.remove("hidden");
  });
  if (diffAccept) diffAccept.addEventListener("click", () => doAcceptScratch());
  if (diffReject) diffReject.addEventListener("click", () => doRejectScratch());
  if (diffAsk) diffAsk.addEventListener("click", () => {
    askBox.classList.remove("hidden");
    askMessage.focus();
  });
  if (diffClose) diffClose.addEventListener("click", () => hideDiffPanel());

  // ---- Session memory ----
  function formatSmTs(ts) {
    if (!ts) return "";
    try {
      const d = new Date(ts);
      if (Number.isNaN(d.getTime())) return String(ts);
      return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
    } catch {
      return String(ts);
    }
  }

  function paintSessionMemory(mem) {
    const m = mem || {};
    if (smGoal) smGoal.value = m.goal || "";
    if (smLastDecision) smLastDecision.value = m.last_decision || "";
    if (smBlockers) smBlockers.value = m.blockers || "";
    if (smNotes) smNotes.value = m.notes || "";
    if (smUpdated) smUpdated.textContent = m.updated_at ? `Updated ${formatSmTs(m.updated_at)}` : "Not set";
  }

  // Room whose brief the form holds. null = not loaded; saving then could overwrite the real brief.
  let smRoom = null;
  let smShown = null; // room the visible text belongs to, even while it is being reloaded
  let smSeq = 0; // the latest load wins

  function setSmRoom(id) {
    smRoom = id;
    if (smSaveBtn) smSaveBtn.disabled = !id;
  }
  setSmRoom(null);

  function clearSessionMemory() {
    smSeq++;
    setSmRoom(null);
    smShown = null;
    paintSessionMemory({});
  }

  async function loadSessionMemory(botId) {
    const id = botId || activeSession || "morc";
    if (smShown !== id) clearSessionMemory(); // never show one room's brief under another
    setSmRoom(null);
    const seq = ++smSeq;
    if (smUpdated) smUpdated.textContent = "Loading…";
    try {
      const r = await fetch(`/api/session-memory/${encodeURIComponent(id)}`, { credentials: "include" });
      if (r.status === 401) return showAuth();
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = await r.json();
      if (seq !== smSeq || id !== activeSession) return;
      paintSessionMemory(d.memory || {});
      smShown = id;
      setSmRoom(id);
    } catch {
      if (seq === smSeq && smUpdated) smUpdated.textContent = "Could not load brief. Select the room again to retry.";
    }
  }

  async function saveSessionMemory() {
    const id = smRoom;
    if (!id) return;
    const seq = smSeq;
    const body = {
      goal: smGoal ? smGoal.value : "",
      last_decision: smLastDecision ? smLastDecision.value : "",
      blockers: smBlockers ? smBlockers.value : "",
      notes: smNotes ? smNotes.value : "",
    };
    try {
      const r = await fetch(`/api/session-memory/${encodeURIComponent(id)}`, {
        method: "PUT",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (!r.ok) {
        alert(d.message || d.error || "Save brief failed");
        return;
      }
      if (seq !== smSeq) return; // another room's brief is in the form now
      paintSessionMemory(d.memory || body);
    } catch {
      alert("Network error saving brief");
    }
  }

  if (smSaveBtn) smSaveBtn.addEventListener("click", () => saveSessionMemory());

  // ---- Apps ----
  async function loadApps() {
    try {
      const res = await fetch("/api/apps", { credentials: "include" });
      if (!res.ok) throw new Error("apps " + res.status);
      const data = await res.json();
      appsCatalog = data.apps || [];
      renderAppsList();
    } catch (e) {
      const detail = (e && e.message) ? String(e.message) : "unknown";
      if (appsList) {
        appsList.innerHTML = "<li class=\"muted-meta\">Failed to load apps (" + detail + ")</li>";
      }
      console.error("loadApps", e);
    }
  }

  function renderAppsList() {
    appsList.innerHTML = "";
    if (!appsCatalog.length) {
      appsList.innerHTML = "<li class=\"muted-meta\">No apps configured</li>";
      return;
    }
    for (const app of appsCatalog) {
      const li = document.createElement("li");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "app-open";
      btn.disabled = !app.enabled || !app.embed_url;
      btn.classList.toggle("active", app.id === activeAppId);
      btn.innerHTML = `<span class="app-title"></span><span class="app-desc"></span>`;
      btn.querySelector(".app-title").textContent = app.title || app.id;
      let desc = app.description || "";
      if (!app.enabled) desc = (desc ? desc + " — " : "") + "disabled";
      btn.querySelector(".app-desc").textContent = desc;
      btn.addEventListener("click", () => openApp(app.id));
      li.appendChild(btn);
      if (app.auto_login) {
        li.classList.add("app-row");
        const gear = document.createElement("button");
        gear.type = "button";
        gear.className = "app-settings ghost tiny";
        gear.textContent = "Settings";
        gear.title = "Auto-login settings";
        gear.setAttribute("aria-label", "Auto-login settings for " + (app.title || app.id));
        gear.addEventListener("click", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          if (window.NullinkVncSettings) window.NullinkVncSettings.open();
        });
        li.appendChild(gear);
      }
      appsList.appendChild(li);
    }
  }


  // ---- Desktop sign-in + Apps fullscreen ----
  const btnAppsSignin = document.getElementById("btn-apps-signin");
  const btnAppsFullscreen = document.getElementById("btn-apps-fullscreen");
  const btnAppsExitFs = document.getElementById("btn-apps-exit-fs");
  const appsFsChrome = document.getElementById("apps-fs-chrome");
  const btnAppsExitFsFloat = document.getElementById("btn-apps-exit-fs-floating");

  function isDesktopishApp(app) {
    if (!app) return false;
    const url = app.embed_url || app.url || "";
    return app.id === "desktop" || app.id === "gmail" || app.id === "messages" || String(url).startsWith("/desktop");
  }

  function setAppsChromeForApp(app) {
    const has = !!(app && app.embed_url);
    if (btnAppsOpen) btnAppsOpen.disabled = !has;
    if (btnAppsFullscreen) btnAppsFullscreen.disabled = !has;
    const desk = isDesktopishApp(app);
    if (btnAppsSignin) btnAppsSignin.disabled = !desk;
  }

  async function launchDesktopSignedIn(opts) {
    const newTab = !!(opts && opts.newTab);
    if (appsMeta) appsMeta.textContent = "Signing into desktop…";
    const r = await fetch("/api/desktop/launch", { credentials: "include" });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.embedUrl) {
      throw new Error((d && (d.detail || d.error)) || "launch failed");
    }
    if (appsMeta) appsMeta.textContent = "Desktop signed in · " + (d.username || "desk") + " · Pixel: use Fullscreen; swipe right from the desktop’s left edge for keyboard, clipboard and zoom controls. Close/disconnect to keep apps running; Sign in again to resume.";
    if (newTab) window.open(d.embedUrl, "_blank", "noopener");
    else if (appsFrame) appsFrame.src = d.embedUrl;
    return d;
  }

  function enterAppsFullscreen() {
    if (!appsFrameWrap) return;
    appsFrameWrap.classList.add("is-fullscreen");
    appsFrameWrap.classList.remove("hidden");
    document.body.classList.add("apps-immersive");
    if (btnAppsExitFs) btnAppsExitFs.classList.remove("hidden");
    if (btnAppsFullscreen) btnAppsFullscreen.classList.add("hidden");
    if (appsFsChrome) appsFsChrome.classList.remove("hidden");
    try { appsFrame && appsFrame.focus(); } catch (_) {}
  }

  function exitAppsFullscreen() {
    if (!appsFrameWrap) return;
    appsFrameWrap.classList.remove("is-fullscreen");
    document.body.classList.remove("apps-immersive");
    if (btnAppsExitFs) btnAppsExitFs.classList.add("hidden");
    if (btnAppsFullscreen) btnAppsFullscreen.classList.remove("hidden");
    if (appsFsChrome) appsFsChrome.classList.add("hidden");
  }


  if (btnAppsSignin) {
    btnAppsSignin.addEventListener("click", () => {
      launchDesktopSignedIn({ newTab: false }).catch((e) => {
        if (appsMeta) appsMeta.textContent = "Desktop sign-in failed — try again";
        console.warn(e);
      });
    });
  }
  if (btnAppsFullscreen) btnAppsFullscreen.addEventListener("click", () => enterAppsFullscreen());
  if (btnAppsExitFs) btnAppsExitFs.addEventListener("click", () => exitAppsFullscreen());
  if (btnAppsExitFsFloat) btnAppsExitFsFloat.addEventListener("click", () => exitAppsFullscreen());
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && appsFrameWrap && appsFrameWrap.classList.contains("is-fullscreen")) {
      exitAppsFullscreen();
    }
  });


  function openApp(id) {
    const app = appsCatalog.find((a) => a.id === id);
    activeAppId = id;
    renderAppsList();
    if (!app || !app.enabled || !app.embed_url) {
      appsTitle.textContent = "Apps";
      appsMeta.textContent = "";
      appsFrame.removeAttribute("src");
      appsFrameWrap.classList.add("hidden");
      appsEmpty.classList.remove("hidden");
      btnAppsOpen.disabled = true;
      setAppsChromeForApp(null);
      return;
    }
    appsTitle.textContent = app.title || app.id;
    appsMeta.textContent = app.auto_login
      ? "noVNC · the VNC password stays on the server"
      : (app.kind === "path" ? app.embed_url : "proxied " + app.embed_url);
    appsEmpty.classList.add("hidden");
    appsFrameWrap.classList.remove("hidden");
    btnAppsOpen.disabled = false;
    setAppsChromeForApp(app);

    // Desktop / Gmail-via-Desktop: auto sign-in via Guacamole token
    if (isDesktopishApp(app)) {
      setAppsChromeForApp(app);
      launchDesktopSignedIn({ newTab: false }).catch(() => {
        if (appsMeta) appsMeta.textContent = "Desktop auto-login failed — use Sign in / Fill login";
        if (appsFrame) appsFrame.src = app.embed_url;
      });
      return;
    }

    if (appsFrame.getAttribute("src") !== app.embed_url) {
      appsFrame.src = app.embed_url;
    }
  }


  btnAppsRefresh.addEventListener("click", () => {
    loadApps().then(() => {
      if (activeAppId) {
        const app = appsCatalog.find((a) => a.id === activeAppId);
        if (app && app.embed_url) {
          appsFrame.src = app.embed_url;
        }
      }
    });
  });
  btnAppsOpen.addEventListener("click", () => {
    const app = appsCatalog.find((a) => a.id === activeAppId);
    if (!app || !app.embed_url) return;
    if (isDesktopishApp(app)) {
      launchDesktopSignedIn({ newTab: true }).catch(() => window.open(app.embed_url, "_blank", "noopener"));
      return;
    }
    window.open(app.embed_url, "_blank", "noopener");
  });

  // ---- Chat helpers (existing) ----
  function escapeHtml(s) {
    return s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTs(ts) {
    if (!ts) return "";
    try {
      const d = new Date(ts);
      if (isNaN(d)) return ts;
      return d.toLocaleString(undefined, {
        month: "short", day: "numeric", hour: "numeric", minute: "2-digit",
      });
    } catch {
      return ts;
    }
  }

  function highlightText(text, q) {
    const safe = escapeHtml(text || "");
    if (!q) return safe;
    const esc = q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    try {
      return safe.replace(new RegExp(`(${esc})`, "gi"), "<mark>$1</mark>");
    } catch {
      return safe;
    }
  }

  function applySearchFilter() {
    const q = searchQuery.trim().toLowerCase();
    [...messagesEl.querySelectorAll(".bubble-row")].forEach((row) => {
      const text = (row.dataset.text || "").toLowerCase();
      const match = !q || text.includes(q);
      row.classList.toggle("search-hide", !match);
      const bubble = row.querySelector(".bubble");
      if (bubble) {
        bubble.innerHTML = highlightText(row.dataset.text || "", q ? searchQuery.trim() : "");
      }
    });
  }

  // ---- Replit room artifacts (links, images, files, confirm cards) ----
  const replitResolved = new Set();
  function safeHttps(u) { return /^https:\/\/[^\s]+$/i.test(String(u || "")) ? String(u) : null; }
  function renderReplitArtifacts(a) {
    const box = document.createElement("div");
    box.className = "rp-artifacts";
    (a.links || []).forEach((l) => {
      const u = safeHttps(l.url); if (!u) return;
      const c = document.createElement("a");
      c.className = "rp-card rp-link"; c.href = u; c.target = "_blank"; c.rel = "noopener noreferrer";
      const t = document.createElement("span"); t.className = "rp-title"; t.textContent = l.title || u;
      const h = document.createElement("span"); h.className = "rp-sub"; h.textContent = u.replace(/^https:\/\//, "");
      c.append(t, h); box.appendChild(c);
    });
    (a.images || []).forEach((f) => {
      if (!f || !f.id) return;
      const img = document.createElement("img");
      img.className = "rp-img"; img.loading = "lazy"; img.alt = f.name || "image";
      img.src = `/api/files/${encodeURIComponent(f.id)}/download`;
      box.appendChild(img);
    });
    (a.files || []).forEach((f) => {
      if (!f || !f.id) return;
      const c = document.createElement("a");
      c.className = "rp-card rp-file"; c.href = `/api/files/${encodeURIComponent(f.id)}/download`;
      const t = document.createElement("span"); t.className = "rp-title"; t.textContent = "📄 " + (f.name || "file");
      const h = document.createElement("span"); h.className = "rp-sub";
      h.textContent = (f.summary || "") + (f.size ? ` · ${Math.max(1, Math.round(f.size / 1024))} KB` : "") + " · in Files";
      c.append(t, h); box.appendChild(c);
    });
    if (a.confirm && a.confirm.token) {
      const tok = a.confirm.token;
      const c = document.createElement("div"); c.className = "rp-card rp-confirm"; c.dataset.token = tok;
      const t = document.createElement("span"); t.className = "rp-sub"; c.appendChild(t);
      const row = document.createElement("div"); row.className = "rp-actions";
      const ok = document.createElement("button"); ok.type = "button"; ok.className = "primary small"; ok.textContent = "Confirm";
      const no = document.createElement("button"); no.type = "button"; no.className = "ghost small"; no.textContent = "Cancel";
      row.append(ok, no); c.appendChild(row);
      const exp = Number(a.confirm.expires || 0) * 1000;
      const done = (label) => { ok.disabled = no.disabled = true; row.classList.add("rp-done"); t.textContent = label; };
      const tick = () => {
        if (!c.isConnected) return;
        if (replitResolved.has(tok)) return done("Handled.");
        const left = Math.round((exp - Date.now()) / 1000);
        if (left <= 0) return done("Expired.");
        t.textContent = `Spends Replit credits · expires in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
        setTimeout(tick, 1000);
      };
      setTimeout(tick, 0);
      const send = async (verb) => {
        done(verb === "confirm" ? "Confirmed. Sending to Replit…" : "Cancelling…");
        try {
          await fetch("/api/messages", { method: "POST", credentials: "include",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ text: `/${verb} ${tok}`, session_id: "replit" }) });
          fetchMessages(true);
        } catch { /* ignore */ }
      };
      ok.onclick = () => send("confirm"); no.onclick = () => send("cancel");
      box.appendChild(c);
    }
    return box.childNodes.length ? box : null;
  }

  // ---- Replit room status line (current app + working indicator) ----
  let replitStatusTimer = null;
  function replitStatusEl() {
    let el = document.getElementById("replit-status");
    if (!el && chatTitle && chatTitle.parentElement) {
      el = document.createElement("div"); el.id = "replit-status"; el.className = "replit-status hidden";
      chatTitle.parentElement.insertAdjacentElement("afterend", el);
    }
    return el;
  }
  async function pollReplitStatus() {
    const el = replitStatusEl(); if (!el) return;
    if (activeSession !== "replit") { el.classList.add("hidden"); replitStatusTimer = null; return; }
    try {
      const r = await fetch("/api/replit/status", { credentials: "include" });
      renderReplitStatus(await r.json());
    } catch { el.textContent = "Replit bridge unreachable"; }
    replitStatusTimer = setTimeout(pollReplitStatus, activeSession === "replit" ? (rtJoined === "replit" ? 15000 : 2500) : 0);
  }
  function renderReplitStatus(d) {
    const el = replitStatusEl(); if (!el || activeSession !== "replit") return;
    if (d && d.bridge_down) { el.classList.remove("hidden"); el.textContent = "Replit bridge unreachable"; return; }
    {
      el.classList.remove("hidden"); el.textContent = "";
      const app = document.createElement("span");
      app.textContent = d.connected === false ? "Replit not connected" : "App: " + ((d.app && d.app.title) || "none, use /apps then /app <name>");
      el.appendChild(app);
      const adv = document.createElement("a"); adv.href = "/replit/"; adv.target = "_blank"; adv.rel = "noopener";
      adv.className = "replit-adv"; adv.textContent = "Advanced tools ↗"; el.appendChild(adv);
      if (d.working && d.working.label) {
        const w = document.createElement("span"); w.className = "replit-working";
        w.innerHTML = '<span class="rp-dots"><i></i><i></i><i></i></span>';
        w.appendChild(document.createTextNode(" " + d.working.label)); el.appendChild(w);
        if (rtJoined !== "replit") fetchMessages(false);
      }
    }
  }
  function syncReplitStatus() { if (activeSession === "replit" && !replitStatusTimer) pollReplitStatus(); else if (activeSession !== "replit") { const el = replitStatusEl(); if (el) el.classList.add("hidden"); } }

  /* Bot/agent posts (role "agent"): sender field from the bot's token, else "[name] " prefix (Council/A2A). */
  function agentLabel(msg) {
    if (msg.sender) return String(msg.sender);
    if (msg.from) return String(msg.from);
    const m = /^\[([A-Za-z0-9_.-]{1,64})\]\s/.exec(msg.text || "");
    return m ? m[1] : "agent";
  }

  function appendBubble(msg) {
    if (messagesEl.querySelector(`.bubble-row[data-id="${msg.id}"]`)) return;
    // Keep id order: pushed messages and sends can arrive before older pages.
    let next = null;
    for (let el = messagesEl.lastElementChild; el && Number(el.dataset.id) > msg.id; el = el.previousElementSibling) next = el;
    const row = document.createElement("div");
    row.className = `bubble-row ${msg.role === "user" ? "user" : "assistant"}${msg.role === "agent" ? " agent" : ""}`;
    row.dataset.id = msg.id;
    row.dataset.text = msg.text || "";
    const bubble = document.createElement("div");
    bubble.className = "bubble";
    bubble.innerHTML = highlightText(msg.text || "", searchQuery.trim());
    const meta = document.createElement("div");
    meta.className = "meta";
    const agentName = msg.role === "agent" ? agentLabel(msg) : "";
    meta.textContent = (agentName ? agentName + " · " : (msg.from && msg.role !== "user" ? msg.from + " · " : "")) + formatTs(msg.ts);
    const wrap = document.createElement("div");
    wrap.appendChild(bubble);
    if (msg.replit) {
      const art = renderReplitArtifacts(msg.replit);
      if (art) wrap.appendChild(art);
      if (msg.replit.resolved) replitResolved.add(msg.replit.resolved);
    }
    wrap.appendChild(meta);
    wrap.className = "bubble-col";
    const AV = window.NullinkAvatars;
    if (AV) {
      const who = AV.senderFor(msg, chatTitle && chatTitle.textContent);
      row.dataset.sender = AV.keyFor(who);
      const prev = next ? next.previousElementSibling : messagesEl.lastElementChild;
      if (prev && prev.classList.contains("bubble-row") && prev.dataset.sender === row.dataset.sender) row.classList.add("cont");
      if (next) next.classList.toggle("cont", next.dataset.sender === row.dataset.sender);
      row.appendChild(AV.el(who));
    }
    row.appendChild(wrap);
    messagesEl.insertBefore(row, next);
    if (searchQuery.trim()) {
      const match = (msg.text || "").toLowerCase().includes(searchQuery.trim().toLowerCase());
      row.classList.toggle("search-hide", !match);
    }
  }

  function ingestMessages(msgs, scrollForce) {
    if (!msgs.length) return;
    const nearBottom =
      messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight < 80;
    msgs.forEach(appendBubble);
    if (scrollForce || nearBottom) {
      messagesEl.scrollTop = messagesEl.scrollHeight;
    }
  }

  function resetChat() {
    chatEpoch++;
    lastId = 0;
    messagesEl.innerHTML = "";
  }

  async function fetchMessages(scrollForce) {
    if (window.NullinkAvatars) window.NullinkAvatars.load();
    const epoch = chatEpoch;
    try {
      for (let more = true; more;) {
        const after = lastId;
        const r = await fetch(
          `/api/messages?session=${encodeURIComponent(activeSession)}&after=${after}&limit=100`,
          { credentials: "include" }
        );
        if (r.status === 401) return showAuth();
        const d = await r.json();
        if (epoch !== chatEpoch) return;
        statusDot.style.color = "var(--ok)";
        ingestMessages(d.messages || [], scrollForce);
        const nextAfter = Number(d.next_after) || 0;
        lastId = Math.max(lastId, nextAfter);
        more = !!d.has_more && nextAfter > after;
      }
    } catch {
      statusDot.style.color = "var(--danger)";
    }
  }

  searchInput.addEventListener("input", () => {
    searchQuery = searchInput.value;
    applySearchFilter();
  });

  jumpStart.addEventListener("click", () => {
    messagesEl.scrollTop = 0;
  });
  jumpEnd.addEventListener("click", () => {
    messagesEl.scrollTop = messagesEl.scrollHeight;
  });

  // A failed send goes back in the box, ahead of anything typed meanwhile.
  function restoreDraft(text) {
    const now = composeInput.value;
    if (now.trim() !== text) composeInput.value = now.trim() ? `${text}\n\n${now}` : text;
    autoResize();
  }

  compose.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (sending) return;
    const text = composeInput.value.trim();
    if (!text) return;
    const session = activeSession;
    const epoch = chatEpoch;
    sending = true;
    composeInput.value = "";
    autoResize();
    try {
      const r = await fetch("/api/messages", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text, session_id: session }),
      });
      if (r.status === 401) return showAuth();
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        restoreDraft(text);
        showToast(`Message not sent: ${d.message || d.error || `HTTP ${r.status}`}`, 6000);
      } else if (d.message && epoch === chatEpoch) { // else: another room is open now
        appendBubble(d.message);
        messagesEl.scrollTop = messagesEl.scrollHeight;
      }
    } catch {
      statusDot.style.color = "var(--danger)";
      restoreDraft(text);
      showToast("Message not sent: network error.", 6000);
    } finally {
      sending = false;
      composeInput.focus();
    }
  });

  function autoResize() {
    composeInput.style.height = "auto";
    composeInput.style.height = Math.min(composeInput.scrollHeight, 160) + "px";
  }
  composeInput.addEventListener("input", autoResize);
  composeInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      compose.requestSubmit();
    }
  });


  // ---- Slice D: toast + selection toolbar + vault ----
  const selToolbar = document.getElementById("sel-toolbar");
  const selMakeTask = document.getElementById("sel-make-task");
  const selAddLabel = document.getElementById("sel-add-label");
  const selAskMorc = document.getElementById("sel-ask-morc");
  const selLabelPicker = document.getElementById("sel-label-picker");
  const selLabelList = document.getElementById("sel-label-list");
  const selLabelCancel = document.getElementById("sel-label-cancel");
  const toastEl = document.getElementById("toast");

  const vaultSearch = document.getElementById("vault-search");
  const vaultList = document.getElementById("vault-list");
  const vaultEmpty = document.getElementById("vault-empty");
  const vaultNewBtn = document.getElementById("vault-new-btn");
  const vaultNewBtnMain = document.getElementById("vault-new-btn-main");
  const vaultSaveBtn = document.getElementById("vault-save-btn");
  const vaultDeleteBtn = document.getElementById("vault-delete-btn");
  const vaultEditorEmpty = document.getElementById("vault-editor-empty");
  const vaultEditorWrap = document.getElementById("vault-editor-wrap");
  const vaultTitleInput = document.getElementById("vault-title-input");
  const vaultTagsInput = document.getElementById("vault-tags-input");
  const vaultBodyInput = document.getElementById("vault-body-input");
  const vaultMeta = document.getElementById("vault-meta");

  let selText = "";
  let selSource = "chat"; // chat | editor
  let toastTimer = null;
  let vaultItems = [];
  let activeVaultId = null;
  let vaultDirty = false;
  let vaultLocked = false; // 2026-10-19: encrypted bodies; unlock = authenticator step-up (10 min)
  const VAULT_WINDOW_SEC = 600;
  let vaultSeq = 0; // bumped when the Vault pane shows something else; late responses compare it
  let vaultLockAt = 0; // when the decrypted body on screen must go (ms), 0 = none shown
  let vaultLockTimer = null;

  function armVaultLock(sec) {
    vaultLockAt = sec > 0 ? Date.now() + sec * 1000 : 0;
    vaultLockTick();
  }

  // Also runs when the tab becomes visible: timers pause while a device sleeps.
  function vaultLockTick() {
    if (vaultLockTimer) clearTimeout(vaultLockTimer);
    vaultLockTimer = null;
    if (!vaultLockAt) return;
    const left = vaultLockAt - Date.now();
    if (left <= 0) return lockVaultView();
    const warnIn = left - 60000;
    if (warnIn <= 0 && vaultDirty) showToast("Vault locks in under a minute. Save your changes now.", 8000);
    vaultLockTimer = setTimeout(vaultLockTick, warnIn > 0 ? warnIn : left);
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") vaultLockTick();
  });

  function lockVaultView() {
    vaultSeq++;
    vaultLockAt = 0;
    const wasDirty = vaultDirty;
    showVaultEditor(Object.assign({}, vaultItems.find((i) => i.id === activeVaultId), {
      id: activeVaultId, title: vaultTitleInput.value, tags: currentEntryTags(), body: "•".repeat(12), locked: true }));
    if (wasDirty) markVaultDirty(); // title and labels can still be saved while locked
    showToast(wasDirty ? "Vault locked. Unsaved text changes were discarded." : "Vault locked.", wasDirty ? 8000 : undefined);
  }

  function clearVault() {
    vaultSeq++;
    armVaultLock(0);
    activeVaultId = null;
    vaultLocked = false;
    vaultDirty = false;
    vaultTitleInput.value = "";
    vaultBodyInput.value = "";
    vaultBodyInput.onclick = null;
    if (vaultTagEntry) vaultTagEntry.value = "";
    setEntryTags([]);
    if (vaultSearch) vaultSearch.value = "";
    vaultLabelFilter = [];
    renderVaultLabels([]);
    renderVaultList([]);
    showVaultEditor(null);
  }

  async function vaultUnlock() {
    const code = (window.prompt("Authenticator code (unlocks Vault contents for 10 minutes)") || "").replace(/\s+/g, "");
    if (!code) return false;
    try {
      const r = await fetch("/api/ssh/stepup", { method: "POST", credentials: "include",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }) });
      const d = await r.json().catch(() => ({}));
      if (r.ok && d.ok) { showToast("Vault unlocked for 10 minutes"); return true; }
      showToast(d.message || d.error || "Code not accepted");
    } catch (_) { showToast("Network error"); }
    return false;
  }

  function showToast(msg, ms) {
    if (!toastEl) {
      try { console.log("[nullink]", msg); } catch (_) {}
      return;
    }
    toastEl.textContent = String(msg || "");
    toastEl.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), ms || 2800);
  }

  function hideSelToolbar() {
    if (selToolbar) selToolbar.classList.add("hidden");
  }

  function placeSelToolbar(x, y) {
    if (!selToolbar) return;
    selToolbar.classList.remove("hidden");
    const pad = 8;
    const rect = selToolbar.getBoundingClientRect();
    let left = x;
    let top = y - rect.height - 10;
    if (top < pad) top = y + 12;
    if (left + rect.width > window.innerWidth - pad) left = window.innerWidth - rect.width - pad;
    if (left < pad) left = pad;
    selToolbar.style.left = `${Math.round(left)}px`;
    selToolbar.style.top = `${Math.round(top)}px`;
  }

  function getEditorSelection() {
    if (!editor) return "";
    const a = editor.selectionStart;
    const b = editor.selectionEnd;
    if (a == null || b == null || a === b) return "";
    return String(editor.value || "").slice(Math.min(a, b), Math.max(a, b));
  }

  function getChatSelection() {
    const sel = window.getSelection && window.getSelection();
    if (!sel || sel.isCollapsed || !sel.rangeCount) return "";
    const text = String(sel.toString() || "").trim();
    if (!text) return "";
    // only if selection is inside messages
    try {
      const node = sel.anchorNode;
      if (!messagesEl || !messagesEl.contains(node)) return "";
    } catch (_) {
      return "";
    }
    return text;
  }

  function refreshSelectionToolbar(ev) {
    // Don't steal focus from toolbar clicks
    if (ev && selToolbar && selToolbar.contains(ev.target)) return;
    if (ev && selLabelPicker && !selLabelPicker.classList.contains("hidden") && selLabelPicker.contains(ev.target)) return;

    let text = "";
    let source = "chat";
    const edSel = getEditorSelection();
    if (edSel && edSel.trim() && document.activeElement === editor) {
      text = edSel.trim();
      source = "editor";
    } else {
      const chatSel = getChatSelection();
      if (chatSel) {
        text = chatSel;
        source = "chat";
      } else if (edSel && edSel.trim()) {
        text = edSel.trim();
        source = "editor";
      }
    }
    if (!text || text.length < 1) {
      selText = "";
      hideSelToolbar();
      return;
    }
    selText = text.slice(0, 8000);
    selSource = source;
    let x = (ev && ev.clientX) || window.innerWidth / 2;
    let y = (ev && ev.clientY) || 120;
    if (source === "chat") {
      try {
        const sel = window.getSelection();
        if (sel && sel.rangeCount) {
          const r = sel.getRangeAt(0).getBoundingClientRect();
          if (r && (r.width || r.height)) {
            x = r.left + r.width / 2;
            y = r.top;
          }
        }
      } catch (_) {}
    }
    placeSelToolbar(x, y);
  }

  document.addEventListener("mouseup", (ev) => {
    setTimeout(() => refreshSelectionToolbar(ev), 10);
  });
  document.addEventListener("keyup", (ev) => {
    if (ev.key === "Escape") {
      hideSelToolbar();
      if (selLabelPicker) selLabelPicker.classList.add("hidden");
      return;
    }
    setTimeout(() => refreshSelectionToolbar(ev), 10);
  });
  document.addEventListener("scroll", () => hideSelToolbar(), true);
  document.addEventListener("mousedown", (ev) => {
    if (selToolbar && !selToolbar.contains(ev.target) && !(selLabelPicker && selLabelPicker.contains(ev.target))) {
      // delay hide so button click can fire
      setTimeout(() => {
        if (!selText) hideSelToolbar();
      }, 150);
    }
  });

  async function makeTaskFromSelection(labelId) {
    const text = (selText || "").trim();
    if (!text) return showToast("Nothing selected");
    const title = text.split("\n").map((l) => l.trim()).find(Boolean) || "Task";
    try {
      const r = await fetch("/api/tasks", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: title.slice(0, 120),
          body: text,
          label_id: labelId || undefined,
          source: selSource === "editor" ? "editor" : "chat",
        }),
      });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (!r.ok) {
        showToast(d.message || d.error || "Task failed");
        return;
      }
      hideSelToolbar();
      showToast("Task created — in Inbox");
      refreshPresenceAndInbox();
    } catch (_) {
      showToast("Network error");
    }
  }

  function openLabelPicker() {
    if (!selLabelPicker || !selLabelList) return;
    selLabelList.innerHTML = "";
    (labels || []).forEach((l) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "chip";
      const dot = document.createElement("span");
      dot.className = "dot";
      if (l.color) dot.style.background = l.color;
      b.appendChild(dot);
      b.appendChild(document.createTextNode(l.name));
      b.addEventListener("click", () => attachSelectionLabel(l.id));
      selLabelList.appendChild(b);
    });
    if (!(labels || []).length) {
      const p = document.createElement("p");
      p.className = "hint";
      p.textContent = "No labels yet — create one in the sidebar.";
      selLabelList.appendChild(p);
    }
    selLabelPicker.classList.remove("hidden");
  }

  async function attachSelectionLabel(labelId) {
    const text = (selText || "").trim();
    if (!text) return;
    if (selLabelPicker) selLabelPicker.classList.add("hidden");
    try {
      const r = await fetch("/api/selection/label", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          label_id: labelId,
          source: selSource,
          also_task: false,
        }),
      });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (!r.ok) {
        showToast(d.message || d.error || "Label attach failed");
        return;
      }
      hideSelToolbar();
      showToast(`Labeled paste → ${labelId}`);
      if (typeof loadFiles === "function") loadFiles();
    } catch (_) {
      showToast("Network error");
    }
  }

  async function askMorcFromSelection() {
    const text = (selText || "").trim();
    if (!text) return showToast("Nothing selected");
    const note = window.prompt("Note for Morc (optional):", "Please review this selection") || "";
    try {
      const r = await fetch("/api/files/ask-morc", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          content: text,
          name: selSource === "editor" ? `selection-${(editorFilename && editorFilename.textContent) || "editor"}.txt` : "selection-chat.txt",
          message: note,
          file_id: selSource === "editor" ? (activeFileId || undefined) : undefined,
        }),
      });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (!r.ok) {
        showToast(d.message || d.error || "Ask Morc failed");
        return;
      }
      hideSelToolbar();
      showToast("Asked Morc with selection");
      refreshPresenceAndInbox();
      setMode("chat");
    } catch (_) {
      showToast("Network error");
    }
  }

  if (selMakeTask) selMakeTask.addEventListener("click", (e) => { e.preventDefault(); makeTaskFromSelection(); });
  if (selAddLabel) selAddLabel.addEventListener("click", (e) => { e.preventDefault(); openLabelPicker(); });
  if (selAskMorc) selAskMorc.addEventListener("click", (e) => { e.preventDefault(); askMorcFromSelection(); });
  if (selLabelCancel) selLabelCancel.addEventListener("click", () => selLabelPicker && selLabelPicker.classList.add("hidden"));
  if (selLabelPicker) selLabelPicker.addEventListener("click", (e) => {
    if (e.target === selLabelPicker) selLabelPicker.classList.add("hidden");
  });

  function parseTags(raw) {
    return String(raw || "")
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean)
      .slice(0, 24);
  }

  function markVaultDirty() {
    vaultDirty = true;
    if (vaultSaveBtn) vaultSaveBtn.disabled = false;
  }

  function showVaultEditor(item) {
    if (!vaultEditorWrap || !vaultEditorEmpty) return;
    if (!item) {
      vaultEditorWrap.classList.add("hidden");
      vaultEditorEmpty.classList.remove("hidden");
      if (vaultSaveBtn) vaultSaveBtn.disabled = true;
      if (vaultDeleteBtn) vaultDeleteBtn.disabled = true;
      if (vaultMeta) vaultMeta.textContent = "";
      return;
    }
    vaultEditorEmpty.classList.add("hidden");
    vaultEditorWrap.classList.remove("hidden");
    if (vaultTitleInput) vaultTitleInput.value = item.title || "";
    setEntryTags(item.tags || []);
    if (vaultTagEntry) vaultTagEntry.value = "";
    vaultLocked = !!item.locked;
    if (vaultBodyInput) {
      vaultBodyInput.value = item.body || "";
      vaultBodyInput.readOnly = vaultLocked;
      vaultBodyInput.title = vaultLocked ? "Locked: tap to unlock with your authenticator code" : "";
      vaultBodyInput.onclick = vaultLocked ? async () => {
        if (await vaultUnlock() && activeVaultId) openVaultItem(activeVaultId);
      } : null;
    }
    if (vaultSaveBtn) vaultSaveBtn.disabled = true;
    if (vaultDeleteBtn) vaultDeleteBtn.disabled = !item.id;
    vaultDirty = false;
    if (vaultMeta) {
      vaultMeta.textContent = (item.updated_at ? `Updated ${item.updated_at}` : (item.id ? `id ${item.id}` : "New"))
        + (vaultLocked ? " · 🔒 encrypted: tap the text to unlock" : (item.id ? " · 🔓 unlocked" : ""));
    }
  }

  function renderVaultList(items) {
    vaultItems = Array.isArray(items) ? items : [];
    if (!vaultList) return;
    vaultList.innerHTML = "";
    if (vaultEmpty) vaultEmpty.classList.toggle("hidden", vaultItems.length > 0);
    vaultItems.forEach((it) => {
      const li = document.createElement("li");
      li.dataset.id = it.id;
      if (it.id === activeVaultId) li.classList.add("active");
      const title = document.createElement("div");
      title.className = "vault-item-title";
      title.textContent = it.title || "(untitled)";
      const tags = document.createElement("div");
      tags.className = "vault-item-tags";
      if ((it.tags || []).length) {
        it.tags.forEach((t) => {
          const c = document.createElement("span");
          c.className = "vault-chip mini";
          c.textContent = t;
          tags.appendChild(c);
        });
      } else {
        tags.textContent = "no labels";
      }
      li.appendChild(title);
      li.appendChild(tags);
      li.addEventListener("click", () => openVaultItem(it.id));
      vaultList.appendChild(li);
    });
  }

  // Vault -> Devices (static/vault-devices.js): owner session only; hidden for guests.
  let vaultDevicesUi = null;
  let vaultReportsUi = null;
  function loadVaultReports() {
    try {
      if (!window.NLVaultReports) return;
      if (!vaultReportsUi) vaultReportsUi = window.NLVaultReports.mount({ doc: document, fetch: window.fetch.bind(window),
        open: (u) => window.open(u, "_blank", "noopener") });
      if (vaultReportsUi) vaultReportsUi.refresh();
    } catch (_) {}
  }

  function loadVaultDevices() {
    try {
      if (!window.NLVaultDevices) return;
      if (!vaultDevicesUi) vaultDevicesUi = window.NLVaultDevices.mount({ doc: document, fetch: window.fetch.bind(window) });
      if (vaultDevicesUi) vaultDevicesUi.refresh();
    } catch (_) {}
  }

  async function loadVaultList(q) {
    try {
      const query = q != null ? q : (vaultSearch ? vaultSearch.value.trim() : "");
      const params = new URLSearchParams();
      if (query) params.set("q", query);
      vaultLabelFilter.forEach((l) => params.append("label", l));
      const qsx = params.toString();
      const url = qsx ? `/api/vault?${qsx}` : "/api/vault";
      const r = await fetch(url, { credentials: "include" });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      renderVaultList(d.items || []);
      if (Array.isArray(d.labels)) renderVaultLabels(d.labels);
    } catch (_) {}
  }

  // ---- Searchable labels (2026-10-21): filter chips with counts, chip editor, autocomplete ----
  const vaultLabelsEl = document.getElementById("vault-labels");
  const vaultTagChips = document.getElementById("vault-tag-chips");
  const vaultTagEntry = document.getElementById("vault-tag-entry");
  const vaultLabelOptions = document.getElementById("vault-label-options");
  let vaultLabelFilter = [];
  let vaultAllLabels = [];

  function renderVaultLabels(list) {
    vaultAllLabels = list || [];
    const known = new Set(vaultAllLabels.map((l) => l.name.toLowerCase()));
    vaultLabelFilter = vaultLabelFilter.filter((l) => known.has(l.toLowerCase()));
    if (vaultLabelOptions) {
      vaultLabelOptions.innerHTML = "";
      vaultAllLabels.forEach((l) => {
        const o = document.createElement("option");
        o.value = l.name;
        vaultLabelOptions.appendChild(o);
      });
    }
    if (!vaultLabelsEl) return;
    vaultLabelsEl.innerHTML = "";
    vaultLabelsEl.classList.toggle("hidden", !vaultAllLabels.length);
    vaultAllLabels.forEach((l) => {
      const on = vaultLabelFilter.some((x) => x.toLowerCase() === l.name.toLowerCase());
      const b = document.createElement("button");
      b.type = "button";
      b.className = "vault-chip filter" + (on ? " on" : "");
      b.setAttribute("aria-pressed", on ? "true" : "false");
      b.title = "Filter by label (tap again to clear). Long-press or right-click to rename/remove.";
      b.textContent = l.name + " ";
      const n = document.createElement("span");
      n.className = "count";
      n.textContent = String(l.count);
      b.appendChild(n);
      b.addEventListener("click", () => {
        if (b._lp) { b._lp = false; return; }
        vaultLabelFilter = on ? vaultLabelFilter.filter((x) => x.toLowerCase() !== l.name.toLowerCase())
          : vaultLabelFilter.concat([l.name]);
        loadVaultList();
      });
      b.addEventListener("contextmenu", (e) => { e.preventDefault(); renameVaultLabel(l.name); });
      let t = null;
      b.addEventListener("touchstart", () => { t = setTimeout(() => { b._lp = true; renameVaultLabel(l.name); }, 600); }, { passive: true });
      ["touchend", "touchmove", "touchcancel"].forEach((ev) => b.addEventListener(ev, () => clearTimeout(t), { passive: true }));
      vaultLabelsEl.appendChild(b);
    });
    if (vaultLabelFilter.length) {
      const c = document.createElement("button");
      c.type = "button";
      c.className = "vault-chip clear";
      c.textContent = "Clear";
      c.addEventListener("click", () => { vaultLabelFilter = []; loadVaultList(); });
      vaultLabelsEl.appendChild(c);
    }
  }

  async function renameVaultLabel(name) {
    const to = window.prompt(`Rename label "${name}" on every entry (leave empty to remove it):`, name);
    if (to === null || to.trim() === name) return;
    try {
      const r = await fetch("/api/vault/labels/rename", {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ from: name, to: to.trim() }),
      });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (!r.ok) return showToast(d.error || "Rename failed");
      vaultLabelFilter = vaultLabelFilter.map((x) => (x.toLowerCase() === name.toLowerCase() ? to.trim() : x)).filter(Boolean);
      showToast(to.trim() ? `Renamed on ${d.changed} entr${d.changed === 1 ? "y" : "ies"}` : `Removed from ${d.changed}`);
      await loadVaultList();
      if (activeVaultId && !vaultDirty) openVaultItem(activeVaultId);
    } catch (_) {
      showToast("Network error");
    }
  }

  function currentEntryTags() {
    return parseTags(vaultTagsInput ? vaultTagsInput.value : "");
  }

  function setEntryTags(tags) {
    const seen = new Set();
    const clean = [];
    (tags || []).forEach((t) => {
      const s = String(t || "").trim().slice(0, 40);
      if (!s || seen.has(s.toLowerCase())) return;
      seen.add(s.toLowerCase());
      // reuse the existing label's casing so autocomplete keeps labels consistent
      const ex = vaultAllLabels.find((l) => l.name.toLowerCase() === s.toLowerCase());
      clean.push(ex ? ex.name : s);
    });
    if (vaultTagsInput) vaultTagsInput.value = clean.slice(0, 24).join(", ");
    if (!vaultTagChips) return;
    vaultTagChips.innerHTML = "";
    clean.forEach((t) => {
      const c = document.createElement("span");
      c.className = "vault-chip edit";
      c.textContent = t;
      const x = document.createElement("button");
      x.type = "button";
      x.className = "x";
      x.setAttribute("aria-label", `Remove label ${t}`);
      x.textContent = "×";
      x.addEventListener("click", () => {
        setEntryTags(currentEntryTags().filter((y) => y !== t));
        markVaultDirty();
      });
      c.appendChild(x);
      vaultTagChips.appendChild(c);
    });
  }

  function commitTagEntry() {
    if (!vaultTagEntry) return;
    const v = vaultTagEntry.value.replace(/,/g, " ").trim();
    vaultTagEntry.value = "";
    if (!v) return;
    setEntryTags(currentEntryTags().concat([v]));
    markVaultDirty();
  }

  if (vaultTagEntry) {
    vaultTagEntry.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === ",") { e.preventDefault(); commitTagEntry(); }
      else if (e.key === "Backspace" && !vaultTagEntry.value) {
        const t = currentEntryTags();
        if (t.length) { setEntryTags(t.slice(0, -1)); markVaultDirty(); }
      }
    });
    vaultTagEntry.addEventListener("input", () => {
      // datalist pick (exact match to an existing label) or a typed comma commits immediately
      const v = vaultTagEntry.value;
      if (v.includes(",") || vaultAllLabels.some((l) => l.name === v)) commitTagEntry();
    });
    vaultTagEntry.addEventListener("blur", commitTagEntry);
  }

  async function openVaultItem(vid) {
    if (!vid) return;
    const seq = ++vaultSeq;
    try {
      const r = await fetch(`/api/vault/${encodeURIComponent(vid)}`, { credentials: "include" });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (seq !== vaultSeq) return;
      if (!r.ok) {
        showToast(d.error || "Not found");
        return;
      }
      activeVaultId = (d.item && d.item.id) || vid;
      showVaultEditor(d.item);
      armVaultLock(vaultLocked ? 0 : Math.max(1, d.unlocked_for_sec == null ? VAULT_WINDOW_SEC : Number(d.unlocked_for_sec) || 0));
      renderVaultList(vaultItems);
    } catch (_) {
      showToast("Network error");
    }
  }

  function newVaultSnippet() {
    vaultSeq++;
    armVaultLock(0);
    activeVaultId = null;
    showVaultEditor({ title: "", body: "", tags: [] });
    if (vaultTitleInput) vaultTitleInput.focus();
    if (vaultSaveBtn) vaultSaveBtn.disabled = false;
    vaultDirty = true;
    if (vaultList) {
      [...vaultList.querySelectorAll("li")].forEach((li) => li.classList.remove("active"));
    }
  }

  async function saveVaultSnippet() {
    const title = vaultTitleInput ? vaultTitleInput.value.trim() : "";
    const body = vaultBodyInput ? vaultBodyInput.value : "";
    commitTagEntry();
    const tags = parseTags(vaultTagsInput ? vaultTagsInput.value : "");
    if (!title && !String(body).trim()) {
      showToast("Title or body required");
      return;
    }
    const seq = vaultSeq;
    try {
      const isUpdate = !!activeVaultId;
      const r = await fetch(isUpdate ? `/api/vault/${encodeURIComponent(activeVaultId)}` : "/api/vault", {
        method: isUpdate ? "PATCH" : "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(vaultLocked && isUpdate ? { title: title || "Untitled", tags } : { title: title || body.slice(0, 60), body, tags }),
      });
      if (r.status === 401) return showAuth();
      const d = await r.json();
      if (!r.ok) {
        showToast(d.message || d.error || "Save failed");
        return;
      }
      const item = d.item || d;
      showToast("Vault snippet saved");
      if (seq === vaultSeq) activeVaultId = item.id;
      await loadVaultList();
      if (seq !== vaultSeq) return; // locked, or another entry was opened meanwhile
      showVaultEditor(item);
      if (vaultLocked) armVaultLock(0);
      else if (!vaultLockAt) armVaultLock(VAULT_WINDOW_SEC); // a new snippet is now a Vault entry too
    } catch (_) {
      showToast("Network error");
    }
  }

  async function deleteVaultSnippet() {
    if (!activeVaultId) return;
    if (!confirm("Delete this vault snippet?")) return;
    try {
      const r = await fetch(`/api/vault/${encodeURIComponent(activeVaultId)}`, {
        method: "DELETE",
        credentials: "include",
      });
      if (r.status === 401) return showAuth();
      if (!r.ok) {
        const d = await r.json().catch(() => ({}));
        showToast(d.error || "Delete failed");
        return;
      }
      vaultSeq++;
      armVaultLock(0);
      activeVaultId = null;
      vaultBodyInput.value = "";
      showVaultEditor(null);
      showToast("Deleted");
      loadVaultList();
    } catch (_) {
      showToast("Network error");
    }
  }

  if (vaultSearch) {
    let vaultSearchTimer = null;
    vaultSearch.addEventListener("input", () => {
      if (vaultSearchTimer) clearTimeout(vaultSearchTimer);
      vaultSearchTimer = setTimeout(() => loadVaultList(vaultSearch.value.trim()), 200);
    });
  }
  if (vaultNewBtn) vaultNewBtn.addEventListener("click", newVaultSnippet);
  if (vaultNewBtnMain) vaultNewBtnMain.addEventListener("click", newVaultSnippet);
  if (vaultSaveBtn) vaultSaveBtn.addEventListener("click", saveVaultSnippet);
  if (vaultDeleteBtn) vaultDeleteBtn.addEventListener("click", deleteVaultSnippet);
  if (vaultTitleInput) vaultTitleInput.addEventListener("input", markVaultDirty);
  if (vaultTagsInput) vaultTagsInput.addEventListener("input", markVaultDirty);
  if (vaultBodyInput) vaultBodyInput.addEventListener("input", markVaultDirty);


  // Files manager (static/files-manager.js) reuses the editor, Ask Morc and step-up flow.
  window.NL = Object.assign(window.NL || {}, {
    labelFilter: () => [...labelFilterSet],
    labelName: (id) => (labels.find((l) => l.id === id) || {}).name || id,
    clearLabelFilter: () => { labelFilterSet.clear(); renderLabels(); loadFiles(); },
  });
  window.NL = Object.assign(window.NL || {}, { openFile, loadFiles, stepUpFetch, setMode, showAuth, saveFile,
    isEditorDirty: () => editorOpen && editor.value !== savedContent });

  checkAuth();
})();
