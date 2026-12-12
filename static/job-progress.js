(function () {
  "use strict";
  var REFRESH_MS = 30000;
  var m = location.pathname.match(/^\/progress\/([a-z0-9][a-z0-9-]{0,31})\/?$/);
  var project = m ? m[1] : "nbis";
  var lastOk = null, timer = null, data = null;
  var $ = function (id) { return document.getElementById(id); };
  var tz = "";
  try { tz = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" }).formatToParts(new Date()).filter(function (p) { return p.type === "timeZoneName"; })[0].value; } catch (e) { tz = ""; }
  $("tz").textContent = tz || "your time zone";
  $("project-name").textContent = project.toUpperCase() === "NBIS" ? "NBiS" : project;
  document.title = $("project-name").textContent + " job progress · Nullink";

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function dur(s) {
    if (s == null) return "unknown";
    s = Math.max(0, Math.round(s));
    var h = Math.floor(s / 3600), mi = Math.floor((s % 3600) / 60), se = s % 60;
    if (h) return h + "h " + mi + "m";
    if (mi) return mi + "m " + (se < 10 ? "0" : "") + se + "s";
    return se + "s";
  }
  function clock(t) {
    if (!t) return "";
    var d = new Date(t * 1000), now = new Date();
    var opts = { hour: "numeric", minute: "2-digit" };
    if (d.toDateString() !== now.toDateString()) { opts.month = "short"; opts.day = "numeric"; }
    return d.toLocaleString(undefined, opts) + (tz ? " " + tz : "");
  }
  var STATE = { running: "Running", queued: "Queued", succeeded: "Succeeded", failed: "Failed", cancelled: "Cancelled", cancelling: "Cancelling", timed_out: "Timed out", interrupted: "Interrupted", held: "In job queue", unknown: "Unknown" };
  var QSTATE = { pending: "pending", awaiting_approval: "waiting for John's approval", ready: "ready", dispatched: "woken, waiting for pickup", running: "running", awaiting_review: "waiting for review", blocked: "blocked", paused: "paused", quarantined: "quarantined", succeeded: "done", failed: "failed", cancelled: "cancelled", stopped: "stopped" };
  function queueText(q) {
    if (!q) return "";
    var s = "Job queue: " + (QSTATE[q.state] || q.state);
    if (q.worker) s += " · " + q.worker;
    if (q.attempt) s += " · attempt " + q.attempt;
    if (q.handoffs) s += " · " + q.handoffs + " handoff" + (q.handoffs === 1 ? "" : "s");
    if (q.reason) s += " · " + q.reason.replace(/_/g, " ");
    if (q.mode === "shadow") s += " (shadow: recorded only)";
    return s;
  }
  function testsText(t) {
    if (!t || !t.runs) return "none seen";
    var s = t.runs + " run" + (t.runs === 1 ? "" : "s") + ": " + t.runs_passed + " passed";
    if (t.runs_failed) s += ", " + t.runs_failed + " failed";
    if (t.runs_unknown) s += ", " + t.runs_unknown + " still running or unknown";
    return s;
  }
  function countsText(t) {
    if (!t || !t.counted_runs) return "";
    var s = t.passed + "/" + t.total + " tests passed";
    if (t.failed) s += ", " + t.failed + " failed";
    if (t.skipped) s += ", " + t.skipped + " skipped";
    return s;
  }
  function stageLabel(job) {
    var cur = job.current_stage;
    for (var i = 0; i < job.stages.length; i++) if (job.stages[i].key === cur) return job.stages[i].label;
    return "unknown";
  }
  function stat(label, value, sub) {
    var d = el("div"); d.appendChild(el("span", "dim", label)); d.appendChild(el("b", null, value)); if (sub) d.appendChild(el("span", "dim", sub)); return d;
  }

  function jobCard(job) {
    var c = el("div", "card");
    var r = el("div", "row");
    r.appendChild(el("span", "state " + job.state, STATE[job.state] || job.state));
    var head = job.activity ? job.activity.label : "No activity reported yet";
    if (job.terminal && job.activity) head = "Last activity: " + job.activity.label;
    r.appendChild(el("span", "big", head));
    c.appendChild(r);
    var sub = "Job " + job.short_id;
    if (job.lock_token != null) sub += " · workspace lock token " + job.lock_token;
    if (job.activity && job.activity.since) sub += " · " + (job.activity.running ? "since " : "last at ") + clock(job.activity.since);
    c.appendChild(el("div", "dim", sub));
    if (job.blocked) c.appendChild(el("div", "stale", job.blocked));
    if (job.queue) c.appendChild(el("div", job.queue.needs_approval || job.queue.state === "blocked" ? "stale" : "dim", queueText(job.queue)));
    var bar = el("div", "bar"); var fill = el("i");
    var p = job.progress || {};
    var ptext;
    if (p.kind === "plan" && p.total) { fill.style.width = Math.round(100 * p.done / p.total) + "%"; ptext = "Agent plan: " + p.done + " of " + p.total + " steps done (from the agent's own checklist)"; }
    else if (p.kind === "indeterminate") { bar.className = "bar indet"; ptext = "Progress unknown: the job does not publish a step count. Stage list below shows what has actually happened."; }
    else if (p.kind === "complete") { fill.style.width = "100%"; ptext = "Finished"; }
    else { ptext = "Progress unknown"; }
    bar.appendChild(fill); c.appendChild(bar);
    bar.setAttribute("role", "progressbar"); bar.setAttribute("aria-label", ptext);
    if (p.kind === "plan" && p.total) { bar.setAttribute("aria-valuemin", "0"); bar.setAttribute("aria-valuemax", String(p.total)); bar.setAttribute("aria-valuenow", String(p.done)); }
    c.appendChild(el("div", "dim", ptext));
    if (job.stale) c.appendChild(el("div", "stale", "\u26a0 No update from this job for " + dur(job.seconds_since_update) + ". It may be stuck, or running one long command."));
    if (!job.evidence_complete) c.appendChild(el("div", "dim", "Note: the view started watching after this job began, so some early stages may be missing."));
    var g = el("div", "grid");
    g.appendChild(stat("Elapsed", (job.state === "queued" || job.state === "held") ? "not started" : dur(job.elapsed_s), job.started_at ? "started " + clock(job.started_at) : ""));
    g.appendChild(stat("Last update", job.seconds_since_update == null ? "unknown" : dur(job.seconds_since_update) + " ago", job.updated_at ? clock(job.updated_at) : ""));
    g.appendChild(stat("Tests", job.tests && job.tests.runs ? job.tests.runs_passed + "/" + job.tests.runs + " runs passed" : "none seen", countsText(job.tests) || testsText(job.tests)));
    g.appendChild(stat("Commands run", String(job.counts.commands), job.counts.file_changes ? job.counts.file_changes + " file edits" : ""));
    c.appendChild(g);
    var ol = el("ol", "stages");
    job.stages.forEach(function (s) {
      var li = el("li", s.observed_at ? "seen" : "unseen");
      if (s.key === job.current_stage) li.className += " cur";
      li.appendChild(el("span", "mark", s.observed_at ? "\u2713" : "\u00b7"));
      li.appendChild(el("span", null, s.label));
      li.appendChild(el("span", "when", s.observed_at ? clock(s.observed_at) : "not seen"));
      ol.appendChild(li);
    });
    c.appendChild(ol);
    return c;
  }

  function render() {
    var a = $("active"); a.textContent = "";
    var b = $("banner"); b.hidden = true; b.className = "banner";
    if (!data) return;
    if (data.feed && data.feed.stale) { b.hidden = false; b.textContent = "The job feed has not refreshed for a while" + (data.feed.last_poll_at ? " (last good read " + clock(data.feed.last_poll_at) + ")" : "") + ". What you see may be out of date."; }
    if (!data.active.length) {
      a.appendChild(el("div", "empty", "No " + $("project-name").textContent + " job is running or queued right now."));
      if (data.recent.length) a.appendChild(jobCard(data.recent[0]));
    } else data.active.forEach(function (j) { a.appendChild(jobCard(j)); });
    var tb = document.querySelector("#recent tbody"); tb.textContent = "";
    if (!data.recent.length) { var tr0 = el("tr"); var td0 = el("td", "empty", "No finished jobs in the feed yet."); td0.colSpan = 7; tr0.appendChild(td0); tb.appendChild(tr0); }
    data.recent.forEach(function (j) {
      var tr = el("tr");
      var st = el("td"); st.appendChild(el("span", "state " + j.state, STATE[j.state] || j.state));
      tr.appendChild(el("td", null, j.short_id)); tr.appendChild(st);
      tr.appendChild(el("td", null, clock(j.started_at || j.created_at)));
      tr.appendChild(el("td", null, dur(j.elapsed_s)));
      tr.appendChild(el("td", null, stageLabel(j === null ? {} : j)));
      tr.appendChild(el("td", null, (countsText(j.tests) || testsText(j.tests))));
      tr.appendChild(el("td", null, String(j.counts.commands)));
      tb.appendChild(tr);
    });
    syncSlider();
  }

  // Big slider kept in sync with the table's sideways scroll (phones hide real scrollbars).
  var box = document.querySelector(".hscroll"), slider = $("hslider"), sliderWrap = $("hslider-wrap");
  function syncSlider() {
    var max = box.scrollWidth - box.clientWidth;
    sliderWrap.hidden = max <= 2;
    if (max > 2) slider.value = String(Math.round(1000 * box.scrollLeft / max));
  }
  slider.addEventListener("input", function () { box.scrollLeft = (box.scrollWidth - box.clientWidth) * Number(slider.value) / 1000; });
  box.addEventListener("scroll", syncSlider, { passive: true });
  window.addEventListener("resize", syncSlider);

  function tick() {
    var s = $("refresh-state");
    if (!lastOk) return;
    var ago = Math.round((Date.now() - lastOk) / 1000);
    s.textContent = "Updated " + (ago < 5 ? "just now" : dur(ago) + " ago");
    if (ago > 90) { var b = $("banner"); b.hidden = false; b.className = "banner bad"; b.textContent = "Can't reach Nullink for " + dur(ago) + ". Showing the last data received."; }
  }

  function load() {
    clearTimeout(timer);
    fetch("/api/progress/" + project, { credentials: "same-origin", cache: "no-store" }).then(function (r) {
      if (r.status === 401) { location.href = "/"; throw new Error("signed out"); }
      return r.json().then(function (j) { return { status: r.status, body: j }; });
    }).then(function (res) {
      if (res.status !== 200) {
        var b = $("banner"); b.hidden = false; b.className = "banner bad";
        b.textContent = res.status === 503 ? "The job progress feed isn't running on the server." : (res.status === 403 ? "You don't have access to this project's jobs." : "Couldn't load job progress (" + res.status + ").");
        return;
      }
      data = res.body; lastOk = Date.now(); render(); tick();
    }).catch(function () { tick(); }).then(function () { timer = setTimeout(load, REFRESH_MS); });
  }
  $("refresh-now").addEventListener("click", load);
  document.addEventListener("visibilitychange", function () { if (!document.hidden) load(); });
  setInterval(function () { tick(); if (data) { /* keep elapsed/ago fresh between refreshes */ } }, 5000);
  load();
})();
