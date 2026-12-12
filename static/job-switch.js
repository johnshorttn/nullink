// Job switcher for the job progress board: pure helpers (no DOM), shared by job-progress.js and the node tests.
// Order: active jobs first (running, then waiting), newest first inside each group; then recent finished jobs,
// newest first. Only ids, states and times are used; nothing else from a job ever reaches the switcher.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.JobSwitch = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  var ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
  var RUNNING = { running: 1, cancelling: 1 };
  function when(j) { return Number(j.started_at || j.created_at || 0); }
  function newestFirst(a, b) { return when(b) - when(a) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0); }
  function validId(id) { return typeof id === "string" && ID_RE.test(id); }

  function ordered(data) {
    if (!data) return [];
    var act = (data.active || []).slice(), rec = (data.recent || []).slice();
    act.sort(function (a, b) { return (RUNNING[b.state] ? 1 : 0) - (RUNNING[a.state] ? 1 : 0) || newestFirst(a, b); });
    rec.sort(newestFirst);
    var seen = {}, out = [];
    act.concat(rec).forEach(function (j) {
      if (!j || !validId(j.id) || seen[j.id]) return;
      seen[j.id] = 1; out.push(j);
    });
    return out;
  }

  // wanted = id from ?job= (or null). pinned = the user picked it, so a refresh never moves away from it.
  function resolve(list, wanted) {
    if (!list.length) return { index: -1, job: null, missing: validId(wanted) };
    if (validId(wanted)) {
      for (var i = 0; i < list.length; i++) if (list[i].id === wanted) return { index: i, job: list[i], missing: false };
      return { index: -1, job: null, missing: true };
    }
    return { index: 0, job: list[0], missing: false };
  }

  function step(list, id, delta) {
    if (!list.length) return null;
    var i = -1;
    for (var k = 0; k < list.length; k++) if (list[k].id === id) { i = k; break; }
    if (i < 0) return list[0].id;
    var n = i + delta;
    if (n < 0 || n >= list.length) return id;        // no wrap: Previous/Next stop at the ends
    return list[n].id;
  }

  function counter(list, index) {
    if (!list.length) return "No jobs";
    if (index < 0) return "Job not in feed (" + list.length + " jobs)";
    return "Job " + (index + 1) + " of " + list.length;
  }

  function urlWith(search, id) {
    var p = new URLSearchParams(search || "");
    if (validId(id)) p.set("job", id); else p.delete("job");
    var s = p.toString();
    return s ? "?" + s : "";
  }

  function fromUrl(search) {
    var v = new URLSearchParams(search || "").get("job");
    return validId(v) ? v : null;
  }

  // Auto-switch decision after a refresh. prevIds: ids of jobs already seen (null on the first load, which
  // never switches). Returns the id of the newest job that just started or was picked up, or null.
  var HOLD_MS = 30000;   // a manual pick is never overridden within this window
  function autoTarget(prevIds, list, opts) {
    opts = opts || {};
    if (!prevIds || !opts.auto || opts.paused) return null;
    if (opts.pinnedAt && (opts.now || 0) - opts.pinnedAt < HOLD_MS) return null;
    var best = null;
    for (var i = 0; i < list.length; i++) {
      var j = list[i];
      if (j.terminal) continue;
      var isNew = !prevIds.ids[j.id];
      var startedNow = RUNNING[j.state] && prevIds.waiting[j.id];
      if ((isNew || startedNow) && j.id !== opts.current) { if (!best || when(j) > when(best) || (RUNNING[j.state] && !RUNNING[best.state])) best = j; }
    }
    return best ? best.id : null;
  }
  function snapshotIds(list) {
    var s = { ids: {}, waiting: {} };
    list.forEach(function (j) { s.ids[j.id] = 1; if (!j.terminal && !RUNNING[j.state]) s.waiting[j.id] = 1; });
    return s;
  }
  function readPref(store, key, dflt) {
    try { var v = store && store.getItem(key); return v === "1" ? true : v === "0" ? false : dflt; } catch (e) { return dflt; }
  }
  function writePref(store, key, on) { try { if (store) store.setItem(key, on ? "1" : "0"); } catch (e) { /* private mode */ } }

  return { autoTarget: autoTarget, snapshotIds: snapshotIds, readPref: readPref, writePref: writePref, HOLD_MS: HOLD_MS, ordered: ordered, resolve: resolve, step: step, counter: counter, urlWith: urlWith, fromUrl: fromUrl, validId: validId };
});
