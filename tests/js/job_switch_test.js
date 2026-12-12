// Run: node tests/js/job_switch_test.js  (driven by tests/test_job_switch.py)
"use strict";
const assert = require("assert");
const S = require("../../static/job-switch.js");
let n = 0;
const t = (name, fn) => { try { fn(); n++; } catch (e) { console.error("FAIL " + name); throw e; } };
const J = (id, state, started, created, terminal) => ({ id, short_id: id.slice(0, 8), state, started_at: started, created_at: created || started || 1, terminal: !!terminal });
const data = {
  active: [J("q1aaaaaaaa", "held", null, 500), J("r1aaaaaaaa", "running", 300, 290), J("q2aaaaaaaa", "queued", null, 600)],
  recent: [J("d1aaaaaaaa", "succeeded", 100, 90, true), J("d2aaaaaaaa", "failed", 200, 190, true), J("r1aaaaaaaa", "running", 300, 290)],
};
const ids = (l) => l.map((j) => j.id.slice(0, 2));

t("active first (running before waiting), newest first, then finished newest first, no duplicates", () => {
  assert.deepStrictEqual(ids(S.ordered(data)), ["r1", "q2", "q1", "d2", "d1"]);
  assert.deepStrictEqual(S.ordered(null), []);
});
t("ids that could carry anything else are dropped", () => {
  const l = S.ordered({ active: [J("../etc/passwd", "running", 1)], recent: [J("<img src=x>", "failed", 1, 1, true)] });
  assert.deepStrictEqual(l, []);
  assert.strictEqual(S.validId("a".repeat(65)), false);
});
t("default is the active job; ?job= selects; unknown id is reported missing, not silently replaced", () => {
  const l = S.ordered(data);
  assert.strictEqual(S.resolve(l, null).job.id, "r1aaaaaaaa");
  assert.strictEqual(S.resolve(l, "d1aaaaaaaa").index, 4);
  const m = S.resolve(l, "zzzzzzzz");
  assert.strictEqual(m.missing, true); assert.strictEqual(m.job, null);
  assert.strictEqual(S.resolve([], null).index, -1);
});
t("previous / next step without wrapping", () => {
  const l = S.ordered(data);
  assert.strictEqual(S.step(l, "r1aaaaaaaa", 1), "q2aaaaaaaa");
  assert.strictEqual(S.step(l, "r1aaaaaaaa", -1), "r1aaaaaaaa");
  assert.strictEqual(S.step(l, "d1aaaaaaaa", 1), "d1aaaaaaaa");
  assert.strictEqual(S.step(l, "gone", 1), "r1aaaaaaaa");
  assert.strictEqual(S.step([], "x", 1), null);
});
t("counter text", () => {
  const l = S.ordered(data);
  assert.strictEqual(S.counter(l, 0), "Job 1 of 5");
  assert.strictEqual(S.counter(l, -1), "Job not in feed (5 jobs)");
  assert.strictEqual(S.counter([], -1), "No jobs");
});
t("URL keeps ?job= (and other params), rejects bad ids", () => {
  assert.strictEqual(S.urlWith("", "r1aaaaaaaa"), "?job=r1aaaaaaaa");
  assert.strictEqual(S.urlWith("?x=1&job=old", "new1"), "?x=1&job=new1");
  assert.strictEqual(S.urlWith("?job=old", null), "");
  assert.strictEqual(S.fromUrl("?job=r1aaaaaaaa"), "r1aaaaaaaa");
  assert.strictEqual(S.fromUrl("?job=%3Cscript%3E"), null);
});
t("auto-switch jumps to a new job, or a waiting job that just started", () => {
  const before = S.snapshotIds(S.ordered(data));
  const later = { active: data.active.concat([J("n1aaaaaaaa", "running", 900, 880)]), recent: data.recent };
  assert.strictEqual(S.autoTarget(before, S.ordered(later), { auto: true, now: 1e6, current: "r1aaaaaaaa" }), "n1aaaaaaaa");
  const picked = { active: [J("q1aaaaaaaa", "running", 950, 500), J("r1aaaaaaaa", "running", 300, 290)], recent: data.recent };
  assert.strictEqual(S.autoTarget(before, S.ordered(picked), { auto: true, now: 1e6, current: "r1aaaaaaaa" }), "q1aaaaaaaa");
});
t("auto-switch never fires on first load, when off, when paused, or within 30 s of a manual pick", () => {
  const before = S.snapshotIds(S.ordered(data));
  const later = S.ordered({ active: data.active.concat([J("n1aaaaaaaa", "running", 900)]), recent: data.recent });
  assert.strictEqual(S.autoTarget(null, later, { auto: true }), null);
  assert.strictEqual(S.autoTarget(before, later, { auto: false }), null);
  assert.strictEqual(S.autoTarget(before, later, { auto: true, paused: true }), null);
  assert.strictEqual(S.autoTarget(before, later, { auto: true, pinnedAt: 1000, now: 1000 + 29000 }), null);
  assert.strictEqual(S.autoTarget(before, later, { auto: true, pinnedAt: 1000, now: 1000 + 31000 }), "n1aaaaaaaa");
  assert.strictEqual(S.HOLD_MS, 30000);
});
t("finished jobs never trigger a switch; nothing changes = no switch", () => {
  const before = S.snapshotIds(S.ordered(data));
  const later = S.ordered({ active: data.active, recent: data.recent.concat([J("f9aaaaaaaa", "failed", 999, 999, true)]) });
  assert.strictEqual(S.autoTarget(before, later, { auto: true, now: 1e6 }), null);
  assert.strictEqual(S.autoTarget(before, S.ordered(data), { auto: true, now: 1e6 }), null);
});
t("pause / auto-switch preferences persist; storage errors fall back to defaults", () => {
  const m = {}; const st = { getItem: (k) => (k in m ? m[k] : null), setItem: (k, v) => { m[k] = v; } };
  assert.strictEqual(S.readPref(st, "nl.progress.paused", false), false);
  S.writePref(st, "nl.progress.paused", true);
  assert.strictEqual(S.readPref(st, "nl.progress.paused", false), true);
  S.writePref(st, "nl.progress.autoswitch", false);
  assert.strictEqual(S.readPref(st, "nl.progress.autoswitch", true), false);
  const bad = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } };
  assert.strictEqual(S.readPref(bad, "x", true), true);
  S.writePref(bad, "x", true); S.writePref(null, "x", true);
});
console.log("OK " + n);
