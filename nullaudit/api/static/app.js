// Minimal read-only viewer. Relative URLs so it works behind the Nullink gate at /audit/.
"use strict";
const $ = (s) => document.querySelector(s);
const state = { tags: [], cursor: null, es: null, last: null };
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function params() {
  const p = new URLSearchParams();
  const q = $("#q").value.trim(); if (q) p.set("q", q);
  for (const el of $("#f").querySelectorAll("[name]")) {
    if (el.type === "checkbox") { if (el.checked) p.set(el.name, el.value); }
    else if (el.value.trim()) p.set(el.name, el.value.trim());
  }
  state.tags.forEach((t) => p.append("tag", t));
  return p;
}
function section(name, v) {
  if (v == null || v === "") return "";
  if (typeof v === "object") {
    if (name === "details" || name === "raw") return `<div class="sec"><b>${name}</b><pre>${esc(JSON.stringify(v, null, 1))}</pre></div>`;
    const parts = Array.isArray(v) ? v.map((x) => `<span class="flag">${esc(x)}</span>`) : Object.entries(v).map(([k, x]) => `${esc(k)}: ${esc(x)}`);
    return `<div class="sec"><b>${name}</b> ${parts.join(" · ")}</div>`;
  }
  return `<div class="sec"><b>${name}</b> ${esc(v)}</div>`;
}
function render(c) {
  const s = c.sections; const d = document.createElement("article"); d.className = "card";
  const tags = c.tags.map((t) => `<button class="tag" data-tag="${esc(t)}">${esc(t)}</button>`).join("");
  d.innerHTML = `<div class="tags hscroll">${tags}</div><div class="sum">${esc(s.summary)}</div>` +
    ["who", "what", "when", "where", "why", "result", "job", "changes", "flags", "integrity"].map((k) => section(k, s[k])).join("") +
    `<details><summary>Full details and raw entry</summary>${section("details", s.details)}${section("raw", s.raw)}</details>`;
  return d;
}
async function load(reset) {
  if (reset) { state.cursor = null; $("#list").innerHTML = ""; }
  const p = params(); if (state.cursor) p.set("cursor", state.cursor);
  const r = await fetch("api/v1/events?" + p.toString(), { credentials: "same-origin" });
  if (!r.ok) { $("#list").textContent = "Could not load (" + r.status + ")"; return; }
  const j = await r.json();
  j.items.forEach((c) => $("#list").appendChild(render(c)));
  state.cursor = j.next_cursor; $("#more").hidden = !j.next_cursor;
  if (state.last == null) state.last = j.head.ingest_seq;
}
function chips() {
  $("#chips").innerHTML = state.tags.map((t) => `<button class="tag" data-rm="${esc(t)}">✕ ${esc(t)}</button>`).join("");
}
document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-tag]"); if (t) { if (!state.tags.includes(t.dataset.tag)) state.tags.push(t.dataset.tag); chips(); load(true); }
  const r = e.target.closest("[data-rm]"); if (r) { state.tags = state.tags.filter((x) => x !== r.dataset.rm); chips(); load(true); }
});
$("#f").addEventListener("submit", (e) => { e.preventDefault(); load(true); });
$("#more").addEventListener("click", () => load(false));
// Live updates: SSE only while the page is visible (no polling); resumes with Last-Event-ID.
function openStream() {
  if (state.es || document.hidden) return;
  state.es = new EventSource("api/v1/stream" + (state.last != null ? "?since=" + state.last : ""));
  state.es.onopen = () => { $("#live").textContent = "live"; $("#live").classList.add("on"); };
  state.es.addEventListener("entry", async (ev) => {
    state.last = Number(ev.lastEventId);
    const meta = JSON.parse(ev.data);
    const r = await fetch("api/v1/events/" + meta.event_id); if (!r.ok) return;
    $("#list").prepend(render(await r.json()));
  });
  state.es.onerror = () => { $("#live").textContent = "reconnecting"; $("#live").classList.remove("on"); };
}
function closeStream() { if (state.es) { state.es.close(); state.es = null; $("#live").textContent = "paused"; $("#live").classList.remove("on"); } }
document.addEventListener("visibilitychange", () => (document.hidden ? closeStream() : openStream()));
load(true).then(openStream);
