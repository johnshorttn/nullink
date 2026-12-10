// Bot access screen: one checkbox per bot. Relative URLs so it works behind the Nullink gate at /audit/.
"use strict";
const API = "../api/v1/admin/readers";
const form = document.getElementById("bots");
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function draw(data) {
  if (!data.bots.length) { form.innerHTML = '<p class="note">No bots known yet. A bot that tries to read shows up here, unticked.</p>'; return; }
  form.innerHTML = data.bots.map((b) => {
    const meta = b.changed_at ? `last change ${esc(b.changed_at)} by ${esc(b.changed_by)}` : (b.last_denied_at ? `tried to read ${esc(b.last_denied_at)}` : "never changed");
    return `<label class="botrow"><input type="checkbox" data-bot="${esc(b.bot)}" ${b.allowed ? "checked" : ""}>
      <span><b>${esc(b.bot)}</b><br><small class="note">${meta}</small></span></label>`;
  }).join("") + '<p id="status" class="note"></p>';
}
async function load() {
  const r = await fetch(API, { credentials: "same-origin" });
  if (!r.ok) { form.innerHTML = `<p class="flag">Not allowed (${r.status}). Only the administrator can open this screen.</p>`; return; }
  draw(await r.json());
}
form.addEventListener("change", async (e) => {
  const box = e.target; if (!box.dataset.bot) return;
  box.disabled = true;
  const r = await fetch(API, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ bot: box.dataset.bot, allowed: box.checked }) });
  const out = await r.json().catch(() => ({}));
  if (r.ok) draw(out); else { box.checked = !box.checked; box.disabled = false;
    document.getElementById("status").textContent = `Not saved: ${out.message || out.error || r.status}`; }
});
load();

// ---- full-entry requests (John approves or denies; default 60 minutes, one entry) ----
const REQ = "../api/v1/full-access";
const reqs = document.getElementById("reqs");
function drawReqs(list) {
  if (!list.length) { reqs.innerHTML = '<p class="note">No requests.</p>'; return; }
  reqs.innerHTML = list.map((r) => {
    const pend = r.status === "pending";
    const buttons = pend ? `<select data-mins="${esc(r.id)}"><option value="60">1 hour</option><option value="15">15 min</option><option value="240">4 hours</option><option value="1440">24 hours</option></select>
      <button data-act="approve" data-id="${esc(r.id)}">Approve</button> <button data-act="deny" data-id="${esc(r.id)}">Deny</button>` : "";
    return `<div class="card"><b>${esc(r.bot)}</b> — ${esc(r.status)}<br><small class="note">entry ${esc(r.event_id)} · asked ${esc(r.requested_at)}${r.decided_at ? ` · decided ${esc(r.decided_at)} by ${esc(r.decided_by)}` : ""}${r.status === "approved" ? ` · open until ${esc(r.expires_at)}` : ""}</small>
      <div>${esc(r.reason || "")}</div>${buttons}</div>`;
  }).join("");
}
async function loadReqs() {
  const r = await fetch(REQ, { credentials: "same-origin" });
  if (r.ok) drawReqs((await r.json()).requests);
}
reqs.addEventListener("click", async (e) => {
  const b = e.target.closest("button[data-act]"); if (!b) return;
  b.disabled = true;
  const mins = Number(reqs.querySelector(`select[data-mins="${b.dataset.id}"]`)?.value || 60);
  const r = await fetch(`../api/v1/admin/full-access/${b.dataset.id}/${b.dataset.act}`, { method: "POST", credentials: "same-origin",
    headers: { "Content-Type": "application/json" }, body: JSON.stringify({ minutes: mins }) });
  if (r.ok) drawReqs((await r.json()).requests); else { b.disabled = false; alert("Not saved: " + ((await r.json().catch(() => ({}))).message || r.status)); }
});
loadReqs();
