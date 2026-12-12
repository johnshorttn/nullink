(function () {
  "use strict";
  function $(id) { return document.getElementById(id); }
  function el(t, c, txt) { var e = document.createElement(t); if (c) e.className = c; if (txt != null) e.textContent = txt; return e; }
  function clock(t) { if (!t) return ""; var tz = ""; try { tz = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" }).formatToParts(new Date(t * 1000)).filter(function (p) { return p.type === "timeZoneName"; })[0].value; } catch (e) {}
    return new Date(t * 1000).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) + (tz ? " " + tz : ""); }
  function post(path, body) {
    return fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); });
  }
  function act(path, body, btns) {
    btns.forEach(function (b) { b.disabled = true; });
    $("msg").textContent = "Sending…";
    post(path, body).then(function (r) {
      $("msg").textContent = r.status === 200 ? "Done: job " + body.job_id.slice(0, 8) + " is now " + ((r.body.result || {}).state || "updated") + "." : "Not done: " + (r.body.message || r.body.error);
      load();
    }).catch(function () { $("msg").textContent = "Network error. Nothing was changed."; load(); });
  }
  function row(cells) { var tr = el("tr"); cells.forEach(function (c) { tr.appendChild(el("td", null, c)); }); return tr; }
  function load() {
    fetch("/api/jobq/admin", { credentials: "same-origin" }).then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); })
      .then(function (r) {
        var w = $("waiting"); w.textContent = "";
        if (r.status !== 200) { w.appendChild(el("p", "stale", "Queue unavailable (" + (r.body.error || r.status) + ").")); return; }
        var d = r.body;
        if (!d.waiting.length) w.appendChild(el("p", "dim", "Nothing is waiting for you. Queue mode for NBiS: " + d.mode + "."));
        d.waiting.forEach(function (j) {
          var c = el("div", "card");
          c.appendChild(el("div", "big", j.title));
          c.appendChild(el("div", "dim", "Job " + j.id.slice(0, 8) + " · " + j.project + " · " + (j.state === "awaiting_approval" ? "needs your approval" : "needs review") +
            (j.last_worker ? " · worked by " + j.last_worker : "") + (j.test_kind ? " · test job" : "") + " · " + clock(j.updated_at)));
          var btns = [];
          if (j.state === "awaiting_approval") {
            var a = el("button", "btn ok", "Approve this job"); btns.push(a);
            a.onclick = function () { act("/api/jobq/approve", { job_id: j.id, revision: j.revision }, btns); };
            c.appendChild(a);
          } else {
            var ok = el("button", "btn ok", "Review: approve"); var no = el("button", "btn no", "Review: request changes"); btns.push(ok, no);
            ok.onclick = function () { act("/api/jobq/review", { job_id: j.id, revision: j.revision, verdict: "approve" }, btns); };
            no.onclick = function () { act("/api/jobq/review", { job_id: j.id, revision: j.revision, verdict: "changes_requested" }, btns); };
            c.appendChild(ok); c.appendChild(no);
          }
          w.appendChild(c);
        });
        var t = $("recent"); t.textContent = ""; t.appendChild(row(["Job", "Title", "State", "Worker", "Updated"]));
        d.recent.forEach(function (j) { t.appendChild(row([j.id.slice(0, 8), j.title, j.state + (j.block_reason ? " (" + j.block_reason + ")" : ""), j.last_worker || "", clock(j.updated_at)])); });
        var p = $("approvals"); p.textContent = ""; p.appendChild(row(["Job", "Approved by", "Carried in by", "Channel", "When"]));
        d.approvals.forEach(function (a) { p.appendChild(row([a.job_id.slice(0, 8), a.approved_by, a.recorded_by, a.channel === "nullink_ui" ? "this page" : (a.channel === "morc_chat" ? "your chat with Morc" : a.channel), clock(a.approved_at)])); });
      }).catch(function () { $("waiting").textContent = "Could not load the queue."; });
  }
  load();
  setInterval(load, 30000);
})();
