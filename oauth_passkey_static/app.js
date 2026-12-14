// Nullink passkey approval page. Same-origin JSON only; the server binds every challenge to one request.
(function () {
  'use strict';
  var body = document.body, statusEl = document.getElementById('status');
  function say(text, cls) { if (statusEl) { statusEl.textContent = text; statusEl.className = cls || ''; } }
  function enc(buf) {
    var bytes = new Uint8Array(buf), s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function dec(text) {
    var s = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out.buffer;
  }
  function post(path, data) {
    return fetch(path, { method: 'POST', credentials: 'omit', cache: 'no-store', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data) }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
        return j;
      });
    });
  }
  function buttons(on) { document.querySelectorAll('button').forEach(function (b) { b.disabled = !on; }); }
  var messages = {
    request_not_pending: 'This request is no longer pending (expired, approved or denied).',
    no_passkey: 'No passkey is enrolled yet.', too_many_failures: 'Too many failed attempts. Wait 10 minutes.',
    enrollment_invalid: 'This enrollment link is used, cancelled or expired. Run enroll-passkey again.',
    passkeys_unavailable: 'Passkey support is not installed on the server.'
  };
  function fail(e) { buttons(true); say((messages[e.message] || ('Not done: ' + (e.message || e.name || 'error'))), 'bad'); }
  if (!window.PublicKeyCredential) { say('This browser does not support passkeys. Use Chrome on your phone.', 'bad'); buttons(false); return; }

  function decide(decision) {
    var request = body.getAttribute('data-request');
    buttons(false); say(decision === 'approve' ? 'Confirm with your fingerprint...' : 'Confirm the deny with your fingerprint...');
    post('approve/options', { request: request, decision: decision }).then(function (o) {
      return navigator.credentials.get({ publicKey: {
        challenge: dec(o.challenge), rpId: o.rpId, timeout: o.timeout, userVerification: o.userVerification,
        allowCredentials: (o.allowCredentials || []).map(function (c) { return { type: c.type, id: dec(c.id), transports: c.transports }; })
      } });
    }).then(function (cred) {
      var r = cred.response;
      return post('approve/verify', { request: request, decision: decision, credential: {
        id: cred.id, rawId: enc(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment || null,
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
        response: { clientDataJSON: enc(r.clientDataJSON), authenticatorData: enc(r.authenticatorData),
          signature: enc(r.signature), userHandle: r.userHandle ? enc(r.userHandle) : null } } });
    }).then(function () {
      say(decision === 'approve' ? 'Approved. ChatGPT will finish connecting on its own.' : 'Denied. The connection was refused.', 'good');
    }).catch(fail);
  }

  function enroll() {
    var token = location.hash.slice(1);
    if (!token) { say(messages.enrollment_invalid, 'bad'); return; }
    buttons(false); say('Follow your phone prompt (fingerprint or PIN)...');
    post('enroll/options', { token: token }).then(function (o) {
      return navigator.credentials.create({ publicKey: {
        rp: o.rp, user: { id: dec(o.user.id), name: o.user.name, displayName: o.user.displayName },
        challenge: dec(o.challenge), pubKeyCredParams: o.pubKeyCredParams, timeout: o.timeout,
        excludeCredentials: (o.excludeCredentials || []).map(function (c) { return { type: c.type, id: dec(c.id), transports: c.transports }; }),
        authenticatorSelection: o.authenticatorSelection, attestation: o.attestation || 'none'
      } });
    }).then(function (cred) {
      var r = cred.response;
      return post('enroll/verify', { token: token, credential: {
        id: cred.id, rawId: enc(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment || null,
        clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {},
        response: { clientDataJSON: enc(r.clientDataJSON), attestationObject: enc(r.attestationObject),
          transports: r.getTransports ? r.getTransports() : [] } } });
    }).then(function (res) {
      history.replaceState(null, '', location.pathname);
      say('Passkey created. Code: ' + res.code + '. Type CONFIRM on your console if it shows the same code.', 'good');
    }).catch(fail);
  }

  var a = document.getElementById('approve'), d = document.getElementById('deny'), e = document.getElementById('enroll');
  if (a) a.addEventListener('click', function () { decide('approve'); });
  if (d) d.addEventListener('click', function () { decide('deny'); });
  if (e) e.addEventListener('click', enroll);
})();
