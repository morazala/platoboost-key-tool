// ==UserScript==
// @name         Platoboost Delta Unlock Helper
// @namespace    https://morazala.github.io/platoboost-key-tool/
// @version      1.3.0
// @description  One-time install: auto-hooks the Platoboost unlock flow (forces Linkvertise, parks the OAuth proof on /api), auto-clicks Continue + Continue with Google, then forwards the proof to the key tool which issues automatically. Captures the exact /complete error and flow timing/state when sign-in fails. The only manual step left is the Google login/authorize itself.
// @updateURL    https://morazala.github.io/platoboost-key-tool/delta-unlock.user.js
// @downloadURL  https://morazala.github.io/platoboost-key-tool/delta-unlock.user.js
// @author       morazala
// @match        https://auth.platorelay.com/*
// @run-at       document-start
// @grant        none
// @license      MIT
// ==/UserScript==

// Change to "discord" here if you prefer Discord unlock.
var AUTO_PROVIDER = "google";
// Where the proof is forwarded (hosted tool). Local-server users: use "http://127.0.0.1:8765/".
var TOOL_URL = "https://morazala.github.io/platoboost-key-tool/";
// Local diagnostic collector (started only while debugging failed sign-ins).
// Sends redacted flow info (timings, lengths, state-match booleans, response
// JSON with proof redacted). Never sends OAuth codes, secrets or captchas.
var DIAG_URL = "http://127.0.0.1:18766/diag";

(function () {
  "use strict";
  if (window.__pbUnlockHelper) return;
  window.__pbUnlockHelper = true;

  // 0) Diagnostics: exact /complete response + enough flow context to tell a
  //    timing/state bug from a server-side account rejection. Only lengths,
  //    booleans and redacted response JSON leave the page.
  var DIAG_TRAIL_KEY = "pb_diag_trail";
  function diagTrail() {
    try {
      var t = JSON.parse(localStorage.getItem(DIAG_TRAIL_KEY) || "[]");
      return Array.isArray(t) ? t : [];
    } catch (e) { return []; }
  }
  function diagPush(entry) {
    try {
      var t = diagTrail();
      t.push(entry);
      if (t.length > 16) t = t.slice(-16);
      localStorage.setItem(DIAG_TRAIL_KEY, JSON.stringify(t));
      window.__pbDiagTrail = t;
    } catch (e) {}
  }
  function summarizePending() {
    try {
      var raw = sessionStorage.getItem("oauth.pending");
      if (!raw) return { present: false };
      var p = JSON.parse(raw);
      var ret = null;
      try { var u = new URL(p.returnUrl); ret = u.origin + u.pathname; } catch (e) {}
      return {
        present: true,
        provider: p.provider || null,
        ticketLen: String(p.ticket || "").length,
        flowLen: String(p.flow || "").length,
        secretLen: String(p.secret || "").length,
        started: p.started || null,
        ageMs: p.started ? (Date.now() - p.started) : null,
        selectedPlatform: p.selectedPlatform || null,
        returnUrl: ret
      };
    } catch (e) { return { error: String(e) }; }
  }
  var returnSummary = null;
  try {
    if (location.pathname.indexOf("/oauth-return") === 0) {
      var qs = new URLSearchParams(location.search);
      var qkeys = [];
      qs.forEach(function (v, k) { qkeys.push(k); });
      var state = qs.get("state");
      var pend = null;
      try { pend = JSON.parse(sessionStorage.getItem("oauth.pending") || "null"); } catch (e) {}
      returnSummary = {
        path: location.pathname,
        queryKeys: qkeys,
        hasCode: qs.has("code"),
        codeLen: (qs.get("code") || "").length,
        hasError: qs.has("error"),
        error: qs.get("error") || null,
        errorDesc: qs.get("error_description") || null,
        stateLen: (state || "").length,
        stateMatchesPending: !!(pend && state && pend.flow === state),
        pendingAtLoad: summarizePending()
      };
      diagPush({ type: "return_page", at: Date.now(), info: returnSummary });
    }
  } catch (e) {}

  function summarizeRequestBody(body) {
    try {
      var o = typeof body === "string" ? JSON.parse(body) : body;
      if (!o || typeof o !== "object") return { parsed: false };
      return {
        parsed: true,
        keys: Object.keys(o),
        ticketLen: String(o.ticket || "").length,
        flowLen: String(o.flow || "").length,
        secretLen: String(o.secret || "").length,
        captchaLen: String(o.captcha || "").length,
        hasCode: Object.prototype.hasOwnProperty.call(o, "code"),
        codeLen: String(o.code || "").length,
        hasError: Object.prototype.hasOwnProperty.call(o, "error"),
        error: o.error || null
      };
    } catch (e) { return { parsed: false, error: String(e) }; }
  }
  function redactDiag(obj) {
    try {
      if (!obj || typeof obj !== "object") return obj;
      var out = JSON.parse(JSON.stringify(obj));
      if (out.data && typeof out.data === "object" && out.data.proof) {
        out.data.proof = "<redacted len=" + String(out.data.proof).length + ">";
      }
      return out;
    } catch (e) { return { raw: String(obj).slice(0, 900) }; }
  }
  function recordComplete(provider, status, ok, text, reqSummary) {
    var parsed = null;
    try { parsed = JSON.parse(text); } catch (e) {}
    var data = parsed && parsed.data;
    var verified = !!(ok && parsed && parsed.success === true && data &&
      data.status === "ready" && /^[A-Za-z0-9_-]{43}$/.test(String(data.proof || "")));
    var diag = {
      type: "complete",
      at: Date.now(),
      provider: provider,
      status: status,
      ok: !!ok,
      verified: verified,
      completeCalls: window.__pbCompleteCalls || null,
      request: reqSummary || null,
      pending: summarizePending(),
      returnPage: returnSummary,
      trail: diagTrail().slice(-10),
      body: redactDiag(parsed !== null ? parsed : String(text || "").slice(0, 900))
    };
    var body = JSON.stringify(diag);
    try { window.__pbLastComplete = diag; } catch (e) {}
    try { localStorage.setItem("pb_last_complete", body); } catch (e) {}
    try { diagPush({ type: "complete_result", at: diag.at, status: status, verified: verified, message: (parsed && parsed.message) || null }); } catch (e) {}
    try { var img = new Image(); img.src = DIAG_URL + "?d=" + encodeURIComponent(body); } catch (e) {}
    try { fetch(DIAG_URL, { method: "POST", mode: "no-cors", headers: { "Content-Type": "text/plain" }, body: body, keepalive: true }).catch(function () {}); } catch (e) {}
    return verified;
  }
  try {
    var origFetch = window.fetch;
    if (typeof origFetch === "function") {
      window.fetch = function (input, init) {
        var url = "";
        try { url = typeof input === "string" ? input : (input && input.url) || ""; } catch (e) {}
        var reqSummary = null;
        var startInfo = null;
        try {
          var ms = url.match(/\/api\/session\/(google|discord)\/start(?:\?|$)/);
          if (ms) {
            startInfo = { at: Date.now(), provider: ms[1], pending: summarizePending() };
            diagPush({ type: "start_request", at: startInfo.at, provider: ms[1], pending: startInfo.pending });
          }
          var mc = url.match(/\/api\/session\/(google|discord)\/complete(?:\?|$)/);
          if (mc) {
            window.__pbCompleteCalls = (window.__pbCompleteCalls || 0) + 1;
            reqSummary = summarizeRequestBody(init && init.body);
            diagPush({ type: "complete_request", at: Date.now(), provider: mc[1], call: window.__pbCompleteCalls, request: reqSummary });
          }
        } catch (e) {}
        var p = origFetch.apply(this, arguments);
        try {
          var ms2 = url.match(/\/api\/session\/(google|discord)\/start(?:\?|$)/);
          if (ms2) {
            p.then(function (resp) {
              try {
                resp.clone().text().then(function (text) {
                  try {
                    var j = JSON.parse(text);
                    var d = j && j.data;
                    var inner = d && d.data;
                    var si = {
                      type: "start_response",
                      at: Date.now(),
                      provider: ms2[1],
                      status: resp.status,
                      ok: resp.ok,
                      success: !!(j && j.success),
                      message: (j && j.message) || null,
                      flowLen: inner ? String(inner.flow || "").length : 0,
                      urlHostPath: (function () { try { var u = new URL(inner.url); return u.origin + u.pathname; } catch (e) { return null; } })(),
                      pendingAfter: summarizePending()
                    };
                    try { localStorage.setItem("pb_last_start", JSON.stringify(si)); } catch (e) {}
                    diagPush(si);
                  } catch (e) {}
                }).catch(function () {});
              } catch (e) {}
            }).catch(function () {});
          }
          var mc2 = url.match(/\/api\/session\/(google|discord)\/complete(?:\?|$)/);
          if (mc2) {
            p.then(function (resp) {
              try {
                resp.clone().text().then(function (text) {
                  try { recordComplete(mc2[1], resp.status, resp.ok, text, reqSummary); } catch (e) {}
                }).catch(function () {});
              } catch (e) {}
            }).catch(function () {});
          }
          if (/\/api\/session\/step(?:\?|$)/.test(url)) {
            p.then(function (resp) {
              try {
                resp.clone().text().then(function (text) {
                  try {
                    var j = JSON.parse(text);
                    var code = j && j.code;
                    diagPush({ type: "step_response", at: Date.now(), status: resp.status, success: !!(j && j.success), code: code || null, providers: (j && j.providers) || null, message: (j && j.message) || null });
                  } catch (e) {}
                }).catch(function () {});
              } catch (e) {}
            }).catch(function () {});
          }
        } catch (e) {}
        return p;
      };
    }
  } catch (e) { /* fetch unavailable: normal page error still shows */ }

  // 1) document-start hook: rewrite oauth.pending before the page bundle runs.
  //    selectedPlatform=linkvertise avoids the LootLabs dead-end; returnUrl=/api
  //    parks oauth.result on a harmless same-origin JSON page so the app does
  //    not consume the single-use proof before we forward it.
  var origSetItem = Storage.prototype.setItem;
  try {
    Storage.prototype.setItem = function (k, v) {
      try {
        if (this === sessionStorage && k === "oauth.pending") {
          var p = JSON.parse(v);
          p.selectedPlatform = "linkvertise";
          p.returnUrl = "https://auth.platorelay.com/api";
          v = JSON.stringify(p);
        }
      } catch (e) { /* pass through unchanged on any parse error */ }
      return origSetItem.call(this, k, v);
    };
  } catch (e) { /* storage unavailable: manual flow still works */ }

  function btnByText(text) {
    var btns = document.querySelectorAll("button");
    for (var i = 0; i < btns.length; i++) {
      var b = btns[i];
      if ((b.innerText || "").trim() === text && !b.disabled) return b;
    }
    return null;
  }

  // 2) Parked-proof forwarder: on /api, oauth.result holds the fresh proof.
  //    Send it to the tool in the URL fragment (#pb=...) — fragments are not
  //    sent to the server; the tool reads it, cleans the URL, auto-issues.
  function maybeForwardProof() {
    try {
      if (location.origin !== "https://auth.platorelay.com") return;
      var raw = sessionStorage.getItem("oauth.result");
      if (!raw) return;
      var o = JSON.parse(raw);
      if (!o || !o.proof || !o.ticket || !o.provider) return;
      var checkpoint = "https://auth.platorelay.com/a?d=" + encodeURIComponent(o.ticket);
      var payload = { url: checkpoint, proof: o, provider: o.provider };
      try { sessionStorage.removeItem("oauth.result"); } catch (e) {}
      location.replace(TOOL_URL + "#pb=" + encodeURIComponent(JSON.stringify(payload)));
    } catch (e) { /* not parked yet / different page */ }
  }

  // 3) Auto-click: Continue -> (unlock modal) -> Continue with Google/Discord.
  //    The provider login/authorize page itself is never automated.
  var clickedContinue = false;
  var clickedProvider = false;
  var observer = null;
  function tryAutoClick() {
    if (clickedProvider) return;
    var prov = btnByText(AUTO_PROVIDER === "google" ? "Continue with Google" : "Continue with Discord");
    if (prov) {
      clickedProvider = true;
      if (observer) { try { observer.disconnect(); } catch (e) {} }
      setTimeout(function () { prov.click(); }, 600);
      return;
    }
    if (!clickedContinue) {
      var c = btnByText("Continue");
      if (c) {
        clickedContinue = true;
        setTimeout(function () { c.click(); }, 600);
      }
    }
  }

  function onReady() {
    maybeForwardProof();
    tryAutoClick();
    try {
      observer = new MutationObserver(tryAutoClick);
      observer.observe(document.documentElement, { childList: true, subtree: true });
      setTimeout(function () { if (observer) { try { observer.disconnect(); } catch (e) {} } }, 60000);
    } catch (e) {}
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", onReady, { once: true });
  } else {
    onReady();
  }
  // Proof may be parked before DOMContentLoaded handlers run on /api; also
  // poll briefly on that page so forwarding does not depend on load order.
  try {
    var tries = 0;
    var poll = setInterval(function () {
      tries++;
      maybeForwardProof();
      if (tries > 40) clearInterval(poll);
    }, 250);
  } catch (e) {}
})();
