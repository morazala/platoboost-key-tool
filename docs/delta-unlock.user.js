// ==UserScript==
// @name         Platoboost Delta Unlock Helper
// @namespace    https://morazala.github.io/platoboost-key-tool/
// @version      1.6.0
// @description  One-time install: fast-launches the Platoboost unlock by calling POST /api/session/{provider}/start directly (skips the Continue click, unlock modal and SPA wait; retries 429 rate limits) and navigates straight to the provider authorize URL; falls back to auto-click if /start fails. Forces Linkvertise, catches oauth.result the moment it is written and returns through a marked /oauth-return/?pb=1 page where the proof is forwarded instantly to the key tool which issues automatically. Captures /start, /step and /complete requests/responses (XHR + fetch) and flow timing/state when sign-in fails. The only manual step left is the Google login + captcha on /oauth-return/.
// @updateURL    https://morazala.github.io/platoboost-key-tool/delta-unlock.user.js
// @downloadURL  https://morazala.github.io/platoboost-key-tool/delta-unlock.user.js
// @author       morazala
// @match        https://auth.platorelay.com/*
// @run-at       document-start
// @grant        none
// @license      MIT
// ==/UserScript==

// Change to "discord" here if you prefer Discord unlock. You can also switch
// without editing this file (auto-updates would overwrite the edit): in the
// auth.platorelay.com tab console run
//   localStorage.setItem("pb_auto_provider", "discord")
// and localStorage.removeItem("pb_auto_provider") to go back to Google.
var AUTO_PROVIDER = "google";
try {
  var savedProvider = localStorage.getItem("pb_auto_provider");
  if (savedProvider === "discord" || savedProvider === "google") AUTO_PROVIDER = savedProvider;
} catch (e) {}
// Where the proof is forwarded (hosted tool). Local-server users: use "http://127.0.0.1:8765/".
var TOOL_URL = "https://morazala.github.io/platoboost-key-tool/";
// Local diagnostic collector (started only while debugging failed sign-ins).
// Sends redacted flow info (timings, lengths, state-match booleans, response
// JSON with proof/key/token values redacted). Never sends OAuth codes,
// secrets, captchas, tickets or proofs themselves.
var DIAG_URL = "http://127.0.0.1:18766/diag";

(function () {
  "use strict";
  if (window.__pbUnlockHelper) return;
  window.__pbUnlockHelper = true;

  // 0) Diagnostics: /start, /step and /complete (the app uses XHR/axios for
  //    session calls and fetch for /oauth-return) plus pending/return context,
  //    so a timing/state/replay bug can be told apart from a server-side
  //    rejection. Only lengths, booleans and redacted response JSON leave.
  var origFetch = (typeof window.fetch === "function") ? window.fetch.bind(window) : null;
  var DIAG_TRAIL_KEY = "pb_diag_trail";
  var diagSeq = 0;
  function diagId() {
    diagSeq++;
    return Date.now().toString(36) + "-" + diagSeq + "-" + Math.random().toString(36).slice(2, 6);
  }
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
      if (t.length > 30) t = t.slice(-30);
      localStorage.setItem(DIAG_TRAIL_KEY, JSON.stringify(t));
      window.__pbDiagTrail = t;
    } catch (e) {}
  }
  function sendDiag(payload) {
    if (!DIAG_URL) return;
    var body = JSON.stringify(payload);
    if (origFetch) {
      try {
        origFetch(DIAG_URL, {
          method: "POST",
          mode: "no-cors",
          headers: { "Content-Type": "text/plain" },
          body: body,
          keepalive: true
        }).catch(function () {
          try { var img = new Image(); img.src = DIAG_URL + "?d=" + encodeURIComponent(body); } catch (e) {}
        });
        return;
      } catch (e) {}
    }
    try { var img2 = new Image(); img2.src = DIAG_URL + "?d=" + encodeURIComponent(body); } catch (e) {}
  }
  function recordDiag(entry, alsoTrail) {
    try {
      if (!entry.id) entry.id = diagId();
      if (!entry.at) entry.at = Date.now();
      if (alsoTrail !== false) diagPush(entry);
      sendDiag(entry);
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
        authuser: qs.get("authuser"),
        prompt: qs.get("prompt"),
        pendingAtLoad: summarizePending()
      };
      recordDiag({ type: "return_page", at: Date.now(), info: returnSummary });
    }
  } catch (e) {}

  function summarizeRequestBody(body) {
    if (body === undefined || body === null) return { parsed: false, type: "none" };
    if (typeof body !== "string") {
      var tag = Object.prototype.toString.call(body);
      return { parsed: false, type: tag.replace(/^\[object |\]$/g, "").slice(0, 40) };
    }
    try {
      var o = JSON.parse(body);
      if (!o || typeof o !== "object" || Array.isArray(o)) return { parsed: false, type: typeof o };
      var out = { parsed: true, keys: Object.keys(o).slice(0, 24) };
      ["ticket", "flow", "secret", "captcha", "code"].forEach(function (k) {
        if (Object.prototype.hasOwnProperty.call(o, k)) out[k + "Len"] = String(o[k] || "").length;
      });
      out.hasCode = Object.prototype.hasOwnProperty.call(o, "code");
      out.hasError = Object.prototype.hasOwnProperty.call(o, "error");
      if (out.hasError) out.error = o.error || null;
      if (Object.prototype.hasOwnProperty.call(o, "stream")) out.streamLen = String(o.stream || "").length;
      if (Object.prototype.hasOwnProperty.call(o, "meta")) {
        var mv = o.meta;
        out.metaType = typeof mv;
        out.metaLen = (typeof mv === "string") ? mv.length : null;
        if (mv && typeof mv === "object") out.metaKeys = Object.keys(mv).slice(0, 16);
      }
      if (Object.prototype.hasOwnProperty.call(o, "resolved")) {
        var rv = o.resolved;
        out.resolvedType = typeof rv;
        out.resolved = (typeof rv === "boolean" || typeof rv === "number") ? rv : String(rv).slice(0, 40);
      }
      out.hasGoogleUnlock = Object.prototype.hasOwnProperty.call(o, "googleUnlock");
      if (out.hasGoogleUnlock) out.googleUnlockLen = String(o.googleUnlock || "").length;
      out.hasDiscordUnlock = Object.prototype.hasOwnProperty.call(o, "discordUnlock");
      if (out.hasDiscordUnlock) out.discordUnlockLen = String(o.discordUnlock || "").length;
      return out;
    } catch (e) { return { parsed: false, textLen: body.length, error: String(e).slice(0, 80) }; }
  }

  var SENSITIVE_KEY_RE = /^(proof|key|token|access_?token|refresh_?token|id_?token|authorization|secret|ticket|captcha|googleUnlock|discordUnlock)$/i;
  function redactDeep(v, depth) {
    if (depth > 6 || v === null || v === undefined) return v;
    if (Array.isArray(v)) return v.slice(0, 20).map(function (x) { return redactDeep(x, depth + 1); });
    if (typeof v === "object") {
      var out = {};
      Object.keys(v).forEach(function (k) {
        if (SENSITIVE_KEY_RE.test(k)) out[k] = "<redacted len=" + String(v[k]).length + ">";
        else out[k] = redactDeep(v[k], depth + 1);
      });
      return out;
    }
    if (typeof v === "string" && v.length > 1200) return v.slice(0, 1200) + "<truncated total=" + v.length + ">";
    return v;
  }

  function summarizeUrlField(v, out, prefix) {
    try {
      var u = new URL(String(v), location.origin);
      out[prefix + "UrlHostPath"] = u.origin + u.pathname;
      var qk = [];
      u.searchParams.forEach(function (val, k) { qk.push(k); });
      out[prefix + "UrlQueryKeys"] = qk.slice(0, 20);
    } catch (e) { out[prefix + "UrlLen"] = String(v).length; }
  }
  function summarizeResponse(parsed, text) {
    if (!parsed || typeof parsed !== "object") {
      return { json: false, textLen: String(text || "").length };
    }
    var out = { json: true, topKeys: Object.keys(parsed).slice(0, 24) };
    if (parsed.success !== undefined) out.success = parsed.success === true;
    if (parsed.code !== undefined) out.code = String(parsed.code).slice(0, 100);
    if (parsed.message !== undefined) out.message = String(parsed.message || "").slice(0, 400);
    if (parsed.providers !== undefined) out.providers = parsed.providers;
    var d = parsed.data;
    if (d && typeof d === "object") {
      out.dataKeys = Object.keys(d).slice(0, 24);
      if (d.status !== undefined) out.dataStatus = String(d.status).slice(0, 60);
      if (d.proof !== undefined) out.proofLen = String(d.proof || "").length;
      if (d.key !== undefined) out.keyLen = String(d.key || "").length;
      if (d.minutesLeft !== undefined) out.minutesLeft = d.minutesLeft;
      if (d.flow !== undefined) out.flowLen = String(d.flow || "").length;
      if (d.url !== undefined) summarizeUrlField(d.url, out, "");
      if (d.message !== undefined) out.dataMessage = String(d.message || "").slice(0, 300);
      if (d.code !== undefined) out.dataCode = String(d.code).slice(0, 100);
      if (d.data && typeof d.data === "object") {
        var inner = d.data;
        out.innerKeys = Object.keys(inner).slice(0, 20);
        if (inner.flow !== undefined) out.innerFlowLen = String(inner.flow || "").length;
        if (inner.url !== undefined) summarizeUrlField(inner.url, out, "inner");
        if (inner.message !== undefined) out.innerMessage = String(inner.message || "").slice(0, 300);
        if (inner.code !== undefined) out.innerCode = String(inner.code).slice(0, 100);
        if (inner.status !== undefined) out.innerStatus = String(inner.status).slice(0, 60);
        if (inner.proof !== undefined) out.innerProofLen = String(inner.proof || "").length;
      }
    }
    return out;
  }

  function classifyApi(url) {
    var s = String(url || "");
    var m = s.match(/(?:\/api)?\/session\/(?:(google|discord)\/(start|complete)|step)(?:\?|$)/);
    if (!m) return null;
    if (m[2]) return { api: m[2], provider: m[1] };
    return { api: "step", provider: null };
  }

  function handleApiResult(m) {
    var at = Date.now();
    var parsed = m.parsed;
    if (parsed === undefined) {
      try { parsed = JSON.parse(m.text); } catch (e) { parsed = null; }
    }
    var respSummary = summarizeResponse(parsed, m.text);
    if (m.api === "complete") {
      var d = parsed && parsed.data;
      var verified = !!(m.ok && parsed && parsed.success === true && d &&
        d.status === "ready" && /^[A-Za-z0-9_-]{43}$/.test(String(d.proof || "")));
      var diag = {
        id: diagId(),
        type: "complete",
        at: at,
        provider: m.provider,
        via: m.via,
        status: m.status,
        ok: !!m.ok,
        responseHeaders: m.headers || null,
        verified: verified,
        elapsedMs: m.startedAt ? (at - m.startedAt) : null,
        completeCalls: window.__pbCompleteCalls || null,
        request: m.reqSummary || null,
        response: respSummary,
        pending: summarizePending(),
        returnPage: returnSummary,
        trail: diagTrail().slice(-20),
        body: redactDeep(parsed !== null ? parsed : String(m.text || "").slice(0, 900), 0)
      };
      try { window.__pbLastComplete = diag; } catch (e) {}
      try { localStorage.setItem("pb_last_complete", JSON.stringify(diag)); } catch (e) {}
      recordDiag(diag, false);
      diagPush({ type: "complete_result", at: at, status: m.status, verified: verified, message: (parsed && parsed.message) || null });
      return;
    }
    var ev = {
      type: "api_response",
      api: m.api,
      provider: m.provider || null,
      via: m.via,
      at: at,
      status: m.status,
      ok: !!m.ok,
      elapsedMs: m.startedAt ? (at - m.startedAt) : null,
      response: respSummary,
      pendingAfter: summarizePending()
    };
    try { localStorage.setItem("pb_last_" + (m.api === "start" ? "start" : "step"), JSON.stringify(ev)); } catch (e) {}
    recordDiag(ev);
  }

  function recordApiRequest(api, provider, via, method, reqSummary, startedAt) {
    if (api === "complete") window.__pbCompleteCalls = (window.__pbCompleteCalls || 0) + 1;
    recordDiag({
      type: "api_request",
      api: api,
      provider: provider || null,
      via: via,
      method: method || null,
      at: startedAt,
      call: api === "complete" ? window.__pbCompleteCalls : undefined,
      request: reqSummary || null,
      pending: summarizePending(),
      returnPage: returnSummary
    });
  }

  // 0a) XHR hook: the app's /session/{provider}/start and /session/step calls
  //     go through XHR (axios), not fetch.
  try {
    var origXhrOpen = XMLHttpRequest.prototype.open;
    var origXhrSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function (method, url) {
      try {
        this.__pbMeta = { method: String(method || "GET").toUpperCase(), url: String(url || "") };
      } catch (e) {}
      return origXhrOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function (body) {
      var xhr = this;
      try {
        var meta = xhr.__pbMeta;
        if (meta) {
          var api = classifyApi(meta.url);
          if (api) {
            meta.api = api.api;
            meta.provider = api.provider;
            meta.startedAt = Date.now();
            meta.reqSummary = summarizeRequestBody(body);
            recordApiRequest(api.api, api.provider, "xhr", meta.method, meta.reqSummary, meta.startedAt);
            xhr.addEventListener("loadend", function () {
              try {
                var status = 0, ok = false, text = "", parsed;
                try { status = xhr.status || 0; ok = status >= 200 && status < 300; } catch (e) {}
                var rt = "";
                try { rt = xhr.responseType || ""; } catch (e) {}
                try {
                  if (rt === "json") parsed = xhr.response;
                  else if (rt === "" || rt === "text") text = xhr.responseText;
                } catch (e) {}
                handleApiResult({
                  api: meta.api,
                  provider: meta.provider,
                  via: "xhr",
                  status: status,
                  ok: ok,
                  parsed: parsed,
                  text: text,
                  reqSummary: meta.reqSummary,
                  startedAt: meta.startedAt
                });
              } catch (e) {}
            });
          }
        }
      } catch (e) {}
      return origXhrSend.apply(this, arguments);
    };
  } catch (e) { /* XHR unavailable */ }

  // 0b) fetch hook: /oauth-return/ posts /complete with fetch.
  try {
    if (origFetch) {
      window.fetch = function (input, init) {
        var url = "";
        try { url = typeof input === "string" ? input : (input && input.url) || ""; } catch (e) {}
        var api = null;
        try { api = classifyApi(url); } catch (e) {}
        var meta = null;
        if (api) {
          meta = { api: api.api, provider: api.provider, startedAt: Date.now() };
          meta.reqSummary = summarizeRequestBody(init && init.body);
          recordApiRequest(api.api, api.provider, "fetch", (init && init.method) || (input && input.method) || "GET", meta.reqSummary, meta.startedAt);
        }
        var p = origFetch.apply(this, arguments);
        if (meta) {
          try {
            p.then(function (resp) {
              try {
                var rh = null;
                if (meta.api === "complete") {
                  rh = {};
                  try { var cr = resp.headers.get("cf-ray"); if (cr) rh.cfRay = String(cr).slice(0, 64); } catch (e) {}
                  try { var sv = resp.headers.get("x-server-version"); if (sv) rh.xServerVersion = String(sv).slice(0, 32); } catch (e) {}
                }
                resp.clone().text().then(function (text) {
                  try {
                    handleApiResult({
                      api: meta.api,
                      provider: meta.provider,
                      via: "fetch",
                      status: resp.status,
                      ok: resp.ok,
                      headers: rh,
                      parsed: undefined,
                      text: text,
                      reqSummary: meta.reqSummary,
                      startedAt: meta.startedAt
                    });
                  } catch (e) {}
                }).catch(function () {});
              } catch (e) {}
            }).catch(function () {});
          } catch (e) {}
        }
        return p;
      };
    }
  } catch (e) { /* fetch unavailable: normal page error still shows */ }

  // 1) document-start hook: rewrite oauth.pending before the page bundle runs,
  //    and catch oauth.result the moment the app writes it after a verified
  //    sign-in. selectedPlatform=linkvertise avoids the LootLabs dead-end;
  //    returnUrl points at the same SPA shell with a marker query (same
  //    origin, no OAuth params) so the tab lands on a page where this script
  //    runs at document-start and forwards the proof immediately. The old
  //    /api park was a JSON response where userscripts never run, so any
  //    proof taking longer than the page's poll window (10 s) was stranded.
  var RETURN_URL = "https://auth.platorelay.com/oauth-return/?pb=1";
  var PENDING_FWD_KEY = "pb_forward_pending";
  var origSetItem = Storage.prototype.setItem;
  function savePendingForward(o) {
    try {
      if (!o || typeof o !== "object" || !o.proof || !o.ticket || !o.provider) return;
      origSetItem.call(sessionStorage, PENDING_FWD_KEY, JSON.stringify(o));
    } catch (e) {}
  }
  try {
    Storage.prototype.setItem = function (k, v) {
      try {
        if (this === sessionStorage && k === "oauth.pending") {
          var p = JSON.parse(v);
          p.selectedPlatform = "linkvertise";
          p.returnUrl = RETURN_URL;
          v = JSON.stringify(p);
        } else if (this === sessionStorage && k === "oauth.result") {
          var o = JSON.parse(v);
          savePendingForward(o);
          try {
            recordDiag({
              type: "oauth_result",
              provider: (o && o.provider) || null,
              ticketLen: o && o.ticket ? String(o.ticket).length : 0,
              proofLen: o && o.proof ? String(o.proof).length : 0,
              returnPath: location.pathname,
              pending: summarizePending()
            });
          } catch (e) {}
          // Fallback only: normally the app's synchronous
          // location.replace(returnUrl) unloads this page first, and the
          // marked page forwards at document-start.
          setTimeout(function () { try { maybeForwardProof(); } catch (e) {} }, 400);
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

  // 2) Proof forwarder: send the captured proof to the tool in the URL
  //    fragment (#pb=...) — fragments are not sent to the server; the tool
  //    reads it, cleans the URL, auto-issues. Reads the pending-forward copy
  //    first, then oauth.result (manual-hook / older-version fallback).
  //    Returns true when it actually navigated to the tool.
  function maybeForwardProof() {
    try {
      if (location.origin !== "https://auth.platorelay.com") return false;
      var raw = null;
      try { raw = sessionStorage.getItem(PENDING_FWD_KEY); } catch (e) {}
      if (!raw) { try { raw = sessionStorage.getItem("oauth.result"); } catch (e) {} }
      if (!raw) return false;
      var o = JSON.parse(raw);
      if (!o || !o.proof || !o.ticket || !o.provider) return false;
      var checkpoint = "https://auth.platorelay.com/a?d=" + encodeURIComponent(o.ticket);
      var payload = { url: checkpoint, proof: o, provider: o.provider };
      try { sessionStorage.removeItem(PENDING_FWD_KEY); } catch (e) {}
      try { sessionStorage.removeItem("oauth.result"); } catch (e) {}
      try {
        recordDiag({
          type: "forward",
          provider: o.provider,
          ticketLen: String(o.ticket).length,
          proofLen: String(o.proof).length,
          fromPath: location.pathname,
          createdAgeMs: o.created ? (Date.now() - Number(o.created)) : null
        });
      } catch (e) {}
      location.replace(TOOL_URL + "#pb=" + encodeURIComponent(JSON.stringify(payload)));
      return true;
    } catch (e) { return false; /* not ready yet / different page */ }
  }

  // 2a) Event-driven fast path: the rewritten returnUrl is a real SPA page,
  //     so this runs at document-start before the app bundle, taking the
  //     proof straight to the tool. No waiting on the app's navigation or on
  //     any poll, and no dependence on completion happening within 10 s.
  try {
    if (location.pathname.indexOf("/oauth-return") === 0 || location.pathname.indexOf("/api") === 0) {
      if (maybeForwardProof() === true) return;
    }
  } catch (e) {}

  // 2b) Fast launch (v1.6.0): call the session start API directly from the
  //     fresh link and navigate straight to the provider authorize URL,
  //     bypassing the SPA's Continue click, shape-captcha gate, unlock modal
  //     and render/wait time. The request/response contract was mapped from
  //     the live bundle and verified against the live API:
  //       POST /api/session/{provider}/start {ticket, secret} ->
  //       {success:true, data:{flow:"<43>", url:".../api/session/{p}/authorize?state=<flow>"}}
  //     /start is rate-limited (HTTP 429 {error:"rate-limited",
  //     retry_after_ms}), so retries honor retry_after_ms (bounded), then
  //     fall back to the normal auto-click path if anything fails.
  //     Kill switch: localStorage.setItem("pb_fast_launch", "0").
  var FAST_LAUNCH_OFF_KEY = "pb_fast_launch";
  var FAST_LAUNCH_MARK_KEY = "pb_fast_launch";
  var FAST_FLOW_RE = /^[A-Za-z0-9_-]{43}$/;
  var FAST_MAX_ATTEMPTS = 3;
  var fastLaunchActive = false;
  var fastLaunchSucceeded = false;
  var fastLaunchFinished = false;

  function fastFingerprint(provider, ticket) {
    var s = String(provider) + "|" + String(ticket);
    var h = 0x811c9dc5;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
    }
    return h.toString(16);
  }

  function fastB64Url(bytes) {
    var AL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    var out = "";
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += AL.charAt(b0 >> 2) + AL.charAt(((b0 & 3) << 4) | (b1 >> 4));
      if (i + 1 < bytes.length) out += AL.charAt(((b1 & 15) << 2) | (b2 >> 6));
      if (i + 2 < bytes.length) out += AL.charAt(b2 & 63);
    }
    return out;
  }

  function fastRandomSecret() {
    try {
      var c = (typeof crypto !== "undefined" && crypto && typeof crypto.getRandomValues === "function") ? crypto : null;
      if (!c) return null;
      var bytes = new Uint8Array(32);
      c.getRandomValues(bytes);
      var s = fastB64Url(bytes);
      return FAST_FLOW_RE.test(s) ? s : null;
    } catch (e) { return null; }
  }

  function fastTicketFromLocation() {
    try {
      if (location.origin !== "https://auth.platorelay.com") return null;
      var path = String(location.pathname || "");
      if (path.indexOf("/oauth-return") === 0 || path.indexOf("/api") === 0) return null;
      var qs = new URLSearchParams(location.search);
      var t = qs.get("d") || qs.get("ticket") || "";
      t = String(t || "").trim();
      if (t.length < 8 || t.length > 4000 || /\s/.test(t)) return null;
      return t;
    } catch (e) { return null; }
  }

  function fastHasFreshPending(provider, ticket) {
    try {
      var p = JSON.parse(sessionStorage.getItem("oauth.pending") || "null");
      if (!p || p.provider !== provider || p.ticket !== ticket) return false;
      var age = Date.now() - Number(p.started || 0);
      return age >= 0 && age < 600000;
    } catch (e) { return false; }
  }

  function fastLaunchAllowed(provider, ticket, fp) {
    try {
      var off = String(localStorage.getItem(FAST_LAUNCH_OFF_KEY) || "").toLowerCase();
      if (off === "0" || off === "off" || off === "false") return false;
    } catch (e) {}
    try {
      if (sessionStorage.getItem(PENDING_FWD_KEY) || sessionStorage.getItem("oauth.result")) return false;
    } catch (e) {}
    if (fastHasFreshPending(provider, ticket)) return false;
    try {
      var m = JSON.parse(sessionStorage.getItem(FAST_LAUNCH_MARK_KEY) || "null");
      if (m && m.fp === fp) {
        var age = Date.now() - Number(m.at || 0);
        if (m.ok === true && age >= 0 && age < 120000) return false;
        if (m.ok === false && age >= 0 && age < 20000) return false;
      }
    } catch (e) {}
    return true;
  }

  function fastRecord(stage, info) {
    try {
      var ev = { type: "fast_launch", stage: stage, at: Date.now(), provider: AUTO_PROVIDER };
      if (info) { for (var k in info) { if (Object.prototype.hasOwnProperty.call(info, k)) ev[k] = info[k]; } }
      recordDiag(ev);
    } catch (e) {}
  }

  // One POST /api/session/{provider}/start attempt. Never throws; resolves
  // {ok, status, json, networkError}.
  function fastStartRequest(provider, ticket, secret) {
    var f = origFetch;
    if (!f) return Promise.resolve({ ok: false, status: 0, json: null, networkError: "no-fetch" });
    var url = location.origin + "/api/session/" + provider + "/start";
    var ctrl = null;
    try { if (typeof AbortController !== "undefined") ctrl = new AbortController(); } catch (e) {}
    var opts = {
      method: "POST",
      credentials: "include",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Client-Name": "platoboost webclient",
        "X-Client-Version": "8.2.3"
      },
      body: JSON.stringify({ ticket: ticket, secret: secret })
    };
    if (ctrl) opts.signal = ctrl.signal;
    return new Promise(function (resolve) {
      var settled = false;
      var timer = null;
      function done(r) {
        if (settled) return;
        settled = true;
        if (timer) { try { clearTimeout(timer); } catch (e) {} }
        resolve(r);
      }
      if (ctrl) {
        timer = setTimeout(function () { try { ctrl.abort(); } catch (e) {} }, 9000);
      }
      try {
        Promise.resolve(f(url, opts)).then(function (resp) {
          var status = 0, ok = false;
          try {
            status = Number(resp.status || 0);
            ok = (resp.ok === true) || (status >= 200 && status < 300);
          } catch (e) {}
          var textP;
          try { textP = resp.text(); } catch (e) { textP = ""; }
          Promise.resolve(textP).then(function (text) {
            var j = null;
            try { j = JSON.parse(String(text || "")); } catch (e) {}
            done({ ok: ok, status: status, json: j });
          }).catch(function () { done({ ok: ok, status: status, json: null }); });
        }).catch(function (err) {
          done({ ok: false, status: 0, json: null, networkError: String((err && err.name) || err || "network").slice(0, 60) });
        });
      } catch (e) {
        done({ ok: false, status: 0, json: null, networkError: "exception" });
      }
    });
  }

  function fastLaunch() {
    var provider = AUTO_PROVIDER;
    var ticket = fastTicketFromLocation();
    if (!ticket) return;
    var fp = fastFingerprint(provider, ticket);
    if (!fastLaunchAllowed(provider, ticket, fp)) {
      fastRecord("skip", { reason: "disabled-or-already-started" });
      return;
    }
    var secret = fastRandomSecret();
    if (!secret) {
      fastRecord("skip", { reason: "no-crypto" });
      return;
    }
    fastLaunchActive = true;
    var attempt = 0;
    fastRecord("begin", { ticketLen: ticket.length });

    function finishFallback(reason, extra) {
      fastLaunchActive = false;
      fastLaunchFinished = true;
      fastLaunchSucceeded = false;
      try {
        sessionStorage.setItem(FAST_LAUNCH_MARK_KEY, JSON.stringify({ fp: fp, at: Date.now(), ok: false, reason: reason }));
      } catch (e) {}
      var info = { reason: reason, attempts: attempt };
      if (extra) { for (var k in extra) { if (Object.prototype.hasOwnProperty.call(extra, k)) info[k] = extra[k]; } }
      fastRecord("fallback", info);
      try { tryAutoClick(); } catch (e) {}
    }

    function attemptStart() {
      attempt++;
      fastStartRequest(provider, ticket, secret).then(function (r) {
        try {
          var j = (r.json && typeof r.json === "object") ? r.json : {};
          if (r.status === 429 || j.error === "rate-limited") {
            if (attempt >= FAST_MAX_ATTEMPTS) {
              finishFallback("rate-limited", { status: r.status });
              return;
            }
            var wait = Number(j.retry_after_ms);
            if (!(wait > 0)) wait = 2000;
            wait = Math.max(250, Math.min(wait + 150, 8000));
            fastRecord("rate_limited", { attempt: attempt, status: r.status, waitMs: wait });
            setTimeout(attemptStart, wait);
            return;
          }
          if (!r.ok || j.success !== true || !j.data || typeof j.data !== "object") {
            finishFallback(r.networkError ? "network" : "start-rejected", {
              status: r.status,
              message: (j && j.message !== undefined) ? String(j.message).slice(0, 160) : null
            });
            return;
          }
          var flow = String(j.data.flow || "");
          var authUrl = String(j.data.url || "");
          if (!FAST_FLOW_RE.test(flow)) {
            finishFallback("bad-flow", { status: r.status });
            return;
          }
          var u = null;
          try { u = new URL(authUrl, location.origin); } catch (e) {}
          if (!u || u.origin !== location.origin || u.pathname !== "/api/session/" + provider + "/authorize") {
            finishFallback("bad-url", { status: r.status });
            return;
          }
          try {
            sessionStorage.setItem("oauth.pending", JSON.stringify({
              provider: provider,
              ticket: ticket,
              secret: secret,
              returnUrl: RETURN_URL,
              selectedPlatform: "linkvertise",
              started: Date.now(),
              flow: flow
            }));
          } catch (e) {}
          try {
            sessionStorage.setItem(FAST_LAUNCH_MARK_KEY, JSON.stringify({ fp: fp, at: Date.now(), ok: true }));
          } catch (e) {}
          fastLaunchActive = false;
          fastLaunchFinished = true;
          fastLaunchSucceeded = true;
          fastRecord("ok", {
            status: r.status,
            flowLen: flow.length,
            urlHostPath: u.origin + u.pathname,
            attempts: attempt
          });
          try { location.assign(u.href); } catch (e) {
            try { location.href = u.href; } catch (e2) {}
          }
        } catch (e) {
          finishFallback("exception");
        }
      });
    }
    attemptStart();
  }

  // 2c) Kick off fast launch at document-start (independent of SPA render).
  try { fastLaunch(); } catch (e) {}

  // 3) Auto-click: Continue -> (unlock modal) -> Continue with Google/Discord.
  //    The provider login/authorize page itself is never automated.
  var clickedContinue = false;
  var clickedProvider = false;
  var observer = null;
  function tryAutoClick() {
    if (fastLaunchActive || fastLaunchSucceeded) return;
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
  // Fallback poll: covers loads where sessionStorage was written after
  // document-start (e.g. /api parked by the manual console hook) and older
  // manager setups where the early forward did not fire.
  try {
    var tries = 0;
    var poll = setInterval(function () {
      tries++;
      maybeForwardProof();
      if (tries > 40) clearInterval(poll);
    }, 250);
  } catch (e) {}
})();
