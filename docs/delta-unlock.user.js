// ==UserScript==
// @name         Platoboost Delta Unlock Helper
// @namespace    https://morazala.github.io/platoboost-key-tool/
// @version      1.0.0
// @description  One-time install: auto-hooks the Platoboost unlock flow (forces Linkvertise, parks the OAuth proof on /api), auto-clicks Continue + Continue with Discord, then forwards the proof to the key tool which issues automatically. The only manual step left is the Discord login/authorize itself.
// @author       morazala
// @match        https://auth.platorelay.com/*
// @run-at       document-start
// @grant        none
// @license      MIT
// ==/UserScript==

// Change to "google" here if you prefer Google unlock.
var AUTO_PROVIDER = "discord";
// Where the proof is forwarded (hosted tool). Local-server users: use "http://127.0.0.1:8765/".
var TOOL_URL = "https://morazala.github.io/platoboost-key-tool/";

(function () {
  "use strict";
  if (window.__pbUnlockHelper) return;
  window.__pbUnlockHelper = true;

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

  // 3) Auto-click: Continue -> (unlock modal) -> Continue with Discord/Google.
  //    The Discord login/authorize page itself is never automated.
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
