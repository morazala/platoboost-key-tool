"""Offline/unit checks + one live read-only status probe (dummy ticket)."""
import base64
import json
import os
import threading
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import server

# parse checks (no network)
base, ticket, h = server.parse_ticket(
    "https://auth.platorelay.com/a?d=ABC123xyz&hash=deadbeef")
assert base == "https://auth.platorelay.com", base
assert ticket == "ABC123xyz", ticket
assert h == "deadbeef", h

base2, ticket2, _ = server.parse_ticket("auth.platorelay.com/a?ticket=T9")
assert ticket2 == "T9" and base2 == "https://auth.platorelay.com", (base2, ticket2)

# extract_key logic (no network)
assert server.extract_key({"success": True, "data": {"key": "FREE_abc"}}) == "FREE_abc"
assert server.extract_key({"success": True, "data": {"key": "KEY_NOT_FOUND"}}) is None
assert server.extract_key({"success": False, "message": "invalid payload."}) is None
assert server.extract_key({"success": True, "data": {}}) is None

# metadata summary logic (no network)
s = server.summarize_metadata({"success": True, "data": {
    "completed": 1,
    "activeRevenueProfile": {"mode": "lootlabs", "service": 2, "checkpointCount": 1},
}})
assert "LootLabs" in s and "completed=1" in s, s

# Delta VN download section: single verified stamp, present in both UIs
cfg = server.DELTA_VN_DOWNLOAD
assert cfg["url"] == ("https://github.com/binhbun/gmvmoba/releases/"
                      "download/allgame/DeltaVNnew.apk"), cfg
assert cfg["fallback_url"] == "https://bbmkts.com/ipa/download/delapk"
assert cfg["filename"] == "DeltaVNnew.apk" and cfg["size_bytes"] == 174511778
assert len(cfg["sha256"]) == 64 and cfg["last_verified"] == "2026-12-26"
# version/time stamp: no semantic version in filename/tag, so the upstream
# asset timestamps are the version signal (in-place replacement tracking)
assert cfg["release_tag"] == "allgame"
assert cfg["asset_created_at"] == "2026-12-22T04:19:34Z"
assert cfg["asset_updated_at"] == "2026-12-22T04:19:54Z"
assert cfg["release_published_at"] == "2026-11-18T06:13:49Z"

# iOS stamp: stable bbmkts file slug (button), direct GitHub file at verification
icfg = server.DELTA_VN_IOS_DOWNLOAD
assert icfg["url"] == "https://bbmkts.com/ipa/download/deltavn", icfg
assert icfg["github_url"] == ("https://github.com/binhbun/gmvmoba/releases/"
                              "download/deltanews/DeltaVN.ipa"), icfg
assert icfg["filename"] == "DeltaVN.ipa" and icfg["size_bytes"] == 159420109
assert len(icfg["sha256"]) == 64 and icfg["bundle_version"] == "2.750.2040"
assert icfg["asset_created_at"] == "2026-12-24T04:54:08Z"
assert icfg["asset_updated_at"] == "2026-12-24T04:54:26Z"
assert icfg["release_published_at"] == "2026-12-24T04:57:45Z"

# QT Android stamp: filenetwork file, version in filename, sha honestly None
qcfg = server.DELTA_QT_ANDROID_DOWNLOAD
assert qcfg["url"] == ("https://delta.filenetwork.vip/file/"
                      "Delta-2.750.2046-03.apk"), qcfg
assert qcfg["page_url"] == "https://delta.filenetwork.vip/android.html"
assert qcfg["filename"] == "Delta-2.750.2046-03.apk"
assert qcfg["version_string"] == "2.750.2046" and qcfg["size_bytes"] == 172630389
assert qcfg["sha256"] is None  # UNVERIFIED by design: no upstream digest
assert qcfg["etag"] == '"6b238794-a4a2175"'
docs_html = open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "docs", "index.html"), encoding="utf-8").read()
for label, html_text in [("docs/index.html", docs_html),
                         ("server INDEX_HTML", server.INDEX_HTML)]:
    assert 'id="delta-vn-download"' in html_text, label
    assert cfg["url"] in html_text and cfg["sha256"] in html_text, label
    assert cfg["asset_created_at"] in html_text, label
    assert cfg["asset_updated_at"] in html_text, label
    assert icfg["url"] in html_text and icfg["sha256"] in html_text, label
    assert icfg["bundle_version"] in html_text, label
    assert icfg["asset_updated_at"] in html_text, label
    assert qcfg["url"] in html_text and qcfg["page_url"] in html_text, label
    assert qcfg["version_string"] in html_text, label
    assert "UNVERIFIED" in html_text, label
    assert 'href="https://bbmkts.com/install/deltavn"' not in html_text, label
    assert "Download Delta VN APK" in html_text, label
    assert "release-assets.githubusercontent.com" not in html_text, label
print("Delta VN download section/stamp checks OK")

# Userscript fast path: document-start hook + auto-clicks + proof forwarding,
# and both UIs must accept the #pb= fragment and auto-issue from it.
us_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "docs", "delta-unlock.user.js")
us = open(us_path, encoding="utf-8").read()
for needle in ["==UserScript==", "@match        https://auth.platorelay.com/*",
               "@run-at       document-start", "oauth.pending",
               "selectedPlatform = \"linkvertise\"",
               'var RETURN_URL = "https://auth.platorelay.com/oauth-return/?pb=1"',
               "p.returnUrl = RETURN_URL",
               'var PENDING_FWD_KEY = "pb_forward_pending"',
               'k === "oauth.result"', "savePendingForward(o)",
               "if (maybeForwardProof() === true) return;",
               "type: \"oauth_result\"", "type: \"forward\"",
               "pb_auto_provider", "savedProvider",
               # v1.6.0 fast launch: direct /start + 429 retry + fallback
               "@version      1.6.0", "function fastLaunch",
               "function fastRandomSecret", "function fastStartRequest",
               "/api/session/", '"X-Client-Name": "platoboost webclient"',
               '"X-Client-Version": "8.2.3"', "rate-limited",
               "retry_after_ms", "location.assign(u.href)",
               'FAST_LAUNCH_OFF_KEY = "pb_fast_launch"',
               "fastLaunchActive || fastLaunchSucceeded",
               # manual console hook (README / UIs) still parks on /api
               "oauth.result", "#pb=", "Continue with Discord",
               'AUTO_PROVIDER = "google"']:
    assert needle in us, needle
# userscript no longer parks the proof on the JSON /api page
assert 'p.returnUrl = "https://auth.platorelay.com/api"' not in us
assert 'href="https://bbmkts.com/install/deltavn"' not in us
for label, html_text in [("docs/index.html", docs_html),
                         ("server INDEX_HTML", server.INDEX_HTML)]:
    assert 'href="delta-unlock.user.js"' in html_text, label
    assert "autoIssueFromHash" in html_text, label
    assert "#pb=" in html_text, label
print("userscript fast-path checks OK")

# build_step_payload: AES-128-CTR fields decrypt back to the expected JSON
T = ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6AbCdEfGhIjKlMnOpQrStUv")
assert len(T) >= 33
body = server.build_step_payload(T, now_ms=1700000000000)
for field, ks, ke, is_, ie, want in [
    ("meta", 0, 16, 16, 32, {"browserInfo": []}),
    ("stream", 1, 17, 17, 33,
     {"events": [{"event": 0, "data": {"time": 1700000000000, "length": 0}}],
      "codecProof": {}}),
]:
    key = bytes(ord(c) for c in T[ks:ke])
    iv = bytes(ord(c) for c in T[is_:ie])
    dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    plain = dec.update(bytes.fromhex(body[field])) + dec.finalize()
    assert json.loads(plain.decode()) == want, (field, plain)
assert body["captcha"] == "" and body["resolved"] is False
assert "discordUnlock" not in body and "googleUnlock" not in body

# unlock proof parsing + step payload fields (Dec 23 locked sessions)
PROOF = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE"  # 43 chars, dummy
assert len(PROOF) == 43
assert server.parse_unlock_proof("", "auto") == (None, None, None)
assert server.parse_unlock_proof(PROOF, "discord") == ("discord", PROOF, None)
assert server.parse_unlock_proof(PROOF, "Google") == ("google", PROOF, None)
proof_json = json.dumps({"ticket": T, "provider": "discord", "proof": PROOF,
                         "selectedPlatform": "linkvertise", "created": 1})
assert server.parse_unlock_proof(proof_json, "auto") == ("discord", PROOF, T)
for bad_args in [("short", "discord"), (PROOF, "auto"), ("{bad json", "auto"),
                 (PROOF, "github")]:
    try:
        server.parse_unlock_proof(*bad_args)
        raise AssertionError(f"accepted bad proof args {bad_args}")
    except ValueError:
        pass
body_d = server.build_step_payload(T, now_ms=1700000000000, proof=PROOF,
                                   provider="discord")
assert body_d["discordUnlock"] == PROOF and "googleUnlock" not in body_d
body_g = server.build_step_payload(T, now_ms=1700000000000,
                                   proof=proof_json, provider="auto")
assert body_g["discordUnlock"] == PROOF and "googleUnlock" not in body_g
print("unlock proof parsing/payload checks OK")

# extract_return_ticket: decode Linkvertise r=<base64 return url>
rt = "RT_" + ("Z" * 60)
inner = "https://auth.platorelay.com/a?d=" + rt
r_b64 = base64.b64encode(inner.encode()).decode()
step_url = ("https://link-to.net/2552389/570.42/dynamic/?s=0&r="
            + urllib.parse.quote(r_b64, safe=""))
fake = {"success": True, "data": {"url": step_url}}
assert server.extract_return_ticket(fake) == rt
assert server.extract_return_ticket({"success": True, "data": {"url": "about:blank"}}) is None
assert server.extract_return_ticket({"success": False}) is None

# live read-only probe with a dummy ticket -> server must reject like the real API
resp = server.status_once("https://auth.platorelay.com", "abc123dummy")
assert resp.get("success") is False, resp
assert "invalid payload" in resp.get("message", ""), resp
print("live dummy-ticket probe OK:", resp)

# issue_key retry logic: instant step 2 is rejected as "too fast", retried
# after the measured cooldown, then the key is issued.
from unittest import mock

fake_calls = {"step": 0}
fake_delays = []


def fake_status(_base, _ticket):
    if fake_calls["step"] >= 3:
        return {"success": True, "data": {"key": "FREE_test", "minutesLeft": 100}}
    return {"success": True, "data": {"key": "KEY_NOT_FOUND", "minutesLeft": 0}}


def fake_metadata(_base, _ticket):
    return {"success": True, "data": {"completed": 0}}


def fake_step(_base, _ticket, service=1, now_ms=None, proof=None,
              provider=None):
    fake_calls["step"] += 1
    if fake_calls["step"] == 1:
        inner = "https://auth.platorelay.com/a?d=" + ("R" * 60)
        encoded = base64.b64encode(inner.encode()).decode()
        return {"success": True, "data": {
            "url": "https://link-to.net/1/2/dynamic/?r="
                   + urllib.parse.quote(encoded, safe="")}}
    if fake_calls["step"] == 2:
        return {"success": False,
                "message": "you are finishing checkpoints too fast, please slow down."}
    return {"success": True, "data": {"url": "about:blank"}}


with mock.patch.object(server, "status_once", fake_status), \
        mock.patch.object(server, "metadata_once", fake_metadata), \
        mock.patch.object(server, "api_put_step", fake_step), \
        mock.patch.object(server.time, "sleep", fake_delays.append):
    res = server.issue_key("https://auth.platorelay.com", "A" * 60,
                           poll_attempts=2, poll_interval=0)
assert res["ok"] and res["key"] == "FREE_test", res
assert fake_delays == [12.0, 10.0], fake_delays
print("issue_key cooldown/retry test OK (delays:", fake_delays, ")")

# issue_key with unlock proof: proof goes on step 1 only, never step 2.
T_ORIG = "P" * 60
T_RET = "Q" * 60
proof_calls = []


def fake_status_proof(_base, ticket):
    if len(proof_calls) >= 2:
        return {"success": True, "data": {"key": "FREE_proof", "minutesLeft": 100}}
    return {"success": True, "data": {"key": "KEY_NOT_FOUND", "minutesLeft": 0}}


def fake_step_proof(_base, ticket, service=1, now_ms=None, proof=None,
                    provider=None):
    proof_calls.append({"ticket": ticket, "proof": proof,
                        "provider": provider})
    if ticket == T_ORIG:
        inner = "https://auth.platorelay.com/a?d=" + T_RET
        enc = base64.b64encode(inner.encode()).decode()
        return {"success": True, "data": {
            "url": "https://link-to.net/1/2/dynamic/?r="
                   + urllib.parse.quote(enc, safe="")}}
    return {"success": True, "data": {"url": "about:blank"}}


with mock.patch.object(server, "status_once", fake_status_proof), \
        mock.patch.object(server, "metadata_once", fake_metadata), \
        mock.patch.object(server, "api_put_step", fake_step_proof), \
        mock.patch.object(server.time, "sleep", lambda _s: None):
    res = server.issue_key("https://auth.platorelay.com", T_ORIG,
                           proof=PROOF, provider="discord",
                           step2_delay=0, step2_retry_delay=0,
                           poll_attempts=1, poll_interval=0)
assert res["ok"] and res["key"] == "FREE_proof", res
assert len(proof_calls) == 2, proof_calls
assert proof_calls[0] == {"ticket": T_ORIG, "proof": PROOF,
                          "provider": "discord"}, proof_calls[0]
assert proof_calls[1]["proof"] is None and proof_calls[1]["provider"] is None
print("issue_key unlock-proof step1-only test OK")

# issue_key stops early with an actionable message on account-unlock-required.
locked_calls = []


def fake_status_notfound(_base, _ticket):
    return {"success": True, "data": {"key": "KEY_NOT_FOUND", "minutesLeft": 0}}


def fake_step_locked(_base, _ticket, service=1, now_ms=None, proof=None,
                     provider=None):
    locked_calls.append(1)
    return {"success": False, "code": "account-unlock-required",
            "providers": ["google", "discord"],
            "message": "Please verify with Google or Discord to unlock "
                       "this session."}


with mock.patch.object(server, "status_once", fake_status_notfound), \
        mock.patch.object(server, "metadata_once", fake_metadata), \
        mock.patch.object(server, "api_put_step", fake_step_locked), \
        mock.patch.object(server.time, "sleep", lambda _s: None):
    res = server.issue_key("https://auth.platorelay.com", "A" * 60,
                           poll_attempts=1, poll_interval=0)
assert res["ok"] is False and res["unlock_required"] is True, res
assert "account-unlock-required" in (res["error"] or ""), res
assert len(locked_calls) == 1, locked_calls
assert any("proof" in line for line in res["logs"]), res["logs"]
print("issue_key account-unlock-required early-stop test OK")

# proof minted for another ticket is rejected before any network call.
mismatch = json.dumps({"ticket": T_RET, "provider": "discord",
                       "proof": PROOF})
with mock.patch.object(server, "status_once", fake_status_notfound), \
        mock.patch.object(server, "api_put_step", fake_step_locked):
    res = server.issue_key("https://auth.platorelay.com", T_ORIG,
                           proof=mismatch, provider="auto")
assert res["ok"] is False and "different ticket" in (res["error"] or ""), res
assert len(locked_calls) == 1, locked_calls  # no extra step call
print("issue_key proof/ticket mismatch guard OK")

# HTTP server smoke test (in-process thread, ephemeral port)
from http.server import ThreadingHTTPServer
httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
port = httpd.server_address[1]
t = threading.Thread(target=httpd.serve_forever, daemon=True)
t.start()
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
        html = r.read().decode()
        assert r.status == 200 and "Platoboost key issuer" in html
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/delta-unlock.user.js",
                                timeout=5) as r:
        us_body = r.read().decode()
        assert r.status == 200 and "==UserScript==" in us_body
        assert "oauth.pending" in us_body and "#pb=" in us_body
        assert "oauth-return/?pb=1" in us_body and "pb_forward_pending" in us_body
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/check",
        data=json.dumps({"url": "https://auth.platorelay.com/a?d=abc123dummy"
                                  }).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        out = json.loads(r.read().decode())
        assert out["key"] is None and "invalid payload" in out["metadata_summary"], out
    # /api/issue forwards proof/provider and rejects a bad proof offline.
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/issue",
        data=json.dumps({"url": "https://auth.platorelay.com/a?d=" + "A" * 60,
                         "proof": "too-short", "provider": "discord"}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        out = json.loads(r.read().decode())
        assert out["ok"] is False and "43-character" in out["error"], out
    print("HTTP smoke test OK")
finally:
    httpd.shutdown()

print("ALL CHECKS PASSED")
