#!/usr/bin/env python3
"""Platoboost key issuer (local web tool).

Input: a fresh Platoboost/LootLabs checkpoint URL like
       https://auth.platorelay.com/a?d=<ticket>[&hash=<h>]

Verified live flow (client 8.2.3, 2026-12-20) -- pure HTTP, no browser
automation, no captcha/provider page:

  1. GET  /api/session/status?ticket=<ticket>
       -> KEY_NOT_FOUND until the session is whitelisted / a key exists.
  2. GET  /api/session/metadata?ticket=<ticket>
       -> state diagnostics: completed, activeRevenueProfile{mode,
          service, checkpointCount}, ...
  3. PUT  /api/session/step?ticket=<ticket>&service=1
       Body JSON: {captcha, meta, stream, resolved}.
       - meta   = AES-128-CTR(hex) of {"browserInfo":[]} keyed by
                  ticket[0:16] (key) / ticket[16:32] (IV)
       - stream = AES-128-CTR(hex) of the event JSON keyed by
                  ticket[1:17] (key) / ticket[17:33] (IV)
       - captcha "" and resolved false are accepted.
       For service=1 (Linkvertise) the server returns a provider URL
       containing `r=<base64 of https://auth.platorelay.com/a?d=...>`;
       that decoded `d=` value is the signed return ticket (its
       metadata reports completed == checkpointCount).
  4. PUT  /api/session/step?ticket=<return_ticket>&service=1
       Same body fields, but meta/stream are derived from the return
       ticket. The server creates the key (returns about:blank), and
  5. GET  /api/session/status?ticket=<original or return ticket>
       now returns {"data":{"key":"FREE_<32hex>","minutesLeft":1439}}.

The key is shown to the user. Do not commit live tickets or keys:
both are bearer credentials.

Run:  python server.py [--port 8765]
Then open http://127.0.0.1:8765/
Only the Python standard library is used.
"""

import argparse
import base64
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLIENT_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "X-Client-Name": "platoboost webclient",
    "X-Client-Version": "8.2.3",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/124.0 Safari/537.36",
}

SERVICE_NAMES = {1: "Linkvertise", 2: "LootLabs/LootLinks", 4: "Workink"}


# ---------------------------------------------------------------- parsing

def parse_ticket(url):
    """Return (base, ticket, hash_value) from a checkpoint URL."""
    url = (url or "").strip()
    if not url:
        raise ValueError("empty URL")
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parts.query)
    ticket = (qs.get("d") or qs.get("ticket") or [""])[0]
    hash_value = (qs.get("hash") or [""])[0]
    base = f"{parts.scheme}://{parts.netloc}" if parts.netloc else \
        "https://auth.platorelay.com"
    return base, ticket, hash_value


# ---------------------------------------------------------------- AES-128-CTR

_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _mul(a, b):
    out = 0
    while b:
        if b & 1:
            out ^= a
        a = _xtime(a)
        b >>= 1
    return out


def _expand_key(key):
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = words[i - 1][:]
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[x] for x in t]
            t[0] ^= _RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(11)]


def _encrypt_block(block, rks):
    s = [block[i] ^ rks[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [_SBOX[x] for x in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if rnd != 10:
            nxt = [0] * 16
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                nxt[4 * c] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
                nxt[4 * c + 1] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
                nxt[4 * c + 2] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
                nxt[4 * c + 3] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)
            s = nxt
        s = [s[i] ^ rks[rnd][i] for i in range(16)]
    return bytes(s)


def aes128_ctr(key, iv, data):
    """AES-128-CTR: 16-byte key, 16-byte big-endian counter block."""
    rks = _expand_key(key)
    ctr = bytearray(iv)
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = _encrypt_block(bytes(ctr), rks)
        chunk = data[off:off + 16]
        out.extend(a ^ b for a, b in zip(chunk, ks))
        for i in range(15, -1, -1):
            ctr[i] = (ctr[i] + 1) & 0xFF
            if ctr[i]:
                break
    return bytes(out)


def build_step_payload(ticket, now_ms=None):
    """Build the browser-compatible JSON body for PUT /session/step."""
    if len(ticket) < 33:
        raise ValueError("ticket too short for step payload")
    now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    key1 = bytes(ord(c) & 0xFF for c in ticket[0:16])
    iv1 = bytes(ord(c) & 0xFF for c in ticket[16:32])
    meta_plain = json.dumps({"browserInfo": []}, separators=(",", ":"))
    meta_hex = aes128_ctr(key1, iv1, meta_plain.encode()).hex()

    key2 = bytes(ord(c) & 0xFF for c in ticket[1:17])
    iv2 = bytes(ord(c) & 0xFF for c in ticket[17:33])
    stream_obj = {
        "events": [{"event": 0, "data": {"time": now_ms, "length": 0}}],
        "codecProof": {},
    }
    stream_plain = json.dumps(stream_obj, separators=(",", ":"))
    stream_hex = aes128_ctr(key2, iv2, stream_plain.encode()).hex()
    return {
        "captcha": "",
        "meta": meta_hex,
        "stream": stream_hex,
        "resolved": False,
    }


# ---------------------------------------------------------------- API calls

def _read_json_response(resp):
    body = resp.read().decode("utf-8", "replace")
    try:
        return json.loads(body)
    except Exception:
        return {"success": False, "message": f"non-JSON response: {body[:200]}"}


def api_get(base, path, ticket, timeout=30):
    full = f"{base}/api{path}?" + urllib.parse.urlencode({"ticket": ticket})
    req = urllib.request.Request(full, headers=CLIENT_HEADERS, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _read_json_response(resp)
    except urllib.error.HTTPError as e:
        return _read_json_response(e)
    except Exception as e:
        raise RuntimeError(f"network error calling {path}: {e}")


def api_put_step(base, ticket, service=1, now_ms=None, timeout=30):
    payload = build_step_payload(ticket, now_ms=now_ms)
    query = urllib.parse.urlencode({"ticket": ticket, "service": service})
    headers = dict(CLIENT_HEADERS)
    headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"{base}/api/session/step?{query}",
        data=json.dumps(payload).encode(),
        headers=headers,
        method="PUT",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return _read_json_response(resp)
    except urllib.error.HTTPError as e:
        return _read_json_response(e)
    except Exception as e:
        raise RuntimeError(f"network error calling /session/step: {e}")


def status_once(base, ticket):
    return api_get(base, "/session/status", ticket)


def metadata_once(base, ticket):
    return api_get(base, "/session/metadata", ticket)


def extract_key(status_resp):
    """Return the real key from a status response, or None."""
    if not isinstance(status_resp, dict) or not status_resp.get("success"):
        return None
    data = status_resp.get("data") or {}
    key = data.get("key")
    if key and key != "KEY_NOT_FOUND":
        return key
    return None


def extract_return_ticket(step_resp):
    """Decode the signed return ticket from a Linkvertise step URL `r=`."""
    if not isinstance(step_resp, dict) or not step_resp.get("success"):
        return None
    url = (step_resp.get("data") or {}).get("url") or ""
    if not url or url == "about:blank":
        return None
    qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
    r = (qs.get("r") or [""])[0].replace(" ", "+")
    if not r:
        return None
    try:
        pad = "=" * (-len(r) % 4)
        decoded = base64.b64decode(r + pad).decode("utf-8", "replace")
    except Exception:
        return None
    m = re.search(r"[?&]d=([A-Za-z0-9_\-]+)", decoded)
    return m.group(1) if m else None


def summarize_metadata(meta_resp):
    """Human-readable one-liner from a metadata response."""
    if not isinstance(meta_resp, dict) or not meta_resp.get("success"):
        msg = (meta_resp or {}).get("message", "no data")
        return f"metadata unavailable ({msg})"
    data = meta_resp.get("data") or {}
    bits = []
    completed = data.get("completed")
    if completed is not None:
        bits.append(f"completed={completed}")
    rev = data.get("activeRevenueProfile") or {}
    if rev:
        svc = rev.get("service")
        names = [name for bit, name in SERVICE_NAMES.items()
                 if isinstance(svc, int) and svc & bit]
        bits.append(f"checkpoint provider={','.join(names) or svc} "
                    f"({rev.get('checkpointCount', '?')} step(s), "
                    f"mode={rev.get('mode', '?')})")
    if data.get("activeTaskProfile"):
        bits.append("task profile active")
    if data.get("completedTasks") is not None:
        bits.append(f"completedTasks={data.get('completedTasks')}")
    if data.get("larp"):
        bits.append("anti-bot (larp) branch")
    return "; ".join(bits) if bits else "no active profile reported"


# ---------------------------------------------------------------- auto issuer

def issue_key(base, ticket, service=1, poll_attempts=8, poll_interval=0.5,
              now_ms=None, step2_delay=12.0, step2_retry_delay=10.0,
              step2_retries=3):
    """Run status -> step -> wait -> step(return ticket) -> status.

    The live API rejects an instant second checkpoint with
    "you are finishing checkpoints too fast, please slow down.".
    Measured on 2026-12-20: rejected at step1+0.0s, accepted at
    step1+10.8s. We wait 12s by default and retry on that message.

    Returns a result dict: ok, key, minutes_left, return_ticket, logs,
    error, status, step1, step2.
    """
    logs = []
    result = {
        "ok": False, "key": None, "minutes_left": None,
        "return_ticket": None, "logs": logs, "error": None,
        "status": None, "step1": None, "step2": None,
    }

    def log(text):
        logs.append(f"[{time.strftime('%H:%M:%S')}] {text}")

    def check_status(label, t):
        st = status_once(base, t)
        result["status"] = st
        if not isinstance(st, dict) or not st.get("success"):
            msg = (st or {}).get("message", "unknown error") \
                if isinstance(st, dict) else "bad response"
            log(f"{label} status rejected: {msg}")
            return None
        key = extract_key(st)
        if key:
            result["ok"] = True
            result["key"] = key
            result["minutes_left"] = (st.get("data") or {}).get("minutesLeft")
            log(f"{label} status issued key (minutesLeft="
                f"{result['minutes_left']})")
        return key

    log(f"ticket: {len(ticket)} chars")
    if len(ticket) < 33:
        result["error"] = "ticket too short"
        log(result["error"])
        return result

    try:
        st = status_once(base, ticket)
        result["status"] = st
        if not isinstance(st, dict) or not st.get("success"):
            msg = (st or {}).get("message", "unknown error") \
                if isinstance(st, dict) else "bad response"
            result["error"] = f"status rejected: {msg}"
            log(f"status rejected: {msg} -- expired, consumed, or malformed link")
            return result
        key = extract_key(st)
        if key:
            result.update(ok=True, key=key,
                          minutes_left=(st.get("data") or {}).get("minutesLeft"))
            log("key already exists (status)")
            return result
        log("status: KEY_NOT_FOUND")
    except Exception as e:
        result["error"] = str(e)
        log(f"status failed: {e}")
        return result

    try:
        meta = metadata_once(base, ticket)
        log("state: " + summarize_metadata(meta))
    except Exception as e:
        log(f"metadata check failed (continuing): {e}")

    # Step 1: obtain the signed return ticket from the Linkvertise URL.
    try:
        step1 = api_put_step(base, ticket, service=service, now_ms=now_ms)
    except Exception as e:
        result["error"] = str(e)
        log(f"step 1 failed: {e}")
        return result
    result["step1"] = step1
    if not step1.get("success"):
        msg = step1.get("message", "unknown error")
        log(f"step 1 rejected: {msg}")
        # Maybe the key was created meanwhile; fall through to polling.
    else:
        url = (step1.get("data") or {}).get("url") or ""
        return_ticket = extract_return_ticket(step1)
        if return_ticket:
            result["return_ticket"] = return_ticket
            log(f"step 1 issued signed return ticket ({len(return_ticket)} chars)")
            # Step 2: finalize with the return ticket (completed==checkpointCount).
            # Live API rejects an instant second checkpoint: "you are finishing
            # checkpoints too fast, please slow down." Measured 2026-12-20:
            # rejected at step1+0.0s, accepted at step1+10.8s.
            if step2_delay > 0:
                log(f"waiting {step2_delay:.0f}s before step 2 "
                    "(server enforces a minimum checkpoint time)")
                time.sleep(step2_delay)
            step2 = None
            for attempt in range(max(1, step2_retries + 1)):
                try:
                    step2 = api_put_step(base, return_ticket, service=service,
                                         now_ms=now_ms)
                except Exception as e:
                    step2 = {"success": False, "message": str(e)}
                    break
                if step2.get("success"):
                    break
                msg = str(step2.get("message", "unknown error"))
                if "too fast" not in msg.lower() or attempt >= step2_retries:
                    break
                log(f"step 2 too fast (attempt {attempt + 1}); waiting "
                    f"{step2_retry_delay:.0f}s and retrying")
                time.sleep(step2_retry_delay)
            result["step2"] = step2
            if step2.get("success"):
                u2 = (step2.get("data") or {}).get("url") or ""
                log(f"step 2 accepted (url={'about:blank' if u2 == 'about:blank' else 'returned'})")
            else:
                log(f"step 2 response: {step2.get('message', 'unknown error')}")
        elif url == "about:blank":
            log("step 1 returned about:blank; checking status")
        else:
            log("step 1 returned no return ticket")

    # Final polling: original session and (if present) return ticket.
    return_ticket = result.get("return_ticket")
    targets = [("original", ticket)]
    if return_ticket:
        targets.append(("return", return_ticket))
    for attempt in range(max(1, poll_attempts)):
        for label, t in targets:
            try:
                key = check_status(label, t)
            except Exception as e:
                log(f"{label} status error: {e}")
                key = None
            if key:
                return result
        if attempt + 1 < poll_attempts:
            time.sleep(poll_interval)

    if not result["error"]:
        msg = (result.get("step1") or {}).get("message") if \
            isinstance(result.get("step1"), dict) and \
            not result["step1"].get("success") else None
        if not msg and isinstance(result.get("step2"), dict) and \
                not result["step2"].get("success"):
            msg = result["step2"].get("message")
        result["error"] = msg or "server did not issue a key after step flow"
    log("failed: " + result["error"])
    return result


# ---------------------------------------------------------------- poll job

class Job:
    def __init__(self, url, base, ticket, interval=3.0, max_wait=600.0):
        self.url = url
        self.base = base
        self.ticket = ticket
        self.interval = max(1.0, interval)
        self.max_wait = max(10.0, max_wait)
        self.logs = []
        self.done = False
        self.key = None
        self.error = None
        self.state = "running"
        self.lock = threading.Lock()

    def log(self, text):
        with self.lock:
            self.logs.append(f"[{time.strftime('%H:%M:%S')}] {text}")

    def snapshot(self):
        with self.lock:
            return {
                "done": self.done,
                "state": self.state,
                "key": self.key,
                "error": self.error,
                "logs": list(self.logs),
                "ticket_len": len(self.ticket),
            }

    def run(self):
        try:
            self.log(f"ticket: {len(self.ticket)} chars (opaque bearer id)")
            deadline = time.time() + self.max_wait
            meta_seen = None
            first = True
            while True:
                resp = status_once(self.base, self.ticket)
                if not resp.get("success"):
                    msg = resp.get("message", "unknown error")
                    self.error = f"status: {msg}"
                    self.log(f"status rejected: {msg} -- link is expired, "
                             "consumed, or malformed. Get a fresh link.")
                    self.state = "failed"
                    return
                key = extract_key(resp)
                if key:
                    self.key = key
                    self.log("server issued key (data.key in status)")
                    self.state = "done"
                    return
                try:
                    meta = metadata_once(self.base, self.ticket)
                    summary = summarize_metadata(meta)
                    if summary != meta_seen or first:
                        self.log(f"state: {summary}")
                        self.log("not whitelisted yet -- use Issue key "
                                 "(automatic), polling continues...")
                        meta_seen = summary
                except Exception as e:
                    self.log(f"metadata check failed (will retry): {e}")
                first = False
                if time.time() >= deadline:
                    self.error = ("timed out waiting for the server to "
                                  "whitelist this session")
                    self.log(f"timed out after {self.max_wait:.0f}s "
                             "without an issued key")
                    self.state = "timeout"
                    return
                time.sleep(self.interval)
        except Exception as e:
            self.error = str(e)
            self.log(f"error: {e}")
            self.state = "failed"
        finally:
            self.done = True


JOBS = {}
JOBS_LOCK = threading.Lock()


def start_job(url, interval, max_wait):
    base, ticket, _h = parse_ticket(url)
    if not ticket:
        raise ValueError("no d= (or ticket=) parameter found in URL")
    job = Job(url, base, ticket, interval=interval, max_wait=max_wait)
    job_id = f"job{int(time.time() * 1000)}"
    with JOBS_LOCK:
        JOBS[job_id] = job
    t = threading.Thread(target=job.run, daemon=True)
    t.start()
    return job_id, job


# ---------------------------------------------------------------- web UI

INDEX_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Platoboost key issuer</title>
<style>
 body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;max-width:860px;background:#0f1115;color:#e6e9ee}
 h1{font-size:20px} .sub{color:#9aa3ad;font-size:13px;margin-bottom:16px;line-height:1.45}
 textarea{width:100%;height:84px;background:#171a20;color:#e6e9ee;border:1px solid #333;border-radius:8px;padding:10px}
 button{background:#2f6fed;color:#fff;border:0;border-radius:8px;padding:9px 16px;margin:10px 8px 10px 0;cursor:pointer;font-size:14px}
 button.alt{background:#39404d} button:disabled{opacity:.5;cursor:wait}
 #keybox{display:none;margin-top:16px;padding:14px;border:1px solid #2e7d32;border-radius:8px;background:#10231a}
 #key{font-family:Consolas,monospace;font-size:18px;word-break:break-all}
 #log{margin-top:16px;background:#0a0c0f;border:1px solid #262b33;border-radius:8px;padding:12px;height:260px;overflow:auto}
 #log pre{margin:4px 0;font-size:13px;color:#b9c2cc;white-space:pre-wrap}
 .err{color:#ff8a80}
</style></head><body>
<h1>Platoboost key issuer</h1>
<div class="sub">Paste a fresh checkpoint URL (<code>auth.platorelay.com/a?d=...</code>).
The tool runs Platoboost's own API sequence — status, metadata, step (gets a
signed return ticket), step on that return ticket, status — and shows the
<code>FREE_...</code> key. No Playwright, no provider page, no popup/captcha
needed. The ticket stays between your browser and Platoboost's API.</div>
<textarea id="url" placeholder="https://auth.platorelay.com/a?d=..."></textarea>
<div>
 <button id="issue">Issue key (automatic)</button>
 <button id="check" class="alt">Check status</button>
 <button id="copy" class="alt">Copy key</button>
</div>
<div id="keybox">KEY: <span id="key"></span> <span id="left"></span></div>
<div id="log"></div>
<script>
const $=id=>document.getElementById(id);
const urlEl=$('url'), logEl=$('log'), keybox=$('keybox'), keyEl=$('key'), leftEl=$('left');
function addLog(t,cls){const p=document.createElement('pre');p.textContent=t;if(cls)p.className=cls;logEl.appendChild(p);logEl.scrollTop=logEl.scrollHeight;}
function post(path,obj){return fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)}).then(r=>r.json());}
function showKey(k,left){keyEl.textContent=k;leftEl.textContent=(left===undefined||left===null)?'':('('+left+' min left)');keybox.style.display='block';}
$('copy').onclick=()=>{if(keyEl.textContent){navigator.clipboard.writeText(keyEl.textContent);addLog('key copied');}};
$('issue').onclick=async()=>{
 const u=urlEl.value.trim(); if(!u)return;
 $('issue').disabled=true; keybox.style.display='none'; logEl.innerHTML='';
 addLog('issuing key via Platoboost API...');
 try{
  const r=await post('/api/issue',{url:u});
  if(r.error && !(r.logs&&r.logs.length)) addLog('error: '+r.error,'err');
  if(r.logs) r.logs.forEach(line=>addLog(line));
  if(r.key){showKey(r.key,r.minutes_left);addLog('KEY: '+r.key,'ok');}
  else addLog('failed: '+(r.error||'no key returned'),'err');
 }catch(e){addLog('error: '+e,'err');}
 finally{$('issue').disabled=false;}
};
$('check').onclick=async()=>{
 const u=urlEl.value.trim(); if(!u)return;
 addLog('checking status...');
 try{const r=await post('/api/check',{url:u});
  addLog('status: '+JSON.stringify(r.status));
  if(r.metadata_summary) addLog('metadata: '+r.metadata_summary);
  if(r.key){showKey(r.key,(r.status.data||{}).minutesLeft);addLog('KEY: '+r.key,'ok');}
 }catch(e){addLog('error: '+e,'err');}
};
</script></body></html>"""


# ---------------------------------------------------------------- HTTP server

class Handler(BaseHTTPRequestHandler):
    def _send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode("utf-8", "replace") or "{}")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            body = INDEX_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif parsed.path == "/api/job":
            qs = urllib.parse.parse_qs(parsed.query)
            job_id = (qs.get("id") or [""])[0]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
            if job is None:
                self._send_json({"error": "unknown job"}, 404)
            else:
                self._send_json(job.snapshot())
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        try:
            data = self._read_json()
        except Exception as e:
            self._send_json({"error": f"bad JSON: {e}"}, 400)
            return
        url = data.get("url", "")
        try:
            if parsed.path == "/api/check":
                base, ticket, _h = parse_ticket(url)
                if not ticket:
                    raise ValueError("no d= (or ticket=) parameter in URL")
                status = status_once(base, ticket)
                key = extract_key(status)
                summary = ""
                if not key and status.get("success"):
                    summary = summarize_metadata(metadata_once(base, ticket))
                elif not status.get("success"):
                    summary = f"rejected: {status.get('message')}"
                self._send_json({"status": status, "key": key,
                                 "metadata_summary": summary})
            elif parsed.path == "/api/issue":
                base, ticket, _h = parse_ticket(url)
                if not ticket:
                    raise ValueError("no d= (or ticket=) parameter in URL")
                res = issue_key(base, ticket)
                self._send_json(res)
            elif parsed.path == "/api/fetch":
                job_id, _job = start_job(
                    url,
                    interval=float(data.get("interval", 3)),
                    max_wait=float(data.get("max_wait", 600)),
                )
                self._send_json({"job_id": job_id})
            else:
                self._send_json({"error": "not found"}, 404)
        except ValueError as e:
            self._send_json({"error": str(e)}, 400)
        except Exception as e:
            self._send_json({"error": str(e)}, 502)

    def log_message(self, fmt, *args):  # keep console quiet-ish
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Platoboost key issuer on http://{args.host}:{args.port}/  "
          "(Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
