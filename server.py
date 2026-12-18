#!/usr/bin/env python3
"""Platoboost key fetcher (local web tool).

Input: a Platoboost/LootLabs checkpoint URL like
       https://auth.platorelay.com/a?d=<ticket>[&hash=<h>]

How keys are actually retrieved (mapped from live network capture +
the site's JS bundle, client version 8.2.3):

  1. The `d` query value is the session ticket, passed verbatim.
  2. GET /api/session/status?ticket=<d>
       -> {"success": true, "data": {"key": "FREE_<32hex>", ...}}
     The key appears here ONLY after the server marks the session
     whitelisted. Before that the server sends a placeholder
     key="KEY_NOT_FOUND" (or no key) and the client falls through
     to step 3. The client cannot mint a key locally.
  3. GET /api/session/metadata?ticket=<d>
       -> data.completed, data.activeRevenueProfile{mode, service,
          checkpointCount}, data.activeTaskProfile, data.larp, ...
     This tells the client which screen to show (CHECKPOINT /
     TASKS / CREATE_KEY). `service` bitflags: 1=Linkvertise,
     2=LootLinks/LootLabs, 4=Workink.
  4. Advancing the session (PUT /api/session/step, OAuth
     /start + /complete) requires a real captcha token, the
     bundle's ticket-seeded fingerprint fields (meta/stream),
     and human completion at the external provider page whose
     URL the SERVER returns. Those gates are enforced
     server-side; there is no client-side shortcut that mints
     a key for an incomplete session.

So this tool does the automatable part exactly as the web client
does: parse the ticket, call status, read metadata state, and
poll status until the server issues data.key. Use "Open
checkpoint" to finish the provider steps in a normal tab while
the tool polls in the background -- the key is returned the
second the server whitelists the session.

Run:  python server.py [--port 8765]
Then open http://127.0.0.1:8765/
Only the Python standard library is used.
"""

import argparse
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLIENT_HEADERS = {
    "Accept": "application/json",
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


# ---------------------------------------------------------------- API calls

def api_get(base, path, ticket, timeout=30):
    full = f"{base}/api{path}?" + urllib.parse.urlencode({"ticket": ticket})
    req = urllib.request.Request(full, headers=CLIENT_HEADERS, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return json.loads(body)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            return json.loads(body)
        except Exception:
            raise RuntimeError(f"HTTP {e.code} from {path}: {body[:300]}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise RuntimeError(f"network error calling {path}: {e}")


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
                # No key yet: (re)read metadata state when it changes.
                try:
                    meta = metadata_once(self.base, self.ticket)
                    summary = summarize_metadata(meta)
                    if summary != meta_seen or first:
                        self.log(f"state: {summary}")
                        self.log("not whitelisted yet -- finish the "
                                 "checkpoint steps (" + self.url + "), "
                                 "polling continues...")
                        meta_seen = summary
                except Exception as e:  # keep polling on transient errors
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
<title>Platoboost key fetcher</title>
<style>
 body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;max-width:860px;background:#0f1115;color:#e6e9ee}
 h1{font-size:20px} .sub{color:#9aa3ad;font-size:13px;margin-bottom:16px}
 textarea{width:100%;height:84px;background:#171a20;color:#e6e9ee;border:1px solid #333;border-radius:8px;padding:10px}
 button{background:#2f6fed;color:#fff;border:0;border-radius:8px;padding:9px 16px;margin:10px 8px 10px 0;cursor:pointer;font-size:14px}
 button.alt{background:#39404d} button:disabled{opacity:.5;cursor:wait}
 #keybox{display:none;margin-top:16px;padding:14px;border:1px solid #2e7d32;border-radius:8px;background:#10231a}
 #key{font-family:Consolas,monospace;font-size:18px;word-break:break-all}
 #log{margin-top:16px;background:#0a0c0f;border:1px solid #262b33;border-radius:8px;padding:12px;height:260px;overflow:auto}
 #log pre{margin:4px 0;font-size:13px;color:#b9c2cc;white-space:pre-wrap}
 .err{color:#ff8a80}
</style></head><body>
<h1>Platoboost key fetcher</h1>
<div class="sub">Paste a checkpoint URL (<code>auth.platorelay.com/a?d=...</code>).
The tool calls <code>/api/session/status</code> with that ticket and polls until
the server issues <code>data.key</code>. If the session still needs checkpoint
steps, open the checkpoint tab and finish them there (real captcha / provider
pages) — the tool detects whitelisting instantly and returns the key.</div>
<textarea id="url" placeholder="https://auth.platorelay.com/a?d=..."></textarea>
<div>
 <button id="fetch">Get key (poll until issued)</button>
 <button id="check" class="alt">Check once</button>
 <button id="open" class="alt">Open checkpoint page</button>
</div>
<div id="keybox">KEY: <span id="key"></span>
 <button id="copy" class="alt">Copy</button></div>
<div id="log"></div>
<script>
const $=id=>document.getElementById(id);
const urlEl=$('url'), logEl=$('log'), keybox=$('keybox'), keyEl=$('key');
function addLog(t,cls){const p=document.createElement('pre');p.textContent=t;if(cls)p.className=cls;logEl.appendChild(p);logEl.scrollTop=logEl.scrollHeight;}
async function post(path,obj){const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(obj)});return r.json();}
$('open').onclick=()=>{const u=urlEl.value.trim();if(u)window.open(u,'_blank');};
$('copy').onclick=()=>{navigator.clipboard.writeText(keyEl.textContent);addLog('key copied');};
$('check').onclick=async()=>{
  const u=urlEl.value.trim(); if(!u)return;
  addLog('checking once...');
  try{const r=await post('/api/check',{url:u});
    addLog('status: '+JSON.stringify(r.status));
    addLog('metadata: '+r.metadata_summary);
    if(r.key){keyEl.textContent=r.key;keybox.style.display='block';addLog('KEY: '+r.key);}
  }catch(e){addLog('error: '+e,'err');}
};
$('fetch').onclick=async()=>{
  const u=urlEl.value.trim(); if(!u)return;
  $('fetch').disabled=true; keybox.style.display='none';
  try{
    const r=await post('/api/fetch',{url:u,interval:3,max_wait:600});
    if(!r.job_id){addLog('error: '+(r.error||'unknown'),'err');$('fetch').disabled=false;return;}
    addLog('polling started (job '+r.job_id+')...');
    let shown=0;
    const timer=setInterval(async()=>{
      try{
        const j=await (await fetch('/api/job?id='+r.job_id)).json();
        while(shown<j.logs.length){addLog(j.logs[shown++]);}
        if(j.done){
          clearInterval(timer); $('fetch').disabled=false;
          if(j.key){keyEl.textContent=j.key;keybox.style.display='block';addLog('KEY: '+j.key);}
          else addLog('finished: '+(j.error||j.state),'err');
        }
      }catch(e){clearInterval(timer);$('fetch').disabled=false;addLog('poll error: '+e,'err');}
    },1000);
  }catch(e){$('fetch').disabled=false;addLog('error: '+e,'err');}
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
    print(f"Platoboost key fetcher on http://{args.host}:{args.port}/  "
          "(Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
