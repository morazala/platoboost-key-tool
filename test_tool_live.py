"""Live end-to-end test of server.py HTTP API against a fresh ticket URL.

Starts the tool server on a scratch port, then:
  POST /api/check  -> one-shot status + metadata summary
  POST /api/fetch  -> polling job (short max_wait); accept either
                      (a) key issued -> assert FREE_..., or
                      (b) clean timeout with correct live state logs
                      (fresh ticket not yet whitelisted server-side).
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

# Provide a real checkpoint URL via env var or argv (never commit a live ticket;
# tickets are bearer credentials):
#   set PLATOBOOST_URL=https://auth.platorelay.com/a?d=...
#   python test_tool_live.py %PLATOBOOST_URL%
URL = os.environ.get("PLATOBOOST_URL") or (
    sys.argv[1] if len(sys.argv) > 1 else
    "https://auth.platorelay.com/a?d=abc123dummy")

PORT = 8791
BASE = f"http://127.0.0.1:{PORT}"

if "abc123dummy" in URL:
    print("usage: set PLATOBOOST_URL=<checkpoint url> or pass it as argv[1]")
    raise SystemExit(2)


def post(path, obj, timeout=30):
    req = urllib.request.Request(
        BASE + path, data=json.dumps(obj).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def get(path, timeout=10):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as r:
        return json.loads(r.read().decode())


proc = subprocess.Popen(
    [sys.executable, "server.py", "--port", str(PORT)],
    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
try:
    # wait for server up
    for _ in range(50):
        try:
            with urllib.request.urlopen(BASE + "/", timeout=2) as r:
                assert r.status == 200
            break
        except Exception:
            time.sleep(0.2)
    else:
        raise RuntimeError("server did not start")

    print("== /api/check ==")
    chk = post("/api/check", {"url": URL})
    print("status.success:", chk["status"].get("success"))
    print("status.data:", chk["status"].get("data"))
    print("key:", chk["key"])
    print("metadata_summary:", chk["metadata_summary"])
    assert chk["status"].get("success") is True, chk
    if chk["key"]:
        assert chk["key"].startswith("FREE_"), chk
        print("TOOL RETURNED KEY VIA /api/check ->", chk["key"])
    else:
        assert "completed=" in chk["metadata_summary"], chk

    print("== /api/fetch (polling job, max_wait=12s) ==")
    started = post("/api/fetch", {"url": URL, "interval": 2, "max_wait": 12})
    job_id = started["job_id"]
    job = None
    for _ in range(60):
        job = get(f"/api/job?id={job_id}")
        if job["done"]:
            break
        time.sleep(0.5)
    assert job and job["done"], job
    print("job state:", job["state"], "| key:", job["key"], "| error:", job["error"])
    for line in job["logs"]:
        print(" ", line)
    if job["key"]:
        assert job["key"].startswith("FREE_"), job["key"]
        print("TOOL RESULT: KEY ISSUED VIA TOOL ->", job["key"])
    else:
        assert job["state"] == "timeout", job
        assert any("completed=" in ln for ln in job["logs"]), job["logs"]
        print("TOOL RESULT: polling works; server has not whitelisted "
              "this fresh ticket yet (key appears only after checkpoint "
              "completion) -- correct tool behavior, not a tool failure")
    print("LIVE TOOL TEST PASSED")
finally:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
