"""Offline/unit checks + one live read-only status probe (dummy ticket)."""
import json
import threading
import urllib.request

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

# live read-only probe with a dummy ticket -> server must reject like the real API
resp = server.status_once("https://auth.platorelay.com", "abc123dummy")
assert resp.get("success") is False, resp
assert "invalid payload" in resp.get("message", ""), resp
print("live dummy-ticket probe OK:", resp)

# HTTP server smoke test (in-process thread, ephemeral port)
from http.server import ThreadingHTTPServer
httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
port = httpd.server_address[1]
t = threading.Thread(target=httpd.serve_forever, daemon=True)
t.start()
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
        html = r.read().decode()
        assert r.status == 200 and "Platoboost key fetcher" in html
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/check",
        data=json.dumps({"url": "https://auth.platorelay.com/a?d=abc123dummy"
                                 }).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as r:
        out = json.loads(r.read().decode())
        assert out["key"] is None and "invalid payload" in out["metadata_summary"], out
    print("HTTP smoke test OK")
finally:
    httpd.shutdown()

print("ALL CHECKS PASSED")
