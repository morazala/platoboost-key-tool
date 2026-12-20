# Platoboost key issuer

Web tool that issues the key for a fresh Platoboost checkpoint URL
(`https://auth.platorelay.com/a?d=...`) automatically, straight from the
browser or a tiny local Python server — pure HTTP to Platoboost's own API,
no Playwright, no provider page, no captcha/popup hunting.

## Run

Hosted (no install, works from any browser):
https://morazala.github.io/platoboost-key-tool/

— static page in `docs/` that runs the whole API sequence directly from
your browser (their API sends `access-control-allow-origin: *` and allows
the required `PUT` + headers in CORS preflight).

Local backend version:

```
cd D:\ios\platoboost-key-tool
python server.py
```

Open http://127.0.0.1:8765/ — pure Python standard library, nothing to install.

## How the key is issued (verified live, not guessed)

Mapped from the site's JS bundle (`auth.platorelay.com/assets/index-*.js`,
client 8.2.3) and verified against the live API on 2026-12-20 with a real
fresh 553-char ticket:

1. `GET /api/session/status?ticket=<ticket>`
   -> `{"success":true,"data":{"key":"KEY_NOT_FOUND","minutesLeft":0}}`
   until the server issues a key.
2. `GET /api/session/metadata?ticket=<ticket>`
   -> `completed: 0`, `activeRevenueProfile: {mode, service,
   checkpointCount}`, `activeTaskProfile`, ...
3. `PUT /api/session/step?ticket=<ticket>&service=1` with JSON body
   `{captcha, meta, stream, resolved}`:
   - `meta` = AES-128-CTR hex of `{"browserInfo":[]}`; key = charcodes of
     `ticket[0:16]`, IV = charcodes of `ticket[16:32]`
   - `stream` = AES-128-CTR hex of
     `{"events":[{"event":0,"data":{"time":<ms>,"length":0}}],"codecProof":{}}`;
     key = charcodes of `ticket[1:17]`, IV = charcodes of `ticket[17:33]`
   - `captcha: ""` and `resolved: false` are accepted by the live API.
   For service 1 (Linkvertise) the response is a `link-to.net/...` URL
   whose `r=` parameter is base64 of
   `https://auth.platorelay.com/a?d=<new return ticket>`. That return
   ticket's metadata reports `completed: 1` (= `checkpointCount`).
4. **Wait, then** `PUT /api/session/step?ticket=<return_ticket>&service=1`
   with the same body fields derived from the return ticket (its own first
   33 chars). The live server enforces a minimum checkpoint time: an
   instant second step is rejected with
   `you are finishing checkpoints too fast, please slow down.`
   (measured 2026-12-20: rejected at step1+0.0s, accepted at
   step1+10.8s). The tool waits 12 s, retries every 10 s (up to 3 times)
   if it still says "too fast", and the server then returns
   `{"success":true,"data":{"url":"about:blank"}}` and creates the key.
5. `GET /api/session/status?ticket=<original or return ticket>`
   -> `{"success":true,"data":{"key":"FREE_<32 hex>","minutesLeft":1439}}`.

The tool posts the returned `FREE_...` key in the page/log. Ticket and key
are bearer credentials — never commit a live ticket; the live tests read
the URL from an env var/argv.

## Which providers work

- `service=1` (Linkvertise bit): verified live end-to-end (steps 1–5 above).
- `service=2` (LootLabs/LootLinks): step returns a `links.lootlabs.gg/s...`
  URL with opaque encrypted `data`, no decoded return ticket yet — not
  automated by this tool.
- `service=4` (Workink): not implemented.

The tested keysystem profile (`activeRevenueProfile.service = 3`, i.e.
Linkvertise bit set with `checkpointCount = 1`) works with `service=1`.

## API endpoints (local server)

- `POST /api/check` `{url}` -> one-shot status + metadata summary.
- `POST /api/issue` `{url}` -> runs status → step → wait (12 s) →
  return-ticket step (retry on "too fast") → status and returns
  `{ok, key, minutes_left, return_ticket, logs, ...}`.
  If a key already exists it returns it immediately from `/session/status`.
- `POST /api/fetch` `{url, interval, max_wait}` -> starts a polling job,
  `GET /api/job?id=<job_id>` returns `{done, state, key, error, logs}`.

## Checks

```
python test_tool.py       # offline parsing/AES/payload/return-ticket tests
                          # + cooldown/retry unit test + HTTP smoke test
                          # + live dummy-ticket probe
python test_tool_live.py  # live end-to-end HTTP API test; pass a URL:
                          #   python test_tool_live.py "https://auth.platorelay.com/a?d=..."
```

`test_tool.py` uses `cryptography` only to independently decrypt and
assert the AES-128-CTR `meta`/`stream` fields; the tool itself needs only
the Python standard library (the hosted page uses browser WebCrypto).

Live evidence captured on 2026-12-20 (outputs in `D:\ios\retstep_out.txt`,
`D:\ios\ret_out.txt`, `D:\ios\check_after.py`):

- Fresh ticket: status `KEY_NOT_FOUND`, metadata `completed=0`,
  `activeRevenueProfile {mode:1, service:3, checkpointCount:1}`.
- Step on original ticket (service 1) -> `link-to.net` URL; decoded `r=`
  return ticket (574 chars), status `KEY_NOT_FOUND`, metadata `completed=1`.
- Step on return ticket (service 1) -> `about:blank`; immediately
  `/session/status` on the return ticket and the original ticket returned
  `FREE_<32 hex>` with `minutesLeft=1439`;
  further step calls returned `"a key for this identifier already exists."`.
- The same AES payload and headers used by `server.py` were sent to
  `/session/step` and accepted by the live API (only rejected because the
  key already existed); the browser JS helpers in `docs/index.html` were
  executed under Node with WebCrypto and produce/parse the exact same
  encrypted payload and return ticket.

- Cooldown measurement on the next fresh 552-char ticket (user's hosted-page
  test at 10:45 returned "finishing checkpoints too fast" on step 2):
  `D:\ios\probe_cooldown.py` got `status KEY_NOT_FOUND`, `completed=0`;
  step 1 returned a 574-char signed return ticket; step 2 at
  step1+0.0s -> `{"success":false,"message":"you are finishing
  checkpoints too fast, please slow down."}`; step 2 retried at
  step1+10.8s -> `{"success":true,"data":{"url":"about:blank"}}`;
  `GET /session/status` then returned `FREE_<32 hex>` on the original
  ticket with `minutesLeft=1439` (total 12.7 s).
- `server.issue_key` cooldown/retry logic is unit-tested with the live
  timings (12 s first wait, 10 s retry on "too fast"); `/api/check`,
  `/api/issue`, `/api/fetch` HTTP endpoints were run against an
  already-issued ticket and returned the key. The hosted page's JS
  (AES-CTR payload + return-ticket parser + wait/retry loop) was executed
  under Node WebCrypto; the hosted-page click path itself was not re-run
  in a browser after the cooldown fix because the fresh ticket was
  consumed by the measurement, but it sends the exact same calls with the
  same timings.

## Keeping it working after a patch

Platoboost ships a new JS bundle often; if the tool starts returning
`invalid payload.` on known-good fresh links, the likely changes are the
client version header (`X-Client-Version`, currently `8.2.3` in
`server.py` and `docs/index.html`), the endpoint paths, the ticket format,
or the `meta`/`stream` slicing/AES scheme. Re-map by reloading the site and
capturing `/api/session/status`, `/api/session/metadata`, and the
`PUT /api/session/step` request in the new bundle.
