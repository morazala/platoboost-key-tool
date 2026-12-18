# Platoboost key fetcher

Local web tool: paste a checkpoint URL, get the key the moment the
Platoboost server issues it — no popup hunting, no manual polling.

## Run

Hosted (no install, works from any browser):
https://morazala.github.io/platoboost-key-tool/
— static page in `docs/` that polls the Platoboost API directly
from your browser (their API sends `access-control-allow-origin: *`).

Local backend version:

```
cd D:\ios\platoboost-key-tool
python server.py
```

Open http://127.0.0.1:8765/ — pure Python stdlib, nothing to install.

## How keys are retrieved (mapped live, not guessed)

Traced from the page's network traffic and its JS bundle
(`auth.platorelay.com/assets/index-*.js`, client 8.2.3):

1. `?d=<462-char ticket>` is an opaque bearer token. The client
   never decodes it; it passes it verbatim as `ticket=` to every
   API call. (Base64/base62 both decode to ~344 bytes of random-
   looking data — an encrypted/signed server blob. Expired and
   forged tickets are indistinguishable: both get
   `{"success":false,"message":"invalid payload."}`.)
2. `GET /api/session/status?ticket=…` is the key endpoint.
   Response `data.key` holds `FREE_<32 hex>` **only after the
   server whitelists the session**. Before that it sends
   `key:"KEY_NOT_FOUND"` (or nothing) and the client falls
   through to metadata. The client cannot mint a key locally.
3. `GET /api/session/metadata?ticket=…` returns the session
   branch state: `completed`, `activeRevenueProfile{mode,
   service, checkpointCount}` (service bitflags 1=Linkvertise,
   2=LootLabs, 4=Workink), `activeTaskProfile`, `larp`, etc.
4. To advance a session the client must send a real captcha
   token plus ticket-seeded fingerprint fields (`meta`/`stream`)
   to `PUT /api/session/step`, and the **server** returns the
   next URL (the external provider page). The provider page
   completion and any OAuth `start`/`complete` proof exchange
   are likewise server-issued secrets (`flow`, `proof`, `hash`).

**Verdict:** enforcement is server-side at every step. For an
already-whitelisted (or once-whitelisted) ticket this tool
returns the key instantly from one status call. For a fresh
ticket the provider steps still have to happen for real; the
tool's "Open checkpoint page" flow lets you do them in a normal
tab while it polls status every 3 s and returns the key the
second the server issues it.

## Checks

```
python test_tool.py   # parsing/key logic + live dummy-ticket probe + HTTP smoke test
```

Verified live (2026-12-18) on a fresh ticket: before checkpoint
completion the tool returned `KEY_NOT_FOUND` / `completed=0`;
after the session was whitelisted, both `/api/check` and the
`/api/fetch` polling job returned the issued `FREE_…` key
instantly (`minutesLeft=1439`). Reproduce with:
`set PLATOBOOST_URL=<checkpoint url>` then
`python test_tool_live.py` (never commit a live ticket — it is
a bearer credential).

## Keeping it working after a patch

Platoboost ships a new JS bundle often; if the tool starts
returning `invalid payload.` on known-good fresh links, the
likely changes are the client version header
(`X-Client-Version`, currently `8.2.3` in `server.py`), the
endpoint paths, or the ticket format. Re-map by reloading the
site, capturing `/api/session/status` + `/api/session/metadata`
calls and the new bundle's string table, then update
`CLIENT_HEADERS` / paths in `server.py`.
