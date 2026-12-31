# Platoboost key issuer

Web tool that issues the key for a fresh Platoboost checkpoint URL
(`https://auth.platorelay.com/a?d=...`) automatically, straight from the
browser or a tiny local Python server — pure HTTP to Platoboost's own API,
no Playwright. Unlocked sessions need no provider page; if Platoboost marks
a session as locked (`account-unlock-required`), complete one Google/Discord
unlock in your own browser and paste its 43-char proof (or `oauth.result`
JSON) into the tool (see "Locked sessions" below).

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
   - Locked sessions (`metadata.enableLocking = true`) reject this first
     step with `{"success":false,"code":"account-unlock-required",
     "providers":["google","discord"],...}`. A valid 43-char OAuth proof
     sent in the step 1 body as `"discordUnlock"` or `"googleUnlock"`
     unlocks it; do not send both. Step 2 does not take the proof.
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

## Fastest locked-session flow (userscript) — added 2026-12-27, v1.6.0 fast launch 2026-12-31

The manual flow below needs, per key: open link → Continue → paste console
hook → click Discord → Discord login → copy `oauth.result` → paste proof →
Issue. `docs/delta-unlock.user.js` (served by GitHub Pages at
`https://morazala.github.io/platoboost-key-tool/delta-unlock.user.js` and by
the local server at `/delta-unlock.user.js`) removes every step except the
Google login + captcha itself (default provider; Discord available in-script).
Install it **once** in Tampermonkey/Violentmonkey, then per key:

1. Open the fresh checkpoint link. **v1.6.0 fast launch:** at document-start
   the helper generates the same 32-byte base64url `secret` (43 chars) the
   SPA uses, calls `POST /api/session/{provider}/start {ticket, secret}`
   itself, validates `{success:true, data:{flow, url}}` (43-char flow,
   same-origin `/api/session/{provider}/authorize` URL), writes the SPA's
   `oauth.pending` `{provider, ticket, secret, returnUrl, selectedPlatform:
   "linkvertise", started, flow}`, and navigates straight to the provider
   authorize URL. This skips the SPA's Continue click, shape-captcha gate,
   unlock modal and wait time. `/start` is rate-limited (`HTTP 429
   {success:false, error:"rate-limited", retry_after_ms}`), so retries honor
   `retry_after_ms` (+150 ms jitter, bounded to 250–8000 ms, max 3 attempts).
   On any failure (rate-limited out, rejected, bad flow/URL, network, timeout,
   no WebCrypto) it records the reason in diagnostics and falls back to the
   old auto-click path (Continue → Continue with Google/Discord) on the same
   page — no reload needed. Kill switch:
   `localStorage.setItem("pb_fast_launch", "0")`; `"1"`/remove re-enables.
   A sessionStorage loop guard blocks repeat fast launches for the same
   ticket/provider while `oauth.pending` is fresh, after a success (2 min)
   or after a failure (20 s). Live-verified server-side: `/start` shape,
   302 authorize URL with PKCE/nonce/state, and the 429 shape;
   the fast-launch logic itself is covered offline by
   `D:\ios\test_us_v16.mjs` (mocked fetch) alongside the v1.5 harness.
   Still unavoidable: a real Google/Discord login and the site's captcha on
   `/oauth-return/` — no API shortcut exists (step without a real proof
   always returns `account-unlock-required`).
2. Finish the Google login/authorize. This is the one unavoidable human
   step: Platoboost's server mints the 43-char proof only after a real
   OAuth code exchange (plus the site's captcha check on `/oauth-return/`,
   handled by the site's own page in your browser). No API shortcut exists —
   step without a proof always returns `account-unlock-required`. The proof
   is bound to this ticket/flow, single-use, and expires after 300 s, so it
   **cannot** be issued once and reused for future fresh links (each new
   Delta link is a new session); what persists once-only is (a) this
   userscript install and (b) your Google sign-in session in Chrome, which
   reduces future links to picking the already-signed-in account.
3. The helper's `Storage.prototype.setItem` hook (v1.5.0+) catches
   `oauth.result` the moment the app writes it after a verified sign-in,
   saves a `pb_forward_pending` copy, and lets the app's own
   `location.replace(returnUrl)` run — but `returnUrl` has been rewritten to
   `https://auth.platorelay.com/oauth-return/?pb=1` (same origin, a real SPA
   page, no OAuth params). On that page the helper runs at document-start,
   immediately redirects to this tool with
   `#pb=<url-encoded {url, proof, provider}>` in the fragment, and removes
   the stored copy. No poll window and no `/api` landing are involved; a
   proof written at 9 s or at 90 s forwards the same. Fragments never leave
   the browser; the tool strips the fragment from the URL immediately, fills
   the form, and auto-issues. The key appears as usual. (A 400 ms fallback
   timer and the old `/api` poll remain only as safety nets for manual-hook
   use.)
   Why v1.5.0: the v1.4.0 `/api` park was a JSON response page, where
   userscripts never run. Its forwarder only worked when `oauth.result` was
   written inside the `/oauth-return/` page's 10 s (250 ms × 40) poll window.
   Proofs whose `/complete` call took longer than that navigated to `/api`
   and were stranded there (measured live: forwards at +9.2 s and +9.4 s
   worked; `/api` landings at +10.5 s to +20.0 s lost the proof).

Notes: proofs are single-use and expire after 300 s, so finish the login
promptly; don't share the redirect URL while it still shows `#pb=...`
(the tool cleans it on load, but browser history may retain it). Local
server users can point `TOOL_URL` in the userscript to
`http://127.0.0.1:8765/`. Remove/disable the userscript to return to the
manual flow below. Live end-to-end re-test of the auto path needs a fresh
checkpoint link + a real Google login in the user's browser; the hook and
forward logic are covered offline by `D:\ios\test_us_v15.mjs` and the
v1.6.0 fast-launch/429-retry/fallback logic by `D:\ios\test_us_v16.mjs`
(Node harnesses with the real script) plus the `test_tool.py` assertions.
Fast launch does not remove the provider login or captcha; it removes the
SPA clicks/wait before the authorize page. Server-side
`/complete` rejections ("Google sign-in could not be verified") are separate
from forwarding: on 2026-12-29 08:52–09:32 UTC six consecutive fresh Google
flows on ticket `56c762` all passed the client checks (single `/complete`,
state match, 2570-char captcha token, 540 ms response) and were refused by
the server; if that recurs on a brand-new ticket with v1.5.0+ diagnostics,
try Discord once to tell a Google-only server problem from a session-wide
one. Easiest provider switch without editing the auto-updated userscript
(v1.5.1+): in the auth.platorelay.com tab console run
`localStorage.setItem("pb_auto_provider", "discord")` (and
`localStorage.removeItem("pb_auto_provider")` to return to Google).

## Locked sessions (`account-unlock-required`) — verified 2026-12-23

A fresh 528-char Dec 23 ticket reported `enableLocking: true`,
`completed: 0`, `activeRevenueProfile {mode: 1, checkpointCount: 1,
service: 3}`. `PUT /api/session/step` with `service=1`, `2`, or `3` and no
proof all returned:

```
{"success":false,"code":"account-unlock-required","providers":["google","discord"],
 "message":"Please verify with Google or Discord to unlock this session."}
```

Dummy-value probes confirmed the body fields: `googleUnlock` -> "Google
verification expired or already used", `discordUnlock` -> "Discord
verification expired or already used", both together -> "Use one account
verification at a time." A real proof comes from the site's own OAuth flow
(seen in the live bundle):
`POST /api/session/{provider}/start {ticket, secret}` (needs
`Origin/Referer: https://auth.platorelay.com`) -> `{flow, url}` -> provider
login -> `/oauth-return/` -> `POST /api/session/{provider}/complete
{ticket, flow, secret, captcha, code}` -> 43-char `data.proof`. The page
stores it in `sessionStorage["oauth.result"]` (`{ticket, provider, proof,
selectedPlatform, created}`, 300 s TTL) and normally consumes it immediately
in the step request.

The login itself (Google/Discord + Turnstile on `/oauth-return/`) is not
automated here; the tool accepts the proof instead. To capture it before the
app consumes it:

1. Open the fresh checkpoint link in Chrome, click **Continue**, and when
   **Unlock your session** appears, open DevTools Console (F12) and run:

   ```js
   (()=>{const o=Storage.prototype.setItem;Storage.prototype.setItem=function(k,v){if(this===sessionStorage&&k==='oauth.pending'){const p=JSON.parse(v);p.selectedPlatform='linkvertise';p.returnUrl='https://auth.platorelay.com/api';v=JSON.stringify(p)}return o.call(this,k,v)}})()
   ```

   This forces the Linkvertise branch (`selectedPlatform='linkvertise'`)
   and rewrites `oauth.pending.returnUrl` to the harmless same-origin `/api`
   JSON endpoint, so `/oauth-return/` parks `oauth.result` there instead of
   returning to the app, which would consume it. (On the fresh Dec 23 ticket
   the unlock modal otherwise carried `selectedPlatform='lootlinks'` and
   redirected to `links.lootlabs.gg`, whose opaque `data` blob has no
   decoded return ticket.)
2. Click **Continue with Discord** (or Google) and finish sign-in. The tab
   lands on `{"online":true,...}`.
3. In that tab's Console run
   `copy(sessionStorage.getItem('oauth.result'))` and paste the clipboard
   into the tool's unlock-proof box (provider auto-detected from the JSON).
4. The tool sends the proof as `discordUnlock`/`googleUnlock` with step 1
   only, `service=1`, extracts the Linkvertise return ticket from `r=`,
   waits 12 s, runs step 2 on the return ticket, and polls status.

Verified live end-to-end on 2026-12-23 with that captured Discord proof
(used ~114 s after creation): step 1 with proof + `service=1` returned a
`link-to.net` URL with a 520-char signed return ticket; step 2 after 12 s ->
`about:blank`; status returned `FREE_<32 hex>` with `minutesLeft=1439`.
No live ticket/proof/key values are stored in this repo.

The local API and both pages accept `proof` as either the raw 43-char value
(select Google/Discord as provider) or the whole pasted `oauth.result` JSON
(provider and ticket are then detected and the ticket is checked against the
URL).

## Delta VN APK download (GMVMOBA `deltaapks`) — verified 2026-12-26

Separate from the Platoboost flow above: GMVMOBA's system is custom (no
Platoboost status/step API). Its unlock page arms the "final" link with a
random ad (`hai8g.com` / `asiafilm.org`) on the first click and only swaps
to the real link on the second click — that trap is what sends users to
fraud/ad sites. Mapped chain (live, hashes in `check_delta_vn_download.py`):

```
key.gmvmoba.com/key/deltaapks
  -> (2x bbmkts /st wrappers, free flow) -> /unlock/<slug> (YouTube steps)
  -> first click: ad trap; second click: slugs.json "final"
  -> bbmkts.com/checkurl/redirect/<id> (JS assign)
  -> bbmkts.com/note/42  ("Delta VNG APK", FIRST "Tải APK" button;
                          the second is a different Delta QT build)
  -> bbmkts.com/ipa/download/delapk            (302)
  -> github.com/binhbun/gmvmoba/releases/download/allgame/DeltaVNnew.apk (302)
  -> signed release-assets URL (200, ephemeral ~1h — never hardcode it)
```

Both website UIs have a **Delta VN APK download** section with separate
plain buttons (no key, login, or session required):

```
https://github.com/binhbun/gmvmoba/releases/download/allgame/DeltaVNnew.apk
```

iOS (**.ipa file** button — verified 2026-12-26, second GMVMOBA slug →
bbmkts `note/26` "Delta IOS New Update" → Delta VNG anchors):

```
bbmkts.com/ipa/download/deltavn            (302, ungated stable slug — BUTTON href)
  -> github.com/binhbun/gmvmoba/releases/download/deltanews/DeltaVN.ipa (302)
  -> signed release-assets URL (200, ephemeral — never hardcode)
```

Stamp: size `159,420,109` bytes, `application/octet-stream`, ETag
`"0x8DF6179FC52EB89"`, GitHub SHA-256
`bd602abfb33a8f4da3282fe13b8b0cca043060ac6dfba627aa3e85e948f5252b`,
`bundle-version 2.750.2040` (`com.app.game`, from the install plist),
asset created `2026-12-24T04:54:08Z` / updated `2026-12-24T04:54:26Z`,
release `deltanews` published `2026-12-24T04:57:45Z` (single source:
`server.DELTA_VN_IOS_DOWNLOAD`). Upstream publishes a **new GitHub tag per
iOS build** (Dec cadence ~3–6 days: `deltaios` Dec 15 → `deltanew` Dec 21 →
`deltanews` Dec 24) and repoints the bbmkts slug to the newest tag, which
is why the button uses the slug, not the direct tag URL. The
`/ipa/download/deltavn` file path is ungated; the `/install/deltavn`
direct-install path is **referer-gated to bbmkts pages (403 from this
tool's origin)** and its `itms-services://` plist token is minted per
request — intentionally not used, never hardcode it. On iPhone Safari the
button downloads the `.ipa`; install via eSign/kSign/Sideloadly or your
usual signer (signing/installability not executed/verified on device).
Not Delta QT (`/ipa/download/delta` → `DeltaQT.ipa`) and not either
Lite/Fix-Lag build — the re-check pairs app names to hrefs to enforce this.

Stamp at verification: size `174,511,778` bytes, content-type
`application/vnd.android.package-archive`, ETag `"0x8DF5FE2D46FE73C"`,
GitHub SHA-256 `8d081d684cff949e9e585614c8c2fcae854ca3b0c36f3f3e2a1f76e36f63e70d`
(single source of truth: `server.DELTA_VN_DOWNLOAD`).

Version/time tracking: filename/tag carry **no semantic version**
(`DeltaVNnew.apk`, tag `allgame`); the upstream asset timestamps are the
version signal — asset created `2026-12-22T04:19:34Z`, updated
`2026-12-22T04:19:54Z`, release published `2026-11-18T06:13:49Z`
(download_count 253 at verification). They replace the same asset name in
place (Nov 18 release, Dec 22 rebuild), so a new build keeps the URL but
changes `updated_at`/size/SHA-256 — the re-check below compares those
timestamps too and flags `CHANGED`. "Always updated" is therefore
*detected*, not assumed: same-URL rebuilds and new-tag moves both trip it.

Delta QT Android (verified 2026-12-26 — different build from VN; routed via
note/42's second "Tải APK" to `delta.filenetwork.vip/android.html`):

```
delta.filenetwork.vip/android.html          (Cloudflare-gated page, fallback link)
  -> file/Delta-2.750.2046-03.apk           (BUTTON href; page auto-downloads it after 10 s, no first-click swap)
delta.filenetwork.vip/get_files.php         (ungated JSON: latest_apk[0] name/size/timestamp — recheck source of truth)
```

Stamp: `Delta-2.750.2046-03.apk`, version string `2.750.2046` (build `-03`;
in-APK versionName UNVERIFIED), size `172,630,389` bytes,
`application/octet-stream`, ETag `"6b238794-a4a2175"`, Last-Modified
`Thu, 17 Dec 2026 06:56:20 GMT`, `get_files_timestamp 1797490580` (single
source: `server.DELTA_QT_ANDROID_DOWNLOAD`). **SHA-256 is UNVERIFIED by
design** — filenetwork publishes no digest and the full file was never
downloaded to compute one. Not GitHub-hosted (both `binhbun/*` release
inventories contain no QT `.apk`).

Cloudflare breakthrough, honestly: the managed challenge **cannot** be
passed with static headers (UA/referer matrix all 403), but a real Chromium
browser auto-passes it — in-page HEAD returned 200 and Range 206 with the
exact size/ETag above, no interactive challenge. So end users reach the
direct button normally in a browser, while static verification uses the
ungated `get_files.php` (latest filename/size/timestamp must match the
stamp; file HEAD compared only when unchallenged). Caveats: the page
auto-starts the download after 10 s and loads two suspected ad scripts
(`zf.gonkunhit.com`, `gatsmamilla.com`; behaviour unverified). New builds
get a new versioned filename roughly every few days–weeks (archive in
`get_files.php` back to Jun 2026) — update the href from that list, never
guess the next name. QT iOS (`/ipa/download/delta` → `DeltaQT.ipa`) is a
separate endpoint and is not shipped here.

Patch handling — run the maintainer re-check:

```
python check_delta_vn_download.py   # exit 0 = UNCHANGED, button OK
                                    # exit 2 = CHANGED (patched)
```

It passively re-derives landing → `slugs.json` finals → checkurls →
note/42 (Android) and note/26 (iOS) → app↔anchor pairing → bbmkts HEAD →
GitHub HEAD/API digest+timestamps (both platforms) → iOS install/plist
metadata, comparing against the stamps; it never follows ad hosts, buys,
or POSTs comments. GitHub-API rate-limit (60/hr unauthenticated/IP) skips
only the digest/timestamp comparison for that run — HEAD size/type/ETag
still decides, and the next run re-checks the digest.
A page-hash change alone is cosmetic; load-bearing changes are the decoded
target pattern, `final` host, note anchor, GitHub URL, and size/digest.
If CHANGED: re-map the full flow, update `DELTA_VN_DOWNLOAD` /
`DELTA_VN_IOS_DOWNLOAD` / `DELTA_QT_ANDROID_DOWNLOAD` in `server.py`, the
section HTML in both UIs, and
the `EXPECTED` stamp in `check_delta_vn_download.py` — never guess a new
URL. (For iOS, a GitHub tag rotation with the bbmkts slug repointed to it
is an expected update: re-stamp tag/size/hash/timestamps/bundle-version
after verifying the new asset, rather than disabling the slug button.)
If a future patch gates either asset behind a key/session, disable that
button until re-mapped.

## Which providers work

- `service=1` (Linkvertise bit): verified live end-to-end (steps 1–5 above),
  including a locked Dec 23 session with a Discord unlock proof.
- `service=2` (LootLabs/LootLinks): step returns a `links.lootlabs.gg/s...`
  URL with opaque encrypted `data`, no decoded return ticket yet — not
  automated by this tool. The Dec 23 unlock modal selected LootLabs by
  default; this tool uses `service=1` and the proof instead.
- `service=4` (Workink): not implemented.

The tested keysystem profile (`activeRevenueProfile.service = 3`, i.e.
Linkvertise bit set with `checkpointCount = 1`) works with `service=1`.

## API endpoints (local server)

- `POST /api/check` `{url}` -> one-shot status + metadata summary.
- `POST /api/issue` `{url, proof?, provider?}` -> runs status → step →
  wait (12 s) → return-ticket step (retry on "too fast") → status and
  returns `{ok, key, minutes_left, return_ticket, logs, unlock_required,
  ...}`. `proof` is optional: raw 43-char OAuth proof or pasted
  `oauth.result` JSON; `provider` is `auto`, `google`, or `discord`
  (required for a raw proof). If a key already exists it returns it
  immediately from `/session/status`. On a locked session without a proof
  it stops early with `unlock_required: true` and instructions.
- `POST /api/fetch` `{url, interval, max_wait}` -> starts a polling job,
  `GET /api/job?id=<job_id>` returns `{done, state, key, error, logs}`.

## Checks

```
python test_tool.py       # offline parsing/AES/payload/return-ticket tests
                          # + unlock proof parsing/step-payload tests
                          # + cooldown/retry + step1-only proof + locked
                          #   early-stop + proof/ticket mismatch unit tests
                          # + HTTP smoke test + live dummy-ticket probe
python test_tool_live.py  # live end-to-end HTTP API test; pass a URL:
                          #   python test_tool_live.py "https://auth.platorelay.com/a?d=..."
                          # locked session: add proof [provider] args or env
                          #   PLATOBOOST_PROOF / PLATOBOOST_PROVIDER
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

- Locked-session evidence (2026-12-23, scratch outputs in `D:\ios\`):
  `probe_step_dec23_out.txt` (service 1/2/3 rejected
  `account-unlock-required`), `probe_unlock_dummy_out.txt` (proof body keys
  + single-provider rule), `probe_schema_cors_out.txt` (start/authorize/
  complete schema + CORS), `probe_oauth_out.txt` (OAuth route map and
  bundle hash), and the captured-proof issuance run: `/oauth-return/` stored
  a 43-char Discord `oauth.result` on the parked `/api` page; step 1 with
  `discordUnlock` + `service=1` returned a `link-to.net` URL (520-char
  return ticket); step 2 after 12 s -> `about:blank`; status returned
  `FREE_<32 hex>` (`minutesLeft=1439`).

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
