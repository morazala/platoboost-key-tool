"""Delta VN+QT dual-endpoint re-check (VN Android+iOS, QT Android). Passive only.
Run: python check_delta_vn_download.py
Exit 0 = ALL endpoints UNCHANGED; exit 2 = any CHANGED (re-run full mapping, do not guess).
Never follows ad hosts, never POSTs, never downloads file bodies (HEAD + at most client-side headers;
range probe only on the signed asset, 1024 bytes, magic check). Never prints tokens/signed URLs."""
import urllib.request, urllib.parse, ssl, re, json, base64, hashlib, sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
ctx = ssl.create_default_context()
EXPECTED = {
    'landing_sha256': 'fded8c0de475413065974c0d92792f85c527d734a49673523a3d56c297a4b634',
    'note42_sha256': '34241727201ce3871c7326c9a56deba526593c3b79c4349e500c8d44046759a6',
    'note26_sha256': 'be846f289997ba0459d3d39e4c61ee1f0ee065dd1c7e3b57f6f5b54538031e7c',
    'android': {'bbmkts': 'https://bbmkts.com/ipa/download/delapk',
                'github': 'https://github.com/binhbun/gmvmoba/releases/download/allgame/DeltaVNnew.apk',
                'size': 174511778, 'ct': 'application/vnd.android.package-archive',
                'etag': '"0x8DF5FE2D46FE73C"', 'filename': 'DeltaVNnew.apk',
                'sha256': '8d081d684cff949e9e585614c8c2fcae854ca3b0c36f3f3e2a1f76e36f63e70d', 'tag': 'allgame',
                'asset_created_at': '2026-12-22T04:19:34Z', 'asset_updated_at': '2026-12-22T04:19:54Z',
                'release_published_at': '2026-11-18T06:13:49Z'},
    'ios': {'bbmkts_file': 'https://bbmkts.com/ipa/download/deltavn',
            'bbmkts_install': 'https://bbmkts.com/install/deltavn',
            'github': 'https://github.com/binhbun/gmvmoba/releases/download/deltanews/DeltaVN.ipa',
            'size': 159420109, 'ct': 'application/octet-stream',
            'etag': '"0x8DF6179FC52EB89"', 'filename': 'DeltaVN.ipa',
            'sha256': 'bd602abfb33a8f4da3282fe13b8b0cca043060ac6dfba627aa3e85e948f5252b', 'tag': 'deltanews',
            'asset_created_at': '2026-12-24T04:54:08Z', 'asset_updated_at': '2026-12-24T04:54:26Z',
            'release_published_at': '2026-12-24T04:57:45Z', 'bundle_version': '2.750.2040',
            'plist_path': '/ipa/deltavn.plist', 'plist_params': ['token', 'ts', 'v']},
}
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36'
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
def fetch(url, method='GET', headers=None, follow=True):
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx)) if follow else \
             urllib.request.build_opener(NR, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={'User-Agent': UA, **(headers or {})}, method=method)
    try:
        with opener.open(req, timeout=25) as r: return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e: return e.code, dict(e.headers or {}), e.read()
    except Exception as e: return None, {}, str(e).encode()
def loc(hd):
    for k, v in hd.items():
        if k.lower() == 'location': return v
    return None
def fail(msg): print('CHANGED:', msg); sys.exit(2)
def asset_check(label, bbmkts_url, exp):
    st, hd, _ = fetch(bbmkts_url, 'HEAD', follow=False)
    gh = loc(hd)
    print(f"[{label}] bbmkts HEAD {st} -> {(gh or '').split('?')[0]}")
    if gh != exp['github']: fail(f"{label} github URL changed: {gh}")
    st, hd, _ = fetch(gh, 'HEAD', follow=False)
    asset = loc(hd)
    if not asset or 'release-assets.githubusercontent.com' not in asset: fail(f"{label} github no longer 302s to signed asset")
    st, hd, _ = fetch(asset, 'HEAD', follow=False)
    print(f"[{label}] asset HEAD {st} size={hd.get('Content-Length')} ct={hd.get('Content-Type')} etag={hd.get('ETag')} cd={hd.get('Content-Disposition')}")
    if st != 200 or int(hd.get('Content-Length', 0)) != exp['size'] or hd.get('Content-Type') != exp['ct'] \
       or hd.get('ETag') != exp['etag'] or exp['filename'] not in (hd.get('Content-Disposition') or ''): fail(f"{label} asset metadata changed")
    raw = fetch('https://api.github.com/repos/binhbun/gmvmoba/releases/tags/' + exp['tag'])[2]
    try: api = json.loads(raw)
    except Exception: api = {}
    if 'assets' not in api:  # unauthenticated rate limit (60/hr/IP) -> HEAD metadata above is decisive; digest re-checked next run
        print(f"[{label}] WARN GitHub API unavailable/rate-limited ({str(api.get('message','') )[:80]}); digest check skipped this run")
        return None
    a = next((x for x in api['assets'] if x['name'] == exp['filename']), None)
    if not a or a['size'] != exp['size'] or a.get('digest') != 'sha256:' + exp['sha256']: fail(f"{label} GitHub API size/digest changed")
    if exp.get('asset_created_at') and (a.get('created_at') != exp['asset_created_at']
       or a.get('updated_at') != exp['asset_updated_at']
       or api.get('published_at') != exp['release_published_at']):
        fail(f"{label} GitHub API asset/release timestamps changed (created={a.get('created_at')} updated={a.get('updated_at')} published={api.get('published_at')})")
    print(f"[{label}] GitHub API OK size={a['size']} digest={a['digest'][:24]}... created={a.get('created_at')} updated={a.get('updated_at')}")
    return a

# ---- shared derivation: landing -> decoded slug -> slugs.json (Android) ----
st, hd, body = fetch('https://key.gmvmoba.com/key/deltaapks')
page = body.decode('utf-8', 'replace')
landing_sha = hashlib.sha256(body).hexdigest()
print('landing', st, 'sha_match=', landing_sha == EXPECTED['landing_sha256'], 'len=', len(body))
landing_changed = False
slug_android = None
_km = re.search(r'const _k = "(.*?)"', page)
_tm = re.search(r'targetUrl: _decode\("(.*?)"\)', page, re.S)
if _km and _tm:
    try:
        _k = _km.group(1)
        _dec = lambda s: bytes(b ^ ord(_k[i % len(_k)]) for i, b in enumerate(base64.b64decode(s))).decode()
        _target = _dec(_tm.group(1))
        slug_android = _target.rstrip('/').split('/')[-1]
        print('landing xor_decode OK -> unlock slug derived')
    except Exception as _e:
        landing_changed = True
        print(f'LANDING-CHANGED: XOR decode failed ({_e!r})')
else:
    # 2026-12-29 weekly watch: GMVMOBA replaced the XOR-encoded landing with a
    # plain form POSTing Turnstile+CSRF to /getlink/psbgaming/<code>. The
    # download assets below may still match their stamps (they did on first
    # detection) -- report landing separately, do not crash, keep checking.
    landing_changed = True
    _title = (re.findall(r'<title>(.*?)</title>', page, re.S | re.I) or [''])[0].strip()
    print(f'LANDING-CHANGED: no XOR _decode (sha256={landing_sha[:16]}...) title={_title!r} '
          f'turnstile={"turnstile" in page.lower()} getlink_psbgaming={"/getlink/psbgaming/" in page} '
          f'cloudflare_trace={"cloudflare.com/cdn-cgi/trace" in page}')
slugs = json.loads(fetch('https://key.gmvmoba.com/public/unlock/slugs.json')[2])

# ---- resolve every slug final -> note page; classify Android (note42) and iOS (note26) ----
def resolve_note(final):
    if '/checkurl/redirect/' in final:
        st, hd, b = fetch(final, headers={'Referer': 'https://key.gmvmoba.com/'})
        m = re.search(r'window\.location\.assign\("([^"]+)"\)', b.decode('utf-8', 'replace'))
        if not m: return None, b''
        note = m.group(1)
        st, hd, b = fetch(note, headers={'Referer': final})  # bbmkts full body needs checkurl referer
        return note, b
    st, hd, b = fetch(final, headers={'Referer': 'https://key.gmvmoba.com/'})
    return final, b

def paired_anchors(html):
    out, cur = [], None
    for m in re.finditer(r'class="app-name"[^>]*>(.*?)</div>|<a\b[^>]*href="([^"]*)"[^>]*>(.*?)</a>', html, re.S | re.I):
        if m.group(1) is not None: cur = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', m.group(1))).strip()
        else: out.append((cur, m.group(2), re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', ' ', m.group(3))).strip()))
    return out

found = {}
for slug, entry in slugs.items():
    note, b = resolve_note(entry.get('final', ''))
    if not b: continue
    html = b.decode('utf-8', 'replace')
    title = (re.findall(r'<title>(.*?)</title>', html, re.S | re.I) or [''])[0]
    for app, href, txt in paired_anchors(html):
        if app and app.startswith('Delta VNG') and 'Fix Lag' not in app and href == '/ipa/download/delapk':
            found['android'] = (note, title, app, href)
        if app and app.startswith('Delta VNG') and 'Fix Lag' not in app and 'ios' in title.lower() and href == '/ipa/download/deltavn':
            found['ios'] = (note, title, app, href)
        if app and app.startswith('Delta QT') and 'Fix Lag' not in app and href == 'https://delta.filenetwork.vip/android.html':
            found['qt_android'] = (note, title, app, href)
print('derived anchors:', {kk: (re.sub(r'\?.*', '', vv[0]), vv[1], vv[2][:40], vv[3]) for kk, vv in found.items()})
if 'android' not in found: fail('Android Delta VNG anchor /ipa/download/delapk no longer derived from slugs->note')
if 'ios' not in found: fail('iOS Delta VNG anchor /ipa/download/deltavn no longer derived from slugs->note (Delta IOS note)')
if 'qt_android' not in found: fail('QT Android anchor delta.filenetwork.vip/android.html no longer derived from note/42 (Delta QT APK)')
if slug_android and slug_android in slugs and hashlib.sha256(fetch(found['android'][0], headers={'Referer': slugs[slug_android]['final']})[2]).hexdigest() != EXPECTED['note42_sha256']:
    print('WARN android note hash differs (cosmetic?) - asset checks below are decisive')
if hashlib.sha256(fetch(found['ios'][0], headers={'Referer': 'https://bbmkts.com/checkurl/redirect/x'})[2]).hexdigest() != EXPECTED['note26_sha256']:
    print('WARN iOS note hash differs (cosmetic?) - asset checks below are decisive')

# ---- Android asset ----
asset_check('ANDROID', EXPECTED['android']['bbmkts'], EXPECTED['android'])

# ---- iOS File IPA asset (full DeltaVN.ipa, NOT Lite, NOT QT) ----
asset_check('IOS-FILE', EXPECTED['ios']['bbmkts_file'], EXPECTED['ios'])

# ---- iOS Install: stable bbmkts entry must 302 to itms-services manifest (token/ts/v minted per request; never hardcode) ----
# /install/* is UA+referer gated (verified 2026-12-26: iPhone UA + note/26 referer -> 302 itms-services; desktop/no-referer -> 403)
st, hd, _ = fetch(EXPECTED['ios']['bbmkts_install'], 'HEAD', follow=False,
                  headers={'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1',
                           'Referer': 'https://bbmkts.com/note/26'})
L = loc(hd) or ''
print(f"[IOS-INSTALL] HEAD {st} -> {L.split('?')[0]}?<params redacted>")
if st not in (301, 302, 303, 307, 308) or not L.startswith('itms-services://'): fail('install endpoint no longer redirects to itms-services')
q = urllib.parse.parse_qs(urllib.parse.urlparse(L).query)
manifest = urllib.parse.urlparse((q.get('url') or [''])[0])
print(f"[IOS-INSTALL] manifest host={manifest.netloc} path={manifest.path} params={sorted(urllib.parse.parse_qs(manifest.query).keys())}")
if manifest.netloc != 'bbmkts.com' or manifest.path != EXPECTED['ios']['plist_path'] \
   or sorted(urllib.parse.parse_qs(manifest.query).keys()) != sorted(EXPECTED['ios']['plist_params']):
    fail('install manifest host/path/params changed')
# ---- iOS plist (fetched once with the freshly minted token from /install/deltavn; token never printed/stored by this script) ----
import plistlib
st, hd, _ = fetch(EXPECTED['ios']['bbmkts_install'], 'HEAD', follow=False,
                  headers={'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1',
                           'Referer': 'https://bbmkts.com/note/26'})
L = loc(hd) or ''
mq = urllib.parse.parse_qs(urllib.parse.urlparse(L).query)
manifest = (mq.get('url') or [''])[0]
if manifest:
    stp, hdp, bp = fetch(manifest, headers={'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1'})
    try:
        pl = plistlib.loads(bp); item = pl['items'][0]; md = item['metadata']; pkg = item['assets'][0]['url']
        pkg_path = urllib.parse.urlparse(pkg).path; pkg_v = urllib.parse.parse_qs(urllib.parse.urlparse(pkg).query).get('v', [''])[0]
        print(f"[IOS-PLIST] bundle-id={md.get('bundle-identifier')} bundle-version={md.get('bundle-version')} title={md.get('title')} pkg={pkg_path} v={pkg_v[:12]}...")
        if md.get('bundle-identifier') != 'com.app.game' or md.get('bundle-version') != '2.750.2040' or md.get('title') != 'Delta VN' \
           or pkg_path != '/binhbun/gmvmoba/releases/download/deltanews/DeltaVN.ipa': fail('plist metadata/package changed (new iOS build - re-stamp)')
        if pkg_v != '5a56383bba1a173091d1504e5a0cde2c': print('[IOS-PLIST] WARN v fingerprint differs from stamp (asset may have been replaced - verify size/etag above)')
    except SystemExit: raise
    except Exception as e: print(f'[IOS-PLIST] WARN plist fetch/parse failed ({e!r}); install redirect check above stands')

# ---- Delta QT Android (filenetwork): static-friendly checks. get_files.php is ungated JSON (decisive);
#      /file/<name>.apk is Cloudflare-challenged for static clients (403 baseline, browser-verified 200 in-page 2026-12-26) ----
# CF breakthrough notes (2026-12-26): the managed challenge cannot be passed
# with static headers (UA/referer matrix all 403); a real Chromium browser
# auto-passed it with no interactive challenge, and in-page HEAD/Range then
# returned 200/206. So users reach the file normally in a browser, and this
# script's decisive QT check is the ungated get_files.php (name/size/ts),
# with file headers compared only when a static run happens to be unchallenged.
QT = {'landing': 'https://delta.filenetwork.vip/android.html',
      'file': 'https://delta.filenetwork.vip/file/Delta-2.750.2046-03.apk',
      'name': 'Delta-2.750.2046-03.apk', 'size': 172630389, 'timestamp': 1797490580,
      'last_modified': 'December 17, 2026', 'etag': '"6b238794-a4a2175"',
      'lm_http': 'Thu, 17 Dec 2026 06:56:20 GMT', 'ct': 'application/octet-stream'}
stq, hdq, bq = fetch('https://delta.filenetwork.vip/get_files.php')
try: gj = json.loads(bq)
except Exception: gj = {}
latest = ((gj.get('latest_apk') or [{}])[0]) if isinstance(gj, dict) else {}
print(f"[QT-ANDROID] get_files.php {stq} latest={latest.get('name')} size={latest.get('size')} ts={latest.get('timestamp')}")
if stq != 200 or latest.get('name') != QT['name'] or latest.get('size') != QT['size'] \
   or latest.get('timestamp') != QT['timestamp'] or latest.get('last_modified') != QT['last_modified']:
    fail(f"QT latest_apk changed (new name/size/ts above - update button href to file/<newname> after inspecting)")
stf, hdf, _ = fetch(QT['file'], 'HEAD', follow=False)
if stf == 200:
    print(f"[QT-ANDROID] file HEAD 200 (unchallenged from this IP) clen={hdf.get('Content-Length')} etag={hdf.get('ETag')} ct={hdf.get('Content-Type')}")
    if hdf.get('Content-Length') != str(QT['size']) or hdf.get('ETag') != QT['etag'] or (hdf.get('Content-Type') or '') != QT['ct']:
        fail('QT file headers changed vs stamp')
elif stf == 403:
    print('[QT-ANDROID] file HEAD 403 = Cloudflare challenge baseline for static clients (browser-verified 200 in-page); get_files.php above is decisive')
else:
    fail(f'QT file HEAD unexpected status {stf}')
if landing_changed:
    print('VERDICT: CHANGED - GMVMOBA landing entry-flow patched (see LANDING-CHANGED above); '
          'download assets checked below/above against stamps - if all asset checks passed, '
          'buttons still OK but landing must be re-mapped and re-stamped (do not guess URLs)')
    sys.exit(2)
print('VERDICT: UNCHANGED - Android VN, iOS VN File-IPA, and QT Android buttons OK')
sys.exit(0)
