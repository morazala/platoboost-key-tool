"""GMVMOBA Delta VN download-endpoint re-check (passive, maintainer tool).
Run: python check_delta_vn_download.py
Detects patched endpoint: re-derives landing(encoded target+bbmkts layers)
 -> /public/unlock/slugs.json final -> checkurl JS redirect -> note page
 -> 'Delta VNG APK' anchor -> bbmkts /ipa/download/... -> GitHub release HEAD.
Exit 0 = matches EXPECTED below; 2 = CHANGED (re-run full mapping, do not guess).
Never follows ad hosts, never POSTs take_comment, never buys."""
import urllib.request, ssl, re, json, base64, hashlib, sys
from urllib.parse import urljoin
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
ctx = ssl.create_default_context()
EXPECTED = {  # stamp at verification (2026-12-26); update ONLY after a full re-map
    'landing_sha256': 'fded8c0de475413065974c0d92792f85c527d734a49673523a3d56c297a4b634',
    'unlock_sha256': '650a4222d1f2c1be6dea5b9d57da53957f1de9e9cb923b1521d12d99d80ec269',
    'note42_sha256': '34241727201ce3871c7326c9a56deba526593c3b79c4349e500c8d44046759a6',
    'slugs_sha256': 'a8fbf06bd55d5a08347e717107e2a31410a027b14aef64ba51a4e63fccaf09bb',
    'apk_url': 'https://github.com/binhbun/gmvmoba/releases/download/allgame/DeltaVNnew.apk',
    'apk_size': 174511778,
    'apk_ct': 'application/vnd.android.package-archive',
    'apk_etag': '"0x8DF5FE2D46FE73C"',
    'apk_sha256_github_digest': '8d081d684cff949e9e585614c8c2fcae854ca3b0c36f3f3e2a1f76e36f63e70d',
    # Version/time signal (no semantic version in filename/tag): upstream
    # replaces the same asset in place, so asset timestamps are compared too.
    'apk_asset_created_at': '2026-12-22T04:19:34Z',
    'apk_asset_updated_at': '2026-12-22T04:19:54Z',
    'release_published_at': '2026-11-18T06:13:49Z',
}
def fetch(url, method='GET', headers=None, follow=True):
    class NR(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a): return None if not follow else super().redirect_request(*a) if False else None
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx)) if follow else \
             urllib.request.build_opener(NR, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={'User-Agent':'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131 Safari/537.36', **(headers or {})}, method=method)
    try:
        with opener.open(req, timeout=25) as r: return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e: return e.code, dict(e.headers or {}), e.read()
def fail(msg): print('CHANGED:', msg); sys.exit(2)
# 1) landing + XOR decode (key is in the page itself; never hardcode decoded slug/URLs downstream)
st, hd, body = fetch('https://key.gmvmoba.com/key/deltaapks')
page = body.decode('utf-8', 'replace')
print('landing', st, 'sha256', hashlib.sha256(body).hexdigest(), 'match=', hashlib.sha256(body).hexdigest()==EXPECTED['landing_sha256'])
k = re.search(r'const _k = "(.*?)"', page).group(1)
dec = lambda s: bytes(b ^ ord(k[i % len(k)]) for i, b in enumerate(base64.b64decode(s))).decode()
target = dec(re.search(r'targetUrl: _decode\("(.*?)"\)', page, re.S).group(1))
cfg = json.loads(dec(re.search(r'configs: JSON\.parse\(_decode\("(.*?)"\)\)', page, re.S).group(1)))
slug = target.rstrip('/').split('/')[-1]
print('decoded target path=/unlock/<slug>', 'vn_layers=', len(cfg['VN']['apis']), 'price=', cfg['VN']['price'])
# 2) public unlock JSONs -> final (CFG.final in browser JS)
slugs = json.loads(fetch('https://key.gmvmoba.com/public/unlock/slugs.json')[2])
final = slugs.get(slug, {}).get('final')
if not final: fail(f'slug missing/no final in slugs.json (keys={list(slugs)})')
print('slugs.json final host/path=', re.sub(r'/(redirect|note)/[^/]+', r'/\1/<id>', final))
# 3) checkurl is a JS-assign page, not HTTP redirect -> note page; then Delta VNG anchor
st, hd, b = fetch(final, headers={'Referer':'https://key.gmvmoba.com/'})
m = re.search(r'window\.location\.assign\("([^"]+)"\)', b.decode('utf-8','replace')) or re.search(r'https?://[^\s"\']+/note/\d+', b.decode('utf-8','replace'))
note_url = m.group(1) if m and 'http' in m.group(0) else final
if not re.search(r'/note/\d+', note_url): fail(f'checkurl no longer JS-redirects to /note/<id>: {note_url[:120]}')
st, hd, b = fetch(note_url, headers={'Referer': final})  # bbmkts serves full note body only with checkurl referer (verified 2026-12-26: no-ref = 13402B shell, checkurl-ref = 26514B)
print('note', st, 'sha256', hashlib.sha256(b).hexdigest(), 'match=', hashlib.sha256(b).hexdigest()==EXPECTED['note42_sha256'])
anchors = [(mp.group(1), re.sub(r'<[^>]+>',' ',mp.group(2))) for mp in re.finditer(r'<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', b.decode('utf-8','replace'), re.S|re.I)]
vng = [u for u,tx in anchors if 'Tải APK' in tx]
# Delta VNG is the FIRST 'APK' download anchor in source order on note/42; assert by proximity in full impl. in re-map
dl = urljoin(note_url, vng[0]) if vng else None
print('first Tải APK anchor ->', re.sub(r'\?.*','',dl or ''))
# 4) HEAD bbmkts download (expect 302) -> HEAD github (302) -> HEAD signed asset (200) + GitHub API digest
st, hd, _ = fetch(dl, method='HEAD', follow=False)
gh = hd.get('Location') or hd.get('location')
print('download HEAD', st, '->', re.sub(r'\?.*','',gh or ''))
if gh != EXPECTED['apk_url']: fail(f'github URL changed: {gh}')
st, hd, _ = fetch(gh, method='HEAD', follow=False)
asset = hd.get('Location') or hd.get('location')
st, hd, _ = fetch(asset, method='HEAD', follow=False)
print('asset HEAD', st, 'size=', hd.get('Content-Length'), 'ct=', hd.get('Content-Type'), 'etag=', hd.get('ETag'))
api = json.loads(fetch('https://api.github.com/repos/binhbun/gmvmoba/releases/tags/allgame')[2])
if 'assets' not in api:
    print('github api unavailable:', api.get('message'))
    print('VERDICT: INCONCLUSIVE - GitHub API rate-limited or errored; re-run later')
    sys.exit(2)
a = next(x for x in api['assets'] if x['name'] == 'DeltaVNnew.apk')
print('github api size=', a['size'], 'digest=', a.get('digest'))
print('github api asset created/updated=', a.get('created_at'), a.get('updated_at'), 'release published=', api.get('published_at'), 'downloads=', a.get('download_count'))
ok = (int(hd.get('Content-Length',0))==EXPECTED['apk_size']==a['size'] and hd.get('Content-Type')==EXPECTED['apk_ct']
      and hd.get('ETag')==EXPECTED['apk_etag'] and a.get('digest')=='sha256:'+EXPECTED['apk_sha256_github_digest']
      and a.get('created_at')==EXPECTED['apk_asset_created_at']
      and a.get('updated_at')==EXPECTED['apk_asset_updated_at']
      and api.get('published_at')==EXPECTED['release_published_at'])
print('VERDICT:', 'UNCHANGED - button OK' if ok else 'CHANGED - re-run full mapping, do not guess')
sys.exit(0 if ok else 2)
