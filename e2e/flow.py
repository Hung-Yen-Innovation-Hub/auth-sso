import urllib.request, urllib.parse, urllib.error, http.cookiejar, re, json, base64, hashlib, os, sys

BASE = os.environ.get("E2E_BASE", "http://localhost:9001")
MOCK = os.environ.get("E2E_MOCK", "http://localhost:9555")
MAILPIT = os.environ.get("E2E_MAILPIT", "http://localhost:8026")
ADMIN_PASSWORD = os.environ.get("E2E_ADMIN_PASSWORD", "E2e-admin-password-1")
PG = os.environ.get("E2E_PG", "authsso-e2e-pg")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None

def client():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect), jar

def req(op, method, url, data=None, headers=None):
    if url.startswith("/"): url = BASE + url
    body = urllib.parse.urlencode(data, doseq=True).encode() if data is not None else None
    hh = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}; hh.update(headers or {}); r = urllib.request.Request(url, data=body, method=method, headers=hh)
    try:
        resp = op.open(r)
    except urllib.error.HTTPError as e:
        resp = e
    return resp.status if hasattr(resp, "status") else resp.code, dict(resp.headers), resp.read().decode()

def csrf(html):
    m = re.search(r'name="_csrf"[^>]*value="([^"]+)"', html) or re.search(r'value="([^"]+)"[^>]*name="_csrf"', html)
    return m.group(1)

def jwt(t): 
    p = t.split(".")[1]; p += "=" * (-len(p) % 4)
    return json.loads(base64.urlsafe_b64decode(p))

def pkce():
    v = base64.urlsafe_b64encode(os.urandom(40)).rstrip(b"=").decode()
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    return v, c

def sso_login(op, email, password, client_id="demo-spa", scope="openid profile email phone offline_access"):
    v, c = pkce()
    redirect = BASE + "/dev/tester"
    q = urllib.parse.urlencode(dict(response_type="code", client_id=client_id, redirect_uri=redirect, scope=scope, state="xyz", nonce="n1", code_challenge=c, code_challenge_method="S256"))
    st, h, b = req(op, "GET", "/oauth2/authorize?" + q)
    assert st == 302 and "/login" in h["Location"], (st, h)
    st, h, b = req(op, "GET", "/login"); assert st == 200
    st, h, b2 = req(op, "POST", "/login", {"username": email, "password": password, "_csrf": csrf(b)})
    return st, h, v, redirect, q

def finish(op, st, h, v, redirect, q):
    assert st == 302, (st, h)
    loc = h["Location"]
    if "/oauth2/authorize" in loc:
        st, h, b = req(op, "GET", loc)
        assert st == 302, (st, b[:200]); loc = h["Location"]
    assert loc.startswith(redirect), loc
    code = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)["code"][0]
    return code

def token(op, **data):
    return req(op, "POST", "/oauth2/token", data, {"Content-Type": "application/x-www-form-urlencoded"})
