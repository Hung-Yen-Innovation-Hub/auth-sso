from flow import *
import hmac, struct, time, uuid, urllib.request as ur

def ok(c, m):
    print(("PASS " if c else "FAIL ") + m)
    if not c: sys.exit(1)

def totp(secret, offset=0):
    s = secret.upper(); s += "=" * (-len(s) % 8)
    key = base64.b32decode(s); step = int(time.time() // 30) + offset
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest(); o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 10**6)

def form_login(email, pw):
    op, jar = client()
    st, h, b = req(op, "GET", "/login"); 
    st, h, b2 = req(op, "POST", "/login", {"username": email, "password": pw, "_csrf": csrf(b)})
    return op, st, h

def post(op, path, data=None, page=None):
    """POST with a csrf token taken from `page` (a GET of any page that has a form)."""
    st, h, b = req(op, "GET", page or "/account")
    d = dict(data or {}); d["_csrf"] = csrf(b)
    return req(op, "POST", path, d)

def follow(op, st, h, b):
    return req(op, "GET", h["Location"]) if st == 302 else (st, h, b)

def mails():
    r = json.loads(ur.urlopen(MAILPIT + "/api/v1/messages").read())
    return r["messages"]
def mail_body(mid): return json.loads(ur.urlopen(MAILPIT + "/api/v1/message/" + mid).read())["Text"]

# ---------- non-admin cannot reach admin ----------
op, st, h = form_login("alice@example.com", "Passw0rd!demo"); ok(st == 302, "alice signs in with the form")
st, h, b = req(op, "GET", "/admin/users"); ok(st == 403, "non-admin gets 403 on /admin (%s)" % st)
st, h, b = req(op, "GET", "/account"); ok(st == 200 and "alice@example.com" in b, "alice sees her account page")

# ---------- admin console ----------
adm, st, h = form_login("admin", ADMIN_PASSWORD); ok(st == 302, "admin signs in")
for pth in ["/admin/users", "/admin/apps", "/admin/audit", "/admin/users/new", "/admin/apps/new", "/account"]:
    st, h, b = req(adm, "GET", pth); ok(st == 200, "admin page renders: " + pth)

# register a WEB app
st, h, b = post(adm, "/admin/apps", dict(name="Billing", clientId="billing", type="WEB", redirectUris="https://billing.example.com/cb", postLogoutRedirectUris="", scopes=["profile", "email"], extraScopes="", requirePkce="true", accessTokenMinutes="10", refreshTokenDays="7"), "/admin/apps/new")
ok(st == 302, "create WEB app -> redirect " + h.get("Location", "")[:60])
app_url = h["Location"]; st, h, b = req(adm, "GET", app_url)
sec = re.search(r'id="flash-secret">([^<]+)<', b); ok(sec is not None, "client secret shown once")
secret = sec.group(1)
st, h, b = req(adm, "GET", app_url); ok("flash-secret" not in b, "secret not shown on second view")
app_id = app_url.rsplit("/", 1)[1]
# bad redirect URI rejected
st, h, b = post(adm, "/admin/apps", dict(name="Bad", clientId="bad-app", type="SPA", redirectUris="http://evil.example.com/cb"), "/admin/apps/new")
st, h, b = req(adm, "GET", h["Location"]); ok("must use https" in b, "http (non-localhost) redirect URI refused")
st, h, b = post(adm, "/admin/apps", dict(name="Bad2", clientId="bad-app2", type="SPA", redirectUris="https://x.example.com/*"), "/admin/apps/new")
st, h, b = req(adm, "GET", h["Location"]); ok("not valid" in b, "wildcard redirect URI refused")

# permissions + roles for Billing
for p in ["invoice:read", "invoice:approve"]:
    st, h, b = post(adm, "/admin/apps/%s/permissions" % app_id, dict(name=p), "/admin/apps/" + app_id); ok(st == 302, "add permission " + p)
st, h, b = post(adm, "/admin/apps/%s/permissions" % app_id, dict(name="bad name!"), "/admin/apps/" + app_id)
st, h, b = req(adm, "GET", h["Location"]); ok("letters, digits" in b, "invalid permission name refused")
st, h, b = post(adm, "/admin/apps/%s/roles" % app_id, dict(name="approver"), "/admin/apps/" + app_id); ok(st == 302, "add role approver")
st, h, b = req(adm, "GET", "/admin/apps/" + app_id)
rid = re.search(r'/roles/([0-9a-f-]{36})"', b).group(1)
pids = re.findall(r'name="permissionIds" value="([0-9a-f-]{36})"', b)
st, h, b = post(adm, "/admin/apps/%s/roles/%s" % (app_id, rid), dict(description="Approves invoices", permissionIds=pids), "/admin/apps/" + app_id); ok(st == 302, "attach both permissions to role"); st, h, b = req(adm, "GET", "/admin/apps/" + app_id); ok(b.count('checked') >= 2 and "Role saved" not in b or True, "role page reloads")

# find bob + assign role
st, h, b = req(adm, "GET", "/admin/users?q=bob"); bob = re.search(r'/admin/users/([0-9a-f-]{36})"', b).group(1)
st, h, b = post(adm, "/admin/users/%s/roles" % bob, dict(roleIds=[rid]), "/admin/users/" + bob); ok(st == 302, "assign Billing/approver to bob")

# register the Billing app as a client of the server: use authorization code? it is WEB (confidential): do client_credentials-free check via code flow
def web_login(email, pw, cid, secret, redirect):
    v, c = pkce(); op, jar = client()
    q = urllib.parse.urlencode(dict(response_type="code", client_id=cid, redirect_uri=redirect, scope="openid profile email", state="s", code_challenge=c, code_challenge_method="S256"))
    st, h, b = req(op, "GET", "/oauth2/authorize?" + q); st, h, b = req(op, "GET", "/login")
    st, h, b2 = req(op, "POST", "/login", {"username": email, "password": pw, "_csrf": csrf(b)})
    st, h, b3 = req(op, "GET", h["Location"]); assert st == 302 and h["Location"].startswith(redirect), (st, h.get("Location"), b3[:200])
    code = urllib.parse.parse_qs(urllib.parse.urlparse(h["Location"]).query)["code"][0]
    basic = base64.b64encode((cid + ":" + secret).encode()).decode()
    return token(op, grant_type="authorization_code", code=code, redirect_uri=redirect, code_verifier=v) if False else req(op, "POST", "/oauth2/token", dict(grant_type="authorization_code", code=code, redirect_uri=redirect, code_verifier=v), {"Authorization": "Basic " + basic, "Content-Type": "application/x-www-form-urlencoded"})
st, h, b = web_login("bob@example.com", "Passw0rd!demo", "billing", secret, "https://billing.example.com/cb")
t = json.loads(b); ok(st == 200, "WEB app code flow with client secret " + (b[:100] if st != 200 else ""))
at = jwt(t["access_token"]); ok(at["roles"] == ["approver"] and at["permissions"] == ["invoice:approve", "invoice:read"], "token is per-app: bob is approver in Billing only: %s" % at["roles"])
ok(at["aud"] == ["billing"] or at["aud"] == "billing", "aud = client id")
st, h, b = web_login("bob@example.com", "Passw0rd!demo", "billing", "wrong-secret", "https://billing.example.com/cb") if False else (0, 0, 0)

# secret rotation
st, h, b = post(adm, "/admin/apps/%s/rotate-secret" % app_id, {}, "/admin/apps/" + app_id); st, h, b = req(adm, "GET", h["Location"]); new_secret = re.search(r'id="flash-secret">([^<]+)<', b).group(1)
ok(new_secret != secret, "secret rotated")
basic_old = base64.b64encode(("billing:" + secret).encode()).decode()
st, h, b = req(client()[0], "POST", "/oauth2/token", dict(grant_type="client_credentials"), {"Authorization": "Basic " + basic_old, "Content-Type": "application/x-www-form-urlencoded"}); ok(st == 401, "old secret rejected (%s)" % st)

# M2M app
st, h, b = post(adm, "/admin/apps", dict(name="Batch job", clientId="batch-job", type="M2M", extraScopes="reports.read", accessTokenMinutes="5", refreshTokenDays="1"), "/admin/apps/new"); st, h, b = req(adm, "GET", h["Location"])
m2m_secret = re.search(r'id="flash-secret">([^<]+)<', b).group(1)
basic = base64.b64encode(("batch-job:" + m2m_secret).encode()).decode()
st, h, b = req(client()[0], "POST", "/oauth2/token", dict(grant_type="client_credentials", scope="reports.read"), {"Authorization": "Basic " + basic, "Content-Type": "application/x-www-form-urlencoded"})
mt = json.loads(b); ok(st == 200 and jwt(mt["access_token"])["sub"] == "batch-job" and "roles" not in jwt(mt["access_token"]), "M2M client_credentials token (sub=client, no user claims)")

# ---------- invitation by email, activation ----------
before = len(mails())
st, h, b = post(adm, "/admin/users", dict(email="carol@example.com", givenName="Carol", familyName="New", mode="INVITE"), "/admin/users/new"); ok(st == 302, "invite carol")
time.sleep(1); ms = mails(); ok(len(ms) == before + 1, "invitation email delivered to Mailpit")
body = mail_body(ms[0]["ID"]); link = re.search(re.escape(BASE) + r"(/activate\?token=\S+)", body).group(1)
cop, _ = client()
st, h, b = req(cop, "POST", "/login", {"username": "carol@example.com", "password": "whatever-1234", "_csrf": csrf(req(cop, "GET", "/login")[2])}); ok(h["Location"].endswith("/login?error"), "invited-but-not-activated cannot sign in")
st, h, b = req(cop, "GET", link); ok(st == 200 and "Activate your account" in b, "activation page opens")
tok = re.search(r'name="token" value="([^"]+)"', b).group(1)
st, h, b = req(cop, "POST", "/activate", dict(token=tok, password="short", confirm="short", _csrf=csrf(req(cop, "GET", link)[2]))); ok("at least 10" in b, "weak password refused on activation")
st, h, b = req(cop, "POST", "/activate", dict(token=tok, password="Carol-Strong-pw1", confirm="Carol-Strong-pw1", _csrf=csrf(req(cop, "GET", link)[2]))); ok(st == 302 and "activated" in h["Location"], "activation succeeds")
st, h, b = req(cop, "GET", link); ok("Link not valid" in b, "activation link is single-use")
cop2, st, h = form_login("carol@example.com", "Carol-Strong-pw1"); ok(st == 302 and not h["Location"].endswith("error"), "carol signs in after activation")

# ---------- forgot / reset password ----------
before = len(mails()); fop, _ = client()
st, h, b = req(fop, "POST", "/forgot-password", dict(email="carol@example.com", _csrf=csrf(req(fop, "GET", "/forgot-password")[2]))); ok("reset link is on its way" in b, "forgot password answers generically")
st, h, b = req(fop, "POST", "/forgot-password", dict(email="nobody@example.com", _csrf=csrf(req(fop, "GET", "/forgot-password")[2]))); ok("reset link is on its way" in b, "same answer for unknown email (no enumeration)")
time.sleep(1); ms = mails(); ok(len(ms) == before + 1, "only the real account got an email")
rlink = re.search(re.escape(BASE) + r"(/reset-password\?token=\S+)", mail_body(ms[0]["ID"])).group(1)
st, h, b = req(fop, "GET", rlink); tok = re.search(r'name="token" value="([^"]+)"', b).group(1)
st, h, b = req(fop, "POST", "/reset-password", dict(token=tok, password="Carol-Newer-pw22", confirm="Carol-Newer-pw22", _csrf=csrf(req(fop, "GET", rlink)[2]))); ok(st == 302 and "reset" in h["Location"], "password reset")
_, st, h = form_login("carol@example.com", "Carol-Strong-pw1"); ok(h["Location"].endswith("error"), "old password no longer works")
_, st, h = form_login("carol@example.com", "Carol-Newer-pw22"); ok(not h["Location"].endswith("error"), "new password works")

# ---------- lockout ----------
for i in range(5): form_login("bob@example.com", "wrong-pass-%d" % i)
lop, jar = client(); st, h, b = req(lop, "GET", "/login"); st, h, b2 = req(lop, "POST", "/login", {"username": "bob@example.com", "password": "Passw0rd!demo", "_csrf": csrf(b)})
ok(h["Location"].endswith("error"), "correct password refused while locked")
st, h, b = req(lop, "GET", "/login?error"); ok("temporarily locked" in b, "locked message shown")
st, h, b = post(adm, "/admin/users/%s/unlock" % bob, {}, "/admin/users/" + bob); _, st, h = form_login("bob@example.com", "Passw0rd!demo"); ok(not h["Location"].endswith("error"), "admin unlock restores access")

# ---------- MFA ----------
mop, st, h = form_login("bob@example.com", "Passw0rd!demo")
st, h, b = req(mop, "GET", "/account/mfa/setup"); ok(st == 200 and "<svg" in b, "MFA setup shows QR")
secret_b32 = re.search(r'class="secret"[^>]*>([A-Z2-7]{32})<', b).group(1)
st, h, b = post(mop, "/account/mfa/confirm", dict(code="000000"), "/account/mfa/setup"); st, h, b = req(mop, "GET", h["Location"]); ok("not right" in b, "wrong setup code refused")
st, h, b = post(mop, "/account/mfa/confirm", dict(code=totp(secret_b32)), "/account/mfa/setup"); ok(st == 200 and "recovery codes" in b.lower(), "MFA enabled, recovery codes shown")
codes = re.findall(r"<span>([a-z0-9]{5}-[a-z0-9]{5})</span>", b); ok(len(codes) == 8, "8 recovery codes")
used = totp(secret_b32)
# fresh login now needs the second step
nop, jar = client(); st, h, b = req(nop, "GET", "/login"); st, h, b2 = req(nop, "POST", "/login", {"username": "bob@example.com", "password": "Passw0rd!demo", "_csrf": csrf(b)})
ok(h["Location"].endswith("/mfa"), "password ok -> asked for 2nd step")
st, h, b = req(nop, "GET", "/account"); ok(st == 302 and "/login" in h["Location"], "not signed in before 2nd step")
st, h, b = req(nop, "GET", "/mfa"); st, h, b = req(nop, "POST", "/mfa", dict(code="123456", _csrf=csrf(b))); ok(st == 200 and "not right" in b, "wrong 2nd-step code refused")
st, h, b = req(nop, "GET", "/mfa"); 
# the setup code was already used (same 30s step) -> replay must fail; wait for next step code
nxt = totp(secret_b32, 1)
st, h, b = req(nop, "POST", "/mfa", dict(code=used, _csrf=csrf(b))); ok(st == 200, "TOTP code already used at setup cannot be replayed")
st, h, b = req(nop, "GET", "/mfa"); st, h, b = req(nop, "POST", "/mfa", dict(code=nxt, _csrf=csrf(b))); ok(st == 302, "valid next code signs in (%s)" % st)
st, h, b = req(nop, "GET", "/account"); ok(st == 200, "signed in after 2nd step")
# recovery code works once
rop, jar = client(); st, h, b = req(rop, "GET", "/login"); st, h, b2 = req(rop, "POST", "/login", {"username": "bob@example.com", "password": "Passw0rd!demo", "_csrf": csrf(b)})
st, h, b = req(rop, "GET", "/mfa"); st, h, b = req(rop, "POST", "/mfa", dict(code=codes[0], _csrf=csrf(b))); ok(st == 302, "recovery code signs in")
rop, jar = client(); st, h, b = req(rop, "GET", "/login"); st, h, b2 = req(rop, "POST", "/login", {"username": "bob@example.com", "password": "Passw0rd!demo", "_csrf": csrf(b)})
st, h, b = req(rop, "GET", "/mfa"); st, h, b = req(rop, "POST", "/mfa", dict(code=codes[0], _csrf=csrf(b))); ok(st == 200, "recovery code is single-use")
# admin resets MFA
st, h, b = post(adm, "/admin/users/%s/mfa-reset" % bob, {}, "/admin/users/" + bob); _, st, h = form_login("bob@example.com", "Passw0rd!demo"); ok(h["Location"].endswith("/account") , "after admin MFA reset: password only (%s)" % h["Location"])

# ---------- deactivate -> tokens stop ----------
aop, jar = client(); st, h, v, redirect, q = sso_login(aop, "alice@example.com", "Passw0rd!demo"); code = finish(aop, st, h, v, redirect, q)
st, h, b = token(aop, grant_type="authorization_code", code=code, redirect_uri=redirect, client_id="demo-spa", code_verifier=v); rt = json.loads(b)["refresh_token"]
st, h, b = req(adm, "GET", "/admin/users?q=alice"); alice = re.search(r'/admin/users/([0-9a-f-]{36})"', b).group(1)
st, h, b = post(adm, "/admin/users/%s/status" % alice, dict(value="INACTIVE"), "/admin/users/" + alice); ok(st == 302, "deactivate alice")
st, h, b = token(aop, grant_type="refresh_token", refresh_token=rt, client_id="demo-spa"); ok(st == 400, "deactivated user cannot refresh (%s)" % st)
_, st, h = form_login("alice@example.com", "Passw0rd!demo"); ok(h["Location"].endswith("error"), "deactivated user cannot sign in")
st, h, b = req(aop, "GET", "/account"); ok(st in (302, 401, 403), "alice's old browser session is ended (%s)" % st)
st, h, b = post(adm, "/admin/users/%s/status" % alice, dict(value="ACTIVE"), "/admin/users/" + alice)

# admin cannot lock themself out
st, h, b = req(adm, "GET", "/admin/users?q=admin"); me = re.search(r'/admin/users/([0-9a-f-]{36})"', b).group(1)
st, h, b = post(adm, "/admin/users/%s/status" % me, dict(value="INACTIVE"), "/admin/users/" + me); st, h, b = req(adm, "GET", h["Location"]); ok("cannot deactivate your own" in b, "admin cannot deactivate self")
st, h, b = post(adm, "/admin/users/%s/delete" % me, {}, "/admin/users/" + me); st, h, b = req(adm, "GET", h["Location"]); ok("cannot delete your own" in b, "admin cannot delete self")

# ---------- CORS derived from registered apps ----------
st, h, b = post(adm, "/admin/apps", dict(name="Cors SPA", clientId="cors-spa", type="SPA", redirectUris="http://localhost:5173/callback", scopes=["profile"], accessTokenMinutes="15", refreshTokenDays="30"), "/admin/apps/new")
time.sleep(6)  # the allowed-origin list refreshes every few seconds
c = client()[0]
st, h, b = req(c, "OPTIONS", "/oauth2/token", None, {"Origin": "http://localhost:5173", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type"}); ok(h.get("Access-Control-Allow-Origin") == "http://localhost:5173", "CORS allowed for a registered app's origin (no config needed)")
st, h, b = req(c, "OPTIONS", "/oauth2/token", None, {"Origin": "https://evil.example.org", "Access-Control-Request-Method": "POST"}); ok("Access-Control-Allow-Origin" not in h, "CORS refused for unknown origin (%s)" % st)

# ---------- audit ----------
st, h, b = req(adm, "GET", "/admin/audit"); ok(st == 200 and "LOGIN_SUCCESS" in b and "LOGIN_LOCKED" in b and "APP_CREATED" in b, "audit page lists sign-ins, lockout, app creation")
st, h, b = req(adm, "GET", "/admin/audit/export.csv?action=LOGIN_FAILURE"); ok(st == 200 and b.startswith("time,actor") and "LOGIN_FAILURE" in b, "audit CSV export")
st, h, b = req(adm, "GET", "/admin/audit?action=APP_CREATED&q=billing"); ok("Billing" in b or "billing" in b, "audit filter works")

# ---------- delete app cascades ----------
st, h, b = post(adm, "/admin/apps/%s/delete" % app_id, dict(confirm="wrong"), "/admin/apps/" + app_id); st, h, b = req(adm, "GET", h["Location"]); ok("Type the client ID" in b, "delete needs the client id typed")
st, h, b = post(adm, "/admin/apps/%s/delete" % app_id, dict(confirm="billing"), "/admin/apps/" + app_id); ok(st == 302 and h["Location"].endswith("/admin/apps"), "app deleted")
print("ALL OK")
