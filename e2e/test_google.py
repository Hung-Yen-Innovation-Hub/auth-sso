import flow, json, re, sys, subprocess, urllib.parse
from flow import client, req, csrf, jwt, pkce, token
BASE = flow.BASE; MOCK = flow.MOCK

def ok(c, m):
    print(("PASS " if c else "FAIL ") + m)
    if not c: sys.exit(1)
def sql(q): return subprocess.check_output(["docker", "exec", flow.PG, "psql", "-U", "postgres", "-d", "authsso", "-tAc", q]).decode().strip()
def idp(email, sub, verified=1, given="Test"): req(client()[0], "GET", MOCK + "/set?" + urllib.parse.urlencode(dict(email=email, sub=sub, verified=verified, given=given)))

def google(op):
    """Click 'Continue with Google' and ride the redirects; returns the app's final response to the callback."""
    st, h, b = req(op, "GET", "/oauth2/authorization/google"); assert st == 302 and h["Location"].startswith(MOCK + "/authorize"), (st, h)
    st, h, b = req(op, "GET", h["Location"]); assert st == 302 and "/login/oauth2/code/google" in h["Location"], (st, h)
    return req(op, "GET", h["Location"])

# the button is there
st, h, b = req(client()[0], "GET", "/login"); ok("Continue with Google" in b and "/oauth2/authorization/google" in b, "login page shows 'Continue with Google'")
ok('name="password"' in b, "password form is still there")

# A. brand-new person signs up with a verified Google email
idp("newbie@gmail.test", "g-new-1", given="Newbie"); op, _ = client()
st, h, b = google(op); ok(st == 302 and h["Location"].endswith("/account"), "new Google user lands on /account (%s)" % h.get("Location"))
st, h, b = req(op, "GET", "/account"); ok(st == 200 and "newbie@gmail.test" in b and "Connected accounts" in b and "Google" in b, "account page shows the Google connection")
ok(sql("select status||','||email_verified||','||given_name from app_user where email='newbie@gmail.test'") == "ACTIVE,true,Newbie", "account created: active, verified, name from Google")
newbie = sql("select id from app_user where email='newbie@gmail.test'")
ok(sql("select count(*) from user_identity where user_id='%s'" % newbie) == "1", "one identity row")
st, h, b = req(op, "GET", "/admin/users"); ok(st == 403, "a Google sign-up is not an admin")

# B. coming back with the same Google account reuses the account
op, _ = client(); st, h, b = google(op); ok(st == 302, "returning Google user signs in")
ok(sql("select count(*) from app_user where email='newbie@gmail.test'") == "1" and sql("select count(*) from user_identity where provider='google'") == "1", "no duplicate account or identity")
# ... even if the Google email changes (matched on sub, not email)
idp("renamed@gmail.test", "g-new-1"); op, _ = client(); st, h, b = google(op)
st, h, b = req(op, "GET", "/account"); ok("newbie@gmail.test" in b, "identity is matched on Google's sub, not on email")

# C. full SSO: an app asks for a login, the person uses Google, the app gets OUR tokens
idp("newbie@gmail.test", "g-new-1")
v, c = pkce(); op, _ = client(); redirect = BASE + "/dev/tester"
q = urllib.parse.urlencode(dict(response_type="code", client_id="demo-spa", redirect_uri=redirect, scope="openid profile email offline_access", state="s", nonce="n", code_challenge=c, code_challenge_method="S256"))
st, h, b = req(op, "GET", "/oauth2/authorize?" + q); ok(st == 302 and "/login" in h["Location"], "app sends the browser to our login")
st, h, b = req(op, "GET", "/login"); ok("Sign in to continue to" in b and "Demo SPA" in b, "login says which app is asking")
st, h, b = google(op); ok(st == 302 and "/oauth2/authorize" in h["Location"], "after Google, the original authorize request resumes (%s)" % h["Location"][:50])
st, h, b = req(op, "GET", h["Location"]); ok(st == 302 and h["Location"].startswith(redirect), "app redirected back with a code")
code = urllib.parse.parse_qs(urllib.parse.urlparse(h["Location"]).query)["code"][0]
st, h, b = token(op, grant_type="authorization_code", code=code, redirect_uri=redirect, client_id="demo-spa", code_verifier=v); t = json.loads(b)
at, idt = jwt(t["access_token"]), jwt(t["id_token"])
ok(isinstance(idt.get("auth_time"), int), "ID token carries auth_time")
ok(at["sub"] == newbie and idt["email"] == "newbie@gmail.test", "token sub is OUR account id, not Google's: %s" % at["sub"][:8])
ok(at["roles"] == ["viewer"] and at["permissions"] == ["article:read"], "roles/permissions come from us (default role): %s" % at["roles"])
ok("g-new-1" not in json.dumps(at) + json.dumps(idt), "Google's own id never leaks to the app")
st, h, b = token(op, grant_type="refresh_token", refresh_token=t["refresh_token"], client_id="demo-spa"); ok(st == 200, "refresh works for a Google-signed-in session (principal serialised fine)")

# D. an existing local account, same verified email -> auto-link; our 2-step is skipped
bob = sql("select id from app_user where email='bob@example.com'")
sql("insert into user_mfa (user_id, secret_enc, enabled) values ('%s', 'x', true)" % bob)
idp("bob@example.com", "g-bob-1"); op, _ = client(); st, h, b = google(op)
ok(st == 302 and h["Location"].endswith("/account"), "bob linked by verified email, no /mfa step (%s)" % h["Location"])
st, h, b = req(op, "GET", "/account"); ok("bob@example.com" in b and "Bob Viewer" in b or "Bob" in b, "signed in as the existing bob")
ok(sql("select count(*) from user_identity where user_id='%s'" % bob) == "1" and sql("select count(*) from app_user where email='bob@example.com'") == "1", "linked to bob, not duplicated")
sql("delete from user_mfa where user_id='%s'" % bob)

# E/F. unverified Google email is never trusted
idp("unv@gmail.test", "g-unv", verified=0); op, _ = client(); st, h, b = google(op)
ok(h["Location"].endswith("/login?social=unverified"), "unverified email refused")
ok(sql("select count(*) from app_user where email='unv@gmail.test'") == "0", "no account created for it")
st, h, b = req(op, "GET", "/account"); ok(st == 302 and "/login" in h["Location"], "refused login leaves no session behind")
st, h, b = req(op, "GET", "/login?social=unverified"); ok("not verified" in b, "login page explains why")
idp("bob@example.com", "g-evil", verified=0); op, _ = client(); st, h, b = google(op)
ok(h["Location"].endswith("social=unverified") and sql("select count(*) from user_identity where provider_sub='g-evil'") == "0", "unverified email claiming bob's address cannot take over bob")

# G. deactivated account stays out
sql("update app_user set status='INACTIVE' where email='alice@example.com'")
idp("alice@example.com", "g-alice"); op, _ = client(); st, h, b = google(op)
ok(h["Location"].endswith("social=disabled") and sql("select count(*) from user_identity where provider_sub='g-alice'") == "0", "deactivated account refused, not linked")
sql("update app_user set status='ACTIVE' where email='alice@example.com'")
# ... and a linked identity of a later-deactivated account is refused too
sql("update app_user set status='INACTIVE' where email='bob@example.com'")
idp("bob@example.com", "g-bob-1"); op, _ = client(); st, h, b = google(op); ok(h["Location"].endswith("social=disabled"), "linked identity of a deactivated account refused")
sql("update app_user set status='ACTIVE' where email='bob@example.com'")

# H. invited person accepts by signing in with Google (mailbox proven)
adm, _ = client(); st, h, b = req(adm, "GET", "/login"); req(adm, "POST", "/login", {"username": "admin", "password": flow.ADMIN_PASSWORD, "_csrf": csrf(b)})
st, h, b = req(adm, "GET", "/admin/users/new"); req(adm, "POST", "/admin/users", dict(email="carol@gmail.test", givenName="Carol", mode="INVITE", _csrf=csrf(b)))
ok(sql("select status from app_user where email='carol@gmail.test'") == "INVITED", "carol invited")
idp("carol@gmail.test", "g-carol"); op, _ = client(); st, h, b = google(op)
ok(sql("select status||','||email_verified from app_user where email='carol@gmail.test'") == "ACTIVE,true" and h["Location"].endswith("/account"), "invited account activated by Google sign-in")

# I. an existing administrator account keeps its rights when it signs in with Google
sql("update app_user set is_super_admin=true where email='bob@example.com'")
idp("bob@example.com", "g-bob-1"); op, _ = client(); st, h, b = google(op)
st, h, b = req(op, "GET", "/admin/users"); ok(st == 200, "admin via Google can open the admin console")
st, h, b = req(op, "GET", "/admin/users/" + bob); ok("Connected accounts" in b and "google" in b.lower(), "admin user page lists the connection")
sql("update app_user set is_super_admin=false where email='bob@example.com'")

# J. audit
st, h, b = req(adm, "GET", "/admin/audit"); ok("IDENTITY_LINKED" in b and "USER_CREATED" in b and "social sign-in refused" in b, "audit shows links, sign-ups and refusals")
st, h, b = req(adm, "GET", "/admin/audit?q=google"); ok("LOGIN_SUCCESS" in b, "audit records LOGIN_SUCCESS with provider")

# K. password login still fine alongside
op, _ = client(); st, h, b = req(op, "GET", "/login"); st, h, b2 = req(op, "POST", "/login", {"username": "alice@example.com", "password": "Passw0rd!demo", "_csrf": csrf(b)}); ok(st == 302 and not h["Location"].endswith("error"), "password login still works")
# L. idp_hint=google: the app skips our login page
def authorize(op, **extra):
    """An app sends the browser to us; returns (Location of the answer, PKCE verifier)."""
    v, c = pkce(); params = dict(response_type="code", client_id="demo-spa", redirect_uri=redirect, scope="openid profile email", state="st&1 =x", nonce="n", code_challenge=c, code_challenge_method="S256")
    params.update(extra); st, h, b = req(op, "GET", "/oauth2/authorize?" + urllib.parse.urlencode(params, doseq=True))
    assert st == 302, (st, b[:300]); return h["Location"], v
def follow(op, loc):
    st, h, b = req(op, "GET", loc); assert st == 302, (loc, st, b[:300]); return h["Location"]
def query(loc): return urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
GOOGLE = "/oauth2/authorization/google"

idp("newbie@gmail.test", "g-new-1"); op, _ = client(); loc, v = authorize(op, idp_hint="google")
ok(loc.endswith(GOOGLE), "idp_hint=google goes straight to Google (%s)" % loc)
loc = google(op)[1]["Location"]; loc = follow(op, loc)
ok(loc.startswith(redirect + "?") and query(loc)["state"] == ["st&1 =x"], "... and the app gets its code and state")
st, h, b = token(op, grant_type="authorization_code", code=query(loc)["code"][0], redirect_uri=redirect, client_id="demo-spa", code_verifier=v)
ok(st == 200 and jwt(json.loads(b)["access_token"])["sub"] == newbie, "... which it can swap for tokens")
loc, _ = authorize(op, idp_hint="google"); ok(loc.startswith(redirect + "?") and "code" in query(loc), "a person who is signed in is not sent to Google again")
for hint in ["github", "", "//evil.test", ["google", "google"]]:
    loc, _ = authorize(client()[0], idp_hint=hint); ok(loc.endswith("/login"), "idp_hint=%r falls back to the login page" % (hint,))

# M. a failed Google sign-in goes back to the app that sent an idp_hint
def cancel(): req(client()[0], "GET", MOCK + "/cancel")
def denied(loc, state=["st&1 =x"]): return loc.startswith(redirect + "?") and query(loc) == ({"error": ["access_denied"], "state": state} if state else {"error": ["access_denied"]})

cancel(); op, _ = client(); authorize(op, idp_hint="google"); loc = google(op)[1]["Location"]
ok(denied(loc), "cancel at Google returns to the app with access_denied and state (%s)" % loc)
idp("newbie@gmail.test", "g-new-1"); loc = google(op)[1]["Location"]
ok(loc.endswith("/account"), "... and the app's request is finished: a later sign-in does not resume it (%s)" % loc)
cancel(); op, _ = client(); authorize(op, idp_hint="google", state=[]); loc = google(op)[1]["Location"]
ok(denied(loc, None), "no state in, no state out (%s)" % loc)

idp("unv2@gmail.test", "g-unv2", verified=0); op, _ = client(); authorize(op, idp_hint="google"); loc = google(op)[1]["Location"]
ok(denied(loc), "unverified email returns to the app too")
loc, _ = authorize(op); ok(loc.endswith("/login"), "... and leaves no session behind")
sql("update app_user set status='INACTIVE' where email='newbie@gmail.test'")
idp("newbie@gmail.test", "g-new-1"); op, _ = client(); authorize(op, idp_hint="google"); loc = google(op)[1]["Location"]
ok(denied(loc), "disabled account returns to the app too")
sql("update app_user set status='ACTIVE' where email='newbie@gmail.test'")

cancel(); op, _ = client(); authorize(op); loc = google(op)[1]["Location"]
ok(loc.endswith("/login?social=failed"), "without idp_hint a cancel stays on our login page")
# Neither of these requests had its redirect_uri checked when it was saved: never follow it.
evil = urllib.parse.urlencode(dict(response_type="code", client_id="demo-spa", redirect_uri="https://evil.test/", state="s", idp_hint="google"))
for path in ["/account?" + evil, "/oauth2/authorize?request_uri=x&" + evil]:
    op, _ = client(); st, h, b = req(op, "GET", path); assert st == 302, (path, st); loc = google(op)[1]["Location"]
    ok(loc.endswith("/login?social=failed"), "no open redirect through %s (%s)" % (path.split("&")[0], loc))

# N. prompt=select_account: ask who is there, once, even when somebody is signed in
def google_prompt(op): return query(follow(op, GOOGLE)).get("prompt")

idp("newbie@gmail.test", "g-new-1"); op, _ = client(); google(op)
ok(req(op, "GET", "/account")[0] == 200, "newbie is signed in")
idp("bob@example.com", "g-bob-1"); loc, v = authorize(op, idp_hint="google", prompt="select_account")
ok(loc.endswith(GOOGLE), "select_account goes to Google although newbie is signed in (%s)" % loc)
ok(google_prompt(op) == ["select_account"], "Google is told to show its account chooser")
st, h, b = req(op, "GET", "/account"); ok(st == 302, "newbie's session is gone")
op, _ = client(); google(op); loc, v = authorize(op, idp_hint="google", prompt="select_account")
loc = follow(op, google(op)[1]["Location"])
ok(loc.startswith(redirect + "?") and query(loc)["state"] == ["st&1 =x"], "after Google the app gets its code: nobody is asked twice (%s)" % loc)
st, h, b = token(op, grant_type="authorization_code", code=query(loc)["code"][0], redirect_uri=redirect, client_id="demo-spa", code_verifier=v)
ok(jwt(json.loads(b)["access_token"])["sub"] == bob, "... for the person who was chosen")
loc, _ = authorize(op, idp_hint="google", prompt="select_account"); ok(loc.endswith(GOOGLE), "the next login asks again")
cancel(); ok(denied(google(op)[1]["Location"]), "cancel at the chooser returns to the app")

idp("bob@example.com", "g-bob-1"); op, _ = client(); authorize(op, idp_hint="google")
ok(google_prompt(op) is None, "without select_account Google gets no prompt")
op, _ = client(); google(op); loc, _ = authorize(op, prompt="select_account")
ok(loc.endswith("/login") and google_prompt(op) == ["select_account"], "without idp_hint: our login page, then the chooser")
st, h, b = req(op, "GET", "/login"); st, h, b = req(op, "POST", "/login", {"username": "alice@example.com", "password": "Passw0rd!demo", "_csrf": csrf(b)})
ok("code" in query(follow(op, h["Location"])), "... a password sign-in finishes the request too")
authorize(op); ok(google_prompt(op) is None, "a later request without the prompt does not inherit it")

# an odd spelling of the parameter must not loop
v, c = pkce(); raw = "/oauth2/authorize?" + urllib.parse.urlencode(dict(response_type="code", client_id="demo-spa", redirect_uri=redirect, scope="openid", state="s", code_challenge=c, code_challenge_method="S256", idp_hint="google"))
op, _ = client(); google(op); loc = follow(op, raw + "&%70rompt=consent+select%5Faccount"); ok(loc.endswith(GOOGLE), "an encoded prompt is understood")
loc = follow(op, google(op)[1]["Location"]); ok("code" in query(loc), "... and does not loop (%s)" % loc)

# requests that end in an error do not sign anybody out
loc, _ = authorize(op, prompt="none select_account"); ok(query(loc)["error"] == ["invalid_request"], "none + select_account is refused")
st, h, b = req(op, "GET", raw.replace("tester", "other") + "&prompt=select_account"); ok(st == 400, "an unregistered redirect_uri is refused")
ok(req(op, "GET", "/account")[0] == 200, "... and the person is still signed in")

print("ALL OK")
