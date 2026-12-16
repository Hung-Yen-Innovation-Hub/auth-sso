from flow import *
ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))

# discovery + jwks
st, h, b = req(client()[0], "GET", "/.well-known/openid-configuration")
d = json.loads(b); ok(st == 200 and d["issuer"] == BASE, "discovery issuer " + d["issuer"])
st, h, b = req(client()[0], "GET", "/oauth2/jwks"); ok(st == 200 and len(json.loads(b)["keys"]) == 1, "jwks has 1 key")

# alice (editor) full code flow
op, jar = client()
st, h, v, redirect, q = sso_login(op, "alice@example.com", "Passw0rd!demo")
code = finish(op, st, h, v, redirect, q)
st, h, b = token(op, grant_type="authorization_code", code=code, redirect_uri=redirect, client_id="demo-spa", code_verifier=v)
t = json.loads(b); ok(st == 200 and "access_token" in t, "token exchange 200 " + (b[:150] if st != 200 else ""))
at, idt = jwt(t["access_token"]), jwt(t["id_token"])
print(json.dumps(at, indent=1)); print(json.dumps(idt, indent=1))
ok(at["roles"] == ["editor", "viewer"], "roles = editor+viewer(default): %s" % at["roles"])
ok(set(at["permissions"]) == {"article:read", "article:write"}, "permissions: %s" % at["permissions"])
ok(idt["email"] == "alice@example.com" and idt["name"] == "Alice Editor", "id_token profile claims")
ok(at["sub"] == idt["sub"] and len(at["sub"]) == 36, "sub is uuid")
ok("refresh_token" in t, "refresh token issued to public client")

# userinfo
st, h, b = req(op, "GET", "/userinfo", None, {"Authorization": "Bearer " + t["access_token"]})
ui = json.loads(b); ok(st == 200 and ui["email"] == "alice@example.com", "userinfo %s %s" % (st, b[:120]))

# refresh (public client, no secret) + rotation
st, h, b = token(op, grant_type="refresh_token", refresh_token=t["refresh_token"], client_id="demo-spa")
t2 = json.loads(b); ok(st == 200 and t2["refresh_token"] != t["refresh_token"], "refresh works + rotates " + (b[:120] if st != 200 else ""))
st, h, b = token(op, grant_type="refresh_token", refresh_token=t["refresh_token"], client_id="demo-spa")
ok(st == 400, "old refresh token rejected (%s)" % st)

# PKCE enforced: wrong verifier
op2, _ = client(); st, h, v, redirect, q = sso_login(op2, "bob@example.com", "Passw0rd!demo"); code = finish(op2, st, h, v, redirect, q)
st, h, b = token(op2, grant_type="authorization_code", code=code, redirect_uri=redirect, client_id="demo-spa", code_verifier="wrong"*10)
ok(st == 400 and "access_token" not in b, "wrong PKCE verifier rejected (%s)" % st)

# bob: only default viewer
op3, _ = client(); st, h, v, redirect, q = sso_login(op3, "bob@example.com", "Passw0rd!demo"); code = finish(op3, st, h, v, redirect, q)
st, h, b = token(op3, grant_type="authorization_code", code=code, redirect_uri=redirect, client_id="demo-spa", code_verifier=v)
at = jwt(json.loads(b)["access_token"]); ok(at["roles"] == ["viewer"] and at["permissions"] == ["article:read"], "bob viewer only: %s %s" % (at["roles"], at["permissions"]))

# SSO: second authorize with same browser session needs no login
st, h, b = req(op3, "GET", "/oauth2/authorize?" + q); ok(st == 302 and h["Location"].startswith(redirect), "SSO: silent re-authorize (no login) -> " + h["Location"][:60])

# wrong password -> error, generic
op4, _ = client(); st, h, v, redirect, q = sso_login(op4, "alice@example.com", "nope-nope-nope"); ok(st == 302 and h["Location"].endswith("/login?error"), "wrong password -> /login?error")
st, h, b = req(op4, "GET", "/login?error"); ok("Incorrect username or password" in b and "Sign in to continue to" in b and "Demo SPA" in b, "login page shows error + app name")
print("ALL OK")
