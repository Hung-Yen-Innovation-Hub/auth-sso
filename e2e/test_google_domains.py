import flow, sys, subprocess, urllib.parse
from flow import client, req
MOCK = flow.MOCK
def ok(c, m):
    print(("PASS " if c else "FAIL ") + m)
    if not c: sys.exit(1)
def sql(q): return subprocess.check_output(["docker", "exec", flow.PG, "psql", "-U", "postgres", "-d", "authsso", "-tAc", q]).decode().strip()
def idp(email, sub): req(client()[0], "GET", MOCK + "/set?" + urllib.parse.urlencode(dict(email=email, sub=sub, verified=1)))
def google(op):
    st, h, b = req(op, "GET", "/oauth2/authorization/google"); st, h, b = req(op, "GET", h["Location"]); return req(op, "GET", h["Location"])
idp("outsider@other.test", "d-out"); st, h, b = google(client()[0]); ok(h["Location"].endswith("social=domain"), "sign-up from a non-allowed domain refused")
ok(sql("select count(*) from app_user where email='outsider@other.test'") == "0", "no account created")
st, h, b = req(client()[0], "GET", "/login?social=domain"); ok("limited to certain email domains" in b, "login page explains the domain limit")
idp("insider@allowed.test", "d-in"); st, h, b = google(client()[0]); ok(h["Location"].endswith("/account"), "sign-up from an allowed domain works")
idp("alice@example.com", "d-alice"); st, h, b = google(client()[0]); ok(h["Location"].endswith("/account"), "existing accounts are never blocked by the domain list")
print("ALL OK")
