# Usage: test_upgrade.py save|check FILE  - a refresh token issued by the old build must still work on the new one.
from flow import *
mode, path = sys.argv[1], sys.argv[2]
if mode == "save":
    op, _ = client(); st, h, v, redirect, q = sso_login(op, "alice@example.com", "Passw0rd!demo"); code = finish(op, st, h, v, redirect, q)
    st, h, b = token(op, grant_type="authorization_code", code=code, redirect_uri=redirect, client_id="demo-spa", code_verifier=v)
    open(path, "w").write(json.loads(b)["refresh_token"]); print("ALL OK (token saved)")
else:
    st, h, b = token(client()[0], grant_type="refresh_token", refresh_token=open(path).read(), client_id="demo-spa")
    print("ALL OK (old refresh token accepted)" if st == 200 else "FAIL old refresh token: %s %s" % (st, b[:300])); sys.exit(st != 200)
