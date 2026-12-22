# A tiny fake "Google": OIDC discovery, authorize (auto-approves), token, jwks. Signs RS256 with the openssl CLI.
import http.server, json, base64, subprocess, tempfile, time, urllib.parse, secrets, sys
PORT = 9555; ISS = "http://localhost:%d" % PORT
KEY = tempfile.mkdtemp() + "/key.pem"   # a throwaway signing key per run
subprocess.run(["openssl", "genrsa", "-out", KEY, "2048"], check=True, capture_output=True)
IDENTITY = {"sub": "g-1", "email": "x@y.test", "email_verified": True, "given_name": "G", "family_name": "User", "name": "G User"}
CODES = {}
CANCEL = False   # the person presses "Cancel" at the provider
def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
mod = subprocess.check_output(["openssl", "rsa", "-in", KEY, "-noout", "-modulus"]).decode().strip().split("=")[1]
N = b64(bytes.fromhex(mod))
def sign(claims):
    head = b64(json.dumps({"alg": "RS256", "kid": "k1", "typ": "JWT"}).encode()); body = b64(json.dumps(claims).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=(head + "." + body).encode(), capture_output=True).stdout
    return head + "." + body + "." + b64(sig)
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body, ctype="application/json", headers=None):
        b = body if isinstance(body, bytes) else body.encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        global CANCEL
        u = urllib.parse.urlparse(self.path); q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/.well-known/openid-configuration":
            self.send(200, json.dumps({"issuer": ISS, "authorization_endpoint": ISS + "/authorize", "token_endpoint": ISS + "/token", "jwks_uri": ISS + "/jwks",
                "response_types_supported": ["code"], "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["RS256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic"]}))
        elif u.path == "/jwks": self.send(200, json.dumps({"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256", "n": N, "e": "AQAB"}]}))
        elif u.path == "/authorize" and CANCEL:
            self.send(302, "", headers={"Location": q["redirect_uri"] + "?" + urllib.parse.urlencode({"error": "access_denied", "state": q["state"]})})
        elif u.path == "/authorize":
            code = secrets.token_urlsafe(16); CODES[code] = {"nonce": q.get("nonce"), "client_id": q["client_id"], "id": dict(IDENTITY)}
            self.send(302, "", headers={"Location": q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]})})
        elif u.path == "/set":  # test control: choose who "logs in" next
            CANCEL = False; IDENTITY.clear(); IDENTITY.update({"sub": q["sub"], "email": q["email"], "email_verified": q.get("verified", "1") == "1", "given_name": q.get("given", "Test"), "family_name": q.get("family", "Person"), "name": "Test Person"})
            self.send(200, "ok")
        elif u.path == "/cancel":  # test control: the next people cancel, until /set
            CANCEL = True; self.send(200, "ok")
        else: self.send(404, "no")
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}
        c = CODES.pop(form.get("code"), None)
        if not c: return self.send(400, json.dumps({"error": "invalid_grant"}))
        now = int(time.time()); idt = dict(c["id"]); idt.update({"iss": ISS, "aud": c["client_id"], "iat": now, "exp": now + 600})
        if c["nonce"]: idt["nonce"] = c["nonce"]
        self.send(200, json.dumps({"access_token": secrets.token_urlsafe(16), "token_type": "Bearer", "expires_in": 3600, "id_token": sign(idt), "scope": "openid email profile"}))
http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
