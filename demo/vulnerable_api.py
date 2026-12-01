"""A deliberately vulnerable JWT API for practising with JWTear. Never expose it.

Each /api/<kind> endpoint makes one classic mistake; /api/secure makes none.
  GET /token/<kind>  -> {"token": "..."} a valid token for that endpoint
  GET /api/<kind>    -> 200 with the token's claims, or 401

  none       accepts alg "none" (no signature at all)
  weak       HS256 with the secret "secret123"
  confusion  RS256, but trusts the alg header: HS256 is verified with the public key as HMAC secret
  kid        looks the signing key up with SQL built from the kid header
  noexp      HS256 with the secret "changeme", and never checks exp
  secure     HS256 only, strong random secret, exp enforced

Public key: GET /public.pem and GET /.well-known/jwks.json
Run: python demo/vulnerable_api.py [port]   (needs: pip install cryptography)
"""
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PUBLIC_KEY = PRIVATE_KEY.public_key()
PUBLIC_PEM = PUBLIC_KEY.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

SECRETS = {
    "none": os.urandom(32),
    "weak": b"secret123",
    "noexp": b"changeme",
    "secure": os.urandom(32),
}
KID_KEY = os.urandom(32).hex()

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE keys (kid TEXT, key TEXT)")
DB.execute("INSERT INTO keys VALUES ('key1', ?)", (KID_KEY,))
DB_LOCK = threading.Lock()


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def sign_hs(header, payload, key):
    si = f"{b64e(json.dumps(header).encode())}.{b64e(json.dumps(payload).encode())}"
    return si + "." + b64e(hmac.new(key, si.encode(), hashlib.sha256).digest())


def sign_rs(header, payload):
    si = f"{b64e(json.dumps(header).encode())}.{b64e(json.dumps(payload).encode())}"
    sig = PRIVATE_KEY.sign(si.encode(), padding.PKCS1v15(), hashes.SHA256())
    return si + "." + b64e(sig)


def issue(kind):
    now = int(time.time())
    claims = {"sub": "alice", "role": "user", "iat": now, "exp": now + 3600}
    if kind == "confusion":
        return sign_rs({"alg": "RS256", "typ": "JWT"}, claims)
    if kind == "kid":
        return sign_hs({"alg": "HS256", "typ": "JWT", "kid": "key1"}, claims, KID_KEY.encode())
    return sign_hs({"alg": "HS256", "typ": "JWT"}, claims, SECRETS[kind])


def hmac_ok(si, sig, key):
    return hmac.compare_digest(hmac.new(key, si, hashlib.sha256).digest(), sig)


def verify(kind, token):
    """Return the claims if this endpoint (with its flaw) accepts the token, else None."""
    try:
        h64, p64, s64 = token.split(".")
        header, claims = json.loads(b64d(h64)), json.loads(b64d(p64))
        sig = b64d(s64) if s64 else b""
    except (ValueError, json.JSONDecodeError):
        return None
    si = f"{h64}.{p64}".encode()
    alg = str(header.get("alg", ""))

    if kind == "none":
        ok = alg.lower() == "none" or (alg == "HS256" and hmac_ok(si, sig, SECRETS["none"]))   # FLAW
    elif kind in ("weak", "noexp", "secure"):
        ok = alg == "HS256" and hmac_ok(si, sig, SECRETS[kind])
    elif kind == "confusion":
        if alg == "RS256":
            try:
                PUBLIC_KEY.verify(sig, si, padding.PKCS1v15(), hashes.SHA256())
                ok = True
            except InvalidSignature:
                ok = False
        elif alg == "HS256":
            ok = hmac_ok(si, sig, PUBLIC_PEM)                                                    # FLAW
        else:
            ok = False
    elif kind == "kid":
        kid = str(header.get("kid", ""))
        with DB_LOCK:
            try:
                row = DB.execute(f"SELECT key FROM keys WHERE kid = '{kid}'").fetchone()        # FLAW
            except sqlite3.Error:
                row = None
        ok = alg == "HS256" and row is not None and hmac_ok(si, sig, str(row[0]).encode())
    else:
        return None

    if not ok:
        return None
    if kind != "noexp" and isinstance(claims.get("exp"), (int, float)) and claims["exp"] < time.time():   # noexp: FLAW
        return None
    return claims


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        kinds = ("none", "weak", "confusion", "kid", "noexp", "secure")
        if path == "/public.pem":
            return self.reply(200, PUBLIC_PEM, "application/x-pem-file")
        if path == "/.well-known/jwks.json":
            nums = PUBLIC_KEY.public_numbers()
            jwk = {"kty": "RSA", "alg": "RS256", "use": "sig",
                   "n": b64e(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")),
                   "e": b64e(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big"))}
            return self.reply(200, {"keys": [jwk]})
        if path.startswith("/token/") and path[7:] in kinds:
            return self.reply(200, {"token": issue(path[7:])})
        if path.startswith("/api/") and path[5:] in kinds:
            auth = self.headers.get("Authorization", "")
            claims = verify(path[5:], auth[7:]) if auth.startswith("Bearer ") else None
            if claims is None:
                return self.reply(401, {"error": "invalid or missing token"})
            return self.reply(200, {"hello": claims.get("sub"), "role": claims.get("role")})
        return self.reply(404, {"error": "not found"})


def make_server(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    server = make_server(int(sys.argv[1]) if len(sys.argv) > 1 else 8800)
    print(f"Vulnerable JWT API on http://127.0.0.1:{server.server_address[1]} (Ctrl+C to stop)")
    server.serve_forever()
