import json
import os
import sys
import threading
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "demo"))

import jwtear  # noqa: E402

# The example token shown on jwt.io, signed with the secret "your-256-bit-secret"
JWT_IO = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
          "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
          "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")


# ---------------------------------------------------------------- unit

def test_decode_jwt_io_example():
    t = jwtear.Token("Bearer " + JWT_IO)
    assert t.alg == "HS256"
    assert t.payload["name"] == "John Doe"


def test_rejects_malformed():
    with pytest.raises(ValueError):
        jwtear.Token("not-a-token")


def test_build_and_verify_roundtrip():
    tok = jwtear.Token(jwtear.build({"alg": "HS256", "typ": "JWT"}, {"sub": "bob"}, b"k3y"))
    assert jwtear.verify_hmac(tok, b"k3y")
    assert not jwtear.verify_hmac(tok, b"wrong")


def test_alg_none_has_empty_signature():
    raw = jwtear.build({"alg": "HS256"}, {"sub": "bob"}, alg="none")
    assert raw.endswith(".") and jwtear.Token(raw).alg == "none"


def test_tampered_signature_never_verifies():
    # editing the last base64 character can leave the decoded bytes unchanged; this must never happen
    for i in range(300):
        tok = jwtear.Token(jwtear.build({"alg": "HS256"}, {"n": i}, b"k"))
        bad = jwtear.Token(f"{tok.header_b64}.{tok.payload_b64}.{jwtear.tampered_signature(tok)}")
        assert bad.signature != tok.signature and not jwtear.verify_hmac(bad, b"k")


def test_crack_finds_jwt_io_secret_in_bundled_wordlist():
    secret, tried = jwtear.crack(jwtear.Token(JWT_IO), jwtear.DEFAULT_WORDLIST)
    assert secret == "your-256-bit-secret" and tried >= 1


def test_crack_refuses_asymmetric_tokens():
    with pytest.raises(ValueError):
        jwtear.crack(jwtear.Token(jwtear.build({"alg": "HS256"}, {}, b"x").replace(
            jwtear.encode_json({"alg": "HS256"}), jwtear.encode_json({"alg": "RS256"}))), jwtear.DEFAULT_WORDLIST)


def test_static_findings():
    t = jwtear.Token(jwtear.build({"alg": "HS256"}, {"sub": "a", "password": "x"}, b"k"))
    severities = {sev for sev, _ in jwtear.findings_for(t)}
    assert "medium" in severities      # no exp
    assert "high" in severities        # password claim


def test_parse_claim_types():
    assert jwtear.parse_claim("role=admin") == ("role", "admin")
    assert jwtear.parse_claim("admin=true") == ("admin", True)
    assert jwtear.parse_claim("uid=0") == ("uid", 0)


def test_jwk_to_pem_matches_openssl():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    nums = key.public_numbers()
    jwk = {"n": jwtear.b64url_encode(nums.n.to_bytes(256, "big")), "e": jwtear.b64url_encode(nums.e.to_bytes(3, "big"))}
    expected = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert jwtear.rsa_jwk_to_pem(jwk) == expected


def test_cli_decode_and_crack(capsys):
    assert jwtear.main(["decode", JWT_IO]) == 0
    assert jwtear.main(["crack", JWT_IO]) == 0
    assert "your-256-bit-secret" in capsys.readouterr().out


# ---------------------------------------------------------------- against the vulnerable demo API

@pytest.fixture(scope="module")
def demo():
    pytest.importorskip("cryptography")
    import vulnerable_api
    server = vulnerable_api.make_server(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return r.read()


def accepted_attacks(base, kind, **kwargs):
    token = jwtear.Token(json.loads(get(f"{base}/token/{kind}"))["token"])
    results = jwtear.scan(token, jwtear.Target(f"{base}/api/{kind}"), **kwargs)
    return {r["attack"] for r in results if r["accepted"]}


def test_scan_alg_none(demo):
    assert accepted_attacks(demo, "none") == {"alg=none"}


def test_scan_weak_secret(demo):
    assert accepted_attacks(demo, "weak") == {"weak HMAC secret"}


def test_scan_key_confusion_with_pem(demo):
    hits = accepted_attacks(demo, "confusion", pubkey=get(f"{demo}/public.pem"))
    assert len(hits) == 1 and next(iter(hits)).startswith("key confusion RS256->HS256")


def test_scan_key_confusion_with_jwks(demo):
    hits = accepted_attacks(demo, "confusion", pubkey=jwtear.fetch_jwks_pem(f"{demo}/.well-known/jwks.json"))
    assert len(hits) == 1 and next(iter(hits)).startswith("key confusion")


def test_scan_kid_sql_injection(demo):
    assert accepted_attacks(demo, "kid") == {"kid SQL injection"}


def test_scan_expiry_not_enforced(demo):
    assert accepted_attacks(demo, "noexp") == {"weak HMAC secret", "expired token"}


def test_scan_secure_endpoint_has_no_findings(demo):
    assert accepted_attacks(demo, "secure") == set()
