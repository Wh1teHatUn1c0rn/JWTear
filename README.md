# JWTear

[![test](https://github.com/Wh1teHatUn1c0rn/JWTear/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/JWTear/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/JWTear)](https://github.com/Wh1teHatUn1c0rn/JWTear/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/JWTear)](LICENSE)

Decode, crack, forge and attack JSON Web Tokens. Standard library only. Only test applications you
own or are authorized to test.

![JWTear finding RS256 to HS256 key confusion on the practice API](docs/demo.svg)

## Architecture

![JWTear architecture: the four commands and the scan loop against a target API](docs/architecture.drawio.svg)

The SVG carries its draw.io source, so it opens for editing in [draw.io](https://app.diagrams.net).

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/JWTear.git
```

Or grab the wheel from the [latest release](https://github.com/Wh1teHatUn1c0rn/JWTear/releases/latest); from a clone, `python -m jwtear` runs without installing.

## Attacks

`jwtear scan` sends a valid request first, then one attack token at a time, and reports which the endpoint accepts (exit 1 if any is, so it can gate CI):

| Attack | What acceptance means |
|---|---|
| Invalid signature | the signature is not verified at all |
| `alg: none` | unsigned tokens are trusted |
| Weak HMAC secret | the secret is guessable, so anyone can mint tokens |
| RS256 → HS256 key confusion | the server's public key works as an HMAC secret |
| `kid` path traversal / SQL injection | the signing key is chosen from attacker-controlled input |
| Expired token | `exp` is not enforced |

Attack tokens can carry changed claims (`--set role=admin`), so an accepted attack proves the privilege escalation too.

## Usage

```bash
jwtear decode eyJhbGciOi...                                   # read a token, flag risky claims
jwtear crack eyJhbGciOi... -w rockyou.txt                     # find a weak HMAC secret
jwtear forge eyJhbGciOi... --secret changeme --set role=admin # re-sign with a known secret
jwtear forge eyJhbGciOi... --alg none --set sub=admin         # or alg none / --pubkey for confusion
jwtear scan  eyJhbGciOi... --url https://api.example.com/me --set role=admin
```

`--header` / `--cookie NAME` control where the token is sent; `-o results.json` saves findings.

A deliberately vulnerable practice API (one flaw per endpoint) is in [`demo/vulnerable_api.py`](demo/vulnerable_api.py), bound to 127.0.0.1.

## Tests & releases

```bash
pip install -r requirements-dev.txt && pytest
```

CI runs the suite on Python 3.10–3.14, then installs the built wheel in a clean venv. Release files
carry build provenance: `gh attestation verify jwtear-*.whl --repo Wh1teHatUn1c0rn/JWTear`.

## License

MIT, see [LICENSE](LICENSE).
