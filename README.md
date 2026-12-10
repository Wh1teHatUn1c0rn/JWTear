# JWTear

Decodes, cracks, forges and attacks JSON Web Tokens. Python standard library only. Only test
applications you own or have permission to test.

![JWTear finding RS256 to HS256 key confusion on the practice API](docs/demo.svg)

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/JWTear.git
```

Or from a clone: `python -m jwtear`.

## Usage

```bash
jwtear decode eyJhbGciOi...                                   # read a token, flag risky claims
jwtear crack eyJhbGciOi... -w rockyou.txt                     # find a weak HMAC secret
jwtear forge eyJhbGciOi... --secret changeme --set role=admin # re-sign with a known secret
jwtear forge eyJhbGciOi... --alg none --set sub=admin         # unsigned token
jwtear scan  eyJhbGciOi... --url https://api.example.com/me --set role=admin
```

`--header` and `--cookie NAME` set where the token is sent; `-o results.json` saves the findings.

## What `scan` tests

It sends one normal request, then one attack token at a time, and reports which ones the endpoint
accepts. Exit code 1 if any is accepted.

| Attack | If the endpoint accepts it |
|---|---|
| Invalid signature | signatures aren't checked at all |
| `alg: none` | unsigned tokens are trusted |
| Weak HMAC secret | anyone can make valid tokens |
| RS256 to HS256 key confusion | the server's public key works as an HMAC secret |
| `kid` path traversal or SQL injection | the signing key comes from attacker input |
| Expired token | `exp` isn't checked |

With `--set role=admin` the attack tokens also carry changed claims, so an accepted token shows the
privilege escalation too.

A vulnerable practice API is in [`demo/vulnerable_api.py`](demo/vulnerable_api.py).

![JWTear architecture](docs/architecture.drawio.svg)

## Tests

```bash
pip install -r requirements-dev.txt && pytest
```

## License

MIT, see [LICENSE](LICENSE).
