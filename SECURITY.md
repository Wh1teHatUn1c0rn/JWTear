# Security policy

## Reporting a vulnerability

Please report security issues through
[private vulnerability reporting](https://github.com/Wh1teHatUn1c0rn/JWTear/security/advisories/new)
rather than a public issue, and allow time for a fix before discussing it in the open.

Include the version (`jwtear --version`), what you ran, and what happened.

## What counts

- A crafted token, JWKS document or server response that makes JWTear run code, write a file other than its `-o` output, or hang.
- TLS certificate verification switched off without `--insecure`. Tokens and secrets travel in these requests.
- A wrong verdict: an attack reported as rejected when the endpoint accepted it.

## What does not

- `demo/vulnerable_api.py` is a deliberately vulnerable practice API. It binds to 127.0.0.1 and exists to be attacked.
- Cracking, forging and replaying tokens is what JWTear is for, and a cracked secret is printed because finding it is the point.

Only use this on systems you own or are authorized to test.

## Supported versions

The latest release is supported. Fixes go to `main` and into the next release; older versions are not patched.
