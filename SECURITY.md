# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `3.0.x` | Yes |
| `< 3.0` | No (upgrade recommended) |

## Threat Model

Code Map API is a **local loopback-only** developer tool (`127.0.0.1:7788`). It is not designed to be exposed to a LAN or the public internet.

Built-in controls in `3.0`:
- Allowlisted roots (`CODEMAP_ALLOWED_ROOTS`) verified via `os.path.realpath()` + `os.path.commonpath()` on every endpoint.
- Denylist for sensitive directories (`.ssh`, `.aws`, `.gnupg`, `.config`, `.git`, etc.) and files (`.env*`, `*.pem`, `*.key`, `id_rsa*`, etc.).
- Regex secret redaction (`[REDACTED]` / `[REDACTED_PRIVATE_KEY]`) on text responses.
- Local token authentication (`X-CodeMap-Token` / `Authorization: Bearer`) checked via `hmac.compare_digest()`.
- `Host`, `Origin`, HTTP method (`GET` only), concurrency semaphore, rate limit, and file/graph/line size caps.
- `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and full HTML escaping on `/ui`.

## Reporting a Vulnerability

Do **not** open a public issue for security vulnerabilities.

Use **GitHub Private Vulnerability Reporting** (`Security` tab → `Report a vulnerability`) on `https://github.com/Alogerf/codemap-api/security/advisories/new`.

Include:
1. Endpoint or component affected.
2. Minimal reproduction steps or proof of concept.
3. Impact assessment.
