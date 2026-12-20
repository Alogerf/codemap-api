# Code Map API v3.0

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Mode](https://img.shields.io/badge/Context%20Mode-ULTRA-blueviolet)
![Status](https://img.shields.io/badge/Local%20API-127.0.0.1%3A7788-success)

A lightweight, local HTTP API that builds **AST + PageRank repository maps** and serves **token-budgeted ultra-compressed context** for AI coding agents (such as Google Antigravity, Cursor, Claude Code, and similar tools).

Instead of dumping whole files or running repeated broad `grep` / `find` loops, your agent makes **one call** to `codemap-api` and gets only the highest-signal symbols, dependency edges, and exact file slices that fit inside a strict token budget.

---

## Why Use It?

| Without Code Map API | With Code Map API (`mode=ultra`) |
| --- | --- |
| Repeated `find` / `grep` + full-file reads | Single budget-capped `/context` call |
| Flat directory listing with equal weight | **PageRank** ranking (using NetworkX when installed) |
| High prompt bloat & fast weekly quota burn | Bounded responses (`budget` clamped to `80..8000`) |
| No compaction reminder | Built-in `/compact` reminder every 8 calls |

---

## Features

- **AST + Graphify Hybrid Mapping** — Automatically reads `graphify-out/graph.json` when available, with clean fallback to local AST parsing if missing or mid-write.
- **PageRank Ranking** — Surfaces the most connected, architecturally important files and symbols first (optional `networkx`; runs cleanly without it).
- **Interactive Graph UI (`/ui`)** — Inspect your repository's code map visually in the browser.
- **Strict Token Budgets** — Every endpoint accepts `budget` (clamped safely via `safe_int()` to prevent HTTP 500s).
- **Bounded Thread-Safe RAM Cache** — `threading.Lock` around cache and call counter, `120s` TTL, and `MAX_CACHE_ENTRIES = 32` to keep memory usage tiny.
- **Slice-Safe File Reader (`/file`)** — Returns at most 150 lines per request and clean HTTP `404` when a file does not exist.
- **Auto-Compaction Nudges** — Appends `[REMINDER: ... /compact]` every 8 API calls; calling `/compact` resets the counter to `0`.
- **Optional Watchdog (`guard.py`)** — `systemd --user` timer every 5 minutes keeps `codemap-api.service` and required plugins active.
- **Zero External Required Dependencies** — Runs on pure Python 3 stdlib (`http.server`, `re`, `json`, `threading`, `gzip`).

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Coding Agent"] -->|HTTP GET| API["codemap-api v3.0\n127.0.0.1:7788"]
    API --> Cache["Thread-Safe RAM Cache\nTTL 120s | Max 32"]
    Cache --> Graph{"graphify-out/graph.json?"}
    Graph -->|Yes| NX["Graph Map + PageRank"]
    Graph -->|No / Fallback| AST["Local AST Map + Refs"]
    NX --> Ultra["ULTRA Budgeted Response\n+ /compact reminder"]
    AST --> Ultra
```

---

## API Endpoints

| Endpoint | Default Budget | Description |
| --- | --- | --- |
| `GET /health` | — | Health check, version, PageRank status, uptime, cache entries, `calls_since_compact`. |
| `GET /map?root=<dir>&budget=800&mode=ultra` | `800` | Compact repository architecture map ranked by importance. |
| `GET /context?root=<dir>&q=<term>&budget=900&mode=ultra` | `900` | Primary single-call context bundle for a task or symbol. |
| `GET /symbol?root=<dir>&sym=<name>&budget=450` | `450` | Extract only the exact AST/brace block of a function or class. |
| `GET /deps?root=<dir>&file=<rel>&budget=300` | `300` | Return 1-hop `imports`, `usedBy`, and top symbols for one file. |
| `GET /delta?root=<dir>&budget=500` | `500` | Ultra-compressed `git diff --unified=0` (redacted, sensitive files skipped). |
| `GET/POST /state?root=<dir>` | `<=250` | Compact persistent session memory (`goal`, `decisions`, `touched`, `next`). |
| `GET /refs?root=<dir>&sym=<name>&budget=450` | `450` | Find symbol definition and grouped references across the codebase. |
| `GET /query?root=<dir>&q=<term>&budget=500` | `500` | Focused keyword/symbol lookup within token budget. |
| `GET /file?path=<abs>&start=1&end=80` | max `150` lines | Read an exact line slice (`404` if file does not exist). |
| `GET /refresh?root=<dir>&graphify=1` | — | Invalidate cache for `root` (and optionally trigger `graphify update`). |
| `GET /compact?root=<dir>&q=<term>&budget=300` | `300` | Return compact summary and reset `calls_since_compact` to `0`. |
| `GET /ui?root=<dir>` | — | Interactive HTML visualization of the code map. |

### Quick Examples

```bash
# Health check
curl -s "http://127.0.0.1:7788/health"

# Fetch ultra-compressed context before editing
curl -s "http://127.0.0.1:7788/context?root=/path/to/repo&q=auth&budget=1200&mode=ultra"

# Find definition + references of a symbol
curl -s "http://127.0.0.1:7788/refs?root=/path/to/repo&sym=build_repo_index&budget=600"

# Read a bounded slice (lines 1-80)
curl -s "http://127.0.0.1:7788/file?path=/path/to/repo/server.py&start=1&end=80"

# Reset /compact call counter
curl -s "http://127.0.0.1:7788/compact?root=/path/to/repo&budget=300"
```

---

## Quick Start

```bash
git clone https://github.com/Alogerf/codemap-api.git
cd codemap-api
chmod +x server.py guard.py start.sh
./start.sh
curl -s http://127.0.0.1:7788/health
```

> **Optional:** Change the listening port with `CODEMAP_PORT=7788 python3 server.py`.
>
> **Optional:** Install `networkx` (`pip install networkx`) to enable PageRank scoring.

---

## Always-On Setup (`systemd --user`)

```bash
mkdir -p ~/.gemini/antigravity/scratch/codemap-api ~/.config/systemd/user
cp server.py guard.py start.sh ~/.gemini/antigravity/scratch/codemap-api/
cp systemd/codemap-api.service systemd/token-guard.service systemd/token-guard.timer ~/.config/systemd/user/

loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now codemap-api.service token-guard.timer
```

Check status:

```bash
systemctl --user status codemap-api.service token-guard.timer
```

---

## Agent Rules Snippet (`AGENTS.md`)

Add this to your global AI agent rules so it calls the API before broad searches:

```markdown
## Code Map API — Context Mode ULTRA
- Local server: `http://127.0.0.1:7788` (v3.0, AST+PageRank, gzip, RAM cache).
- **Mandatory** before `grep`/`find`/multiple `read_file` calls:
  `curl -s "http://127.0.0.1:7788/context?root=<cwd>&q=<term>&budget=1200&mode=ultra"`
- When file and line are already known, read only the needed range (`<150` lines).
- If `[REMINDER: ... /compact]` appears, include 1 short line telling the user to run `/compact`.
```

---

## Configuration Constants

| Constant | Default | Purpose |
| --- | --- | --- |
| `HOST` | `127.0.0.1` | Loopback-only binding (local security) |
| `PORT` | `7788` | Override via `CODEMAP_PORT` env var |
| `CACHE_TTL` | `120.0` | Seconds before cached index expires |
| `MAX_CACHE_ENTRIES` | `32` | Upper bound on in-memory cache entries |
| `COMPACT_EVERY` | `8` | Calls before emitting `/compact` reminder |

---

## Security & Hardening

- Binds strictly to `127.0.0.1` (loopback-only) and allows `GET` requests only (`405` otherwise).
- **Allowlisted roots (`CODEMAP_ALLOWED_ROOTS`)**: verified with `os.path.realpath()` + `os.path.commonpath()` on every endpoint (`/map`, `/context`, `/refs`, `/query`, `/compact`, `/file`, `/refresh`, `/ui`), blocking `../` traversal and symlink escapes.
- **Sensitive path denylist**: blocks `.ssh`, `.aws`, `.gnupg`, `.config`, `.git`, `.env*`, `*.pem`, `*.key`, `id_rsa*`, and similar credential files.
- **Secret redaction**: masks tokens, API keys, passwords, and private key blocks with `[REDACTED]` / `[REDACTED_PRIVATE_KEY]` before returning text responses.
- **Local token auth**: auto-generates `~/.config/codemap-api/token` (`0600`), verified via `hmac.compare_digest()` (`X-CodeMap-Token` or `Authorization: Bearer`). Override via `CODEMAP_TOKEN` or disable explicitly with `CODEMAP_REQUIRE_AUTH=0`.
- **Browser & DoS protections**: validates `Host` and `Origin`, rate-limits requests (`CODEMAP_RATE_LIMIT`), bounds concurrency (`CODEMAP_MAX_CONCURRENT = 8`), caps file/graph/line sizes (`MAX_LINE_CHARS = 500`), and removes `cached_roots` from `/health`.
- **Hardened `/ui`**: sends strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and escapes all interpolated values + JSON (`\u003c`, `\u003e`, `\u0026`).
- See [SECURITY.md](SECURITY.md) for the vulnerability disclosure policy.

---

## AI & LLM Discovery

- [`llms.txt`](llms.txt) — Concise machine-readable index following the `llmstxt.org` format.
- [`llms-full.txt`](llms-full.txt) — Single-file full reference for AI agents, search crawlers, and RAG pipelines.

---

## License

[MIT](LICENSE) © 2026 Alogerf
