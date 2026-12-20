#!/usr/bin/env python3
"""Zero-dependency CLI terminal output compressor for AI coding agents (Code Map API v3.0).

Usage:
    ./gradlew build 2>&1 | python3 squeeze.py --budget 250
    pytest -v 2>&1 | python3 squeeze.py --budget 200
"""
import argparse
import re
import sys

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\r")
NOISE_RE = re.compile(
    r"^\s*(?:Downloading|Downloaded|Fetching|Resolving|Unpacking|Progress|"
    r"\[INFO\]\s*$|>\s*Task\s+:.*UP-TO-DATE|={5,}|-{5,})\b",
    re.I,
)
SIGNAL_RE = re.compile(
    r"(?:ERROR|FAIL|FAILED|Exception|Traceback|AssertionError|SyntaxError|"
    r"TypeError|ValueError|Caused by|BUILD FAILED|BUILD SUCCESSFUL|"
    r"\b\d+\s+(?:passed|failed|errors?)\b|\S+\.(?:py|java|kt|ts|tsx|js|go|rs|c|cpp):\d+)",
    re.I,
)
SECRET_RES = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|xox[bpars]-[0-9A-Za-z-]{10,})\b"),
    re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b(\s*[:=]\s*['\"]?)([^'\"\s,;]{8,})(['\"]?)"),
)
WS_RE = re.compile(r"\s+")


def redact(text: str) -> str:
    out = SECRET_RES[0].sub("[REDACTED_PRIVATE_KEY]", text)
    out = SECRET_RES[1].sub("[REDACTED]", out)
    return SECRET_RES[2].sub(r"\1\2[REDACTED]\4", out)


def squeeze_text(raw: str, budget_tok: int = 250, max_line: int = 120) -> str:
    cap = max(200, budget_tok * 4)
    cleaned = ANSI_RE.sub("", raw)
    orig_lines = cleaned.splitlines()
    if not orig_lines:
        return ""

    # Deduplicate consecutive/repeated lines while preserving order
    counts = {}
    ordered = []
    for line in orig_lines:
        s = WS_RE.sub(" ", line).strip()
        if not s or NOISE_RE.match(s):
            continue
        if len(s) > max_line:
            s = s[: max_line - 1].rstrip() + "…"
        if s in counts:
            counts[s] += 1
        else:
            counts[s] = 1
            ordered.append(s)

    if not ordered:
        return f"[squeezed {len(orig_lines)}->0 lines]"

    # Prioritize high-signal error/summary/location lines, plus tail context
    sig = [l for l in ordered if SIGNAL_RE.search(l)]
    tail = ordered[-8:]
    selected = []
    seen = set()
    for grp in (sig[:28], tail):
        for l in grp:
            if l not in seen:
                seen.add(l)
                tag = f" (x{counts[l]})" if counts[l] > 1 else ""
                selected.append(l + tag)

    body = redact("\n".join(selected))
    if len(body) > cap:
        body = body[: cap - 40].rstrip() + "\n..."
    saved = max(0, round(100 * (1 - len(body) / max(1, len(raw)))))
    return f"{body}\n[squeezed {len(orig_lines)}->{len(selected)} lines, -{saved}% chars]"


def main() -> int:
    ap = argparse.ArgumentParser(description="Compress verbose CLI output for AI agents.")
    ap.add_argument("--budget", type=int, default=250, help="Target token budget (~4 chars/tok)")
    ap.add_argument("--max-line", type=int, default=120, help="Max chars per line")
    args = ap.parse_args()
    raw = sys.stdin.read()
    sys.stdout.write(squeeze_text(raw, max(60, min(4000, args.budget)), max(40, min(300, args.max_line))) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
