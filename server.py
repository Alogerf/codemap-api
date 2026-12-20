#!/usr/bin/env python3
"""Lightweight local Code Map API v3.0 (AST+PageRank+Symbol+Delta+State, hardened)."""
import ast
import collections
import fnmatch
import gzip
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

try:
    import networkx as nx
    HAS_NX = True
except ImportError:
    HAS_NX = False

HOST = "127.0.0.1"
PORT = int(os.environ.get("CODEMAP_PORT", "7788"))
SKIP_DIRS = {
    ".git", ".ssh", ".aws", ".gnupg", ".config", ".pki", ".kube", ".docker",
    ".credentials", "secrets", "node_modules", "dist", "build", "__pycache__",
    ".next", "target", "venv", ".venv", ".cache", "graphify-out", ".gradle", "out",
}
DENY_DIR_NAMES = {
    ".git", ".ssh", ".aws", ".gnupg", ".config", ".pki", ".kube", ".docker",
    ".credentials", "secrets",
}
DENY_FILE_PATTERNS = (
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx", "*.jks",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*", "credentials.json",
    "secrets.json", "service-account*.json", ".netrc", ".npmrc", ".pypirc",
    "*.keystore",
)
SECRET_RES = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[bpars]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b(\s*[:=]\s*['\"]?)([^'\"\s,;]{8,})(['\"]?)"),
)
MAX_FILE_BYTES = int(os.environ.get("CODEMAP_MAX_FILE_BYTES", str(2 * 1024 * 1024)))
MAX_GRAPH_BYTES = int(os.environ.get("CODEMAP_MAX_GRAPH_BYTES", str(40 * 1024 * 1024)))
MAX_GRAPH_NODES = int(os.environ.get("CODEMAP_MAX_GRAPH_NODES", "30000"))
MAX_GRAPH_LINKS = int(os.environ.get("CODEMAP_MAX_GRAPH_LINKS", "100000"))
MAX_LINE_CHARS = 500
MAX_CONCURRENT = max(1, min(64, int(os.environ.get("CODEMAP_MAX_CONCURRENT", "8") or "8")))
RATE_LIMIT_RPS = max(1, min(200, int(os.environ.get("CODEMAP_RATE_LIMIT", "25") or "25")))
REQUIRE_AUTH = os.environ.get("CODEMAP_REQUIRE_AUTH", "1") != "0"
TOKEN_FILE = os.environ.get(
    "CODEMAP_TOKEN_FILE",
    os.path.join(os.path.expanduser("~"), ".config", "codemap-api", "token"),
)
STATE_FILE = os.environ.get(
    "CODEMAP_STATE_FILE",
    os.path.join(os.path.expanduser("~"), ".config", "codemap-api", "state.json"),
)
STATE_LOCK = threading.Lock()
MAX_STATE_BYTES = 4096
REQ_SEM = threading.BoundedSemaphore(MAX_CONCURRENT)
RATE_LOCK = threading.Lock()
RATE_WINDOW = collections.deque()


def load_allowed_roots() -> list:
    raw = os.environ.get("CODEMAP_ALLOWED_ROOTS", "").strip()
    if raw:
        roots = [os.path.realpath(os.path.expanduser(p.strip())) for p in raw.split(os.pathsep) if p.strip()]
    else:
        roots = [os.path.realpath(os.getcwd())]
    return [r for r in dict.fromkeys(roots) if os.path.isdir(r)]


def load_or_create_token() -> str:
    env_tok = os.environ.get("CODEMAP_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if os.path.isfile(TOKEN_FILE):
        try:
            tok = open(TOKEN_FILE, encoding="utf-8").read().strip()
            if len(tok) >= 16:
                return tok
        except OSError:
            pass
    tok = secrets.token_urlsafe(32)
    try:
        os.makedirs(os.path.dirname(TOKEN_FILE), mode=0o700, exist_ok=True)
        fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(tok + "\n")
    except OSError:
        pass
    return tok


ALLOWED_ROOTS = load_allowed_roots()
AUTH_TOKEN = load_or_create_token() if REQUIRE_AUTH else ""


def is_within_allowed(real_path: str) -> bool:
    for base in ALLOWED_ROOTS:
        try:
            if os.path.commonpath([real_path, base]) == base:
                return True
        except ValueError:
            continue
    return False


def is_sensitive_path(real_path: str) -> bool:
    parts = [p.lower() for p in real_path.replace("\\", "/").split("/") if p]
    for seg in parts[:-1]:
        if seg in DENY_DIR_NAMES:
            return True
    if not parts:
        return False
    base = parts[-1]
    if base in DENY_DIR_NAMES:
        return True
    for pat in DENY_FILE_PATTERNS:
        if fnmatch.fnmatch(base, pat):
            return True
    return False


def resolve_allowed_root(raw: str):
    if not raw or "\x00" in raw:
        return None
    real = os.path.realpath(os.path.expanduser(raw))
    if not os.path.isdir(real):
        return None
    if not is_within_allowed(real) or is_sensitive_path(real):
        return None
    return real


def resolve_allowed_file(raw: str):
    if not raw or "\x00" in raw:
        return None
    real = os.path.realpath(os.path.expanduser(raw))
    if not os.path.isfile(real):
        return None
    if not is_within_allowed(real) or is_sensitive_path(real):
        return None
    try:
        if os.path.getsize(real) > MAX_FILE_BYTES:
            return None
    except OSError:
        return None
    return real


def redact_secrets(text: str) -> str:
    if not text:
        return text
    out = SECRET_RES[0].sub("[REDACTED_PRIVATE_KEY]", text)
    for rx in SECRET_RES[1:7]:
        out = rx.sub("[REDACTED]", out)
    out = SECRET_RES[7].sub(r"\1\2[REDACTED]\4", out)
    return out


def allow_rate() -> bool:
    now = time.monotonic()
    with RATE_LOCK:
        while RATE_WINDOW and (now - RATE_WINDOW[0]) >= 1.0:
            RATE_WINDOW.popleft()
        if len(RATE_WINDOW) >= RATE_LIMIT_RPS:
            return False
        RATE_WINDOW.append(now)
        return True
CODE_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".kt", ".go", ".rs",
    ".c", ".h", ".cpp", ".cs", ".rb", ".php", ".sh", ".lua", ".sql",
}
SYM_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?"
    r"(?:def|class|function|interface|type|struct|enum|func|fn)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
IMP_RE = re.compile(
    r"""^\s*(?:from\s+([\w./-]+)\s+import|import\s+(?:[\w{},\s*]+\s+from\s+)?['"]?([\w./-]+)['"]?|require\(\s*['"]([\w./-]+)['"]\s*\))"""
)

CACHE = {}  # (root, kind) -> (stamp, data)
CACHE_TTL = 120.0
MAX_CACHE_ENTRIES = 32
CACHE_LOCK = threading.Lock()
COUNT_LOCK = threading.Lock()
START_TS = time.time()
CALL_COUNT = 0
COMPACT_EVERY = max(1, min(100, int(os.environ.get("CODEMAP_COMPACT_EVERY", "8") or "8")))
WS_RE = re.compile(r"\s+")


def tight_line(text: str, limit: int = 72) -> str:
    s = WS_RE.sub(" ", text).strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def short_path(path: str) -> str:
    parts = [p for p in path.replace("\\", "/").split("/") if p]
    return "/".join(parts[-2:]) if len(parts) > 2 else path


def safe_int(raw: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(raw)))
    except (TypeError, ValueError):
        return default


def prune_cache(now: float) -> None:
    expired = [k for k, (stamp, _) in CACHE.items() if k[1] == "index" and (now - stamp) >= CACHE_TTL]
    for k in expired:
        CACHE.pop(k, None)
    if len(CACHE) > MAX_CACHE_ENTRIES:
        oldest = sorted(CACHE.items(), key=lambda kv: kv[1][0])[: len(CACHE) - MAX_CACHE_ENTRIES]
        for k, _ in oldest:
            CACHE.pop(k, None)


def maybe_remind_compact(text: str) -> str:
    global CALL_COUNT
    with COUNT_LOCK:
        CALL_COUNT += 1
        n = CALL_COUNT
    if n % COMPACT_EVERY == 0:
        return text.rstrip() + f"\n[REMINDER: {n} calls — /compact]"
    return text


def rank_syms(syms: list, limit: int) -> list:
    """Put public symbols before private _helpers for higher AI signal at same token cost."""
    pub = [s for s in syms if not s[0].startswith("_")]
    priv = [s for s in syms if s[0].startswith("_")]
    return (pub + priv)[:limit]


def compact_summary(root: str, q: str, budget: int) -> str:
    """Ultra-dense summary for handoff / budget overflow recovery."""
    g = load_graph(root)
    if g is not None:
        nodes = g.get("nodes", [])
        links = g.get("links", g.get("edges", []))
        deg = collections.Counter()
        by_id = {str(n.get("id", "")): n for n in nodes}
        for e in links:
            deg[str(e.get("source", ""))] += 1
            deg[str(e.get("target", ""))] += 1
        top = [f"{by_id.get(nid, {}).get('label') or nid}({d})" for nid, d in deg.most_common(12)]
        out = [f"COMPACT {os.path.basename(root)} g:{len(nodes)}n/{len(links)}e", "TOP:" + ",".join(top)]
        if q:
            out.append(query_project(root, q, max(80, budget // 2)))
        return "\n".join(out)[: max(200, budget * 4)].rstrip()
    idx = build_repo_index(root)
    top_files = []
    for rel in idx["ranked"][:12]:
        syms = ",".join(n for n, _ in rank_syms(idx["files"][rel]["syms"], 4))
        top_files.append(f"{short_path(rel)}" + (f"({syms})" if syms else ""))
    out = [f"COMPACT {os.path.basename(root)} ast:{len(idx['files'])}f", "TOP:" + " | ".join(top_files)]
    if q:
        ql = q.lower()
        hits = []
        for rel in idx["ranked"]:
            for n, ln in idx["files"][rel]["syms"]:
                if ql in n.lower() or ql in rel.lower():
                    hits.append(f"{rel}:{ln}:{n}")
                    if len(hits) >= 10:
                        break
            if len(hits) >= 10:
                break
        if hits:
            out.append("Q:" + ",".join(hits))
    return "\n".join(out)[: max(200, budget * 4)].rstrip()


def clamp_budget(text: str, budget_tok: int, root: str = "", q: str = "") -> str:
    cap = max(200, budget_tok * 4)
    if len(text) <= cap:
        return text
    if root:
        comp = compact_summary(root, q, max(120, budget_tok // 2))
        if len(comp) + 40 <= cap:
            return comp + f"\n[auto-compact <= {budget_tok} tok; run /compact in chat if needed]"
    return text[:cap].rstrip() + f"\n...[cap ~{budget_tok} tok; /compact?root=...]"


def load_graph(root: str):
    gp = os.path.join(root, "graphify-out", "graph.json")
    if not os.path.isfile(gp):
        return None
    try:
        if os.path.getsize(gp) > MAX_GRAPH_BYTES:
            return None
        mtime = os.path.getmtime(gp)
    except OSError:
        return None
    key = (root, "graph")
    with CACHE_LOCK:
        hit = CACHE.get(key)
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        with open(gp, encoding="utf-8", errors="ignore") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    nodes = data.get("nodes", [])
    links = data.get("links", data.get("edges", []))
    if not isinstance(nodes, list) or not isinstance(links, list):
        return None
    if len(nodes) > MAX_GRAPH_NODES or len(links) > MAX_GRAPH_LINKS:
        return None
    with CACHE_LOCK:
        prune_cache(time.time())
        CACHE[key] = (mtime, data)
    return data


def extract_file_info(fpath: str, ext: str):
    syms, imps = [], []
    if is_sensitive_path(fpath):
        return syms, imps
    try:
        if os.path.getsize(fpath) > MAX_FILE_BYTES:
            return syms, imps
        txt = open(fpath, encoding="utf-8", errors="ignore").read(65536)
    except OSError:
        return syms, imps
    if ext == ".py":
        try:
            tree = ast.parse(txt)
            for node in tree.body:
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    syms.append((node.name, node.lineno))
                elif isinstance(node, ast.Import):
                    for a in node.names:
                        imps.append(a.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imps.append(node.module.split(".")[0])
            return syms[:25], list(dict.fromkeys(imps))[:20]
        except SyntaxError:
            pass
    for i, line in enumerate(txt.splitlines()[:500], 1):
        m = SYM_RE.match(line)
        if m and len(syms) < 20:
            syms.append((m.group(1), i))
        im = IMP_RE.match(line)
        if im and len(imps) < 20:
            raw = im.group(1) or im.group(2) or im.group(3) or ""
            tok = os.path.basename(raw.replace(".", "/")).split(".")[0]
            if tok:
                imps.append(tok)
    return syms, list(dict.fromkeys(imps))


def build_repo_index(root: str):
    now = time.time()
    key = (root, "index")
    with CACHE_LOCK:
        hit = CACHE.get(key)
    if hit and (now - hit[0]) < CACHE_TTL:
        return hit[1]
    files = {}
    stem_to_files = collections.defaultdict(list)
    for dp, dirs, fns in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXTS:
                continue
            full = os.path.join(dp, fn)
            real = os.path.realpath(full)
            if is_sensitive_path(real) or not is_within_allowed(real):
                continue
            rel = os.path.relpath(full, root)
            syms, imps = extract_file_info(real, ext)
            files[rel] = {"syms": syms, "imps": imps, "edges_out": set(), "edges_in": set()}
            stem_to_files[os.path.splitext(fn)[0]].append(rel)
            if len(files) >= 500:
                break
        if len(files) >= 500:
            break
    for rel, info in files.items():
        for imp in info["imps"]:
            for tgt in stem_to_files.get(imp, []):
                if tgt != rel:
                    info["edges_out"].add(tgt)
                    files[tgt]["edges_in"].add(rel)
    scores = {r: float(len(v["edges_in"]) * 2 + len(v["edges_out"]) + len(v["syms"]) * 0.1) for r, v in files.items()}
    if HAS_NX and files:
        DG = nx.DiGraph()
        for r, v in files.items():
            DG.add_node(r)
            for t in v["edges_out"]:
                DG.add_edge(r, t)
        if DG.number_of_edges() > 0:
            try:
                pr = nx.pagerank(DG, alpha=0.85)
                scores = {r: pr.get(r, 0.0) + len(files[r]["syms"]) * 0.001 for r in files}
            except Exception:
                pass
    ranked = sorted(files.keys(), key=lambda r: -scores.get(r, 0.0))
    idx = {"files": files, "ranked": ranked, "scores": scores}
    with CACHE_LOCK:
        prune_cache(now)
        CACHE[key] = (now, idx)
    return idx


def build_graph_map(root: str, g: dict, budget: int, mode: str = "ultra") -> str:
    nodes = g.get("nodes", [])
    links = g.get("links", g.get("edges", []))
    deg = collections.Counter()
    by_id = {}
    comms = collections.Counter()
    for n in nodes:
        nid = str(n.get("id", ""))
        by_id[nid] = n
        if "community" in n:
            comms[n["community"]] += 1
    for e in links:
        deg[str(e.get("source", ""))] += 1
        deg[str(e.get("target", ""))] += 1
    limit = 28 if mode == "ultra" else (40 if mode == "max" else 20)
    lines = [f"G {os.path.basename(root)} ({len(nodes)}n/{len(links)}e/{len(comms)}c)"]
    for nid, d in deg.most_common(limit):
        n = by_id.get(nid, {})
        label = n.get("label") or nid
        src = n.get("source_file") or ""
        if mode == "ultra":
            loc = short_path(src) if src else ""
            lines.append(f"{d}:{label}" + (f"@{loc}" if loc else ""))
        else:
            lines.append(f"  [{d}] {label}" + (f" ({src})" if src else ""))
    if comms:
        lines.append("C:" + ",".join(f"{c}={cnt}" for c, cnt in comms.most_common(8 if mode == "ultra" else 12)))
    return clamp_budget("\n".join(lines), budget)


def build_ast_map(root: str, budget: int, mode: str = "ultra") -> str:
    idx = build_repo_index(root)
    files, ranked = idx["files"], idx["ranked"]
    max_syms = 12 if mode in ("max", "ultra") else 6
    if mode == "ultra":
        # Directory-grouped compact rendering: unambiguous delimiters + public symbols first
        by_dir = collections.defaultdict(list)
        for rel in ranked:
            d, fn = os.path.split(rel)
            info = files[rel]
            s = ",".join(f"{n}:{ln}" for n, ln in rank_syms(info["syms"], max_syms))
            rel_parts = []
            if info["edges_out"]:
                rel_parts.append("<" + ",".join(sorted(os.path.basename(x) for x in list(info["edges_out"])[:3])))
            if info["edges_in"]:
                rel_parts.append(">" + ",".join(sorted(os.path.basename(x) for x in list(info["edges_in"])[:3])))
            edge_tag = (" " + " ".join(rel_parts)) if rel_parts else ""
            by_dir[d or "."].append(fn + (f"#{s}" if s else "") + edge_tag)
        lines = [f"M {os.path.basename(root)} ({len(files)}f,{'pr' if HAS_NX else 'deg'})"]
        for d, entries in by_dir.items():
            lines.append(f"[{d}] " + " | ".join(entries))
        return clamp_budget("\n".join(lines), budget, root=root)
    lines = [f"MAP {os.path.basename(root)} (ast+{'pagerank' if HAS_NX else 'deg'}: {len(files)} files, mode={mode})"]
    for rel in ranked:
        info = files[rel]
        s = ", ".join(f"{n}:{ln}" for n, ln in info["syms"][:max_syms])
        extra = ""
        if mode == "max" and info["edges_out"]:
            extra = " | imports: " + ", ".join(sorted(os.path.basename(x) for x in list(info["edges_out"])[:4]))
        lines.append(f"  {rel}" + (f" -> {s}" if s else "") + extra)
    return clamp_budget("\n".join(lines), budget, root=root)


def find_refs(root: str, sym: str, budget: int, mode: str = "ultra") -> str:
    pat = re.compile(rf"\b{re.escape(sym)}\b")
    defs, refs = [], []
    refs_by_file = collections.defaultdict(list)
    for dp, dirs, fns in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXTS:
                continue
            full = os.path.join(dp, fn)
            real = os.path.realpath(full)
            if is_sensitive_path(real) or not is_within_allowed(real):
                continue
            rel = os.path.relpath(full, root)
            try:
                if os.path.getsize(real) > MAX_FILE_BYTES:
                    continue
                with open(real, encoding="utf-8", errors="ignore") as f:
                    for i, line in enumerate(f, 1):
                        if not pat.search(line):
                            continue
                        sm = SYM_RE.match(line)
                        if sm and sm.group(1) == sym:
                            prev = tight_line(line, 72 if mode == "ultra" else 110)
                            defs.append(f"{rel}:{i}: {prev}")
                        elif len(refs) < 40:
                            refs.append(f"{rel}:{i}: {tight_line(line, 72 if mode == 'ultra' else 110)}")
                            refs_by_file[rel].append(str(i))
            except OSError:
                continue
    out = [f"REFS {sym} (d={len(defs)},r={len(refs)})"]
    if defs:
        out.append("DEF:\n" + "\n".join(defs[:8]))
    if refs:
        if mode == "ultra":
            grouped = [f"{r}:{','.join(lns[:10])}" for r, lns in refs_by_file.items()]
            out.append("USE:\n" + " | ".join(grouped[:20]))
        else:
            out.append("USE:\n" + "\n".join(refs[:25]))
    return clamp_budget("\n".join(out), budget)


def query_project(root: str, q: str, budget: int, mode: str = "ultra") -> str:
    ql = q.lower().strip()
    if not ql:
        return "ERROR: missing q"
    g = load_graph(root)
    if g is not None:
        nodes = g.get("nodes", [])
        links = g.get("links", g.get("edges", []))
        hits, hit_ids = [], set()
        for n in nodes:
            nid = str(n.get("id", ""))
            blob = f"{nid} {n.get('label','')} {n.get('source_file','')}".lower()
            if ql in blob:
                hits.append(n)
                hit_ids.add(nid)
        if hits:
            max_n = 14 if mode == "ultra" else 20
            max_e = 10 if mode == "ultra" else 18
            lines = [f"Q '{q}' (g:{len(hits)})"]
            for n in hits[:max_n]:
                loc = n.get("source_location") or n.get("source_file") or ""
                loc = short_path(str(loc)) if (mode == "ultra" and loc) else loc
                lines.append(f"N {n.get('label') or n.get('id')}" + (f"@{loc}" if loc else ""))
            edges_shown = 0
            for e in links:
                s, t = str(e.get("source", "")), str(e.get("target", ""))
                if s in hit_ids or t in hit_ids:
                    rel = e.get("relation") or e.get("type") or "->"
                    if mode == "ultra":
                        lines.append(f"E {short_path(s)} -{rel}-> {short_path(t)}")
                    else:
                        lines.append(f"E {s} -{rel}-> {t}")
                    edges_shown += 1
                    if edges_shown >= max_e:
                        break
            return clamp_budget("\n".join(lines), budget)
    out = [f"Q '{q}'"]
    lim = 64 if mode == "ultra" else 110
    max_hits = 18 if mode == "ultra" else 35
    grouped = collections.defaultdict(list)
    count = 0
    for dp, dirs, fns in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(fns):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXTS and ext not in {".md", ".json", ".yml", ".yaml", ".toml"}:
                continue
            full = os.path.join(dp, fn)
            real = os.path.realpath(full)
            if is_sensitive_path(real) or not is_within_allowed(real):
                continue
            rel = os.path.relpath(full, root)
            try:
                if os.path.getsize(real) > MAX_FILE_BYTES:
                    continue
                with open(real, encoding="utf-8", errors="ignore") as f:
                    for i, line in enumerate(f, 1):
                        if ql in line.lower():
                            if mode == "ultra":
                                grouped[short_path(rel)].append(f"{i}:{tight_line(line, lim)}")
                            else:
                                out.append(f"{rel}:{i}: {tight_line(line, lim)}")
                            count += 1
                            if count >= max_hits:
                                break
            except OSError:
                continue
            if count >= max_hits:
                break
        if count >= max_hits:
            break
    if mode == "ultra":
        for fkey, hits in grouped.items():
            out.append(f"{fkey}\n" + "\n".join(f" {h}" for h in hits))
    return clamp_budget("\n".join(out), budget)


def def_snippets(root: str, q: str, limit: int = 3, idx: dict = None) -> list:
    ql = q.lower().strip()
    if not ql:
        return []
    snips = []
    file_lines = {}
    if idx is None:
        idx = build_repo_index(root)
    for rel in idx["ranked"]:
        for name, lineno in idx["files"][rel]["syms"]:
            if ql in name.lower():
                if rel not in file_lines:
                    full = os.path.join(root, rel)
                    try:
                        file_lines[rel] = open(full, encoding="utf-8", errors="ignore").read().splitlines()
                    except OSError:
                        file_lines[rel] = None
                lines = file_lines[rel]
                if not lines:
                    continue
                chunk = []
                for ln in range(lineno, min(len(lines) + 1, lineno + 6)):
                    raw = lines[ln - 1].strip()
                    if not raw or raw.startswith(("#", "//")):
                        continue
                    chunk.append(f"{ln}:{tight_line(raw, 76)}")
                    if len(chunk) >= 3:
                        break
                if chunk:
                    snips.append(f"S {short_path(rel)}:{lineno}\n" + "\n".join(chunk))
                if len(snips) >= limit:
                    return snips
    return snips


def build_context_bundle(root: str, q: str, budget: int, mode: str = "ultra") -> str:
    parts = []
    g = load_graph(root)
    if not q:
        body = build_graph_map(root, g, budget, mode) if g else build_ast_map(root, budget, mode)
        return clamp_budget(body, budget, root=root, q=q)
    # Priority-budgeted ultra bundle: q & snippets never get discarded by clamp_budget
    q_budget = max(120, (budget * 40) // 100)
    snip_budget = max(80, (budget * 25) // 100)
    map_budget = max(100, (budget * 25) // 100)
    idx = build_repo_index(root)
    q_txt = query_project(root, q, q_budget, mode)
    parts.append(q_txt)
    snips = def_snippets(root, q, limit=3, idx=idx)
    if snips:
        snips_txt = clamp_budget("\n".join(snips), snip_budget)
        parts.append(snips_txt)
    map_txt = build_graph_map(root, g, map_budget, mode) if g else build_ast_map(root, map_budget, mode)
    parts.append(map_txt)
    ql = q.lower()
    neighbors = set()
    for rel, info in idx["files"].items():
        if ql in rel.lower() or any(ql in s[0].lower() for s in info["syms"]):
            neighbors.update(info["edges_in"])
            neighbors.update(info["edges_out"])
    if neighbors:
        nb_cap = max(60, (budget * 10) // 100)
        parts.append(clamp_budget("NB:" + ",".join(short_path(x) for x in sorted(neighbors)[:12]), nb_cap))
    return clamp_budget("\n".join(parts), budget, root=root, q=q)


def read_slice(path: str, start: int, end: int) -> str:
    if not os.path.isfile(path) or is_sensitive_path(path):
        return "ERROR: file unavailable"
    start = max(1, start)
    end = min(start + 149, max(start, end))
    out = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f, 1):
            if i < start:
                continue
            if i > end:
                break
            clean = line.rstrip()
            if len(clean) > MAX_LINE_CHARS:
                clean = clean[: MAX_LINE_CHARS - 1] + "…"
            out.append(f"{i}:{clean}")
    return redact_secrets("\n".join(out))


def extract_symbol(root: str, sym: str, budget: int) -> str:
    """Return only the exact AST/brace block of a function/class instead of reading 150 lines."""
    idx = build_repo_index(root)
    match = None
    for exact in (True, False):
        for rel in idx["ranked"]:
            for name, lineno in idx["files"][rel]["syms"]:
                if (name == sym) if exact else (name.lower() == sym.lower()):
                    match = (rel, name, lineno)
                    break
            if match:
                break
        if match:
            break
    if not match:
        return f"ERROR: symbol not found: {sym}"
    rel, name, start = match
    full = os.path.realpath(os.path.join(root, rel))
    if not os.path.isfile(full) or is_sensitive_path(full) or not is_within_allowed(full):
        return "ERROR: file unavailable"
    try:
        if os.path.getsize(full) > MAX_FILE_BYTES:
            return "ERROR: file too large"
        raw = open(full, encoding="utf-8", errors="ignore").read()
    except OSError:
        return "ERROR: file unavailable"
    lines = raw.splitlines()
    end = min(len(lines), start + 35)
    ext = os.path.splitext(full)[1].lower()
    if ext == ".py":
        try:
            tree = ast.parse(raw)
            for node in ast.walk(tree):
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.name == name and getattr(node, "lineno", 0) == start:
                        end = min(len(lines), getattr(node, "end_lineno", end), start + 119)
                        break
        except SyntaxError:
            pass
    elif ext in {".java", ".kt", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".c", ".h", ".cpp", ".cs", ".php"}:
        depth = 0
        seen_open = False
        for ln in range(start, min(len(lines) + 1, start + 120)):
            s = lines[ln - 1]
            depth += s.count("{") - s.count("}")
            if "{" in s:
                seen_open = True
            if seen_open and depth <= 0:
                end = ln
                break
    out = [f"SYM {name}@{short_path(rel)}:{start}-{end}"]
    for ln in range(start, end + 1):
        clean = lines[ln - 1].rstrip()
        if len(clean) > MAX_LINE_CHARS:
            clean = clean[: MAX_LINE_CHARS - 1] + "…"
        out.append(f"{ln}:{clean}")
    return clamp_budget(redact_secrets("\n".join(out)), budget)


def file_deps(root: str, file_arg: str, budget: int) -> str:
    """Return 1-hop imports, callers, and top symbols for one file."""
    cand = file_arg if os.path.isabs(file_arg) else os.path.join(root, file_arg)
    real = resolve_allowed_file(cand)
    if not real:
        return "ERROR: file not allowed or not found"
    try:
        if os.path.commonpath([real, root]) != root:
            return "ERROR: file outside root"
    except ValueError:
        return "ERROR: file outside root"
    rel = os.path.relpath(real, root)
    idx = build_repo_index(root)
    info = idx["files"].get(rel)
    if not info:
        return f"DEPS {short_path(rel)} (unindexed)"
    out = [f"DEPS {short_path(rel)}"]
    if info["edges_out"]:
        out.append("OUT:" + ",".join(short_path(x) for x in sorted(info["edges_out"])[:15]))
    if info["edges_in"]:
        out.append("IN:" + ",".join(short_path(x) for x in sorted(info["edges_in"])[:15]))
    if info["syms"]:
        out.append("SYMS:" + ",".join(f"{n}:{ln}" for n, ln in rank_syms(info["syms"], 12)))
    return clamp_budget("\n".join(out), budget)


def git_delta(root: str, budget: int) -> str:
    """Return ultra-compressed git diff (only changed files, hunks, and +/- lines)."""
    try:
        res = subprocess.run(
            ["git", "-C", root, "diff", "--unified=0", "--no-color"],
            capture_output=True, text=True, timeout=4, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "ERROR: git unavailable"
    if res.returncode != 0:
        return "ERROR: not a git repo"
    raw = res.stdout.strip()
    if not raw:
        st = subprocess.run(
            ["git", "-C", root, "status", "--short"],
            capture_output=True, text=True, timeout=3, check=False,
        )
        lines = [l for l in st.stdout.splitlines() if l.strip()][:15]
        return clamp_budget("DELTA clean" + ("\n" + "\n".join(lines) if lines else ""), budget)
    out = [f"DELTA {os.path.basename(root)}"]
    skip_file = False
    for line in raw.splitlines():
        if line.startswith("diff --git "):
            parts = line.split(" b/", 1)
            rel = parts[1].strip() if len(parts) == 2 else ""
            skip_file = bool(rel) and is_sensitive_path(os.path.join(root, rel))
            if not skip_file:
                out.append(f"F {short_path(rel)}")
        elif skip_file:
            continue
        elif line.startswith("@@"):
            out.append(tight_line(line, 80))
        elif line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            out.append(line[0] + tight_line(line[1:], 84))
        if len(out) >= 120:
            break
    return clamp_budget(redact_secrets("\n".join(out)), budget)


def _state_key(root: str) -> str:
    return hashlib.sha256(root.encode("utf-8")).hexdigest()[:16]


def _load_all_state() -> dict:
    if not os.path.isfile(STATE_FILE):
        return {}
    try:
        data = json.load(open(STATE_FILE, encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_all_state(data: dict) -> None:
    os.makedirs(os.path.dirname(STATE_FILE), mode=0o700, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, STATE_FILE)


def get_project_state(root: str) -> str:
    with STATE_LOCK:
        entry = _load_all_state().get(_state_key(root))
    if not isinstance(entry, dict):
        return f"STATE {os.path.basename(root)} (empty)"
    out = [f"STATE {os.path.basename(root)}"]
    for label, key in (("GOAL", "goal"), ("DEC", "decisions"), ("FILES", "touched"), ("NEXT", "next")):
        val = entry.get(key)
        if isinstance(val, list) and val:
            out.append(f"{label}: " + " | ".join(tight_line(str(x), 80) for x in val[:8]))
        elif isinstance(val, str) and val.strip():
            out.append(f"{label}: {tight_line(val, 140)}")
    return redact_secrets("\n".join(out))


def set_project_state(root: str, payload: dict) -> dict:
    clean = {}
    for k in ("goal", "next"):
        if k in payload and isinstance(payload[k], str):
            clean[k] = redact_secrets(tight_line(payload[k], 160))
    for k in ("decisions", "touched"):
        if k in payload and isinstance(payload[k], list):
            clean[k] = [redact_secrets(tight_line(str(x), 100)) for x in payload[k][:10] if str(x).strip()]
    clean["updated"] = int(time.time())
    with STATE_LOCK:
        all_st = _load_all_state()
        all_st[_state_key(root)] = clean
        if len(all_st) > 64:
            oldest = sorted(all_st.items(), key=lambda kv: kv[1].get("updated", 0))[: len(all_st) - 64]
            for k, _ in oldest:
                all_st.pop(k, None)
        _save_all_state(all_st)
    return clean


def render_ui_html(root: str) -> str:
    idx = build_repo_index(root)
    files, ranked, scores = idx["files"], idx["ranked"], idx["scores"]
    g = load_graph(root)
    map_txt = build_graph_map(root, g, 1000, "ultra") if g else build_ast_map(root, 1000, "ultra")
    cmp_txt = compact_summary(root, "", 300)
    max_s = max(scores.values(), default=1.0) or 1.0
    # Build graph data JSON (nodes + edges) for interactive canvas web
    if g is not None:
        gnodes = g.get("nodes", [])
        glinks = g.get("links", g.get("edges", []))
        deg = collections.Counter()
        for e in glinks:
            deg[str(e.get("source", ""))] += 1
            deg[str(e.get("target", ""))] += 1
        top_ids = {str(n.get("id", "")) for n in sorted(gnodes, key=lambda x: -deg[str(x.get("id", ""))])[:120]}
        net_nodes = [
            {"id": str(n.get("id", "")), "label": str(n.get("label") or n.get("id", "")), "w": deg[str(n.get("id", ""))] + 1, "g": int(n.get("community", 0) or 0)}
            for n in gnodes if str(n.get("id", "")) in top_ids
        ]
        net_edges = [
            {"s": str(e.get("source", "")), "t": str(e.get("target", ""))}
            for e in glinks if str(e.get("source", "")) in top_ids and str(e.get("target", "")) in top_ids
        ][:300]
    else:
        top_files = ranked[:80]
        top_set = set(top_files)
        net_nodes = [
            {"id": rel, "label": os.path.basename(rel), "w": max(1.0, scores.get(rel, 0.0) * 100), "g": abs(hash(os.path.dirname(rel))) % 8}
            for rel in top_files
        ]
        net_edges = []
        for rel in top_files:
            for tgt in files[rel]["edges_out"]:
                if tgt in top_set:
                    net_edges.append({"s": rel, "t": tgt})
    net_json = (
        json.dumps({"nodes": net_nodes, "edges": net_edges})
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    esc = lambda s: html.escape(str(s), quote=True)
    cards = []
    for rel in ranked[:40]:
        info = files[rel]
        pct = min(100, max(6, int(100 * scores.get(rel, 0.0) / max_s)))
        syms = " ".join(f'<span class="sym">{esc(n)}:{ln}</span>' for n, ln in info["syms"][:10])
        imps = ", ".join(esc(os.path.basename(x)) for x in sorted(info["edges_out"])[:6])
        used_by = ", ".join(esc(os.path.basename(x)) for x in sorted(info["edges_in"])[:6])
        meta = []
        if imps:
            meta.append(f"imports: {imps}")
        if used_by:
            meta.append(f"used by: {used_by}")
        cards.append(
            f'<div class="card"><div class="row"><span class="file">{esc(rel)}</span>'
            f'<span class="score">{scores.get(rel,0):.3f}</span></div>'
            f'<div class="bar"><div class="fill" style="width:{pct}%"></div></div>'
            f'<div class="syms">{syms or "<span class=muted>no top symbols</span>"}</div>'
            + (f'<div class="meta">{" | ".join(meta)}</div>' if meta else "")
            + "</div>"
        )
    mode_lbl = f"graphify ({len(g.get('nodes',[]))}n/{len(g.get('links',g.get('edges',[])))}e)" if g else f"AST + {'PageRank' if HAS_NX else 'deg'} ({len(files)}f/{len(net_edges)}e)"
    return f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<title>Code Map API v3.0 — {esc(os.path.basename(root))}</title>
<style>
body{{background:#0d1117;color:#e6edf3;font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;margin:0;padding:18px}}
h1{{font-size:16px;margin:0 0 10px;color:#58a6ff}}
form{{display:flex;gap:8px;margin-bottom:12px}}
input{{flex:1;background:#161b22;border:1px solid #30363d;color:#e6edf3;padding:7px 10px;border-radius:6px;font:inherit}}
button{{background:#238636;border:0;color:#fff;padding:7px 14px;border-radius:6px;cursor:pointer;font:inherit}}
.stats{{color:#8b949e;margin-bottom:12px;font-size:12px}}
.badge{{background:#1f6feb33;color:#79c0ff;border:1px solid #1f6feb66;padding:2px 7px;border-radius:12px;margin-right:6px}}
.netwrap{{position:relative;background:#090d13;border:1px solid #30363d;border-radius:10px;overflow:hidden;margin-bottom:16px}}
#net{{display:block;width:100%;height:420px;cursor:grab}}
#tip{{position:absolute;left:12px;bottom:10px;background:#161b22dd;border:1px solid #30363d;padding:4px 9px;border-radius:6px;font-size:11px;color:#8b949e;pointer-events:none}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(320px,1fr));gap:10px;margin-bottom:16px}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:10px}}
.row{{display:flex;justify-content:space-between;gap:8px;margin-bottom:6px}}
.file{{color:#f0f6fc;font-weight:600;word-break:break-all}}
.score{{color:#7ee787;font-size:11px}}
.bar{{height:4px;background:#21262d;border-radius:4px;overflow:hidden;margin-bottom:8px}}
.fill{{height:100%;background:linear-gradient(90deg,#1f6feb,#3fb950)}}
.sym{{display:inline-block;background:#21262d;color:#d2a8ff;padding:1px 6px;border-radius:4px;margin:2px 3px 2px 0;font-size:11px}}
.meta{{color:#8b949e;font-size:11px;margin-top:6px}}
.muted{{color:#6e7681;font-size:11px}}
pre{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px;overflow:auto;white-space:pre-wrap;font-size:12px;max-height:260px}}
h2{{font-size:13px;color:#8b949e;margin:14px 0 6px;text-transform:uppercase;letter-spacing:.5px}}
</style></head><body>
<h1>Code Map API v3.0 — Rede / Teia de Conexões</h1>
<form method="get" action="/ui">
<input name="root" value="{esc(root)}" placeholder="/caminho/do/projeto"/>
<button type="submit">Mapear</button>
</form>
<div class="stats">
<span class="badge">systemd active</span>
<span class="badge">{esc(mode_lbl)}</span>
<span class="badge">127.0.0.1:{PORT}</span>
<span class="badge">auto-compact ON</span>
</div>
<div class="netwrap"><canvas id="net"></canvas><div id="tip">Passe o mouse ou arraste os nós ({len(net_nodes)} nós, {len(net_edges)} conexões)</div></div>
<h2>Arquivos Centrais (PageRank / Grau)</h2>
<div class="grid">{"".join(cards)}</div>
<h2>Saída ULTRA (enviada para a IA)</h2>
<pre>{esc(map_txt)}</pre>
<h2>Resumo /compact (usado ao bater limite)</h2>
<pre>{esc(cmp_txt)}</pre>
<script>
const DATA={net_json};
const PAL=["#58a6ff","#3fb950","#d2a8ff","#f78166","#ffa657","#79c0ff","#ff7b72","#56d364"];
const cv=document.getElementById("net"),ctx=cv.getContext("2d"),tip=document.getElementById("tip");
let W=0,H=420;
function resize(){{W=cv.clientWidth;cv.width=W*devicePixelRatio;cv.height=H*devicePixelRatio;ctx.setTransform(devicePixelRatio,0,0,devicePixelRatio,0,0);}}
resize();window.addEventListener("resize",resize);
const byId={{}};
const nodes=DATA.nodes.map((n,i)=>{{
  const a=2*Math.PI*i/Math.max(1,DATA.nodes.length),r=Math.min(W,H)*0.33;
  const o={{...n,x:W/2+Math.cos(a)*r+(Math.random()-.5)*40,y:H/2+Math.sin(a)*r+(Math.random()-.5)*40,vx:0,vy:0,rad:Math.max(5,Math.min(18,4+Math.sqrt(n.w)*2.2))}};
  byId[n.id]=o;return o;
}});
const edges=DATA.edges.map(e=>({{s:byId[e.s],t:byId[e.t]}})).filter(e=>e.s&&e.t);
let hover=null,drag=null;
function step(){{
  const N=nodes.length;
  for(let i=0;i<N;i++){{
    const a=nodes[i];
    for(let j=i+1;j<N;j++){{
      const b=nodes[j];let dx=b.x-a.x,dy=b.y-a.y,d2=dx*dx+dy*dy+1;
      if(d2<40000){{let f=900/d2;a.vx-=dx*f;a.vy-=dy*f;b.vx+=dx*f;b.vy+=dy*f;}}
    }}
    a.vx+=(W/2-a.x)*0.004;a.vy+=(H/2-a.y)*0.004;
  }}
  for(const e of edges){{
    let dx=e.t.x-e.s.x,dy=e.t.y-e.s.y,d=Math.sqrt(dx*dx+dy*dy)+0.1,f=(d-95)*0.018;
    dx/=d;dy/=d;e.s.vx+=dx*f;e.s.vy+=dy*f;e.t.vx-=dx*f;e.t.vy-=dy*f;
  }}
  for(const n of nodes){{
    if(n===drag)continue;
    n.vx*=0.82;n.vy*=0.82;n.x+=n.vx;n.y+=n.vy;
    n.x=Math.max(n.rad+10,Math.min(W-n.rad-10,n.x));
    n.y=Math.max(n.rad+10,Math.min(H-n.rad-10,n.y));
  }}
}}
function draw(){{
  ctx.clearRect(0,0,W,H);
  const focus=drag||hover;
  const nb=new Set();
  if(focus)edges.forEach(e=>{{if(e.s===focus)nb.add(e.t);if(e.t===focus)nb.add(e.s);}});
  for(const e of edges){{
    const hi=focus&&(e.s===focus||e.t===focus);
    ctx.strokeStyle=hi?"#58a6ffcc":(focus?"#21262d66":"#30363daa");
    ctx.lineWidth=hi?2:1;
    ctx.beginPath();ctx.moveTo(e.s.x,e.s.y);ctx.lineTo(e.t.x,e.t.y);ctx.stroke();
  }}
  for(const n of nodes){{
    const dim=focus&&n!==focus&&!nb.has(n);
    ctx.globalAlpha=dim?0.22:1;
    const col=PAL[n.g%PAL.length];
    ctx.beginPath();ctx.arc(n.x,n.y,n.rad,0,Math.PI*2);ctx.fillStyle=col;ctx.fill();
    if(n===focus){{ctx.lineWidth=2.5;ctx.strokeStyle="#fff";ctx.stroke();}}
    ctx.fillStyle="#e6edf3";ctx.font="10px ui-monospace,monospace";ctx.textAlign="center";
    ctx.fillText(n.label,n.x,n.y+n.rad+11);
    ctx.globalAlpha=1;
  }}
}}
function pick(x,y){{for(let i=nodes.length-1;i>=0;i--){{const n=nodes[i];if((x-n.x)**2+(y-n.y)**2<=(n.rad+6)**2)return n;}}return null;}}
cv.addEventListener("mousemove",e=>{{
  const r=cv.getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;
  if(drag){{drag.x=x;drag.y=y;drag.vx=0;drag.vy=0;}}
  else{{hover=pick(x,y);tip.textContent=hover?hover.id+" (arraste p/ mover)":"Passe o mouse ou arraste os nós ({len(net_nodes)} nós, {len(net_edges)} conexões)";}}
}});
cv.addEventListener("mousedown",e=>{{const r=cv.getBoundingClientRect();drag=pick(e.clientX-r.left,e.clientY-r.top);}});
window.addEventListener("mouseup",()=>drag=null);
function loop(){{step();draw();requestAnimationFrame(loop);}}loop();
</script>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _valid_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        return host in {
            f"127.0.0.1:{PORT}", f"localhost:{PORT}", f"[::1]:{PORT}",
            "127.0.0.1", "localhost", "[::1]",
        }

    def _valid_origin(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        if not origin:
            return True
        return origin in {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"}

    def _authorized(self, qs: dict) -> bool:
        if not REQUIRE_AUTH:
            return True
        supplied = (self.headers.get("X-CodeMap-Token") or "").strip()
        if not supplied:
            auth = (self.headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
        if not supplied and qs.get("token"):
            supplied = qs["token"][0].strip()
        return bool(supplied) and hmac.compare_digest(supplied, AUTH_TOKEN)

    def send_text(self, code: int, body: str, ctype="text/plain; charset=utf-8", extra_headers=None):
        if ctype.startswith("text/plain"):
            body = redact_secrets(body)
        data = body.encode("utf-8", errors="replace")
        use_gz = "gzip" in (self.headers.get("Accept-Encoding") or "") and len(data) > 512
        if use_gz:
            data = gzip.compress(data, compresslevel=6)
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if use_gz:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _reject_method(self):
        self.send_text(405, "ERROR: method not allowed")

    do_PUT = do_DELETE = do_PATCH = _reject_method

    def do_POST(self):
        if not self._valid_host() or not self._valid_origin():
            return self.send_text(403, "ERROR: forbidden host or origin")
        if not allow_rate():
            return self.send_text(429, "ERROR: rate limit exceeded")
        u = urlparse(self.path)
        if u.path != "/state":
            return self.send_text(405, "ERROR: method not allowed")
        qs = parse_qs(u.query)
        if not self._authorized(qs):
            return self.send_text(401, "ERROR: unauthorized")
        root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
        if not root:
            return self.send_text(403, "ERROR: root not allowed or not found")
        length = safe_int(self.headers.get("Content-Length", "0"), 0, 0, MAX_STATE_BYTES + 1)
        if length <= 0 or length > MAX_STATE_BYTES:
            return self.send_text(413, "ERROR: payload size invalid")
        if not REQ_SEM.acquire(blocking=False):
            return self.send_text(503, "ERROR: server busy")
        try:
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(payload, dict):
                return self.send_text(400, "ERROR: expected JSON object")
            set_project_state(root, payload)
            return self.send_text(200, json.dumps({"ok": True}), "application/json")
        except ValueError:
            return self.send_text(400, "ERROR: invalid JSON")
        finally:
            REQ_SEM.release()

    def do_GET(self):
        if not self._valid_host() or not self._valid_origin():
            return self.send_text(403, "ERROR: forbidden host or origin")
        if not allow_rate():
            return self.send_text(429, "ERROR: rate limit exceeded")
        if not REQ_SEM.acquire(blocking=False):
            return self.send_text(503, "ERROR: server busy")
        try:
            self._handle_get()
        finally:
            REQ_SEM.release()

    def _handle_get(self):
        global CALL_COUNT
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        p = u.path
        if p == "/health":
            with CACHE_LOCK:
                c_entries = len(CACHE)
            with COUNT_LOCK:
                calls = CALL_COUNT
            return self.send_text(
                200,
                json.dumps({
                    "ok": True, "version": "3.0", "port": PORT,
                    "pagerank": HAS_NX, "uptime_s": round(time.time() - START_TS, 1),
                    "calls_since_compact": calls, "compact_every": COMPACT_EVERY,
                    "cache_entries": c_entries, "auth": REQUIRE_AUTH,
                }),
                "application/json",
            )
        if not self._authorized(qs):
            return self.send_text(401, "ERROR: unauthorized")
        if p == "/ui":
            default_root = ALLOWED_ROOTS[0] if ALLOWED_ROOTS else os.getcwd()
            root = resolve_allowed_root(qs.get("root", [default_root])[0])
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            csp = (
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                "form-action 'self'; frame-ancestors 'none'"
            )
            return self.send_text(200, render_ui_html(root), "text/html; charset=utf-8", {"Content-Security-Policy": csp})
        if p == "/map":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            budget = safe_int(qs.get("budget", ["600"])[0], 600, 80, 8000)
            mode = qs.get("mode", ["ultra"])[0]
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            g = load_graph(root)
            body = build_graph_map(root, g, budget, mode) if g is not None else build_ast_map(root, budget, mode)
            return self.send_text(200, maybe_remind_compact(body))
        if p == "/context":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            q = qs.get("q", [""])[0]
            budget = safe_int(qs.get("budget", ["900"])[0], 900, 80, 8000)
            mode = qs.get("mode", ["ultra"])[0]
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            return self.send_text(200, maybe_remind_compact(build_context_bundle(root, q, budget, mode)))
        if p == "/refs":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            sym = qs.get("sym", [""])[0].strip()
            budget = safe_int(qs.get("budget", ["450"])[0], 450, 80, 8000)
            mode = qs.get("mode", ["ultra"])[0]
            if not root or not sym:
                return self.send_text(400, "ERROR: need allowed root and sym")
            return self.send_text(200, maybe_remind_compact(find_refs(root, sym, budget, mode)))
        if p == "/query":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            q = qs.get("q", [""])[0]
            budget = safe_int(qs.get("budget", ["400"])[0], 400, 80, 8000)
            mode = qs.get("mode", ["ultra"])[0]
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            return self.send_text(200, maybe_remind_compact(query_project(root, q, budget, mode)))
        if p == "/compact":
            with COUNT_LOCK:
                CALL_COUNT = 0
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            q = qs.get("q", [""])[0]
            budget = safe_int(qs.get("budget", ["250"])[0], 250, 80, 4000)
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            return self.send_text(200, compact_summary(root, q, budget))
        if p == "/file":
            fpath = resolve_allowed_file(qs.get("path", [""])[0])
            if not fpath:
                return self.send_text(403, "ERROR: file not allowed or not found")
            start = safe_int(qs.get("start", ["1"])[0], 1, 1, 10_000_000)
            end = safe_int(qs.get("end", [str(start + 79)])[0], start + 79, start, start + 149)
            return self.send_text(200, maybe_remind_compact(read_slice(fpath, start, end)))
        if p == "/symbol":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            sym = qs.get("sym", [""])[0].strip()
            budget = safe_int(qs.get("budget", ["450"])[0], 450, 80, 4000)
            if not root or not sym:
                return self.send_text(400, "ERROR: need allowed root and sym")
            return self.send_text(200, maybe_remind_compact(extract_symbol(root, sym, budget)))
        if p == "/deps":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            farg = qs.get("file", [""])[0].strip()
            budget = safe_int(qs.get("budget", ["300"])[0], 300, 80, 2000)
            if not root or not farg:
                return self.send_text(400, "ERROR: need allowed root and file")
            return self.send_text(200, maybe_remind_compact(file_deps(root, farg, budget)))
        if p == "/delta":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            budget = safe_int(qs.get("budget", ["500"])[0], 500, 80, 4000)
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            return self.send_text(200, maybe_remind_compact(git_delta(root, budget)))
        if p == "/state":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            return self.send_text(200, get_project_state(root))
        if p == "/refresh":
            root = resolve_allowed_root(qs.get("root", [""])[0] or (ALLOWED_ROOTS[0] if ALLOWED_ROOTS else ""))
            if not root:
                return self.send_text(403, "ERROR: root not allowed or not found")
            with CACHE_LOCK:
                for k in [k for k in CACHE if k[0] == root]:
                    del CACHE[k]
            if qs.get("graphify", ["0"])[0] == "1":
                subprocess.Popen(
                    ["graphify", "update", root],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            return self.send_text(200, json.dumps({"ok": True, "cleared": os.path.basename(root)}), "application/json")
        return self.send_text(
            404,
            "Endpoints: /health, /map, /context, /symbol, /deps, /delta, /state, /refs, /query, /compact, /file, /refresh, /ui",
        )


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"codemap-api v3.0 listening on http://{HOST}:{PORT} (pagerank={HAS_NX}, auth={REQUIRE_AUTH}, roots={len(ALLOWED_ROOTS)})", flush=True)
    srv.serve_forever()
