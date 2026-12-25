"""MCP tool implementations (deterministic capability layer).

Side effects are limited to ./data and read-only access to operator-declared roots.
"""
import base64
import fnmatch
import hashlib
import json
import os
import re
import urllib.error
import urllib.request

from mcp import parsers, patterns
from security import loopback_guard as guard
from security.redaction import mask_snippet

MAX_DOC_BYTES = 25 * 1024 * 1024
MAX_FETCH_BYTES = 3 * 1024 * 1024
MAX_READ_BYTES = 2 * 1024 * 1024

IGNORE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "env",
    "dist", "build", ".idea", ".vscode", ".mypy_cache", ".pytest_cache", "target",
    "site-packages", ".tox", ".next", ".nuxt", "coverage",
}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".pdf", ".docx", ".xlsx",
    ".pptx", ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".exe", ".dll",
    ".so", ".dylib", ".pyc", ".pyo", ".class", ".jar", ".war", ".wasm", ".mp3", ".mp4",
    ".mov", ".avi", ".mkv", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".psd", ".sqlite",
    ".db", ".bin", ".o", ".a", ".lib", ".pdb", ".lock", ".map",
}
LANG_BY_EXT = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".java": "java",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp", ".cs": "csharp",
    ".go": "go", ".rb": "ruby", ".php": "php", ".rs": "rust", ".swift": "swift",
    ".kt": "kotlin", ".sh": "shell", ".bash": "shell", ".ps1": "powershell", ".sql": "sql",
    ".html": "html", ".htm": "html", ".css": "css", ".json": "json", ".yaml": "yaml",
    ".yml": "yaml", ".xml": "xml", ".md": "markdown", ".txt": "text", ".toml": "toml",
    ".ini": "ini", ".cfg": "ini", ".env": "dotenv",
}
STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "is", "are",
    "be", "as", "at", "by", "it", "this", "that", "from", "what", "how", "does", "do",
    "where", "when", "which", "who", "why", "could", "can", "should", "will", "would",
    "any", "all", "if", "its", "their", "there", "was", "were", "has", "have", "had",
    "not", "but", "into", "than", "then", "so", "such", "about",
}


class ToolError(Exception):
    """Raised for tool-level failures (returned to the client as isError)."""


def utc_now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def lang_for(path):
    name = os.path.basename(path)
    lower = name.lower()
    if lower in ("dockerfile", "makefile"):
        return "dockerfile" if lower == "dockerfile" else "makefile"
    _, ext = os.path.splitext(lower)
    return LANG_BY_EXT.get(ext, "text")


def _tokenize(text):
    lower = (text or "").lower()
    tokens = re.findall(r"[a-z0-9_]+", lower)
    tokens.extend(re.findall(r"[\u4e00-\u9fff]", lower))
    return [t for t in tokens if t and t not in STOPWORDS and len(t) > 1 or re.match(r"[\u4e00-\u9fff]", t)]


# ---------------------------------------------------------------------------
# Tool context: evidence store, declared roots
# ---------------------------------------------------------------------------

class ToolContext(object):
    def __init__(self, data_dir, checklists_dir, exports_dir=None):
        self.data_dir = os.path.abspath(data_dir)
        self.checklists_dir = os.path.abspath(checklists_dir)
        self.exports_dir = os.path.abspath(exports_dir or os.path.join(self.data_dir, "exports"))
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.exports_dir, exist_ok=True)
        self.evidence_path = os.path.join(self.data_dir, "evidence.jsonl")
        self.evidence = []
        self._by_id = {}
        self.declared_roots = []
        self._load_evidence()

    # -- roots ----------------------------------------------------------
    def add_root(self, root):
        if not isinstance(root, str) or not root.strip():
            raise ToolError("Root path is empty")
        candidate = os.path.abspath(root)
        if os.path.islink(candidate):
            raise ToolError("Symbolic-link roots are refused")
        if not os.path.isdir(candidate):
            raise ToolError("Root is not a directory: %s" % root)
        real = os.path.realpath(candidate)
        parts = [p for p in re.split(r"[\\/]+", real) if p]
        if len(parts) <= 1:
            raise ToolError("Refusing to declare a filesystem root as a read root")
        if real not in self.declared_roots:
            self.declared_roots.append(real)
        return real

    def clear_roots(self):
        self.declared_roots = []

    def read_roots(self):
        roots = list(self.declared_roots)
        if self.data_dir not in roots:
            roots.append(self.data_dir)
        return roots

    # -- evidence -------------------------------------------------------
    def _load_evidence(self):
        if not os.path.isfile(self.evidence_path):
            return
        try:
            with open(self.evidence_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        item = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(item, dict) and item.get("id") and item["id"] not in self._by_id:
                        self.evidence.append(item)
                        self._by_id[item["id"]] = item
        except OSError:
            pass

    def evidence_by_id(self, ev_id):
        return self._by_id.get(ev_id)

    def add_evidence(self, items):
        added = []
        with open(self.evidence_path, "a", encoding="utf-8") as fh:
            for item in items:
                text = item.get("text")
                if not isinstance(text, str) or not text.strip():
                    raise ToolError("Evidence item has no text")
                ev_id = "EV-%04d" % (len(self.evidence) + 1)
                record = {
                    "id": ev_id,
                    "source_id": item.get("source_id") or "SRC-0",
                    "source_label": item.get("source_label") or "",
                    "source_type": item.get("source_type") or "document",
                    "locator": item.get("locator") if item.get("locator") is not None else {},
                    "chunk_id": item.get("chunk_id") or "C-1",
                    "text": text,
                    "hash": sha256_hex(text),
                    "ingested_at": utc_now(),
                }
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
                self.evidence.append(record)
                self._by_id[ev_id] = record
                added.append(record)
            fh.flush()
            os.fsync(fh.fileno())
        return added

    def reset(self):
        self.clear_roots()
        self.evidence = []
        self._by_id = {}
        try:
            if os.path.isfile(self.evidence_path):
                with open(self.evidence_path, "w", encoding="utf-8") as fh:
                    fh.write("")
        except OSError:
            pass
        return {"ok": True}


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------

class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            guard.validate_url(newurl)
        except guard.GuardError as exc:
            raise urllib.error.URLError("redirect blocked: %s" % exc)
        return urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)


def tool_fetch_url(ctx, args):
    url = args.get("url")
    timeout = args.get("timeout_s", 15)
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = 15.0
    timeout = max(1.0, min(timeout, 60.0))
    try:
        guard.validate_url(url)
    except guard.GuardError as exc:
        raise ToolError("URL refused: %s" % exc)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    req = urllib.request.Request(url, headers={
        "User-Agent": "SAnalyzer/1.0 (local security review; declared-source fetch)",
        "Accept": "text/html,application/xhtml+xml,application/pdf,text/plain,*/*;q=0.5",
    })
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_FETCH_BYTES + 1)
            status = getattr(resp, "status", None) or getattr(resp, "code", 200) or 200
            final_url = resp.geturl()
            content_type = (resp.headers.get("Content-Type") or "application/octet-stream")
            charset = resp.headers.get_content_charset() or "utf-8"
    except urllib.error.HTTPError as exc:
        raise ToolError("HTTP %d fetching URL" % exc.code)
    except urllib.error.URLError as exc:
        raise ToolError("Fetch failed: %s" % (getattr(exc, "reason", exc),))
    except Exception as exc:
        raise ToolError("Fetch failed: %s" % exc)
    # Re-validate the final URL (redirect may end somewhere blocked).
    try:
        guard.validate_url(final_url)
    except guard.GuardError as exc:
        raise ToolError("Final URL refused: %s" % exc)
    truncated = len(raw) > MAX_FETCH_BYTES
    if truncated:
        raw = raw[:MAX_FETCH_BYTES]
    mime = content_type.split(";")[0].strip().lower()
    text_types = ("text/", "application/json", "application/xml", "application/xhtml", "application/javascript")
    if mime.startswith("text/") or any(t in mime for t in text_types):
        try:
            body = raw.decode(charset or "utf-8", errors="replace")
        except LookupError:
            body = raw.decode("utf-8", errors="replace")
        encoding = "text"
    else:
        body = base64.b64encode(raw).decode("ascii")
        encoding = "base64"
    return {
        "status": status,
        "content_type": content_type,
        "body": body,
        "encoding": encoding,
        "final_url": final_url,
        "truncated": truncated,
    }


def tool_parse_document(ctx, args):
    path = args.get("path")
    mime = args.get("mime")
    filename = args.get("filename")
    data = None
    if path:
        try:
            real = guard.confine_path(ctx.read_roots(), path, must_exist=True)
        except guard.GuardError as exc:
            raise ToolError(str(exc))
        if os.path.getsize(real) > MAX_DOC_BYTES:
            raise ToolError("Document exceeds the %d MB size cap" % (MAX_DOC_BYTES // (1024 * 1024)))
        with open(real, "rb") as fh:
            data = fh.read()
        filename = filename or os.path.basename(real)
    elif args.get("bytes") is not None:
        try:
            data = base64.b64decode(args["bytes"])
        except Exception:
            raise ToolError("Invalid base64 document bytes")
        if len(data) > MAX_DOC_BYTES:
            raise ToolError("Document exceeds the %d MB size cap" % (MAX_DOC_BYTES // (1024 * 1024)))
    else:
        raise ToolError("Provide either 'path' or 'bytes'")
    try:
        parsed = parsers.parse_document(data=data, mime=mime, filename=filename)
    except parsers.ParseError as exc:
        raise ToolError("Could not parse document: %s" % exc)
    except Exception as exc:
        raise ToolError("Could not parse document: %s" % exc)
    return {
        "text": parsed["text"],
        "pages": parsed["pages"],
        "headings": parsed["headings"],
        "format": parsed["format"],
        "filename": filename or "",
        "length": len(parsed["text"]),
    }


def _iter_text_files(ctx, root, glob_patterns, ignore, max_bytes, max_files):
    """Yield (abs_path, rel_path, size) for readable text files inside root."""
    root_real = os.path.realpath(root)
    pats = [p.strip() for p in (glob_patterns or "*").split(",") if p.strip()] or ["*"]
    ignore_set = set(IGNORE_DIRS) | set(ignore or [])
    count = 0
    for base, dirs, files in os.walk(root_real, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in ignore_set and not os.path.islink(os.path.join(base, d)))
        for name in sorted(files):
            if count >= max_files:
                return
            full = os.path.join(base, name)
            if os.path.islink(full):
                continue
            _, ext = os.path.splitext(name.lower())
            if ext in BINARY_EXTS:
                continue
            if not any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(name.lower(), p.lower()) for p in pats):
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > max_bytes:
                continue
            rel = os.path.relpath(full, root_real).replace("\\", "/")
            count += 1
            yield full, rel, size


def tool_walk_dir(ctx, args):
    root = args.get("root")
    try:
        root_real = guard.confined_walk(ctx.declared_roots, root, root)
    except guard.GuardError as exc:
        raise ToolError(str(exc))
    if not os.path.isdir(root_real):
        raise ToolError("Root is not a directory")
    glob_patterns = args.get("glob") or "*"
    ignore = args.get("ignore") or []
    try:
        max_bytes = int(args.get("max_bytes") or 512 * 1024)
    except (TypeError, ValueError):
        max_bytes = 512 * 1024
    max_files = int(args.get("max_files") or 600)
    files = []
    truncated = False
    for full, rel, size in _iter_text_files(ctx, root_real, glob_patterns, ignore, max_bytes, max_files):
        files.append({
            "path": full,
            "rel": rel,
            "size": size,
            "ext": os.path.splitext(rel)[1].lower(),
            "lang": lang_for(rel),
        })
    if len(files) >= max_files:
        truncated = True
    return {"root": root_real, "files": files, "count": len(files), "truncated": truncated}


def tool_read_file(ctx, args):
    path = args.get("path")
    start_line = args.get("start_line")
    end_line = args.get("end_line")
    try:
        real = guard.confine_path(ctx.read_roots(), path, must_exist=True)
    except guard.GuardError as exc:
        raise ToolError(str(exc))
    if not os.path.isfile(real):
        raise ToolError("Not a regular file")
    if os.path.getsize(real) > MAX_READ_BYTES:
        raise ToolError("File exceeds the read size cap")
    with open(real, "rb") as fh:
        head = fh.read(4096)
        if b"\x00" in head:
            raise ToolError("Binary file refused")
        fh.seek(0)
        data = fh.read()
    lines = parsers.decode_text(data).splitlines()
    total = len(lines)
    try:
        start = int(start_line) if start_line else 1
    except (TypeError, ValueError):
        start = 1
    try:
        end = int(end_line) if end_line else total
    except (TypeError, ValueError):
        end = total
    start = max(1, start)
    end = min(total, end)
    if end - start > 1000:
        end = start + 1000
    out = [{"n": idx, "text": lines[idx - 1]} for idx in range(start, end + 1)]
    return {"path": real, "lang": lang_for(real), "lines": out, "total_lines": total}


def _split_long(text, size, overlap):
    size = max(80, int(size))
    overlap = max(0, min(int(overlap), size // 2))
    step = max(1, size - overlap)
    pieces = []
    start = 0
    while start < len(text):
        piece = text[start:start + size]
        if not piece:
            break
        pieces.append(piece)
        if start + size >= len(text):
            break
        start += step
    return pieces


def _chunk_paragraphs(text, size, overlap):
    size = max(160, int(size))
    overlap = max(0, min(int(overlap), size // 3))
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text or "") if p.strip()]
    chunks = []
    current = ""
    for para in paragraphs:
        if len(para) > size:
            if current:
                chunks.append(current)
                current = ""
            chunks.extend(_split_long(para, size, overlap))
            continue
        if current and len(current) + 2 + len(para) > size:
            chunks.append(current)
            tail = current[-overlap:] if overlap else ""
            current = (tail + "\n\n" + para).strip() if tail else para
        else:
            current = (current + "\n\n" + para).strip() if current else para
    if current:
        chunks.append(current)
    return chunks


def tool_chunk(ctx, args):
    text = args.get("text") or ""
    strategy = (args.get("strategy") or "paragraph").lower()
    size = args.get("size") or 1200
    overlap = args.get("overlap")
    if overlap is None:
        overlap = 150
    base_locator = args.get("locator")
    base_dict = dict(base_locator) if isinstance(base_locator, dict) else (
        {"section": base_locator} if base_locator else {})
    chunks = []
    if strategy == "lines":
        size_lines = max(5, int(size if size and size < 1000 else 60))
        overlap_lines = max(0, int(overlap if overlap and overlap < size_lines else 10))
        lines = text.split("\n")
        step = max(1, size_lines - overlap_lines)
        start = 0
        while start < len(lines):
            end = min(len(lines), start + size_lines)
            body = "\n".join(lines[start:end]).strip()
            if body:
                loc = dict(base_dict)
                loc["line_start"] = start + 1
                loc["line_end"] = end
                chunks.append({"locator": loc, "text": body})
            if end >= len(lines):
                break
            start += step
    else:
        parts = _chunk_paragraphs(text, size, overlap)
        for idx, part in enumerate(parts):
            loc = dict(base_dict)
            loc["part"] = idx + 1
            chunks.append({"locator": loc, "text": part})
    out = []
    for idx, item in enumerate(chunks):
        out.append({"chunk_id": "C-%d" % (idx + 1), "locator": item["locator"], "text": item["text"]})
    return {"chunks": out, "count": len(out)}


def tool_evidence_store(ctx, args):
    op = (args.get("op") or "list").lower()
    if op == "put":
        items = args.get("evidence")
        if items is None:
            items = [args]
        if isinstance(items, dict):
            items = [items]
        if not isinstance(items, list) or not items:
            raise ToolError("evidence_store put requires at least one evidence item")
        added = ctx.add_evidence(items)
        return {
            "ids": [item["id"] for item in added],
            "count": len(added),
            "ack": True,
        }
    if op == "get":
        ids = args.get("ids")
        if ids is None:
            if args.get("id"):
                ids = [args["id"]]
            else:
                ids = []
        if isinstance(ids, str):
            ids = [ids]
        found = []
        missing = []
        for ev_id in ids:
            rec = ctx.evidence_by_id(ev_id)
            if rec:
                found.append(rec)
            else:
                missing.append(ev_id)
        return {"evidence": found, "missing": missing, "count": len(found)}
    if op == "list":
        full = args.get("full", True)
        if full:
            items = list(ctx.evidence)
        else:
            items = []
            for rec in ctx.evidence:
                items.append({
                    "id": rec["id"],
                    "source_id": rec["source_id"],
                    "source_label": rec["source_label"],
                    "source_type": rec.get("source_type", "document"),
                    "locator": rec.get("locator"),
                    "chunk_id": rec.get("chunk_id"),
                    "hash": rec.get("hash"),
                    "text_preview": mask_snippet(rec.get("text", ""), 200),
                })
        return {"evidence": items, "count": len(items)}
    raise ToolError("Unknown evidence_store op: %s" % op)


def tool_retrieve(ctx, args):
    query = args.get("query") or ""
    try:
        top_k = int(args.get("top_k") or 6)
    except (TypeError, ValueError):
        top_k = 6
    top_k = max(1, min(top_k, 25))
    q_tokens = _tokenize(query)
    if not q_tokens or not ctx.evidence:
        return {"results": [], "count": 0}
    # Document frequency across evidence chunks
    doc_tokens = []
    df = {}
    for rec in ctx.evidence:
        toks = _tokenize(rec.get("text", ""))
        doc_tokens.append(toks)
        for tok in set(toks):
            df[tok] = df.get(tok, 0) + 1
    n_docs = len(ctx.evidence)
    q_set = set(q_tokens)
    scored = []
    for rec, toks in zip(ctx.evidence, doc_tokens):
        if not toks:
            continue
        tf = {}
        for tok in toks:
            tf[tok] = tf.get(tok, 0) + 1
        length = len(toks)
        score = 0.0
        for term in q_set:
            count = tf.get(term, 0)
            if not count:
                continue
            idf = 1.0 + (n_docs - df.get(term, 0) + 0.5) / (df.get(term, 0) + 0.5)
            score += idf * (count ** 0.5) / (length ** 0.5)
        if score > 0:
            scored.append((score, rec["id"], rec))
    scored.sort(key=lambda t: (-t[0], t[1]))
    results = []
    for score, _ev_id, rec in scored[:top_k]:
        results.append({
            "id": rec["id"],
            "score": round(score, 4),
            "text": rec.get("text", ""),
            "locator": rec.get("locator"),
            "source_id": rec.get("source_id"),
            "source_label": rec.get("source_label"),
        })
    return {"results": results, "count": len(results)}


def tool_checklist(ctx, args):
    mode = (args.get("mode") or "").strip().lower()
    if mode not in ("procedural", "system", "code"):
        raise ToolError("Unknown lens: %s" % mode)
    path = os.path.join(ctx.checklists_dir, mode + ".json")
    if not os.path.isfile(path):
        raise ToolError("Checklist file missing: %s" % mode)
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data


def tool_pattern_scan(ctx, args):
    text = args.get("text") or ""
    ruleset = args.get("ruleset") or "code"
    hits = patterns.scan(text, ruleset)
    return {"hits": hits, "count": len(hits), "ruleset": ruleset}


def tool_grep(ctx, args):
    pattern = args.get("pattern")
    if not pattern:
        raise ToolError("grep requires a pattern")
    try:
        regex = re.compile(pattern, 0 if args.get("case_sensitive") else re.IGNORECASE)
    except re.error as exc:
        raise ToolError("Invalid regex: %s" % exc)
    path_glob = args.get("path_glob") or "*"
    try:
        max_hits = int(args.get("max_hits") or 50)
    except (TypeError, ValueError):
        max_hits = 50
    max_hits = max(1, min(max_hits, 500))
    hits = []
    for root in ctx.declared_roots:
        for full, rel, _size in _iter_text_files(ctx, root, path_glob, [], 512 * 1024, 600):
            try:
                with open(full, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            text = parsers.decode_text(data)
            for idx, line in enumerate(text.split("\n"), start=1):
                if regex.search(line):
                    hits.append({"path": full, "rel": rel, "line": idx, "text": mask_snippet(line, 200)})
                    if len(hits) >= max_hits:
                        return {"hits": hits, "count": len(hits), "truncated": True}
    return {"hits": hits, "count": len(hits), "truncated": False}


DEFAULT_TAINT_SOURCE = r"request\.(?:args|form|GET|POST|json|query|params)|input\s*\(|sys\.argv|req\.(?:query|body|params)|location\.(?:search|hash)"
DEFAULT_TAINT_SINK = r"\b(?:eval|exec|os\.system|subprocess\.|execute\s*\(|open\s*\(|send_file|render_template_string|innerHTML|write\s*\()"


def tool_trace_taint(ctx, args):
    source_pat = args.get("source") or DEFAULT_TAINT_SOURCE
    sink_pat = args.get("sink") or DEFAULT_TAINT_SINK
    path_glob = args.get("path_glob") or "*"
    try:
        src_re = re.compile(source_pat)
        sink_re = re.compile(sink_pat)
    except re.error as exc:
        raise ToolError("Invalid regex: %s" % exc)
    try:
        max_hits = int(args.get("max_hits") or 10)
    except (TypeError, ValueError):
        max_hits = 10
    flows = []
    for root in ctx.declared_roots:
        for full, rel, _size in _iter_text_files(ctx, root, path_glob, [], 512 * 1024, 600):
            try:
                with open(full, "rb") as fh:
                    text = parsers.decode_text(fh.read())
            except OSError:
                continue
            lines = text.split("\n")
            sources = [(i + 1, ln) for i, ln in enumerate(lines) if src_re.search(ln)]
            sinks = [(i + 1, ln) for i, ln in enumerate(lines) if sink_re.search(ln)]
            if not sources or not sinks:
                continue
            for s_line, s_text in sources[:5]:
                for k_line, k_text in sinks[:5]:
                    flow = [
                        {"path": full, "line": s_line, "text": mask_snippet(s_text, 160)},
                        {"path": full, "line": k_line, "text": mask_snippet(k_text, 160)},
                    ]
                    if len({s_line, k_line}) == 1:
                        flow = flow[:1]
                    flows.append({"path": full, "rel": rel, "line": k_line, "flow": flow,
                                  "source_line": s_line, "sink_line": k_line})
                    if len(flows) >= max_hits:
                        return {"flows": flows, "count": len(flows), "truncated": True}
    return {"flows": flows, "count": len(flows), "truncated": False}


def tool_report_build(ctx, args):
    from harness.report_template import build_report
    findings = args.get("findings") or []
    meta = args.get("meta") or {}
    questions = args.get("questions") or []
    lenses = args.get("lenses") or ([meta["lens"]] if meta.get("lens") else ["procedural"])
    result = build_report(
        findings=findings,
        evidence=list(ctx.evidence),
        questions=questions,
        lenses=lenses,
        meta=meta,
    )
    return result


def tool_export_pdf_docx(ctx, args):
    from export import export_bridge
    html = args.get("html")
    if not html:
        raise ToolError("export requires HTML content")
    fmt = (args.get("format") or "pdf").lower()
    engine = (args.get("engine") or "auto").lower()
    name = args.get("name") or "report"
    result = export_bridge.export_document(html, fmt, engine, ctx.exports_dir, name=name)
    return result


TOOL_HANDLERS = {
    "fetch_url": tool_fetch_url,
    "parse_document": tool_parse_document,
    "walk_dir": tool_walk_dir,
    "read_file": tool_read_file,
    "chunk": tool_chunk,
    "evidence_store": tool_evidence_store,
    "retrieve": tool_retrieve,
    "checklist": tool_checklist,
    "pattern_scan": tool_pattern_scan,
    "grep": tool_grep,
    "trace_taint": tool_trace_taint,
    "report_build": tool_report_build,
    "export_pdf_docx": tool_export_pdf_docx,
}


def _schema(props, required=None):
    return {"type": "object", "properties": props, "required": required or []}


TOOL_SPECS = [
    {
        "name": "fetch_url",
        "description": "Fetch an operator-supplied http/https URL (SSRF-guarded, size-capped).",
        "inputSchema": _schema({
            "url": {"type": "string"},
            "timeout_s": {"type": "number"},
        }, ["url"]),
    },
    {
        "name": "parse_document",
        "description": "Parse a document (PDF text layer, DOCX, HTML, TXT, MD) into plain text.",
        "inputSchema": _schema({
            "path": {"type": "string"},
            "bytes": {"type": "string", "description": "base64 document bytes"},
            "mime": {"type": "string"},
            "filename": {"type": "string"},
        }),
    },
    {
        "name": "walk_dir",
        "description": "Walk a declared read-only directory root and list text/code files.",
        "inputSchema": _schema({
            "root": {"type": "string"},
            "glob": {"type": "string"},
            "ignore": {"type": "array", "items": {"type": "string"}},
            "max_bytes": {"type": "integer"},
        }, ["root"]),
    },
    {
        "name": "read_file",
        "description": "Read lines from a file inside a declared read-only root.",
        "inputSchema": _schema({
            "path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
        }, ["path"]),
    },
    {
        "name": "chunk",
        "description": "Split text into overlapping, locator-tagged chunks.",
        "inputSchema": _schema({
            "text": {"type": "string"},
            "strategy": {"type": "string", "enum": ["paragraph", "lines"]},
            "size": {"type": "integer"},
            "overlap": {"type": "integer"},
            "locator": {"type": "object"},
        }, ["text"]),
    },
    {
        "name": "evidence_store",
        "description": "Persist, fetch or list evidence records (EV-####) in the local store.",
        "inputSchema": _schema({
            "op": {"type": "string", "enum": ["put", "get", "list"]},
            "evidence": {"type": "array", "items": {"type": "object"}},
            "id": {"type": "string"},
            "ids": {"type": "array", "items": {"type": "string"}},
            "full": {"type": "boolean"},
        }),
    },
    {
        "name": "retrieve",
        "description": "Rank evidence chunks against a query with a deterministic TF-IDF scorer.",
        "inputSchema": _schema({
            "query": {"type": "string"},
            "top_k": {"type": "integer"},
        }, ["query"]),
    },
    {
        "name": "checklist",
        "description": "Return the review checklist for a lens (procedural, system, code).",
        "inputSchema": _schema({"mode": {"type": "string"}}, ["mode"]),
    },
    {
        "name": "pattern_scan",
        "description": "Scan text with a deterministic security pattern ruleset.",
        "inputSchema": _schema({
            "text": {"type": "string"},
            "ruleset": {"type": "string"},
        }, ["text"]),
    },
    {
        "name": "grep",
        "description": "Regex search across declared read-only roots.",
        "inputSchema": _schema({
            "pattern": {"type": "string"},
            "path_glob": {"type": "string"},
            "max_hits": {"type": "integer"},
        }, ["pattern"]),
    },
    {
        "name": "trace_taint",
        "description": "Heuristic single-file taint trace from source pattern to sink pattern.",
        "inputSchema": _schema({
            "source": {"type": "string"},
            "sink": {"type": "string"},
            "path_glob": {"type": "string"},
        }),
    },
    {
        "name": "report_build",
        "description": "Build the report HTML/JSON from verified findings and the evidence store.",
        "inputSchema": _schema({
            "findings": {"type": "array", "items": {"type": "object"}},
            "template": {"type": "string"},
            "questions": {"type": "array", "items": {"type": "string"}},
            "lenses": {"type": "array", "items": {"type": "string"}},
            "meta": {"type": "object"},
        }, ["findings"]),
    },
    {
        "name": "export_pdf_docx",
        "description": "Export report HTML to PDF or DOCX using the WPS -> Spire -> print / pure-Python OOXML cascade.",
        "inputSchema": _schema({
            "html": {"type": "string"},
            "format": {"type": "string", "enum": ["pdf", "docx"]},
            "engine": {"type": "string", "enum": ["auto", "print", "spire", "wps"]},
            "name": {"type": "string"},
        }, ["html", "format"]),
    },
]
