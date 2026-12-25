"""Agent 1 — Intake & Evidence.

Turns raw references (URL, uploaded file, local code directory) into a normalised,
chunked and indexed evidence set. Every capability call goes through the MCP server
with the agent's inner-harness tool subset.
"""
import base64
import hashlib
import os
import re
import urllib.parse

from security import loopback_guard as guard

CODE_GLOB = ",".join([
    "*.py", "*.js", "*.mjs", "*.cjs", "*.jsx", "*.ts", "*.tsx", "*.java", "*.c", "*.h",
    "*.cpp", "*.cc", "*.hpp", "*.cs", "*.go", "*.rb", "*.php", "*.rs", "*.swift", "*.kt",
    "*.sh", "*.bash", "*.ps1", "*.sql", "*.html", "*.htm", "*.vue", "*.svelte", "*.json",
    "*.yaml", "*.yml", "*.toml", "*.ini", "*.cfg", "*.xml", "*.md", "*.txt", "*.env",
    "*.conf", "*.properties", "*.gradle", "*.groovy", "*.scala", "*.lua", "*.pl", "*.tf",
    "*.tfvars", "requirements*.txt", "package.json", "pom.xml", "go.mod", "Cargo.toml",
    "composer.json", "Gemfile", "Dockerfile", "Makefile",
])
MAX_FILES = 200
MAX_CHUNKS_PER_FILE = 25
MAX_TOTAL_CHUNKS = 1500
MAX_LINES_PER_FILE = 800


def _sha256(text):
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


class IntakeAgent(object):
    name = "intake"

    def __init__(self, outer):
        self.outer = outer

    def tool(self, name, args, timeout=180):
        return self.outer.call_tool("intake", name, args, timeout=timeout)

    # -- helpers ---------------------------------------------------------
    def _next_source_number(self):
        highest = 0
        for rec in self.outer.evidence_all():
            match = re.match(r"^SRC-(\d+)$", str(rec.get("source_id") or ""))
            if match:
                highest = max(highest, int(match.group(1)))
        return highest + 1

    def _section_for(self, text, headings, chunk_text=None):
        if not headings:
            return None
        if chunk_text:
            probe = chunk_text.strip()[:80]
            if probe:
                pos = text.find(probe)
                if pos >= 0:
                    best = None
                    for heading in headings:
                        htext = (heading.get("text") or "").strip()
                        if not htext:
                            continue
                        hpos = text.find(htext)
                        if 0 <= hpos <= pos and (best is None or hpos >= best[0]):
                            best = (hpos, htext)
                    if best:
                        return best[1]
        for heading in headings:
            htext = (heading.get("text") or "").strip()
            if htext and htext in text:
                return htext
        return None

    def _item(self, source_id, label, source_type, chunk):
        return {
            "source_id": source_id,
            "source_label": label,
            "source_type": source_type,
            "locator": chunk.get("locator") or {},
            "chunk_id": chunk.get("chunk_id") or "C-1",
            "text": chunk.get("text") or "",
        }

    def _chunk_parsed(self, parsed, source_id, label, source_type="document"):
        text = parsed.get("text") or ""
        if not text.strip():
            return []
        pages = parsed.get("pages") or []
        headings = parsed.get("headings") or []
        items = []
        if parsed.get("format") == "pdf" and pages and any(p.strip() for p in pages):
            for page_idx, page_text in enumerate(pages, start=1):
                if not page_text.strip():
                    continue
                locator = {"page": page_idx}
                section = self._section_for(page_text, headings)
                if section:
                    locator["section"] = section[:80]
                result = self.tool("chunk", {
                    "text": page_text, "strategy": "paragraph", "size": 1000,
                    "overlap": 120, "locator": locator,
                })
                for chunk in result.get("chunks", []):
                    items.append(self._item(source_id, label, source_type, chunk))
                    if len(items) >= MAX_TOTAL_CHUNKS:
                        return items
            return items
        result = self.tool("chunk", {
            "text": text, "strategy": "paragraph", "size": 1100, "overlap": 150,
        })
        for chunk in result.get("chunks", []):
            locator = dict(chunk.get("locator") or {})
            section = self._section_for(text, headings, chunk.get("text"))
            if section:
                locator["section"] = section[:80]
            items.append(self._item(source_id, label, source_type, {
                "chunk_id": chunk.get("chunk_id"), "locator": locator, "text": chunk.get("text"),
            }))
            if len(items) >= MAX_TOTAL_CHUNKS:
                break
        return items

    # -- per-source ingestion ---------------------------------------------
    def _ingest_url(self, source_id, label, url):
        fetched = self.tool("fetch_url", {"url": url, "timeout_s": 20})
        content_type = fetched.get("content_type") or "text/html; charset=utf-8"
        final_url = fetched.get("final_url") or url
        filename = os.path.basename(urllib.parse.urlsplit(final_url).path) or "url-document"
        if fetched.get("encoding") == "base64":
            b64 = fetched.get("body") or ""
        else:
            b64 = base64.b64encode((fetched.get("body") or "").encode("utf-8")).decode("ascii")
        parsed = self.tool("parse_document", {"bytes": b64, "mime": content_type, "filename": filename})
        return self._chunk_parsed(parsed, source_id, label, "url")

    def _ingest_file(self, source_id, label, ref):
        try:
            real = guard.confine_path([self.outer.data_dir], ref, must_exist=True)
        except guard.GuardError as exc:
            raise ValueError("File source refused: %s" % exc)
        if not os.path.isfile(real):
            raise ValueError("File source is not a regular file")
        parsed = self.tool("parse_document", {"path": real, "filename": label or os.path.basename(real)})
        return self._chunk_parsed(parsed, source_id, label or os.path.basename(real), "document")

    def _ingest_dir(self, source_id, label, ref):
        declared = self.outer.declare_root(ref)
        root = declared.get("root") if isinstance(declared, dict) else declared
        walked = self.tool("walk_dir", {
            "root": root, "glob": CODE_GLOB, "max_bytes": 512 * 1024, "max_files": MAX_FILES,
        })
        files = walked.get("files") or []
        items = []
        for file_info in files[:MAX_FILES]:
            try:
                read = self.tool("read_file", {
                    "path": file_info["path"], "start_line": 1, "end_line": MAX_LINES_PER_FILE,
                })
            except Exception:
                continue
            text = "\n".join(line["text"] for line in read.get("lines", []))
            if not text.strip():
                continue
            result = self.tool("chunk", {
                "text": text, "strategy": "lines", "size": 60, "overlap": 10,
                "locator": {"path": file_info.get("rel") or os.path.basename(file_info["path"]),
                            "lang": file_info.get("lang") or "text"},
            })
            for chunk in result.get("chunks", [])[:MAX_CHUNKS_PER_FILE]:
                items.append(self._item(source_id, label, "code", chunk))
                if len(items) >= MAX_TOTAL_CHUNKS:
                    return items
        return items

    # -- entry point -------------------------------------------------------
    def run(self, sources):
        manifest = {"sources": [], "evidence": []}
        next_number = self._next_source_number()
        for offset, source in enumerate(sources):
            source_id = "SRC-%d" % (next_number + offset)
            src_type = str(source.get("type") or "").lower()
            ref = str(source.get("ref") or "").strip()
            label = str(source.get("label") or ref or source_id).strip()
            entry = {
                "source_id": source_id, "type": src_type, "label": label,
                "status": "ok", "evidence_count": 0,
            }
            self.outer.emit("intake", "run", "%s · %s" % (source_id, label[:60]))
            try:
                if not ref:
                    raise ValueError("Source reference is empty")
                if src_type == "url":
                    items = self._ingest_url(source_id, label, ref)
                elif src_type == "file":
                    items = self._ingest_file(source_id, label, ref)
                elif src_type == "dir":
                    items = self._ingest_dir(source_id, label, ref)
                else:
                    raise ValueError("Unsupported source type: %s" % src_type)
                if not items:
                    raise ValueError("No extractable text (scanned or empty document; try OCR or re-exporting to PDF)")
                stored = self.tool("evidence_store", {"op": "put", "evidence": items})
                ids = stored.get("ids") or []
                for item, ev_id in zip(items, ids):
                    preview = item["text"][:280] + ("…" if len(item["text"]) > 280 else "")
                    manifest["evidence"].append({
                        "id": ev_id,
                        "source_id": source_id,
                        "source_label": label,
                        "source_type": src_type,
                        "locator": item.get("locator"),
                        "chunk_id": item.get("chunk_id"),
                        "hash": _sha256(item["text"]),
                        "text": preview,
                        "text_length": len(item["text"]),
                    })
                entry["evidence_count"] = len(ids)
                self.outer.audit("intake", "agent1", "source_ingested", {
                    "source_id": source_id, "type": src_type, "label": label, "evidence": len(ids),
                })
            except Exception as exc:
                reason = str(exc)[:200]
                entry["status"] = "skipped"
                entry["reason"] = reason
                self.outer.audit("intake", "agent1", "source_skipped", {
                    "source_id": source_id, "type": src_type, "label": label, "reason": reason,
                }, outcome="skipped")
                self.outer.emit("intake", "run", "%s · skipped — %s" % (label[:50], reason[:70]))
            manifest["sources"].append(entry)
        manifest["total_evidence"] = len(self.outer.evidence_all())
        return manifest
