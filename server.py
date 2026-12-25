#!/usr/bin/env python3
"""SAnalyzer loopback server: static assets + local API + MCP spawn + secret lifecycle.

Binds to 127.0.0.1 only. Every /api request requires the per-launch nonce and a valid
Host/Origin pair. Secrets are held in RAM by the custodian and wiped on close.
"""
import argparse
import atexit
import json
import os
import queue
import re
import secrets
import signal
import socket
import sys
import threading
import time
import traceback
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from export import export_bridge  # noqa: E402
from harness.audit import AuditLog  # noqa: E402
from harness.outer_harness import HarnessError, OuterHarness  # noqa: E402
from providers.adapters import provider_catalog, probe_local_endpoint  # noqa: E402
from security import loopback_guard as guard  # noqa: E402
from security.secret_custodian import SecretCustodian, shred_file, shred_tree  # noqa: E402

WEB_DIR = os.path.join(ROOT, "webcontent")
DATA_DIR = os.path.join(ROOT, "data")

MAX_UPLOAD_BYTES = 25 * 1024 * 1024
MAX_JSON_BYTES = 8 * 1024 * 1024
REPORT_FILE_RE = re.compile(r"^report_v(\d+)\.html$")

STATIC_ROUTES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}


class ApiError(Exception):
    def __init__(self, status, message):
        Exception.__init__(self, message)
        self.status = status


class ProgressHub(object):
    """Fan-out queue for Server-Sent Events (per-agent progress)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subscribers = []
        self._history = []
        self._seq = 0

    def subscribe(self):
        q = queue.Queue(maxsize=500)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            try:
                self._subscribers.remove(q)
            except ValueError:
                pass

    def emit(self, event):
        with self._lock:
            self._seq += 1
            payload = dict(event or {})
            payload["id"] = self._seq
            payload["at"] = time.strftime("%H:%M:%S")
            self._history.append(payload)
            if len(self._history) > 300:
                del self._history[:100]
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass


class App(object):
    def __init__(self, port, nonce, data_dir=None):
        self.port = port
        self.nonce = nonce
        self.data_dir = os.path.abspath(data_dir or DATA_DIR)
        self.uploads_dir = os.path.join(self.data_dir, "uploads")
        self.tmp_dir = os.path.join(self.data_dir, "tmp")
        self.reports_dir = os.path.join(self.data_dir, "reports")
        self.exports_dir = os.path.join(self.data_dir, "exports")
        for folder in (self.data_dir, self.uploads_dir, self.tmp_dir, self.reports_dir, self.exports_dir):
            os.makedirs(folder, exist_ok=True)
        self.shutting_down = False
        self._cleaned = False
        self.op_lock = threading.RLock()
        self.hub = ProgressHub()
        self.audit = AuditLog(os.path.join(self.data_dir, "audit.jsonl"))
        self.custodian = SecretCustodian(wrapped_key_path=os.path.join(self.data_dir, "secret.dpapi"))
        self.harness = OuterHarness(self.data_dir, self.custodian, self.audit, progress=self.hub.emit)
        self.evidence_count = 0
        self.audit.append("session", "server", "launch", {"port": port, "bind": "127.0.0.1"})

    # -- lifecycle ---------------------------------------------------------
    def start(self):
        self.harness.start()
        try:
            self.evidence_count = len(self.harness.evidence_all())
        except Exception:
            self.evidence_count = 0

    def shutdown_cleanup(self):
        if self._cleaned:
            return
        self._cleaned = True
        self.shutting_down = True
        try:
            self.custodian.wipe()
        except Exception:
            pass
        try:
            self.harness.close()
        except Exception:
            pass
        # Purge the per-session working directory (wipe-on-close).
        try:
            shred_tree(self.data_dir, keep=[os.path.join(self.data_dir, ".gitkeep")])
        except Exception:
            pass

    # -- helpers -----------------------------------------------------------
    def _audit(self, stage, actor, action, detail=None, outcome="ok"):
        try:
            return self.audit.append(stage, actor, action, detail or {}, outcome)
        except Exception:
            return None

    def count_temp_files(self):
        total = 0
        for folder in (self.uploads_dir, self.tmp_dir):
            if os.path.isdir(folder):
                for _base, _dirs, files in os.walk(folder):
                    total += len(files)
        return total

    def status(self):
        cust = self.custodian.status()
        report = self.harness.current_report or {}
        return {
            "ok": True,
            "tier": cust["tier"],
            "mode": cust["mode"],
            "provider": cust["provider"],
            "key_held": cust["key_held"],
            "key_fingerprint": cust["key_fingerprint"],
            "ram_locked": cust["ram_locked"],
            "local_endpoint": cust["local_endpoint"],
            "local_model": cust["local_model"],
            "nonce_active": True,
            "temp_files": self.count_temp_files(),
            "evidence_count": self.evidence_count,
            "analysis_done": self.harness.analysis_done,
            "findings_count": len(self.harness.findings or []),
            "report_version": report.get("version"),
            "cascade_level": self.harness.cascade_level,
            "providers": provider_catalog(),
            "engines": export_bridge.engine_availability(),
            "allow_mock": os.environ.get("SA_ALLOW_MOCK") == "1",
        }

    # -- secret gate -------------------------------------------------------
    def set_secret(self, payload):
        with self.op_lock:
            mode = str(payload.get("mode") or "").strip().lower()
            provider = str(payload.get("provider") or "").strip().lower()
            if mode == "local":
                endpoint = str(payload.get("endpoint") or "").strip() or None
                found_endpoint, found_model = probe_local_endpoint(endpoint)
                if not found_endpoint:
                    self.custodian.set_offline()
                    self._audit("secret", "operator", "secret_gate", {
                        "choice": "local", "result": "no endpoint found", "tier": 3,
                    }, outcome="fallback")
                    return {
                        "ok": True, "tier": 3, "mode": "offline",
                        "note": "No local keyless endpoint responded; running at cascade level 3 (rule-based).",
                        "status": self.custodian.status(),
                    }
                self.custodian.hold_local(found_endpoint, found_model)
                self._audit("secret", "operator", "secret_gate", {
                    "choice": "local", "endpoint": found_endpoint, "tier": 2,
                })
                return {
                    "ok": True, "tier": 2, "mode": "local", "provider": "Local endpoint",
                    "endpoint": found_endpoint, "model": found_model,
                    "status": self.custodian.status(),
                }
            if mode == "offline" or provider in ("", "offline", "none"):
                self.custodian.set_offline()
                self._audit("secret", "operator", "secret_gate", {"choice": "offline", "tier": 3})
                return {"ok": True, "tier": 3, "mode": "offline", "status": self.custodian.status()}
            catalog_keys = {p["key"] for p in provider_catalog()}
            if provider == "mock":
                if os.environ.get("SA_ALLOW_MOCK") != "1":
                    raise ApiError(400, "Unknown provider: mock")
            elif provider not in catalog_keys:
                raise ApiError(400, "Unknown provider: %s" % provider)
            key = payload.get("key")
            if not isinstance(key, str) or not key.strip():
                raise ApiError(400, "API key is required")
            try:
                self.custodian.hold_key(provider, key)
            except ValueError as exc:
                raise ApiError(400, str(exc))
            self._audit("secret", "operator", "secret_gate", {
                "choice": "hosted", "provider": provider, "tier": 1,
                "key_fingerprint": self.custodian.fingerprint(),
            })
            return {"ok": True, "tier": 1, "mode": "key", "provider": provider, "status": self.custodian.status()}

    # -- session hygiene ---------------------------------------------------
    def wipe_key(self, payload):
        with self.op_lock:
            if payload.get("confirm") is not True:
                raise ApiError(400, 'Confirmation required: {"confirm": true}')
            self.custodian.wipe()
            wrapped_removed = False
            wrapped = self.custodian._wrapped_path
            if wrapped and os.path.exists(wrapped):
                wrapped_removed = shred_file(wrapped)
            self._audit("session", "operator", "wipe_key", {"wrapped_removed": wrapped_removed})
            return {"ok": True, "wrapped_removed": wrapped_removed, "status": self.custodian.status()}

    def shred_temp(self, payload):
        with self.op_lock:
            if payload.get("confirm") is not True:
                raise ApiError(400, 'Confirmation required: {"confirm": true}')
            count = 0
            for folder in (self.tmp_dir, self.uploads_dir):
                count += shred_tree(folder)
            wrapped_removed = False
            wrapped = self.custodian._wrapped_path
            if wrapped and os.path.exists(wrapped):
                wrapped_removed = shred_file(wrapped)
            self._audit("session", "operator", "shred_temp", {
                "files_shredded": count, "wrapped_key_removed": wrapped_removed,
            })
            return {"ok": True, "files_shredded": count, "wrapped_key_removed": wrapped_removed}

    def total_reset(self, payload):
        with self.op_lock:
            if payload.get("confirm") != "RESET":
                raise ApiError(400, 'Typed confirmation "RESET" is required')
            self.custodian.total_reset()
            self.harness.reset()
            count = 0
            for folder in (self.tmp_dir, self.uploads_dir, self.reports_dir, self.exports_dir):
                count += shred_tree(folder)
            evidence_path = os.path.join(self.data_dir, "evidence.jsonl")
            if os.path.exists(evidence_path):
                shred_file(evidence_path)
            wrapped = self.custodian._wrapped_path
            if wrapped and os.path.exists(wrapped):
                shred_file(wrapped)
            self.evidence_count = 0
            self.audit.reset("operator", "total_reset")
            self.hub.emit({"stage": "session", "state": "reset",
                           "detail": "Total reset completed — credentials and working data wiped"})
            return {"ok": True, "files_shredded": count, "status": self.status()}

    # -- uploads / intake / analysis / report / export ----------------------
    def upload(self, filename, raw):
        with self.op_lock:
            if len(raw) > MAX_UPLOAD_BYTES:
                raise ApiError(413, "File exceeds the 25 MB upload cap")
            safe = re.sub(r"[^A-Za-z0-9_.\-]+", "_", os.path.basename(filename or "upload.bin")).strip("._")
            if not safe:
                safe = "upload.bin"
            stored = "%s_%s" % (secrets.token_hex(4), safe)
            path = os.path.join(self.uploads_dir, stored)
            with open(path, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            self._audit("intake", "operator", "upload", {"label": safe, "size": len(raw)})
            return {"ok": True, "path": path, "label": safe, "size": len(raw)}

    def intake(self, payload):
        with self.op_lock:
            sources = payload.get("sources")
            if not isinstance(sources, list) or not sources:
                raise ApiError(400, "Provide at least one source")
            normalized = []
            for src in sources[:60]:
                if not isinstance(src, dict):
                    raise ApiError(400, "Each source must be an object")
                src_type = str(src.get("type") or "").strip().lower()
                ref = str(src.get("ref") or "").strip()
                label = str(src.get("label") or "").strip() or None
                if src_type not in ("url", "file", "dir"):
                    raise ApiError(400, "Unsupported source type: %s" % src_type)
                if not ref:
                    raise ApiError(400, "Source reference is empty")
                if src_type == "url":
                    try:
                        guard.validate_url(ref)
                    except guard.GuardError as exc:
                        raise ApiError(400, "URL refused: %s" % exc)
                if src_type == "file":
                    try:
                        guard.confine_path([self.uploads_dir], ref, must_exist=True)
                    except guard.GuardError as exc:
                        raise ApiError(400, "File source must be a file uploaded through this session: %s" % exc)
                normalized.append({"type": src_type, "ref": ref, "label": label})
            manifest = self.harness.intake(normalized)
            self.evidence_count = manifest.get("total_evidence", self.evidence_count)
            return {"ok": True, "evidence_manifest": manifest}

    def analyze(self, payload):
        with self.op_lock:
            questions = payload.get("questions")
            if isinstance(questions, str):
                questions = [questions]
            if not isinstance(questions, list):
                questions = []
            modes = payload.get("modes")
            if not modes:
                modes = [payload.get("mode")] if payload.get("mode") else []
            if isinstance(modes, str):
                modes = [modes]
            oversight = payload.get("oversight") or []
            if not isinstance(oversight, list):
                oversight = []
            result = self.harness.analyze(questions, modes, oversight, payload.get("title"))
            return {
                "ok": True,
                "findings": result["findings"],
                "cascade_level": result["cascade_level"],
                "provider": result["provider"],
                "lenses": result["lenses"],
                "notes": result["notes"],
            }

    def report(self, payload):
        with self.op_lock:
            result = self.harness.build_report(payload.get("title"), payload.get("template") or "default")
            return self._report_payload(result["html"], result["report"], result["version"], result["filename"])

    def current_report(self):
        """Latest composed report (in-memory, or newest report_vN on disk) for UI hydration."""
        with self.op_lock:
            current = self.harness.current_report
            if current:
                return self._report_payload(current["html"], current["report"], current["version"], current["filename"])
            versions = self.harness.report_versions()
            if versions:
                latest = versions[0]["version"]
                data = self.harness.read_report(latest)
                if data and data.get("html"):
                    filename = data.get("filename") or ("report_v%d.html" % latest)
                    return self._report_payload(data["html"], data.get("report") or {}, latest, filename)
            return {"ok": True, "report": None}

    @staticmethod
    def _report_payload(html, report, version, filename):
        return {
            "ok": True,
            "report_html": html,
            "report": report,
            "version": version,
            "filename": filename,
            "url": "/api/reports/%s" % filename,
        }

    def export(self, payload):
        with self.op_lock:
            fmt = str(payload.get("format") or "").strip().lower()
            if fmt not in ("pdf", "docx"):
                raise ApiError(400, "format must be 'pdf' or 'docx'")
            engine = str(payload.get("engine") or "auto").strip().lower()
            if engine not in export_bridge.VALID_ENGINES:
                engine = "auto"
            html = payload.get("html")
            report_version = None
            name = payload.get("name")
            if html:
                if not isinstance(html, str):
                    raise ApiError(400, "html must be a string")
                name = name or "document"
            else:
                current = self.harness.current_report
                if not current:
                    raise ApiError(400, "No report has been built yet. Compose the report first.")
                html = current["html"]
                report_version = current["version"]
                name = name or ("saanalyzer-report-v%d" % report_version)
            result = self.harness.export(html, fmt, engine, name, report_version=report_version)
            result["ok"] = True
            result["download_url"] = "/api/download?file=%s" % urllib.parse.quote(result["filename"])
            return result


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SAnalyzer/1.0"

    def log_message(self, fmt, *args):
        pass

    @property
    def app(self):
        return self.server.app

    # -- guards & response helpers -----------------------------------------
    def _guard(self, need_nonce=True):
        host = self.headers.get("Host")
        if not guard.host_header_ok(host, self.app.port):
            raise ApiError(403, "Invalid Host header")
        if not guard.origin_ok(self.headers.get("Origin"), self.app.port):
            raise ApiError(403, "Invalid Origin header")
        if need_nonce:
            provided = self.headers.get("X-SA-Nonce")
            if not provided:
                params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                provided = (params.get("nonce") or [None])[0]
            if not guard.nonce_ok(provided, self.app.nonce):
                raise ApiError(403, "Missing or invalid session nonce")

    def _send(self, status, body, content_type, extra_headers=None, report_csp=False):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in guard.csp_headers(report=report_csp).items():
            self.send_header(key, value)
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _read_raw(self, max_bytes):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Invalid Content-Length")
        if length < 0:
            raise ApiError(400, "Invalid Content-Length")
        if length > max_bytes:
            raise ApiError(413, "Request body too large")
        return self.rfile.read(length) if length else b""

    def _read_json(self):
        raw = self._read_raw(MAX_JSON_BYTES)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ApiError(400, "Invalid JSON body")
        if not isinstance(data, dict):
            raise ApiError(400, "JSON body must be an object")
        return data

    # -- GET ---------------------------------------------------------------
    def do_GET(self):
        try:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            params = urllib.parse.parse_qs(parsed.query)
            if path in STATIC_ROUTES:
                self._guard(need_nonce=False)
                return self._serve_static(path)
            if path == "/api/stream":
                self._guard(need_nonce=True)
                return self._serve_stream()
            if path == "/api/session/status":
                self._guard()
                return self._json(self.app.status())
            if path == "/api/audit":
                self._guard()
                return self._get_audit(params)
            if path == "/api/audit/verify":
                self._guard()
                return self._json(self.app.audit.verify())
            if path == "/api/evidence":
                self._guard()
                return self._get_evidence(params)
            if path == "/api/reports/list":
                self._guard()
                return self._json({"ok": True, "versions": self.app.harness.report_versions()})
            if path == "/api/report/current":
                self._guard()
                return self._json(self.app.current_report())
            if path.startswith("/api/reports/"):
                self._guard()
                return self._serve_report(path[len("/api/reports/"):])
            if path == "/api/download":
                self._guard()
                return self._serve_download(params)
            raise ApiError(404, "Not found")
        except ApiError as exc:
            return self._safe_json({"ok": False, "error": str(exc)}, exc.status)
        except HarnessError as exc:
            return self._safe_json({"ok": False, "error": str(exc)}, 400)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            traceback.print_exc()
            return self._safe_json({"ok": False, "error": "Internal error: %s" % exc}, 500)

    def _safe_json(self, obj, status):
        if status >= 400:
            # The request body may not have been drained; do not reuse the connection.
            self.close_connection = True
        try:
            self._json(obj, status)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _serve_static(self, path):
        filename, ctype = STATIC_ROUTES[path]
        full = os.path.join(WEB_DIR, filename)
        if not os.path.isfile(full):
            return self._json({"ok": False, "error": "Asset missing: %s" % filename}, 404)
        with open(full, "rb") as fh:
            body = fh.read()
        self._send(200, body, ctype)

    def _serve_stream(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        for key, value in guard.csp_headers().items():
            self.send_header(key, value)
        self.end_headers()
        self.close_connection = True
        q = self.app.hub.subscribe()
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            last_write = time.time()
            while not self.app.shutting_down:
                try:
                    event = q.get(timeout=1.0)
                except queue.Empty:
                    if time.time() - last_write > 12:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        last_write = time.time()
                    continue
                payload = json.dumps(event, ensure_ascii=False)
                chunk = ("event: progress\ndata: %s\n\n" % payload).encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()
                last_write = time.time()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.app.hub.unsubscribe(q)

    def _get_audit(self, params):
        stage = (params.get("stage") or [None])[0]
        since = (params.get("since") or [None])[0]
        fmt = (params.get("format") or [""])[0].lower()
        records = self.app.audit.records(stage=stage if stage and stage != "all" else None, since=since)
        if fmt == "jsonl":
            lines = []
            for rec in records:
                lines.append(json.dumps(rec, ensure_ascii=True, separators=(",", ":")))
            body = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
            self._send(200, body, "application/jsonl; charset=utf-8", {
                "Content-Disposition": 'attachment; filename="sanalyzer-audit.jsonl"',
            })
            return
        self._json({"ok": True, "records": records, "count": len(records), "verify": self.app.audit.verify()})

    def _get_evidence(self, params):
        ids_raw = (params.get("ids") or [""])[0]
        evidence = self.app.harness.evidence_all()
        if ids_raw:
            wanted = {i.strip().upper() for i in ids_raw.split(",") if i.strip()}
            evidence = [rec for rec in evidence if rec.get("id") in wanted]
        self._json({"ok": True, "evidence": evidence, "count": len(evidence)})

    def _serve_report(self, name):
        name = urllib.parse.unquote(name)
        if not REPORT_FILE_RE.match(name):
            raise ApiError(404, "Report not found")
        full = os.path.join(self.app.reports_dir, name)
        if not os.path.isfile(full):
            raise ApiError(404, "Report not found")
        with open(full, "rb") as fh:
            body = fh.read()
        self._send(200, body, "text/html; charset=utf-8", report_csp=True)

    def _serve_download(self, params):
        name = os.path.basename((params.get("file") or [""])[0])
        inline = (params.get("inline") or [""])[0] == "1"
        if not name or name in (".", "..") or name.startswith("."):
            raise ApiError(400, "Invalid file name")
        full = None
        for folder in (self.app.exports_dir, self.app.reports_dir):
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate):
                full = candidate
                break
        if not full:
            raise ApiError(404, "File not found")
        with open(full, "rb") as fh:
            body = fh.read()
        lower = name.lower()
        if lower.endswith(".docx"):
            ctype = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        elif lower.endswith(".pdf"):
            ctype = "application/pdf"
        elif lower.endswith((".html", ".htm")):
            ctype = "text/html; charset=utf-8"
        elif lower.endswith(".jsonl"):
            ctype = "text/plain; charset=utf-8"
        else:
            ctype = "application/octet-stream"
        disposition = "inline" if (inline and lower.endswith((".html", ".htm"))) else "attachment"
        self._send(200, body, ctype, {
            "Content-Disposition": '%s; filename="%s"' % (disposition, name),
        }, report_csp=(inline and lower.endswith((".html", ".htm"))))

    # -- POST --------------------------------------------------------------
    def do_POST(self):
        try:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            routes = {
                "/api/session/secret": self._post_secret,
                "/api/upload": self._post_upload,
                "/api/intake": self._post_intake,
                "/api/analyze": self._post_analyze,
                "/api/report": self._post_report,
                "/api/export": self._post_export,
                "/api/session/wipe": self._post_wipe,
                "/api/session/reset": self._post_reset,
                "/api/session/shred": self._post_shred,
            }
            handler = routes.get(path)
            if not handler:
                raise ApiError(404, "Not found")
            self._guard()
            handler()
        except ApiError as exc:
            return self._safe_json({"ok": False, "error": str(exc)}, exc.status)
        except HarnessError as exc:
            return self._safe_json({"ok": False, "error": str(exc)}, 400)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            traceback.print_exc()
            return self._safe_json({"ok": False, "error": "Internal error: %s" % exc}, 500)

    def _post_secret(self):
        self._json(self.app.set_secret(self._read_json()))

    def _post_upload(self):
        raw = self._read_raw(MAX_UPLOAD_BYTES + 1)
        if len(raw) > MAX_UPLOAD_BYTES:
            raise ApiError(413, "File exceeds the 25 MB upload cap")
        filename = urllib.parse.unquote(self.headers.get("X-Filename") or "upload.bin")
        self._json(self.app.upload(filename, raw))

    def _post_intake(self):
        self._json(self.app.intake(self._read_json()))

    def _post_analyze(self):
        self._json(self.app.analyze(self._read_json()))

    def _post_report(self):
        self._json(self.app.report(self._read_json()))

    def _post_export(self):
        self._json(self.app.export(self._read_json()))

    def _post_wipe(self):
        self._json(self.app.wipe_key(self._read_json()))

    def _post_reset(self):
        self._json(self.app.total_reset(self._read_json()))

    def _post_shred(self):
        self._json(self.app.shred_temp(self._read_json()))


class AnalyzerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, app):
        ThreadingHTTPServer.__init__(self, addr, Handler)
        self.app = app


def pick_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def main():
    parser = argparse.ArgumentParser(description="SAnalyzer local loopback server")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--nonce", default="")
    parser.add_argument("--open", action="store_true", dest="open_browser")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--data-dir", default=os.environ.get("SA_DATA_DIR") or DATA_DIR)
    args = parser.parse_args()

    port = args.port or pick_free_port()
    nonce = args.nonce or secrets.token_urlsafe(24)
    app = App(port, nonce, data_dir=args.data_dir)
    app.start()
    server = AnalyzerServer(("127.0.0.1", port), app)
    url = "http://127.0.0.1:%d/?nonce=%s" % (port, urllib.parse.quote(nonce))

    sys.stdout.write(
        "\n  SAnalyzer — Harnessed Multi-Agent Security Analysis System\n"
        "  Local loopback server: http://127.0.0.1:%d/ (bound to 127.0.0.1 only)\n"
        "  Session URL (contains the per-launch nonce): %s\n"
        "  Press Ctrl+C to stop — the API key is wiped and ./data is purged on exit.\n\n" % (port, url)
    )
    sys.stdout.flush()

    def cleanup():
        app.shutdown_cleanup()

    atexit.register(cleanup)

    def on_signal(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, on_signal)
            except (ValueError, OSError):
                pass

    if args.open_browser and not args.no_browser:
        threading.Timer(0.7, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            server.server_close()
        except Exception:
            pass
        cleanup()


if __name__ == "__main__":
    main()
