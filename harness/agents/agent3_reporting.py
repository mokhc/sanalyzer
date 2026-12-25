"""Agent 3 — Reporting.

Composes the deliverable (report_build), saves a new report version
(report_vN.html / report_vN.json) without mutating earlier versions, and exports
through the export cascade (export_pdf_docx). All tool calls go through MCP.
"""
import json
import os
import re


class ReportingAgent(object):
    name = "reporting"

    def __init__(self, outer):
        self.outer = outer

    def tool(self, name, args, timeout=180):
        return self.outer.call_tool("reporting", name, args, timeout=timeout)

    # -- versioning ----------------------------------------------------------
    @property
    def reports_dir(self):
        return os.path.join(self.outer.data_dir, "reports")

    def next_version(self):
        os.makedirs(self.reports_dir, exist_ok=True)
        highest = 0
        pattern = re.compile(r"^report_v(\d+)\.html$")
        for name in os.listdir(self.reports_dir):
            match = pattern.match(name)
            if match:
                highest = max(highest, int(match.group(1)))
        return highest + 1

    def list_versions(self):
        os.makedirs(self.reports_dir, exist_ok=True)
        versions = []
        pattern = re.compile(r"^report_v(\d+)\.html$")
        for name in sorted(os.listdir(self.reports_dir)):
            match = pattern.match(name)
            if match:
                versions.append({"version": int(match.group(1)), "filename": name})
        versions.sort(key=lambda v: v["version"], reverse=True)
        return versions

    def read_version(self, version):
        path_html = os.path.join(self.reports_dir, "report_v%d.html" % int(version))
        path_json = os.path.join(self.reports_dir, "report_v%d.json" % int(version))
        if not os.path.isfile(path_html):
            return None
        with open(path_html, "r", encoding="utf-8") as fh:
            html = fh.read()
        report = None
        if os.path.isfile(path_json):
            try:
                with open(path_json, "r", encoding="utf-8") as fh:
                    report = json.load(fh)
            except (ValueError, OSError):
                report = None
        return {"version": int(version), "filename": os.path.basename(path_html), "html": html, "report": report}

    # -- build ---------------------------------------------------------------
    def build(self, findings, questions, lenses, meta):
        version = self.next_version()
        meta = dict(meta or {})
        meta["version"] = version
        result = self.tool("report_build", {
            "findings": findings,
            "questions": questions,
            "lenses": lenses,
            "meta": meta,
            "template": "default",
        }, timeout=120)
        html = result.get("html") or ""
        report = result.get("report") or {}
        if not html:
            raise RuntimeError("Report builder returned empty HTML")
        os.makedirs(self.reports_dir, exist_ok=True)
        os.makedirs(os.path.join(self.reports_dir, "exports"), exist_ok=True)
        filename = "report_v%d.html" % version
        with open(os.path.join(self.reports_dir, filename), "w", encoding="utf-8") as fh:
            fh.write(html)
            fh.flush()
            os.fsync(fh.fileno())
        report["version"] = version
        report["filename"] = filename
        with open(os.path.join(self.reports_dir, "report_v%d.json" % version), "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        self.outer.audit("report", "agent3", "report_build", {
            "version": version, "findings": len(findings), "filename": filename,
        })
        return {"version": version, "filename": filename, "html": html, "report": report}

    # -- export --------------------------------------------------------------
    def export(self, html, fmt, engine, name, report_version=None):
        result = self.tool("export_pdf_docx", {
            "html": html, "format": fmt, "engine": engine, "name": name,
        }, timeout=240)
        if report_version:
            self._set_export_engine(report_version, result.get("engine_used"))
        return result

    def _set_export_engine(self, version, engine_used):
        path = os.path.join(self.reports_dir, "report_v%d.json" % int(version))
        if not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
            report["export_engine"] = engine_used
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(report, fh, ensure_ascii=False, indent=2, sort_keys=True)
        except (ValueError, OSError):
            pass
