"""Deterministic level-3 analyser (no network, no model, reproducible).

Procedural / System lenses: checklist keyword-absence rules over the evidence corpus.
Code lens: deterministic pattern rules over code evidence chunks plus dependency pin checks.
Every finding cites at least one evidence ID and carries confidence "low" and source "rule".
"""
import re

from mcp import patterns

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
MAX_CODE_FINDINGS = 60


def _checklist_items(checklist):
    if isinstance(checklist, dict):
        return checklist.get("items") or []
    return checklist or []


def _corpus(evidence):
    return "\n".join((rec.get("text") or "") for rec in evidence).lower()


def _representative_evidence(evidence, keywords, limit=2):
    """Pick deterministic representative chunks for an absence finding."""
    doc_chunks = [rec for rec in evidence
                  if rec.get("source_type") != "code" and len(rec.get("text") or "") > 60]
    pool = doc_chunks or list(evidence)
    # Prefer chunks sharing the most tokens with the control keywords, then lowest id.
    scored = []
    for rec in pool:
        text = (rec.get("text") or "").lower()
        overlap = sum(1 for kw in keywords if kw.lower() in text)
        scored.append((-overlap, rec.get("id") or "", rec))
    scored.sort(key=lambda t: (t[0], t[1]))
    return [rec["id"] for _score, _id, rec in scored[:limit]]


def analyse_checklist_lens(mode, checklist, evidence):
    if not evidence:
        return []
    items = _checklist_items(checklist)
    corpus = _corpus(evidence)
    findings = []
    for item in items:
        keywords = [str(k) for k in (item.get("keywords") or []) if str(k).strip()]
        if not keywords:
            continue
        if any(kw.lower() in corpus for kw in keywords):
            continue
        cited = _representative_evidence(evidence, keywords, limit=2)
        if not cited:
            continue
        title = "No evidence of %s" % (item.get("title") or item.get("control_ref"))
        rationale = (
            "None of the %d reviewed evidence chunks reference this control's expected terms (%s). "
            "The material may leave the control unaddressed or address it only implicitly. "
            "Review question: %s"
            % (len(evidence), ", ".join(keywords[:6]), item.get("question") or "")
        )
        findings.append({
            "mode": mode,
            "control_ref": item.get("control_ref") or "",
            "title": title,
            "severity": item.get("default_severity") or "medium",
            "confidence": "low",
            "evidence": cited,
            "rationale": rationale,
            "remediation": item.get("remediation") or "Define and document this control in the reviewed material.",
            "source": "rule",
        })
    return findings


def _is_code_evidence(rec):
    locator = rec.get("locator")
    if rec.get("source_type") == "code":
        return True
    return isinstance(locator, dict) and bool(locator.get("path"))


def _unpinned_requirements(text):
    unpinned = []
    for raw in text.split("\n"):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Strip inline comments and environment markers
        line = line.split("#", 1)[0].strip()
        line = line.split(";", 1)[0].strip()
        if not line:
            continue
        if re.match(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*\s*$", line):
            unpinned.append(line)
    return unpinned


def analyse_code(checklist, evidence):
    items = _checklist_items(checklist)
    by_ref = {item.get("control_ref"): item for item in items}
    findings = []
    seen = set()
    for rec in sorted(evidence, key=lambda r: r.get("id") or ""):
        if not _is_code_evidence(rec):
            continue
        text = rec.get("text") or ""
        locator = rec.get("locator") if isinstance(rec.get("locator"), dict) else {}
        path = locator.get("path") or ""
        line_start = locator.get("line_start")
        hits = patterns.scan(text, "code")
        for hit in hits:
            abs_line = None
            if isinstance(line_start, int) and line_start > 0:
                abs_line = line_start + int(hit.get("line") or 1) - 1
            elif hit.get("line"):
                abs_line = int(hit["line"])
            location = ("%s:%d" % (path, abs_line)) if (path and abs_line) else (path or "")
            dedupe_key = (hit["rule_id"], location or rec.get("id"))
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            rationale = "%s Matched pattern: `%s`%s." % (
                hit.get("rationale") or "", hit.get("match") or "", (" at " + location) if location else "")
            finding = {
                "mode": "code",
                "control_ref": hit.get("control_ref") or "",
                "title": hit.get("title") or hit.get("rule_id"),
                "severity": hit.get("severity") or "medium",
                "confidence": "low",
                "evidence": [rec["id"]],
                "rationale": rationale,
                "remediation": hit.get("remediation") or "",
                "source": "rule",
            }
            if location:
                finding["location"] = location
            findings.append(finding)
            if len(findings) >= MAX_CODE_FINDINGS:
                return findings
        # Dependency manifest check (CODE-06)
        if path and path.lower().endswith("requirements.txt"):
            unpinned = _unpinned_requirements(text)
            if unpinned:
                dep_item = by_ref.get("CODE-06") or {}
                findings.append({
                    "mode": "code",
                    "control_ref": "CODE-06",
                    "title": "Unpinned dependencies in %s" % path,
                    "severity": "low",
                    "confidence": "low",
                    "evidence": [rec["id"]],
                    "rationale": ("%d dependenc%s without a version pin (e.g. %s). Unpinned dependencies can "
                                  "silently pull a vulnerable or breaking release." % (
                                      len(unpinned), "y" if len(unpinned) == 1 else "ies",
                                      ", ".join(unpinned[:4]))),
                    "remediation": dep_item.get("remediation") or "Pin dependency versions and scan for known CVEs.",
                    "source": "rule",
                    "location": path,
                })
    return findings


def analyse(mode, questions, checklist, evidence):
    """Entry point for the deterministic level-3 analyser."""
    mode = (mode or "procedural").lower()
    if mode == "code":
        return analyse_code(checklist, evidence)
    return analyse_checklist_lens(mode, checklist, evidence)
