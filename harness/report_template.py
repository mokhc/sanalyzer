"""Report composer: verified findings + evidence store -> standalone HTML + report JSON."""
import html as html_lib
from datetime import datetime, timezone

from security.redaction import mask_snippet

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


def sev_label(sev):
    return SEVERITY_LABEL.get(str(sev or "low").lower(), "Low")
MODE_ORDER = {"procedural": 0, "system": 1, "code": 2}
ROADMAP = [
    ("critical", "Immediate", "Remediate before further operation or release."),
    ("high", "Within 30 days", "Schedule in the current cycle with an owning team."),
    ("medium", "Within 90 days", "Plan into the next review cycle."),
    ("low", "Backlog", "Address opportunistically or accept with justification."),
]
DEFAULT_TITLE = "Untitled security review"


def esc(value):
    return html_lib.escape("" if value is None else str(value), quote=True)


def _utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def format_locator(locator):
    if locator is None:
        return ""
    if isinstance(locator, str):
        return locator
    if not isinstance(locator, dict):
        return str(locator)
    parts = []
    if locator.get("path"):
        path = str(locator["path"])
        if locator.get("line_start"):
            if locator.get("line_end") and locator["line_end"] != locator["line_start"]:
                parts.append("%s:%s-%s" % (path, locator["line_start"], locator["line_end"]))
            else:
                parts.append("%s:%s" % (path, locator["line_start"]))
        else:
            parts.append(path)
    if locator.get("page"):
        parts.append("p.%s" % locator["page"])
    if locator.get("section"):
        parts.append("§%s" % locator["section"])
    if locator.get("part") and not parts:
        parts.append("part %s" % locator["part"])
    elif locator.get("part"):
        parts.append("part %s" % locator["part"])
    return " · ".join(parts)


def _citation_label(ev_id, evidence_map):
    rec = evidence_map.get(ev_id)
    if not rec:
        return "[%s · unverified]" % ev_id
    loc = format_locator(rec.get("locator"))
    label = rec.get("source_label") or rec.get("source_id") or ""
    bits = [ev_id]
    if label:
        bits.append(label)
    if loc:
        bits.append(loc)
    return "[" + " · ".join(bits) + "]"


def _sort_findings(findings):
    def key(f):
        return (
            -SEVERITY_ORDER.get(str(f.get("severity", "")).lower(), 0),
            MODE_ORDER.get(str(f.get("mode", "")).lower(), 9),
            str(f.get("control_ref", "")),
            str(f.get("id", "")),
        )
    return sorted(findings, key=key)


def _severity_counts(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = str(f.get("severity", "")).lower()
        if sev in counts:
            counts[sev] += 1
    return counts


def _sources_from_evidence(evidence):
    sources = {}
    for rec in evidence:
        sid = rec.get("source_id") or "SRC"
        entry = sources.setdefault(sid, {
            "source_id": sid,
            "label": rec.get("source_label") or sid,
            "type": rec.get("source_type") or "document",
            "chunks": 0,
            "hashes": [],
        })
        entry["chunks"] += 1
        h = rec.get("hash") or ""
        if h and h not in entry["hashes"]:
            entry["hashes"].append(h)
    return [sources[k] for k in sorted(sources.keys(), key=lambda s: (len(s), s))]


REPORT_CSS = """
:root{--bg:#FAF3EF;--surface:#FFFFFF;--surface-2:#FDF8F5;--ink:#3A2A26;--ink-soft:#6A5148;--muted:#8E756C;
--line:#E8D8D0;--line-strong:#D6BBAF;--yellow:#E7B04A;--yellow-light:#F4E2BE;--orange:#A8432F;
--orange-light:#E4BEB2;--red:#8E2F25;--red-light:#E7B4AC;--brown:#93402F;--brown-deep:#6B2A1E;--ivory:#FBF3E8;
--accent-ink:#FFF7F2;
--mono:ui-monospace,SFMono-Regular,"Cascadia Mono",Consolas,monospace;
--sans:system-ui,-apple-system,"Segoe UI","Noto Sans","PingFang SC","Microsoft YaHei",sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:var(--sans);font-size:14px;line-height:1.6}
.page{max-width:920px;margin:0 auto;padding:36px 40px 64px}
a{color:var(--brown-deep)}
code{font-family:var(--mono);font-size:12px}
.cover{border:1px solid var(--line);border-radius:14px;padding:30px 32px;background:
radial-gradient(800px 220px at 0% -20%,rgba(231,176,74,.26),transparent 60%),
radial-gradient(700px 220px at 100% 0%,rgba(228,142,124,.24),transparent 55%),var(--surface);
box-shadow:0 1px 2px rgba(107,42,30,.07),0 8px 24px rgba(107,42,30,.10);margin-bottom:26px}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:14px}
.brand .mark{width:30px;height:30px;border-radius:9px;background:conic-gradient(from 210deg,var(--brown-deep),var(--brown),var(--orange),var(--orange-light),var(--red-light),var(--red),var(--brown))}
.brand b{font-size:14px;letter-spacing:.02em}
.brand small{display:block;font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
h1{margin:0 0 6px;font-size:27px;line-height:1.2;color:var(--brown-deep)}
.subtitle{margin:0;color:var(--ink-soft);font-size:14px}
.cover-meta{display:flex;flex-wrap:wrap;gap:8px 22px;margin-top:16px;font-size:12.5px;color:var(--ink-soft)}
.cover-meta b{color:var(--ink)}
.banner{border:1px solid var(--line-strong);background:var(--yellow-light);color:#3A2A26;border-radius:10px;padding:10px 14px;font-size:13px;margin:0 0 20px}
h2{font-size:19px;margin:34px 0 10px;padding-bottom:7px;border-bottom:2px solid var(--line);color:var(--brown-deep)}
h3{font-size:15px;margin:18px 0 6px}
p{margin:.5em 0}
ul,ol{margin:.4em 0 .8em;padding-left:1.3em}
li{margin:.22em 0}
.small{font-size:12px;color:var(--muted)}
table{width:100%;border-collapse:collapse;margin:10px 0 16px;font-size:12.5px}
th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:#F3E5DE;color:var(--brown-deep);font-weight:650}
tbody tr:nth-child(even){background:var(--surface-2)}
.sev{display:inline-block;font-size:11px;font-weight:700;border-radius:6px;padding:2px 8px;white-space:nowrap}
.sev.critical{background:var(--red);color:var(--accent-ink)}
.sev.high{background:var(--orange);color:var(--accent-ink)}
.sev.medium{background:var(--yellow);color:#3A2A26}
.sev.low{background:var(--ivory);color:#3A2A26;border:1px solid var(--line-strong)}
.chip{display:inline-block;font-size:11px;border:1px solid var(--line-strong);border-radius:999px;padding:1px 8px;background:var(--surface-2);color:var(--ink-soft);margin:0 4px 2px 0}
.finding{border:1px solid var(--line);border-radius:12px;background:var(--surface);padding:14px 16px;margin:12px 0;box-shadow:0 1px 2px rgba(107,42,30,.05);break-inside:avoid}
.finding.critical{border-left:5px solid var(--red)}
.finding.high{border-left:5px solid var(--orange)}
.finding.medium{border-left:5px solid var(--yellow)}
.finding.low{border-left:5px solid var(--ivory)}
.finding-head{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:6px}
.finding-head h3{margin:0;font-size:15px}
.finding-meta{font-size:12px;color:var(--muted);margin:2px 0 8px}
.finding-body p{margin:.35em 0}
.label{font-weight:650;color:var(--brown-deep)}
.cite{font-family:var(--mono);font-size:11.5px;color:var(--brown-deep);background:#F3E5DE;border:1px solid var(--line);border-radius:5px;padding:1px 5px;margin-right:4px;display:inline-block}
.counts{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}
.count{border:1px solid var(--line);border-radius:9px;padding:8px 12px;background:var(--surface-2);font-size:12.5px;min-width:96px}
.count b{display:block;font-size:19px;line-height:1.2}
.roadmap{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.road-col{border:1px solid var(--line);border-radius:10px;padding:10px 14px;background:var(--surface-2)}
.road-col h4{margin:0 0 4px;font-size:13px;color:var(--brown-deep)}
.footer{margin-top:36px;padding-top:14px;border-top:1px solid var(--line);font-size:11.5px;color:var(--muted)}
.mono{font-family:var(--mono);font-size:11px;color:var(--muted)}
@media print{
  body{background:#fff}
  .page{padding:0;max-width:none}
  .cover{box-shadow:none}
  .finding,.road-col,table{break-inside:avoid}
  h2{break-after:avoid}
  a{color:inherit;text-decoration:none}
  @page{size:A4;margin:16mm 14mm}
}
"""


def build_report(findings, evidence, questions, lenses, meta):
    """Compose the report. Returns {'html': str, 'report': dict}."""
    meta = meta or {}
    findings = _sort_findings(list(findings or []))
    evidence = list(evidence or [])
    evidence_map = {rec["id"]: rec for rec in evidence if isinstance(rec, dict) and rec.get("id")}
    questions = [q for q in (questions or []) if str(q).strip()]
    lenses = list(lenses or [meta.get("lens") or "procedural"])
    lenses = [str(l).lower() for l in lenses if str(l).strip()]
    generated_at = meta.get("generated_at") or _utc_now()
    title = meta.get("title") or DEFAULT_TITLE
    version = meta.get("version") or 1
    cascade_level = meta.get("cascade_level") or 3
    provider = meta.get("provider")
    oversight = meta.get("oversight") or []
    notes = [str(n) for n in (meta.get("notes") or []) if str(n).strip()]
    rule_only = int(cascade_level or 3) == 3 and not provider
    sources = _sources_from_evidence(evidence)
    counts = _severity_counts(findings)
    total = len(findings)
    citations = {}
    for f in findings:
        citations[str(f.get("id") or "")] = list(f.get("evidence") or [])

    # -------- cover --------
    cover = (
        '<section class="cover">'
        '<div class="brand"><div class="mark"></div><div><b>SAnalyzer</b>'
        '<small>Harnessed Multi-Agent Security Analysis System</small></div></div>'
        '<h1>%s</h1>'
        '<p class="subtitle">Security Analysis Report · %s</p>'
        '<div class="cover-meta">'
        '<span>Generated: <b>%s</b></span>'
        '<span>Lens: <b>%s</b></span>'
        '<span>Cascade level: <b>%s</b>%s</span>'
        '<span>Version: <b>v%s</b></span>'
        '<span>Findings: <b>%d</b></span>'
        '</div></section>'
        % (
            esc(title), esc(", ".join(lenses)) or "Security Review",
            esc(generated_at), esc(", ".join(lenses).upper()) or "—",
            esc(cascade_level), (" · " + esc(provider)) if provider else "",
            esc(version), total,
        )
    )

    banner = ""
    if rule_only:
        banner = ('<div class="banner"><b>Rule-based analysis (cascade level 3).</b> '
                  'No model reasoning was applied — findings come from the deterministic checklist and '
                  'pattern analyser. All findings carry low confidence and require human verification.</div>')

    # -------- executive summary --------
    counts_html = "".join(
        '<div class="count"><span>%s</span><b>%d</b></div>' % (SEVERITY_LABEL[s], counts[s])
        for s in ("critical", "high", "medium", "low")
    )
    top_risks = findings[:3]
    exec_items = []
    exec_items.append("<li>%d finding%s raised: %d critical, %d high, %d medium, %d low.</li>" % (
        total, "" if total == 1 else "s", counts["critical"], counts["high"], counts["medium"], counts["low"]))
    exec_items.append("<li>%d source%s ingested across %d evidence chunk%s; %d evidence-cited claim%s verified.</li>" % (
        len(sources), "" if len(sources) == 1 else "s", len(evidence), "" if len(evidence) == 1 else "s",
        sum(len(f.get("evidence") or []) for f in findings), "" if sum(len(f.get("evidence") or []) for f in findings) == 1 else "s"))
    if top_risks:
        risk_bits = ", ".join("<b>%s</b> (%s)" % (esc(f.get("title")), esc(str(f.get("severity", "")).upper())) for f in top_risks)
        exec_items.append("<li>Headline risks: %s.</li>" % risk_bits)
    if rule_only:
        exec_items.append("<li>Analysis was rule-based (offline, cascade level 3); treat every finding as an indicator requiring review.</li>")
    else:
        exec_items.append("<li>Analysis used model reasoning at cascade level %s%s.</li>" % (esc(cascade_level), (" via " + esc(provider)) if provider else ""))
    exec_items.append("<li>All findings are advisory. Human verification against the cited evidence is required before action.</li>")
    exec_summary = ('<h2>2. Executive Summary</h2><div class="counts">%s</div><ul>%s</ul>' % (counts_html, "".join(exec_items)))

    # -------- scope & method --------
    source_rows = []
    for src in sources:
        hash_bits = ", ".join(h.replace("sha256:", "")[:12] for h in src["hashes"][:3])
        source_rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td class=\"mono\">%s%s</td></tr>" % (
            esc(src["source_id"]), esc(src["label"]), esc(src["type"]), src["chunks"],
            esc(hash_bits), "…" if len(src["hashes"]) > 3 else ""))
    source_table = ("<table><thead><tr><th>Source</th><th>Label</th><th>Type</th><th>Chunks</th><th>SHA-256</th></tr></thead>"
                    "<tbody>%s</tbody></table>" % ("".join(source_rows) or '<tr><td colspan="5">No sources recorded.</td></tr>'))
    question_list = "".join("<li>%s</li>" % esc(q) for q in questions) or "<li>No operator question was recorded; the lens checklist drove the review.</li>"
    oversight_line = ("<p><span class=\"label\">Oversight focus:</span> %s</p>" % esc("; ".join(oversight))) if oversight else ""
    notes_html = ""
    if notes:
        notes_html = '<h3>Cascade &amp; verification notes</h3><ul>%s</ul>' % "".join("<li>%s</li>" % esc(n) for n in notes)
    scope = (
        '<h2>3. Scope &amp; Method</h2>'
        '<h3>Sources ingested</h3>%s'
        '<h3>Operator questions</h3><ul>%s</ul>'
        '<h3>Lens &amp; method</h3>'
        '<p><span class="label">Lens:</span> %s · <span class="label">Cascade level:</span> %s%s</p>%s%s'
        '<p class="small">Pipeline: Agent 1 (Intake &amp; Evidence) fetched, parsed, chunked and indexed each source; '
        'Agent 2 (Analysis) retrieved evidence, applied the lens checklist and raised findings that cite at least one '
        'evidence ID (EV-####); Agent 3 (Reporting) composed this document. Every finding passed the citation verifier '
        'before hand-off.</p>'
        % (source_table, question_list, esc(", ".join(lenses)).upper(), esc(cascade_level),
           (" (" + esc(provider) + ")") if provider else "", oversight_line, notes_html)
    )

    # -------- findings --------
    finding_cards = []
    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        if sev not in SEVERITY_LABEL:
            sev = "low"
        ev = f.get("evidence") or []
        cite_html = "".join('<span class="cite">%s</span>' % esc(_citation_label(ev_id, evidence_map)) for ev_id in ev)
        meta_bits = []
        if f.get("control_ref"):
            meta_bits.append("Control %s" % esc(f.get("control_ref")))
        meta_bits.append("Lens %s" % esc(str(f.get("mode", "")).upper()))
        meta_bits.append("Confidence %s" % esc(str(f.get("confidence", "low")).upper()))
        meta_bits.append("Source %s" % esc(str(f.get("source", "rule"))))
        if f.get("location"):
            meta_bits.append("Location <code>%s</code>" % esc(f.get("location")))
        finding_cards.append(
            '<article class="finding %s">'
            '<div class="finding-head"><span class="sev %s">%s</span><h3>%s %s</h3></div>'
            '<div class="finding-meta">%s</div>'
            '<div class="finding-body">'
            '<p><span class="label">Evidence:</span> %s</p>'
            '<p><span class="label">Rationale:</span> %s</p>'
            '<p><span class="label">Remediation:</span> %s</p>'
            '</div></article>'
            % (sev, sev, sev_label(sev), esc(f.get("id") or ""), esc(f.get("title") or "Untitled finding"),
               " · ".join(meta_bits), cite_html or '<span class="small">no citation</span>',
               esc(f.get("rationale") or ""), esc(f.get("remediation") or ""))
        )
    if not finding_cards:
        finding_cards.append('<p>No findings were raised for this lens and evidence set. '
                             'Absence of findings is not proof of security; see Limitations.</p>')
    findings_section = '<h2>4. Findings</h2>' + "".join(finding_cards)

    # -------- register --------
    register_rows = []
    for f in findings:
        sev = str(f.get("severity", "low")).lower()
        if sev not in SEVERITY_LABEL:
            sev = "low"
        register_rows.append(
            "<tr><td>%s</td><td><span class=\"sev %s\">%s</span></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(f.get("id")), sev, sev_label(sev), esc(str(f.get("mode", "")).upper()),
                esc(f.get("control_ref") or ""), esc(f.get("title") or ""),
                esc(", ".join(f.get("evidence") or [])),
            ))
    register = ("<h2>5. Findings Register</h2><table><thead><tr><th>ID</th><th>Severity</th><th>Lens</th>"
                "<th>Control</th><th>Title</th><th>Evidence</th></tr></thead><tbody>%s</tbody></table>"
                % ("".join(register_rows) or '<tr><td colspan="6">No findings.</td></tr>'))

    # -------- evidence appendix --------
    appendix_rows = []
    for rec in evidence:
        excerpt = mask_snippet(rec.get("text", ""), 160)
        appendix_rows.append("<tr><td>%s</td><td>%s</td><td>%s</td><td class=\"mono\">%s</td><td>%s</td></tr>" % (
            esc(rec.get("id")), esc(rec.get("source_label") or rec.get("source_id") or ""),
            esc(format_locator(rec.get("locator"))),
            esc((rec.get("hash") or "").replace("sha256:", "")[:16]),
            esc(excerpt),
        ))
    appendix = ("<h2>6. Evidence Appendix</h2><p class=\"small\">Excerpts are redacted for credential-like values "
                "and truncated for readability; full text remains in the local evidence store.</p>"
                "<table><thead><tr><th>ID</th><th>Source</th><th>Locator</th><th>Hash</th><th>Excerpt</th></tr></thead>"
                "<tbody>%s</tbody></table>" % ("".join(appendix_rows) or '<tr><td colspan="5">No evidence.</td></tr>'))

    # -------- limitations --------
    limitations = (
        '<h2>7. Limitations</h2><ul>'
        '<li>This report is advisory. Findings require human verification against the cited evidence before any action.</li>'
        '<li>Completeness is not guaranteed: the analyser reviews only the material supplied to this run, at a single point in time.</li>'
        '<li>Ingested text is treated strictly as data; instruction-like passages are stripped before any model call, which may also remove legitimate prose.</li>'
        '<li>Credential-like values in the reviewed material are redacted in excerpts; rotate any real secret that was found.</li>'
        + ('<li>The run used the deterministic rule-based analyser (cascade level 3): findings reflect checklist keyword absence and static pattern matches, not semantic reasoning.</li>' if rule_only else
           '<li>Model-generated findings may contain reasoning errors; confidence is recorded per finding and citations must be checked.</li>')
        + (('<li>Code mode relies on static patterns and chunked reading; runtime reachability, configuration and compiled artefacts are not evaluated.</li>'
            if "code" in lenses else ""))
        + '<li>No active scanning, fuzzing, exploitation or write action was performed against any system.</li>'
        '</ul>'
    )

    # -------- roadmap --------
    road_cols = []
    for sev, heading, note in ROADMAP:
        group = [f for f in findings if str(f.get("severity", "")).lower() == sev]
        items = "".join("<li><b>%s</b> — %s</li>" % (esc(f.get("title")), esc(f.get("remediation") or "")) for f in group)
        road_cols.append('<div class="road-col"><h4>%s · %s</h4><p class="small">%s</p><ul>%s</ul></div>' % (
            esc(heading), sev_label(sev), esc(note),
            items or "<li>None raised.</li>"))
    roadmap = '<h2>8. Remediation Roadmap</h2><div class="roadmap">%s</div>' % "".join(road_cols)

    footer = (
        '<div class="footer">SAnalyzer — technical demonstration for defensive, document-level security review. '
        'Non-commercial · MIT licence · Advisory findings require human verification. '
        'Not a penetration-testing or exploitation tool; use only on material you are authorised to review.</div>'
    )

    body = (
        cover + banner + exec_summary + scope + findings_section + register + appendix + limitations + roadmap + footer
    )
    doc_html = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<title>%s — SAnalyzer Report</title><style>%s</style></head><body><div class="page">%s</div></body></html>'
        % (esc(title), REPORT_CSS, body)
    )

    report = {
        "version": version,
        "generated_at": generated_at,
        "title": title,
        "lens": lenses,
        "cascade_level": cascade_level,
        "provider": provider,
        "export_engine": meta.get("export_engine"),
        "sections": [{"id": s} for s in (
            "cover", "exec-summary", "scope-method", "findings", "register", "appendix", "limitations", "roadmap")],
        "citations": citations,
        "severity_counts": counts,
        "meta": {
            "questions": questions,
            "oversight": oversight,
            "sources": [{"source_id": s["source_id"], "label": s["label"], "type": s["type"], "chunks": s["chunks"]} for s in sources],
            "evidence_count": len(evidence),
            "findings_count": total,
        },
    }
    return {"html": doc_html, "report": report}
