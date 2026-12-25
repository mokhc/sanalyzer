"""Export bridge: HTML -> PDF / DOCX with the engine cascade.

Tier 1  WPS Office via pyWPSrpc (auto-detected, PDF) · pure-Python OOXML writer (DOCX)
Tier 2  Spire.Doc / Spire.PDF (commercial, free-edition caps)
Tier 3  Browser print-to-PDF (@media print) + pure-Python OOXML writer

A missing, unlicensed or capped engine degrades down the cascade and never blocks
an export. The result records engine_used and fell_back.
"""
import os
import re
import time

from export.docx_writer import html_to_docx

VALID_ENGINES = ("auto", "print", "spire", "wps")


def _safe_name(name):
    base = re.sub(r"[^A-Za-z0-9_\-]+", "-", str(name or "report")).strip("-")
    return (base or "report")[:48]


def _write_html(html, path):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html or "<!DOCTYPE html><html><body><p>(empty)</p></body></html>")
        fh.flush()
        os.fsync(fh.fileno())


def _wps_convert(html, out_dir, base, target):
    """Try WPS Office through pyWPSrpc. Returns output path or None."""
    try:
        from pywpsrpc.rpcwpsapi import createWpsRpcInstance  # noqa: F401
    except Exception:
        return None
    src = os.path.join(out_dir, base + ".source.html")
    _write_html(html, src)
    if target == "pdf":
        out_path = os.path.join(out_dir, base + ".pdf")
    else:
        out_path = os.path.join(out_dir, base + ".docx")
    rpc = None
    app = None
    try:
        hr, rpc = createWpsRpcInstance()
        if hr != 0:
            return None
        hr, app = rpc.getWpsApplication()
        if hr != 0:
            return None
        docs = app.Documents
        hr, doc = docs.Open(src)
        if hr != 0:
            return None
        try:
            if target == "pdf":
                # wdExportFormatPDF = 17
                doc.ExportAsFixedFormat(out_path, 17)
            else:
                # wdFormatXMLDocument = 12
                doc.SaveAs2(out_path, 12)
        finally:
            try:
                doc.Close(0)
            except Exception:
                pass
        if os.path.isfile(out_path) and os.path.getsize(out_path) > 0:
            return out_path
    except Exception:
        return None
    finally:
        try:
            if app is not None:
                app.Quit()
        except Exception:
            pass
    return None


def _spire_convert(html, out_dir, base, target):
    """Try Spire.Doc (E-iceblue). Returns output path or None when unavailable/capped."""
    try:
        from spire.doc import Document, FileFormat  # old namespace
    except Exception:
        try:
            from spire.doc import Document, FileFormat  # noqa: F811
        except Exception:
            return None
    src = os.path.join(out_dir, base + ".source.html")
    _write_html(html, src)
    if target == "pdf":
        out_path = os.path.join(out_dir, base + ".pdf")
        fmt = FileFormat.PDF
    else:
        out_path = os.path.join(out_dir, base + ".docx")
        fmt = FileFormat.Docx2016
    doc = None
    try:
        doc = Document()
        doc.LoadFromFile(src)
        doc.SaveToFile(out_path, fmt)
        if os.path.isfile(out_path) and os.path.getsize(out_path) > 0:
            return out_path
    except Exception:
        return None
    finally:
        try:
            if doc is not None:
                doc.Close()
        except Exception:
            pass
    return None


def _printable_pdf_fallback(html, out_dir, base):
    path = os.path.join(out_dir, base + ".print.html")
    _write_html(html, path)
    return path


def export_document(html, fmt, engine="auto", out_dir=None, name="report"):
    """Export HTML to DOCX or PDF via the cascade. Returns a metadata dict."""
    fmt = (fmt or "pdf").strip().lower()
    if fmt not in ("pdf", "docx"):
        raise ValueError("format must be 'pdf' or 'docx'")
    engine = (engine or "auto").strip().lower()
    if engine not in VALID_ENGINES:
        engine = "auto"
    if not out_dir:
        out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "exports")
    os.makedirs(out_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = "%s-%s" % (_safe_name(name), stamp)
    suffix = 1
    while os.path.exists(os.path.join(out_dir, base + ".docx")) or os.path.exists(os.path.join(out_dir, base + ".pdf")) \
            or os.path.exists(os.path.join(out_dir, base + ".print.html")):
        suffix += 1
        base = "%s-%s-%d" % (_safe_name(name), stamp, suffix)

    if fmt == "docx":
        if engine in ("spire", "wps"):
            out_path = _spire_convert(html, out_dir, base, "docx") if engine == "spire" else _wps_convert(html, out_dir, base, "docx")
            if out_path:
                return _result(out_path, fmt, engine, engine, False, needs_print=False)
        # Tier 1 default: pure-Python OOXML writer (no dependency)
        out_path = os.path.join(out_dir, base + ".docx")
        with open(out_path, "wb") as fh:
            fh.write(html_to_docx(html))
            fh.flush()
            os.fsync(fh.fileno())
        fell_back = engine in ("spire", "wps")
        return _result(out_path, fmt, engine, "ooxml", fell_back, needs_print=False)

    # PDF cascade
    if engine == "print":
        out_path = _printable_pdf_fallback(html, out_dir, base)
        return _result(out_path, fmt, engine, "print", False, needs_print=True)

    order = ["wps", "spire", "print"] if engine in ("auto", "wps") else ["spire", "print"]
    used = "print"
    out_path = None
    for step in order:
        if step == "wps":
            out_path = _wps_convert(html, out_dir, base, "pdf")
        elif step == "spire":
            out_path = _spire_convert(html, out_dir, base, "pdf")
        else:
            out_path = _printable_pdf_fallback(html, out_dir, base)
        if out_path:
            used = step
            break
    if engine == "auto":
        fell_back = used != "wps"
    else:
        fell_back = used != engine
    return _result(out_path, fmt, engine, used, fell_back, needs_print=(used == "print"))


def _result(path, fmt, requested, used, fell_back, needs_print):
    filename = os.path.basename(path) if path else ""
    return {
        "file_path": path,
        "filename": filename,
        "format": fmt,
        "engine_requested": requested,
        "engine_used": used,
        "fell_back": bool(fell_back),
        "needs_print": bool(needs_print),
    }


def engine_availability():
    """Report which optional engines are importable (for diagnostics/audit)."""
    avail = {"ooxml": True, "print": True}
    try:
        import pywpsrpc.rpcwpsapi  # noqa: F401
        avail["wps"] = True
    except Exception:
        avail["wps"] = False
    try:
        import spire.doc  # noqa: F401
        avail["spire"] = True
    except Exception:
        avail["spire"] = False
    return avail
