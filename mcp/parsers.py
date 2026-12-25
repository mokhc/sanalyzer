"""Dependency-free document parsers (PDF text layer, DOCX, HTML, Markdown, plain text).

All parsers operate on in-memory bytes, are size-capped by the caller, and never
execute macros or embedded objects.
"""
import io
import re
import zipfile
import zlib
from html.parser import HTMLParser
from xml.etree import ElementTree as ET


class ParseError(Exception):
    pass


def normalise_text(text):
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [ln.rstrip() for ln in text.split("\n")]
    text = "\n".join(lines)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def decode_text(data):
    if isinstance(data, str):
        return data
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        for enc in ("gb18030", "cp1252", "latin-1"):
            try:
                return data.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue
    return data.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# PDF (text layer only; a basic, dependency-free extractor)
# ---------------------------------------------------------------------------

_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.DOTALL)


def _decode_pdf_bytes(raw):
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _read_pdf_literal(data, start):
    """Parse a PDF literal string beginning at data[start] == '('. Returns (bytes, next_index)."""
    out = bytearray()
    depth = 1
    i = start + 1
    n = len(data)
    while i < n and depth > 0:
        ch = data[i]
        if ch == 0x5C:  # backslash
            i += 1
            if i >= n:
                break
            nxt = data[i]
            mapping = {0x6E: 10, 0x72: 13, 0x74: 9, 0x62: 8, 0x66: 12,
                       0x28: 40, 0x29: 41, 0x5C: 92}
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 1
            elif 0x30 <= nxt <= 0x37:
                oct_digits = bytes([nxt])
                i += 1
                for _ in range(2):
                    if i < n and 0x30 <= data[i] <= 0x37:
                        oct_digits += bytes([data[i]])
                        i += 1
                    else:
                        break
                try:
                    out.append(int(oct_digits.decode("ascii"), 8) & 0xFF)
                except ValueError:
                    pass
            elif nxt in (10, 13):  # line continuation
                i += 1
                if nxt == 13 and i < n and data[i] == 10:
                    i += 1
            else:
                out.append(nxt)
                i += 1
        elif ch == 0x28:  # (
            depth += 1
            out.append(ch)
            i += 1
        elif ch == 0x29:  # )
            depth -= 1
            if depth > 0:
                out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return bytes(out), i


def _extract_pdf_content_text(content):
    """Extract text runs from a PDF content stream (Tj / TJ / ' / \" operators)."""
    try:
        text = content.decode("latin-1")
    except Exception:
        return ""
    out = []
    pending = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "(":
            raw, i = _read_pdf_literal(content, i)
            pending.append(_decode_pdf_bytes(raw))
            continue
        if ch == "<":
            if i + 1 < n and text[i + 1] == "<":
                i += 2
                continue
            end = text.find(">", i + 1)
            if end == -1:
                break
            hexstr = re.sub(r"[^0-9A-Fa-f]", "", text[i + 1:end])
            if len(hexstr) % 2 == 1:
                hexstr += "0"
            try:
                raw = bytes.fromhex(hexstr)
                pending.append(_decode_pdf_bytes(raw))
            except ValueError:
                pass
            i = end + 1
            continue
        if ch == ">":
            if i + 1 < n and text[i + 1] == ">":
                i += 2
            else:
                i += 1
            continue
        if ch.isspace() or ch in "[]/":
            i += 1
            continue
        # read a token (operator or number)
        j = i
        while j < n and not text[j].isspace() and text[j] not in "()<>[]{}/%":
            j += 1
        token = text[i:j]
        i = j if j > i else i + 1
        if token in ("Tj", "TJ"):
            if pending:
                out.append("".join(pending))
                pending = []
        elif token in ("'", '"'):
            if pending:
                out.append("\n" + "".join(pending))
                pending = []
            else:
                out.append("\n")
        elif token in ("Td", "TD", "T*", "ET", "BT", "Tm"):
            if out and not out[-1].endswith("\n"):
                out.append("\n")
        elif token == "Tf":
            pass
    if pending:
        out.append("".join(pending))
    result = "".join(out)
    result = re.sub(r"[ \t]+\n", "\n", result)
    result = re.sub(r"\n{3,}", "\n\n", result)
    return result.strip()


def _pdf_headings(text):
    headings = []
    seen = set()
    for line in text.split("\n"):
        candidate = line.strip()
        if not (3 <= len(candidate) <= 72):
            continue
        if re.match(r"^(?:\d+(?:\.\d+)*\.?\s+)?[A-Z][A-Za-z0-9 ,&/\-()]{2,70}$", candidate):
            if candidate not in seen:
                seen.add(candidate)
                headings.append({"text": candidate, "level": 2})
        if len(headings) >= 40:
            break
    return headings


def parse_pdf(data):
    pages = []
    for match in _PDF_STREAM_RE.finditer(data):
        raw = match.group(1)
        content = None
        try:
            decompressor = zlib.decompressobj()
            candidate = decompressor.decompress(raw)
            if candidate:
                content = candidate
        except zlib.error:
            content = None
        if content is None:
            if b"Tj" in raw or b"TJ" in raw:
                content = raw
            else:
                continue
        if b"Tj" not in content and b"TJ" not in content and b"'" not in content:
            continue
        page_text = _extract_pdf_content_text(content)
        if page_text:
            pages.append(page_text)
    full_text = normalise_text("\n\n".join(pages))
    headings = _pdf_headings(full_text)
    return {"text": full_text, "pages": pages, "headings": headings, "format": "pdf"}


# ---------------------------------------------------------------------------
# DOCX (stdio OOXML reader: word/document.xml)
# ---------------------------------------------------------------------------

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def parse_docx(data):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError):
        raise ParseError("Not a valid DOCX (ZIP) file")
    try:
        names = set(zf.namelist())
        if "word/document.xml" not in names:
            raise ParseError("ZIP archive has no word/document.xml")
        xml_bytes = zf.read("word/document.xml")
    finally:
        zf.close()
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        raise ParseError("DOCX document.xml is not well-formed XML")

    paragraphs = []
    headings = []
    for para in root.iter(_W + "p"):
        style = ""
        ppr = para.find(_W + "pPr")
        if ppr is not None:
            pstyle = ppr.find(_W + "pStyle")
            if pstyle is not None:
                style = pstyle.get(_W + "val") or ""
        parts = []
        for node in para.iter():
            if node.tag == _W + "t":
                parts.append(node.text or "")
            elif node.tag == _W + "tab":
                parts.append("\t")
            elif node.tag in (_W + "br", _W + "cr"):
                parts.append("\n")
        text = "".join(parts).strip()
        if not text:
            continue
        paragraphs.append(text)
        style_l = style.lower()
        match = re.match(r"^(?:heading|标题)\s*(\d+)$", style_l)
        if match:
            headings.append({"text": text, "level": int(match.group(1))})
        elif style_l == "title":
            headings.append({"text": text, "level": 1})
    full_text = normalise_text("\n\n".join(paragraphs))
    return {"text": full_text, "pages": [], "headings": headings, "format": "docx"}


# ---------------------------------------------------------------------------
# HTML (visible text extraction with boilerplate stripping)
# ---------------------------------------------------------------------------

_SKIP_TAGS = {"script", "style", "noscript", "svg", "template", "iframe", "nav", "footer",
              "header", "form", "button", "select", "canvas", "audio", "video"}
_BLOCK_TAGS = {"p", "div", "section", "article", "main", "aside", "ul", "ol", "li", "table",
               "tr", "td", "th", "br", "hr", "pre", "blockquote", "dt", "dd", "figure",
               "figcaption", "h1", "h2", "h3", "h4", "h5", "h6", "title"}
_HEADING_LEVEL = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6, "title": 1}


class _HTMLTextExtractor(HTMLParser):
    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.parts = []
        self.headings = []
        self._skip = 0
        self._heading = None
        self._heading_parts = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            self._skip += 1
            return
        if self._skip:
            return
        if tag in _HEADING_LEVEL:
            self._heading = (tag, _HEADING_LEVEL[tag])
            self._heading_parts = []
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")
        if tag == "li":
            self.parts.append("- ")
        if tag in ("td", "th"):
            self.parts.append(" | ")

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if self._skip:
            return
        if tag in ("br", "hr"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            if self._skip:
                self._skip -= 1
            return
        if self._skip:
            return
        if self._heading and tag == self._heading[0]:
            text = " ".join("".join(self._heading_parts).split())
            if text:
                self.headings.append({"text": text, "level": self._heading[1]})
            self._heading = None
            self._heading_parts = []
        if tag in _BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._skip:
            return
        if self._heading:
            self._heading_parts.append(data)
        self.parts.append(data)


def parse_html(data, encoding=None):
    text = decode_text(data) if not isinstance(data, str) else data
    parser = _HTMLTextExtractor()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        pass
    raw = "".join(parser.parts)
    raw = re.sub(r"[ \t]+\n", "\n", raw)
    raw = re.sub(r"[ \t]{2,}", " ", raw)
    return {"text": normalise_text(raw), "pages": [], "headings": parser.headings, "format": "html"}


# ---------------------------------------------------------------------------
# Markdown / plain text
# ---------------------------------------------------------------------------

def parse_markdown(data):
    text = normalise_text(decode_text(data))
    headings = []
    for line in text.split("\n"):
        match = re.match(r"^(#{1,6})\s+(.+?)\s*#*\s*$", line)
        if match:
            headings.append({"text": match.group(2).strip(), "level": len(match.group(1))})
    return {"text": text, "pages": [], "headings": headings, "format": "markdown"}


def parse_text(data):
    text = normalise_text(decode_text(data))
    headings = []
    for line in text.split("\n"):
        stripped = line.strip()
        if 3 <= len(stripped) <= 72 and re.match(r"^[A-Z][A-Z0-9 ,&/\-]{2,70}:?$", stripped):
            headings.append({"text": stripped.rstrip(":"), "level": 2})
        if len(headings) >= 40:
            break
    return {"text": text, "pages": [], "headings": headings, "format": "text"}


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

def detect_format(data, mime=None, filename=None):
    mime = (mime or "").lower()
    name = (filename or "").lower()
    if data.startswith(b"%PDF"):
        return "pdf"
    if data.startswith(b"PK"):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            names = set(zf.namelist())
            zf.close()
            if "word/document.xml" in names:
                return "docx"
        except Exception:
            pass
    if name.endswith(".pdf") or "pdf" in mime:
        return "pdf"
    if name.endswith(".docx") or "wordprocessingml" in mime:
        return "docx"
    if name.endswith((".html", ".htm")) or "html" in mime:
        return "html"
    if name.endswith((".md", ".markdown")) or "markdown" in mime:
        return "markdown"
    head = data[:512].lstrip().lower()
    if head.startswith(b"<!doctype html") or head.startswith(b"<html"):
        return "html"
    return "text"


def parse_document(data=None, mime=None, filename=None, path=None):
    if data is None and path is not None:
        with open(path, "rb") as fh:
            data = fh.read()
    if data is None:
        raise ParseError("No document data supplied")
    if isinstance(data, str):
        data = data.encode("utf-8")
    fmt = detect_format(data, mime=mime, filename=filename)
    if fmt == "pdf":
        return parse_pdf(data)
    if fmt == "docx":
        return parse_docx(data)
    if fmt == "html":
        return parse_html(data)
    if fmt == "markdown":
        return parse_markdown(data)
    return parse_text(data)
