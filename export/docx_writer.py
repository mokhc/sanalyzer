"""Pure-Python OOXML writer (stdlib zipfile + string templates). No Office install required.

Converts report HTML into a minimal, valid .docx: headings, paragraphs (bold runs),
bullet/indented items, code blocks and bordered tables.
"""
import io
import re
import zipfile
from html.parser import HTMLParser
from xml.sax.saxutils import escape

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

_HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6, "title": 1}
_BLOCK_TAGS = {"p", "div", "section", "article", "main", "aside", "blockquote", "pre",
               "dt", "dd", "figure", "figcaption", "ul", "ol", "header", "footer", "nav", "li"}
_SKIP_TAGS = {"script", "style", "noscript", "svg", "template"}


class _BlockParser(HTMLParser):
    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True)
        self.blocks = []
        self._para = None          # {"kind", "heading", "runs": [(text, bold)]}
        self._bold = 0
        self._skip = 0
        self._tables = []          # stack of {"rows": [], "row": None, "cell": None}

    # -- helpers ---------------------------------------------------------
    def _ensure_para(self, kind="para", heading=0):
        if self._para is None:
            self._para = {"kind": kind, "heading": heading, "runs": []}
        return self._para

    def _flush_para(self):
        para = self._para
        self._para = None
        if not para:
            return
        runs = []
        for text, bold in para["runs"]:
            clean = re.sub(r"[ \t]+", " ", text)
            if clean:
                runs.append([clean, bold])
        # trim outer whitespace on the merged text
        if runs:
            runs[0][0] = runs[0][0].lstrip()
            runs[-1][0] = runs[-1][0].rstrip()
            runs = [r for r in runs if r[0]]
        if not runs:
            return
        if para["kind"] == "heading":
            text = "".join(r[0] for r in runs).strip()
            if text:
                self.blocks.append({"type": "heading", "level": para["heading"], "text": text})
        elif para["kind"] == "bullet":
            text = "".join(r[0] for r in runs).strip()
            if text:
                self.blocks.append({"type": "bullet", "text": text})
        elif para["kind"] == "code":
            text = "".join(r[0] for r in runs).strip("\n")
            if text.strip():
                self.blocks.append({"type": "code", "text": text})
        else:
            self.blocks.append({"type": "para", "runs": [[r[0], bool(r[1])] for r in runs]})

    # -- HTMLParser hooks --------------------------------------------------
    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            self._skip += 1
            return
        if self._skip:
            return
        if self._tables:
            top = self._tables[-1]
            if tag == "tr":
                top["row"] = []
            elif tag in ("td", "th"):
                top["cell"] = []
            elif tag == "br" and top.get("cell") is not None:
                top["cell"].append(" ")
            elif tag in ("b", "strong"):
                self._bold += 1
            return
        if tag == "table":
            self._flush_para()
            self._tables.append({"rows": [], "row": None, "cell": None})
            return
        if tag in ("b", "strong"):
            self._bold += 1
            return
        if tag in _HEADING_TAGS:
            self._flush_para()
            self._ensure_para("heading", _HEADING_TAGS[tag])
            return
        if tag == "li":
            self._flush_para()
            self._ensure_para("bullet")
            return
        if tag == "pre":
            self._flush_para()
            self._ensure_para("code")
            return
        if tag in _BLOCK_TAGS:
            self._flush_para()
            return
        if tag == "br":
            self._ensure_para()["runs"].append(("\n", False))
            return

    def handle_startendtag(self, tag, attrs):
        if tag.lower() == "br":
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            if self._skip:
                self._skip -= 1
            return
        if self._skip:
            return
        if self._tables:
            top = self._tables[-1]
            if tag in ("td", "th"):
                text = " ".join("".join(top.get("cell") or []).split())
                if top["row"] is None:
                    top["row"] = []
                top["row"].append(text)
                top["cell"] = None
            elif tag == "tr":
                if top["row"] is not None:
                    top["rows"].append(top["row"])
                    top["row"] = None
            elif tag == "table":
                finished = self._tables.pop()
                if finished["row"] is not None:
                    finished["rows"].append(finished["row"])
                if finished["rows"]:
                    self.blocks.append({"type": "table", "rows": finished["rows"]})
            elif tag in ("b", "strong"):
                self._bold = max(0, self._bold - 1)
            return
        if tag in ("b", "strong"):
            self._bold = max(0, self._bold - 1)
            return
        if tag in _HEADING_TAGS or tag in _BLOCK_TAGS:
            self._flush_para()

    def handle_data(self, data):
        if self._skip:
            return
        if self._tables:
            top = self._tables[-1]
            if top.get("cell") is not None:
                top["cell"].append(data)
            return
        para = self._ensure_para()
        para["runs"].append((data, self._bold > 0))


def html_to_blocks(html):
    parser = _BlockParser()
    try:
        parser.feed(html or "")
        parser.close()
    except Exception:
        pass
    parser._flush_para()
    return parser.blocks


def _run_xml(text, bold=False):
    text = escape(text)
    rpr = "<w:rPr><w:b/></w:rPr>" if bold else ""
    return '<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>' % (rpr, text)


def _para_xml(runs, style=None, extra_ppr="", indent=0):
    ppr = ""
    if style:
        ppr += '<w:pStyle w:val="%s"/>' % style
    if indent:
        ppr += '<w:ind w:left="%d"/>' % indent
    ppr += extra_ppr
    ppr_xml = "<w:pPr>%s</w:pPr>" % ppr if ppr else ""
    parts = []
    for text, bold in runs:
        pieces = text.split("\n")
        for idx, piece in enumerate(pieces):
            if idx > 0:
                parts.append("<w:r><w:br/></w:r>")
            if piece:
                parts.append(_run_xml(piece, bold))
    return "<w:p>%s%s</w:p>" % (ppr_xml, "".join(parts))


def _table_xml(rows):
    if not rows:
        return ""
    cols = max(len(r) for r in rows)
    borders = "".join(
        '<w:%s w:val="single" w:sz="4" w:space="0" w:color="D6BBAF"/>' % side
        for side in ("top", "left", "bottom", "right", "insideH", "insideV")
    )
    grid = "".join('<w:gridCol w:w="%d"/>' % int(9000 / max(1, cols)) for _ in range(cols))
    out = ['<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/><w:tblBorders>%s</w:tblBorders></w:tblPr>'
           '<w:tblGrid>%s</w:tblGrid>' % (borders, grid)]
    for row in rows:
        cells = list(row) + [""] * (cols - len(row))
        out.append("<w:tr>")
        for cell in cells:
            lines = str(cell).split("\n")
            paras = "".join(_para_xml([(line, False)]) for line in lines)
            out.append('<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/></w:tcPr>%s</w:tc>' % paras)
        out.append("</w:tr>")
    out.append("</w:tbl>")
    return "".join(out)


def _document_xml(blocks):
    body = []
    for block in blocks:
        btype = block["type"]
        if btype == "heading":
            level = min(3, max(1, int(block.get("level", 1))))
            style = "Title" if level == 1 and block.get("text", "").lower().startswith("sanalyzer") else "Heading%d" % level
            body.append(_para_xml([(block["text"], False)], style=style))
        elif btype == "bullet":
            body.append(_para_xml([("• " + block["text"], False)], indent=360))
        elif btype == "code":
            for line in block["text"].split("\n"):
                body.append(_para_xml([(line, False)], style="CodeBlock"))
        elif btype == "table":
            body.append(_table_xml(block["rows"]))
        else:
            body.append(_para_xml(block.get("runs") or [("", False)]))
    sect = ('<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
            '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" '
            'w:header="708" w:footer="708" w:gutter="0"/></w:sectPr>')
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="%s"><w:body>%s%s</w:body></w:document>' % (W_NS, "".join(body), sect))


def _content_types_xml():
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        '</Types>'
    )


def _root_rels_xml():
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        '</Relationships>'
    )


def _document_rels_xml():
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
        '</Relationships>'
    )


def _styles_xml():
    def heading_style(style_id, name, size, color, before=320, after=120, outline=0):
        return (
            '<w:style w:type="paragraph" w:styleId="%s"><w:name w:val="%s"/>'
            '<w:basedOn w:val="Normal"/><w:next w:val="Normal"/>'
            '<w:pPr><w:keepNext/><w:spacing w:before="%d" w:after="%d"/><w:outlineLvl w:val="%d"/></w:pPr>'
            '<w:rPr><w:b/><w:sz w:val="%d"/><w:color w:val="%s"/></w:rPr></w:style>'
            % (style_id, name, before, after, outline, size, color)
        )

    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:styles xmlns:w="%s">'
        '<w:docDefaults><w:rPrDefault><w:rPr>'
        '<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:eastAsia="Microsoft YaHei" w:cs="Calibri"/>'
        '<w:sz w:val="21"/><w:szCs w:val="21"/>'
        '</w:rPr></w:rPrDefault>'
        '<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault>'
        '</w:docDefaults>'
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
        '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/>'
        '<w:pPr><w:spacing w:before="120" w:after="240"/></w:pPr>'
        '<w:rPr><w:b/><w:sz w:val="44"/><w:color w:val="6B2A1E"/></w:rPr></w:style>'
        '%s%s%s'
        '<w:style w:type="paragraph" w:styleId="CodeBlock"><w:name w:val="Code Block"/>'
        '<w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/>'
        '<w:ind w:left="240"/></w:pPr>'
        '<w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/><w:sz w:val="18"/></w:rPr></w:style>'
        '</w:styles>'
        % (
            W_NS,
            heading_style("Heading1", "heading 1", 32, "6B2A1E", 360, 140, 0),
            heading_style("Heading2", "heading 2", 27, "93402F", 300, 120, 1),
            heading_style("Heading3", "heading 3", 23, "3A2A26", 240, 100, 2),
        )
    )


def html_to_docx(html):
    """Return DOCX file bytes for the supplied HTML."""
    blocks = html_to_blocks(html or "")
    document_xml = _document_xml(blocks)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _content_types_xml())
        zf.writestr("_rels/.rels", _root_rels_xml())
        zf.writestr("word/document.xml", document_xml)
        zf.writestr("word/_rels/document.xml.rels", _document_rels_xml())
        zf.writestr("word/styles.xml", _styles_xml())
    return buf.getvalue()
