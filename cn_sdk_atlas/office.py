"""申报表出 docx / html：商店和工信部那边要交的格式。

Markdown/csv/tsv 适合自己看和粘表格，但真交材料时
经常要 Word 文档，或者打印成 PDF。docx 本质是 zip
里装 XML，手写最小可用的一份（正文+表格+样式），
不引依赖，Word/WPS/LibreOffice 都能开。html 是单
文件内联样式，浏览器打开打印就是 PDF，表格边框
和分页都照顾了。

    cn-sdk-atlas scan app.apk --format docx -o 申报.docx
    cn-sdk-atlas scan app.apk --format html -o 申报.html
    cn-sdk-atlas check app.apk declared.csv --fix 申报.docx

丑话照旧：格式换了口径没换。低置信候选单独一节
不混进正式表，表尾丑话跟 Markdown 版共用同一份
（detector._declaration_notes），docx 里不会因为
「看起来正式」就把警告藏起来。所有格子过 XML/HTML
转义，厂商名里塞 <script> 也只是文字。
"""

import html as _html
import io
import re
import zipfile
from xml.sax.saxutils import escape as _xml_escape

from .detector import (
    DECLARATION_DISCLAIMER, DECLARATION_HEADER, Match,
    _declaration_notes, _declaration_row,
    _empty_declaration_note, _is_lockfile_scan,
    _unknown_of, _warnings_of, is_sensitive_permission,
)

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(text) -> str:
    # 控制字符进 XML 直接让 Word 拒开，先压成空格
    return _CTRL.sub(" ", str(text))


def _sections(matches, apk_name, warnings, unknown, allowed,
              source_kind, permissions, permissions_known):
    """申报表拆成格式无关的块：标题/正式表/低置信/
    权限/丑话。docx 和 html 共用，口径只维护一份。"""
    lockfile = _is_lockfile_scan(matches, source_kind)
    confirmed = [m for m in matches if m.confidence != "low"]
    candidates = [m for m in matches if m.confidence == "low"]
    title = f"第三方 SDK 申报清单：{apk_name}" if apk_name \
        else "第三方 SDK 申报清单"
    blocks = [("title", title)]
    if confirmed:
        rows = [list(DECLARATION_HEADER)] + [
            _declaration_row(m, allowed) for m in confirmed]
        blocks.append(("table", rows))
    else:
        blocks.append(("para", "未检测到可确认的第三方 SDK。"))
        blocks.append(("note", _empty_declaration_note(
            source_kind, lockfile)))
    if candidates:
        blocks.append(("heading",
                       "待人工确认（低置信候选，勿直接申报）"))
        blocks.append(("para",
                       "以下 SDK 仅命中共用 meta-data key，"
                       "无法区分实际集成的是哪一个，请结合"
                       "项目依赖人工确认后再决定是否申报："))
        for m in candidates:
            blocks.append(("bullet",
                           f"{m.sdk['name_zh']}（{m.sdk['vendor']}）"
                           f"— 置信度 "
                           f"{_declaration_row(m, allowed)[5]}"))
    for note in _declaration_notes(matches, confirmed,
                                   source_kind, lockfile):
        blocks.append(("note", note))
    if permissions is not None:
        blocks.extend(_permission_blocks(
            permissions, permissions_known))
    for w in _warnings_of(matches, warnings):
        blocks.append(("note", f"⚠️ {w}"))
    unknown = _unknown_of(matches, unknown)
    if unknown:
        blocks.append(("heading",
                       "未知包前缀候选（数据集未收录，勿直接申报）"))
        blocks.append(("para",
                       "以下包前缀在 dex 里成片出现但不在"
                       "数据集里，可能是未收录的第三方 SDK，"
                       "也可能是自有代码/开源库，请人工确认："))
        rows = [["包前缀", "类数", "样例类"]] + [
            [c["prefix"], str(c["class_count"]),
             ", ".join(c.get("sample_classes", []))]
            for c in unknown]
        blocks.append(("table", rows))
    blocks.append(("note", DECLARATION_DISCLAIMER))
    return blocks


def _permission_blocks(permissions, permissions_known):
    perms = sorted(set(permissions))
    sensitive = [p for p in perms
                 if is_sensitive_permission(p)]
    blocks = [("heading",
               f"权限清单（{len(perms)} 个，"
               f"敏感 {len(sensitive)} 个）")]
    if not permissions_known:
        blocks.append(("note",
                       "⚠️ 这份输入没有可信的权限信息（依赖"
                       "清单里根本没有，或 Manifest/Info.plist "
                       "没解析出来），上面这个数不算数，空着"
                       "不等于没申请权限。要权限清单，扫打好"
                       "的包。"))
        return blocks
    if not perms:
        blocks.append(("para",
                       "没声明任何权限（uses-permission / "
                       "Info.plist 用途串 / ohos 权限都没有）。"))
        return blocks
    for p in sensitive + [p for p in perms
                          if p not in sensitive]:
        mark = "⚠️ 敏感 " if p in sensitive else ""
        blocks.append(("bullet", f"{mark}{p}"))
    blocks.append(("note",
                   "权限是整个包合并后的声明，分不清哪个是"
                   "哪个 SDK 申请的、哪个是你自己申请的，"
                   "申报权限用途时自己对。"))
    return blocks


def _fixed_blocks(fixed, title="第三方 SDK 申报清单（修好版）"):
    blocks = [("title", title)]
    if fixed.rows:
        blocks.append(("table",
                       [list(DECLARATION_HEADER)] + fixed.rows))
    else:
        blocks.append(("para", "申报表是空的。"))
    if fixed.kept_missing or fixed.kept_unresolved:
        blocks.append(("note",
                       "表里有申报了但没检出/对不上数据集的"
                       "行，原样保留了（扫不到不等于没接），"
                       "删不删你决定。"))
    blocks.append(("note", DECLARATION_DISCLAIMER))
    return blocks


# ---- docx：zip + WordprocessingML，手写最小一份 ----

_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>
"""

_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>
"""

_DOC_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>
"""

# 样式就四样：正文/标题/小标题/表格。字体给宋体+西文
# 默认，申报材料在国内机器上打开别跑版
_STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:eastAsia="宋体" w:hAnsi="Calibri"/><w:sz w:val="21"/></w:rPr></w:rPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:pPr><w:spacing w:after="240"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:spacing w:before="300" w:after="120"/></w:pPr><w:rPr><w:b/><w:sz w:val="28"/></w:rPr></w:style><w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="4"/><w:left w:val="single" w:sz="4"/><w:bottom w:val="single" w:sz="4"/><w:right w:val="single" w:sz="4"/><w:insideH w:val="single" w:sz="4"/><w:insideV w:val="single" w:sz="4"/></w:tblBorders></w:tblPr></w:style></w:styles>
"""

_W_NS = ('xmlns:w="http://schemas.openxmlformats.org/'
         'wordprocessingml/2006/main"')


def _docx_para(text, style=None, bold=False, size=None):
    ppr = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' \
        if style else ""
    rpr_bits = ("<w:b/>" if bold else "") + \
        (f'<w:sz w:val="{size}"/>' if size else "")
    rpr = f"<w:rPr>{rpr_bits}</w:rPr>" if rpr_bits else ""
    return (f"<w:p>{ppr}<w:r>{rpr}"
            f'<w:t xml:space="preserve">'
            f"{_xml_escape(_clean(text))}</w:t></w:r></w:p>")


def _docx_table(rows):
    # 横向 A4 可用宽约 25cm，六栏按内容分：名称/提供方/
    # 目的/类型/链接/置信度，单位 twips(1/1440 inch)
    widths = [1800, 2600, 3400, 2200, 2600, 1800]
    if len(rows[0]) != len(widths):
        widths = [14400 // len(rows[0])] * len(rows[0])
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)
    out = ['<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/>'
           '<w:tblW w:w="0" w:type="auto"/></w:tblPr>',
           f"<w:tblGrid>{grid}</w:tblGrid>"]
    for i, row in enumerate(rows):
        out.append("<w:tr>")
        if i == 0:
            # 表头跨页重复，申报表长了第二页也看得懂
            out.append("<w:trPr><w:tblHeader/></w:trPr>")
        for cell in row:
            out.append(
                "<w:tc>" + _docx_para(cell, bold=(i == 0))
                + "</w:tc>")
        out.append("</w:tr>")
    out.append("</w:tbl>")
    return "".join(out)


def _blocks_to_docx(blocks) -> bytes:
    body = []
    for kind, payload in blocks:
        if kind == "title":
            body.append(_docx_para(payload, style="Title"))
        elif kind == "heading":
            body.append(_docx_para(payload, style="Heading2"))
        elif kind == "table":
            body.append(_docx_table(payload))
            body.append(_docx_para(""))
        elif kind == "bullet":
            body.append(_docx_para("• " + payload))
        elif kind == "note":
            body.append(_docx_para(payload, size=18))
        else:
            body.append(_docx_para(payload))
    # 横向 A4，六栏表竖版挤不下
    sect = ('<w:sectPr><w:pgSz w:w="16838" w:h="11906" '
            'w:orient="landscape"/><w:pgMar w:top="720" '
            'w:right="720" w:bottom="720" w:left="720"/>'
            "</w:sectPr>")
    document = (
        '<?xml version="1.0" encoding="UTF-8" '
        'standalone="yes"?>\n'
        f"<w:document {_W_NS}><w:body>"
        + "".join(body) + sect + "</w:body></w:document>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", _CONTENT_TYPES)
        z.writestr("_rels/.rels", _RELS)
        z.writestr("word/document.xml", document)
        z.writestr("word/styles.xml", _STYLES)
        z.writestr("word/_rels/document.xml.rels", _DOC_RELS)
    return buf.getvalue()


def to_declaration_docx(matches: list[Match], apk_name: str = "",
                        warnings=None, unknown=None,
                        allowed=None, source_kind=None,
                        permissions=None,
                        permissions_known=True) -> bytes:
    """申报表 docx 版，Word/WPS 直接开，改完就能交。"""
    return _blocks_to_docx(_sections(
        matches, apk_name, warnings, unknown, allowed,
        source_kind, permissions, permissions_known))


def fixed_to_docx(fixed) -> bytes:
    """check --fix 修好的表出 docx。"""
    return _blocks_to_docx(_fixed_blocks(fixed))


# ---- html：单文件内联样式，浏览器打印成 PDF ----

_HTML_CSS = """
body{font-family:-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;
margin:2em;color:#111;line-height:1.5}
h1{font-size:1.4em} h2{font-size:1.15em;margin-top:1.6em}
table{border-collapse:collapse;width:100%;font-size:.9em}
th,td{border:1px solid #999;padding:.4em .5em;text-align:left;
vertical-align:top;word-break:break-all}
th{background:#f0f0f0}
.note{color:#444;font-size:.88em}
@media print{body{margin:0} thead{display:table-header-group}
tr{page-break-inside:avoid} @page{size:A4 landscape;margin:12mm}}
""".strip()


def _blocks_to_html(blocks, title) -> str:
    out = ["<!DOCTYPE html>", '<html lang="zh-CN">', "<head>",
           '<meta charset="utf-8">',
           f"<title>{_html.escape(_clean(title))}</title>",
           f"<style>{_HTML_CSS}</style>", "</head>", "<body>"]
    for kind, payload in blocks:
        if kind == "title":
            out.append(f"<h1>{_html.escape(_clean(payload))}</h1>")
        elif kind == "heading":
            out.append(f"<h2>{_html.escape(_clean(payload))}</h2>")
        elif kind == "table":
            out.append("<table>")
            for i, row in enumerate(payload):
                tag = "th" if i == 0 else "td"
                cells = "".join(
                    f"<{tag}>{_html.escape(_clean(c))}</{tag}>"
                    for c in row)
                if i == 0:
                    out.append(f"<thead><tr>{cells}</tr></thead>"
                               "<tbody>")
                else:
                    out.append(f"<tr>{cells}</tr>")
            out.append("</tbody></table>" if len(payload) > 1
                       else "</table>")
        elif kind == "bullet":
            out.append(f"<p>• {_html.escape(_clean(payload))}</p>")
        elif kind == "note":
            out.append(
                f'<p class="note">{_html.escape(_clean(payload))}</p>')
        else:
            out.append(f"<p>{_html.escape(_clean(payload))}</p>")
    out += ["</body>", "</html>", ""]
    return "\n".join(out)


def to_declaration_html(matches: list[Match], apk_name: str = "",
                        warnings=None, unknown=None,
                        allowed=None, source_kind=None,
                        permissions=None,
                        permissions_known=True) -> str:
    """申报表 html 版，浏览器打开打印就是 PDF。"""
    blocks = _sections(matches, apk_name, warnings, unknown,
                       allowed, source_kind, permissions,
                       permissions_known)
    return _blocks_to_html(blocks, blocks[0][1])


def fixed_to_html(fixed) -> str:
    """check --fix 修好的表出 html。"""
    blocks = _fixed_blocks(fixed)
    return _blocks_to_html(blocks, blocks[0][1])
