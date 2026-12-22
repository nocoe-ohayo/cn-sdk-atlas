"""申报表出 docx / xlsx / html，还能把改完的表读回来。

Markdown/csv/tsv 适合自己看和粘表格，但真交材料时
经常要 Word 文档，或者打印成 PDF。docx/xlsx 本质
都是 zip 里装 XML，手写最小可用的一份，不引依赖，
Word/WPS/Excel/LibreOffice 都能开。html 是单文件
内联样式，浏览器打开打印就是 PDF，表格边框和分页
都照顾了。

反过来也一样：商店给的模板是 Excel、材料在 Word
里改完的，check 直接拿 .xlsx/.docx 对账，不用先
另存成 csv 再对（另存那步最容易存错 sheet/编码）。

    cn-sdk-atlas scan app.apk --format docx -o 申报.docx
    cn-sdk-atlas scan app.apk --format xlsx -o 申报.xlsx
    cn-sdk-atlas scan app.apk --format html -o 申报.html
    cn-sdk-atlas check app.apk 商店模板.xlsx
    cn-sdk-atlas check app.apk 改完的申报.docx --fix 修好.xlsx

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
import xml.etree.ElementTree as _ET
from pathlib import Path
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
                       "以下 SDK 仅命中分不清具体产品的共用证据"
                       "（共用 meta-data key / 太宽的 keep 规则），请结合"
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


# ---- xlsx：zip + SpreadsheetML，同样手写 ----
#
# 格子全用 inlineStr：以 = 开头的内容就是文字，不会被
# Excel 当公式算（csv 那边靠前导单引号掐，xlsx 这边
# 类型写死更干净）。正式表一个 sheet，低置信候选单独
# 一个 sheet，丑话/警告/权限进「说明」sheet——check
# 读回来时只认申报 sheet，候选不会被当成已申报。

_XLSX_STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFD9E2F3"/></patternFill></fill></fills><borders count="2"><border/><border><left style="thin"><color rgb="FF999999"/></left><right style="thin"><color rgb="FF999999"/></right><top style="thin"><color rgb="FF999999"/></top><bottom style="thin"><color rgb="FF999999"/></bottom></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"><alignment vertical="center" wrapText="1"/></xf><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"><alignment vertical="top" wrapText="1"/></xf></cellXfs></styleSheet>
"""

# 六栏宽度（字符数）：名称/提供方/目的/类型/链接/置信度
_XLSX_WIDTHS = [22, 34, 48, 30, 42, 26]


def _col_letter(idx: int) -> str:
    letters = ""
    idx += 1
    while idx:
        idx, rem = divmod(idx - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def _xlsx_sheet(rows, widths=None, header=True) -> str:
    out = ['<?xml version="1.0" encoding="UTF-8" '
           'standalone="yes"?>',
           '<worksheet xmlns="http://schemas.openxmlformats'
           '.org/spreadsheetml/2006/main">',
           '<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr>']
    if widths:
        out.append("<cols>" + "".join(
            f'<col min="{i + 1}" max="{i + 1}" '
            f'width="{w}" customWidth="1"/>'
            for i, w in enumerate(widths)) + "</cols>")
    if header and rows:
        # 表头冻结，表长了往下滚也知道哪栏是啥
        out.append('<sheetViews><sheetView '
                   'workbookViewId="0"><pane ySplit="1" '
                   'topLeftCell="A2" activePane="bottomLeft" '
                   'state="frozen"/></sheetView></sheetViews>')
    out.append("<sheetData>")
    for r, row in enumerate(rows):
        style = 1 if (header and r == 0) else (0 if widths else 2)
        cells = []
        for c, cell in enumerate(row):
            ref = f"{_col_letter(c)}{r + 1}"
            cells.append(
                f'<c r="{ref}" t="inlineStr" s="{style}">'
                f'<is><t xml:space="preserve">'
                f"{_xml_escape(_clean(cell))}</t></is></c>")
        out.append(f'<row r="{r + 1}">{"".join(cells)}</row>')
    out.append("</sheetData>")
    if header and rows:
        last = f"{_col_letter(max(len(r) for r in rows) - 1)}" \
               f"{len(rows)}"
        out.append(f'<autoFilter ref="A1:{last}"/>')
    out.append('<pageSetup orientation="landscape" '
               'paperSize="9" fitToWidth="1" fitToHeight="0"/>')
    out.append("</worksheet>")
    return "".join(out)


def _sheets_to_xlsx(sheets) -> bytes:
    """[(sheet 名, rows, widths|None, 有表头?)] -> xlsx。"""
    overrides = "".join(
        f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" '
        'ContentType="application/vnd.openxmlformats-'
        'officedocument.spreadsheetml.worksheet+xml"/>'
        for i in range(len(sheets)))
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" '
        'standalone="yes"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/'
        'package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/'
        'vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType='
        '"application/vnd.openxmlformats-officedocument.'
        'spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType='
        '"application/vnd.openxmlformats-officedocument.'
        'spreadsheetml.styles+xml"/>' + overrides + "</Types>\n")
    rels = (
        '<?xml version="1.0" encoding="UTF-8" '
        'standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats'
        '.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.'
        'openxmlformats.org/officeDocument/2006/relationships/'
        'officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>\n")
    wb_sheets = "".join(
        f'<sheet name="{_xml_escape(_clean(name))}" '
        f'sheetId="{i + 1}" r:id="rId{i + 1}"/>'
        for i, (name, *_rest) in enumerate(sheets))
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" '
        'standalone="yes"?>\n'
        '<workbook xmlns="http://schemas.openxmlformats.org/'
        'spreadsheetml/2006/main" xmlns:r="http://schemas.'
        'openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{wb_sheets}</sheets></workbook>")
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" '
        'standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats'
        '.org/package/2006/relationships">'
        + "".join(
            f'<Relationship Id="rId{i + 1}" Type="http://'
            'schemas.openxmlformats.org/officeDocument/2006/'
            'relationships/worksheet" '
            f'Target="worksheets/sheet{i + 1}.xml"/>'
            for i in range(len(sheets)))
        + f'<Relationship Id="rId{len(sheets) + 1}" Type='
          '"http://schemas.openxmlformats.org/officeDocument/'
          '2006/relationships/styles" Target="styles.xml"/>'
          "</Relationships>\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", rels)
        z.writestr("xl/workbook.xml", workbook)
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        z.writestr("xl/styles.xml", _XLSX_STYLES)
        for i, (_name, rows, widths, header) in enumerate(sheets):
            z.writestr(f"xl/worksheets/sheet{i + 1}.xml",
                       _xlsx_sheet(rows, widths, header))
    return buf.getvalue()


def _notes_sheet_rows(blocks):
    """_sections/_fixed_blocks 里非表格的块 -> 说明 sheet
    的行。未知包前缀表也摊进来，一行一个，丑话一条不少。"""
    rows = []
    for kind, payload in blocks:
        if kind == "table":
            continue  # 正式表单独一个 sheet
        if kind == "bullet":
            rows.append(["• " + payload])
        else:
            rows.append([payload])
    return rows


def to_declaration_xlsx(matches: list[Match], apk_name: str = "",
                        warnings=None, unknown=None,
                        allowed=None, source_kind=None,
                        permissions=None,
                        permissions_known=True) -> bytes:
    """申报表 xlsx 版。正式表/低置信/说明分 sheet，
    交材料和读回来对账都方便。"""
    blocks = _sections(matches, apk_name, warnings, unknown,
                       allowed, source_kind, permissions,
                       permissions_known)
    confirmed = [m for m in matches if m.confidence != "low"]
    candidates = [m for m in matches if m.confidence == "low"]
    main_rows = [list(DECLARATION_HEADER)] + [
        _declaration_row(m, allowed) for m in confirmed]
    sheets = [("申报清单", main_rows, _XLSX_WIDTHS, True)]
    if candidates:
        sheets.append((
            "待人工确认",
            [list(DECLARATION_HEADER)] + [
                _declaration_row(m, allowed)
                for m in candidates],
            _XLSX_WIDTHS, True))
    notes = _notes_sheet_rows(blocks)
    unknown = _unknown_of(matches, unknown)
    if unknown:
        notes.append(["未知包前缀候选（数据集未收录，勿直接申报）"])
        notes += [[f"{c['prefix']}（{c['class_count']} 个类，"
                   f"样例 {', '.join(c.get('sample_classes', []))}）"]
                  for c in unknown]
    sheets.append(("说明", notes, [110], False))
    return _sheets_to_xlsx(sheets)


def fixed_to_xlsx(fixed) -> bytes:
    """check --fix 修好的表出 xlsx。"""
    blocks = _fixed_blocks(fixed)
    sheets = [("申报清单",
               [list(DECLARATION_HEADER)] + fixed.rows,
               _XLSX_WIDTHS, True),
              ("说明", _notes_sheet_rows(blocks), [110], False)]
    return _sheets_to_xlsx(sheets)


# ---- 读回来：xlsx / docx 申报表 -> 行列 ----
#
# 商店模板和改完的材料大多是这两种。只读表格格子，
# 不执行公式（公式格子读缓存值，没有缓存就空着，
# 不替 Excel 算）。zip 里 XML 解压有封顶，实体声明
# 直接拒——申报表里塞 <!ENTITY> 的不是正经模板。

_MAX_OFFICE_PART = 64 * 1024 * 1024
_MAX_OFFICE_PARTS = 2000
# 这些 sheet 是说明/候选，不是申报清单，读回来跳过，
# 不然自己生成的候选 sheet 会把 low 候选算成已申报
_SKIP_SHEETS = {"说明", "待人工确认", "待确认", "notes",
                "note", "readme", "填写说明", "须知"}


def _office_zip(data: bytes, name: str) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError(
            f"{name}: not a valid Office file (zip 打不开，"
            "是不是改了后缀的别的格式？老 .xls 先另存成 "
            ".xlsx 或 csv）") from None
    if len(zf.namelist()) > _MAX_OFFICE_PARTS:
        raise ValueError(f"{name}: too many parts in zip")
    return zf


def _office_part(zf: zipfile.ZipFile, part: str,
                 name: str) -> bytes:
    try:
        info = zf.getinfo(part)
    except KeyError:
        raise ValueError(
            f"{name}: missing {part}, doesn't look like "
            "an Office table") from None
    if info.file_size > _MAX_OFFICE_PART:
        raise ValueError(
            f"{name}: {part} expands to {info.file_size} "
            "bytes, refusing to parse")
    return zf.read(part)


def _office_xml(data: bytes, name: str):
    if b"<!ENTITY" in data:
        raise ValueError(
            f"{name}: XML entity declarations are not "
            "accepted in a declaration table")
    try:
        return _ET.fromstring(data)
    except _ET.ParseError as e:
        raise ValueError(
            f"{name}: broken XML inside ({e})") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _rels(zf, part, name):
    """rels 文件 -> {Id: Target}，没有就空。"""
    try:
        raw = _office_part(zf, part, name)
    except ValueError:
        return {}
    root = _office_xml(raw, name)
    return {el.get("Id"): el.get("Target")
            for el in root if el.get("Id") and el.get("Target")}


def _xlsx_shared_strings(zf, name):
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = _office_xml(
        _office_part(zf, "xl/sharedStrings.xml", name), name)
    out = []
    for si in root:
        if _local(si.tag) != "si":
            continue
        # 富文本是多个 r/t 拼的，phonetic 拼音注音不算正文
        out.append("".join(
            t.text or "" for t in si.iter()
            if _local(t.tag) == "t"))
    return out


def _xlsx_cell_value(cell, shared, links):
    kind = cell.get("t")
    inline = next((el for el in cell
                   if _local(el.tag) == "is"), None)
    if inline is not None:
        text = "".join(t.text or "" for t in inline.iter()
                       if _local(t.tag) == "t")
    else:
        v = next((el for el in cell
                  if _local(el.tag) == "v"), None)
        raw = (v.text or "") if v is not None else ""
        if kind == "s":
            try:
                text = shared[int(raw)]
            except (ValueError, IndexError):
                text = ""
        elif kind in ("str", "e"):
            text = raw if kind == "str" else ""
        elif kind == "b":
            text = "TRUE" if raw in ("1", "true") else "FALSE"
        else:
            # 数字格子：站点 id 这种整数别读成 123456.0
            try:
                num = float(raw)
                text = str(int(num)) if num.is_integer() \
                    and abs(num) < 1e15 else raw
            except ValueError:
                text = raw
    link = links.get(cell.get("r"))
    if link and not text.strip().lower().startswith(
            ("http://", "https://")):
        # 格子显示「隐私政策」四个字、真链接挂在超链接里，
        # 对账要的是链接本身
        return link
    return text


def _col_index(ref: str) -> int:
    idx = 0
    for ch in ref:
        if not ch.isalpha():
            break
        idx = idx * 26 + (ord(ch.upper()) - 64)
    return idx - 1


def _xlsx_sheet_rows(zf, part, name, shared):
    root = _office_xml(_office_part(zf, part, name), name)
    rels = _rels(zf, part.rsplit("/", 1)[0]
                 + "/_rels/" + part.rsplit("/", 1)[1] + ".rels",
                 name)
    links = {}
    for el in root.iter():
        if _local(el.tag) == "hyperlink" and el.get("ref"):
            rid = next((v for k, v in el.attrib.items()
                        if _local(k) == "id"), None)
            if rid and rels.get(rid):
                links[el.get("ref")] = rels[rid]
    rows = []
    for row in root.iter():
        if _local(row.tag) != "row":
            continue
        cells: dict[int, str] = {}
        next_col = 0
        for cell in row:
            if _local(cell.tag) != "c":
                continue
            ref = cell.get("r") or ""
            col = _col_index(ref) if ref else next_col
            if col < 0:
                col = next_col
            cells[col] = _xlsx_cell_value(cell, shared, links)
            next_col = col + 1
        if cells:
            rows.append([cells.get(i, "")
                         for i in range(max(cells) + 1)])
    return rows


def _read_xlsx_rows(data: bytes, name: str) -> list[list[str]]:
    zf = _office_zip(data, name)
    shared = _xlsx_shared_strings(zf, name)
    sheets = []  # (sheet 名, part 路径)
    if "xl/workbook.xml" in zf.namelist():
        wb = _office_xml(
            _office_part(zf, "xl/workbook.xml", name), name)
        rels = _rels(zf, "xl/_rels/workbook.xml.rels", name)
        for el in wb.iter():
            if _local(el.tag) != "sheet":
                continue
            rid = next((v for k, v in el.attrib.items()
                        if _local(k) == "id"), None)
            target = rels.get(rid, "")
            if target.startswith("/"):
                part = target.lstrip("/")
            elif target:
                part = "xl/" + target.lstrip("./")
            else:
                continue
            sheets.append((el.get("name") or "", part))
    if not sheets:
        sheets = [("", p) for p in sorted(zf.namelist())
                  if re.fullmatch(
                      r"xl/worksheets/sheet\d+\.xml", p)]
    if not sheets:
        raise ValueError(
            f"{name}: no worksheet inside, doesn't look "
            "like an .xlsx declaration table")
    rows: list[list[str]] = []
    for sheet_name, part in sheets:
        if sheet_name.strip().lower() in _SKIP_SHEETS:
            continue
        if part not in zf.namelist():
            continue
        rows += _xlsx_sheet_rows(zf, part, name, shared)
    if not rows:
        raise ValueError(f"{name}: worksheets are empty")
    return rows


def _docx_cell_text(cell, rels):
    parts = []

    def walk(el):
        tag = _local(el.tag)
        if tag == "hyperlink":
            rid = next((v for k, v in el.attrib.items()
                        if _local(k) == "id"), None)
            target = rels.get(rid, "")
            inner = "".join(t.text or "" for t in el.iter()
                            if _local(t.tag) == "t")
            # 显示文字是「隐私政策」这种、真链接在 rels 里
            # 时，对账要链接本身；显示的本来就是链接就用它
            parts.append(target if target and not
                         inner.strip().lower().startswith(
                             ("http://", "https://"))
                         else inner)
            return
        if tag == "t":
            parts.append(el.text or "")
            return
        if tag in ("tab", "br"):
            parts.append(" ")
            return
        if tag == "tbl":
            return  # 嵌套表不算格子正文
        for child in el:
            walk(child)

    walk(cell)
    return "".join(parts).strip()


def _read_docx_rows(data: bytes, name: str) -> list[list[str]]:
    zf = _office_zip(data, name)
    root = _office_xml(
        _office_part(zf, "word/document.xml", name), name)
    rels = _rels(zf, "word/_rels/document.xml.rels", name)
    rows: list[list[str]] = []
    # 只认顶层表格：嵌套表是排版把戏，格子里的表不算申报行
    body = next((el for el in root.iter()
                 if _local(el.tag) == "body"), root)
    for tbl in body:
        if _local(tbl.tag) != "tbl":
            continue
        for tr in tbl:
            if _local(tr.tag) != "tr":
                continue
            cells = []
            for tc in tr:
                if _local(tc.tag) != "tc":
                    continue
                cells.append(_docx_cell_text(tc, rels))
                # 横向合并的格子 gridSpan>1，后面补空位，
                # 不然整行栏位全错位
                span = 1
                for el in tc.iter():
                    if _local(el.tag) == "gridSpan":
                        try:
                            span = max(1, int(next(
                                v for k, v in el.attrib.items()
                                if _local(k) == "val")))
                        except (StopIteration, ValueError):
                            pass
                        break
                cells += [""] * (span - 1)
            if any(cells):
                rows.append(cells)
    if not rows:
        raise ValueError(
            f"{name}: no table in this .docx — 申报清单"
            "得是表格，正文段落对不了账")
    return rows


def read_office_rows(path: str | Path) -> list[list[str]]:
    """申报表 .xlsx/.docx -> 行列（declared 那边再按
    表头认栏）。格式看后缀，内容对不上直接报错。"""
    p = Path(path)
    data = p.read_bytes()
    suffix = p.suffix.lower()
    if suffix == ".xlsx":
        return _read_xlsx_rows(data, p.name)
    if suffix == ".docx":
        return _read_docx_rows(data, p.name)
    raise ValueError(f"{p.name}: not an .xlsx/.docx table")
