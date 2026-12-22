"""申报表 xlsx 出表 + xlsx/docx 读回来对账。

商店模板是 Excel、材料在 Word 里改完的，以前 check
只认 csv/tsv/md/json/txt，得先另存一遍，另存最容易
存错 sheet/编码。这一轮把两边接上：scan 能出 xlsx，
check 直接吃 .xlsx/.docx。自己生成的低置信区/说明
sheet 读回来不能算已申报，不然拿自己的表对账永远
不红，等于没对。
"""

import io
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (Match, fixed_to_xlsx, load_dataset,
                          read_office_rows,
                          to_declaration_xlsx)
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.declared import (FixedDeclaration,
                                   parse_declared_rows,
                                   read_declared_rows)

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}
ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample-app"


def _match(sdk_id, evidence):
    return Match(sdk=BY_ID[sdk_id], evidence=evidence)


def _zip_text(data, part):
    return zipfile.ZipFile(io.BytesIO(data)).read(part).decode()


class XlsxWriteTest(unittest.TestCase):
    def test_sheets_and_notes(self):
        matches = [_match("jpush", ["gradle:cn.jiguang.sdk:jpush@5.2.0"]),
                   _match("umeng-push", ["meta-shared:UMENG_APPKEY"])]
        data = to_declaration_xlsx(
            matches, "app.apk", warnings=["一条警告"],
            permissions=["android.permission.CAMERA"])
        wb = _zip_text(data, "xl/workbook.xml")
        for name in ("申报清单", "待人工确认", "说明"):
            self.assertIn(name, wb)
        main_sheet = _zip_text(data, "xl/worksheets/sheet1.xml")
        self.assertIn("极光推送", main_sheet)
        self.assertNotIn("友盟推送", main_sheet)  # low 不进正式表
        self.assertIn("autoFilter", main_sheet)
        self.assertIn('state="frozen"', main_sheet)
        cand = _zip_text(data, "xl/worksheets/sheet2.xml")
        self.assertIn("友盟推送", cand)
        notes = _zip_text(data, "xl/worksheets/sheet3.xml")
        self.assertIn("一条警告", notes)
        self.assertIn("指纹匹配自动生成", notes)
        self.assertIn("android.permission.CAMERA", notes)

    def test_formula_text_stays_text(self):
        evil = dict(BY_ID["jpush"])
        evil["vendor"] = "=2+2 <script>"
        data = to_declaration_xlsx(
            [Match(sdk=evil, evidence=["package:cn.jpush.android"])],
            "app.apk")
        sheet = _zip_text(data, "xl/worksheets/sheet1.xml")
        # inlineStr 类型写死，= 开头也只是文字，不当公式算
        self.assertIn('t="inlineStr"', sheet)
        self.assertNotIn("<f>", sheet)
        self.assertIn("=2+2 &lt;script&gt;", sheet)

    def test_fixed_xlsx(self):
        fixed = FixedDeclaration(rows=[[
            "极光推送", "厂商", "推送", "设备标识信息",
            "https://example.com", "high"]],
            kept_missing=["旧 SDK"])
        data = fixed_to_xlsx(fixed)
        self.assertIn("极光推送",
                      _zip_text(data, "xl/worksheets/sheet1.xml"))
        self.assertIn("原样保留",
                      _zip_text(data, "xl/worksheets/sheet2.xml"))


def _store_template_xlsx() -> bytes:
    """仿商店模板：说明 sheet 在前、sharedStrings、
    标题合并行、隐私链接挂超链接、数字格子、空栏稀疏。"""
    shared = ["填写说明", "SDK 名称", "提供方", "使用目的",
              "收集个人信息类型", "隐私政策链接", "极光推送",
              "深圳市和讯华谷信息技术有限公司（极光）", "消息推送",
              "设备标识信息", "隐私政策", "友盟统计"]
    ss = ('<?xml version="1.0"?><sst xmlns="http://schemas.'
          'openxmlformats.org/spreadsheetml/2006/main">'
          + "".join(f"<si><t>{s}</t></si>" for s in shared)
          + "</sst>")
    notes = ('<?xml version="1.0"?><worksheet xmlns="http://'
             'schemas.openxmlformats.org/spreadsheetml/2006/'
             'main"><sheetData><row r="1">'
             '<c r="A1" t="s"><v>0</v></c></row>'
             "</sheetData></worksheet>")
    sheet = ('<?xml version="1.0"?><worksheet xmlns="http://'
             'schemas.openxmlformats.org/spreadsheetml/2006/'
             'main" xmlns:r="http://schemas.openxmlformats.'
             'org/officeDocument/2006/relationships">'
             "<sheetData>"
             '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'
             '<row r="2">'
             + "".join(f'<c r="{chr(65 + i)}2" t="s">'
                       f"<v>{i + 1}</v></c>" for i in range(5))
             + "</row>"
             '<row r="3"><c r="A3" t="s"><v>6</v></c>'
             '<c r="B3" t="s"><v>7</v></c>'
             '<c r="C3" t="s"><v>8</v></c>'
             '<c r="D3" t="s"><v>9</v></c>'
             '<c r="E3" t="s"><v>10</v></c></row>'
             # 第二行只有名字和一个数字栏（站点 id 那种）
             '<row r="4"><c r="A4" t="s"><v>11</v></c>'
             '<c r="C4"><v>123456</v></c></row>'
             "</sheetData>"
             '<hyperlinks><hyperlink ref="E3" r:id="rId1"/>'
             "</hyperlinks></worksheet>")
    sheet_rels = ('<?xml version="1.0"?><Relationships '
                  'xmlns="http://schemas.openxmlformats.org/'
                  'package/2006/relationships">'
                  '<Relationship Id="rId1" Type="http://schemas'
                  '.openxmlformats.org/officeDocument/2006/'
                  'relationships/hyperlink" '
                  'Target="https://www.jiguang.cn/license/'
                  'privacy" TargetMode="External"/>'
                  "</Relationships>")
    wb = ('<?xml version="1.0"?><workbook xmlns="http://'
          'schemas.openxmlformats.org/spreadsheetml/2006/main" '
          'xmlns:r="http://schemas.openxmlformats.org/'
          'officeDocument/2006/relationships"><sheets>'
          '<sheet name="说明" sheetId="1" r:id="rId1"/>'
          '<sheet name="申报" sheetId="2" r:id="rId2"/>'
          "</sheets></workbook>")
    wb_rels = ('<?xml version="1.0"?><Relationships xmlns='
               '"http://schemas.openxmlformats.org/package/'
               '2006/relationships">'
               '<Relationship Id="rId1" Type="x" '
               'Target="worksheets/sheet1.xml"/>'
               '<Relationship Id="rId2" Type="x" '
               'Target="worksheets/sheet2.xml"/>'
               "</Relationships>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/workbook.xml", wb)
        z.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        z.writestr("xl/sharedStrings.xml", ss)
        z.writestr("xl/worksheets/sheet1.xml", notes)
        z.writestr("xl/worksheets/sheet2.xml", sheet)
        z.writestr("xl/worksheets/_rels/sheet2.xml.rels",
                   sheet_rels)
    return buf.getvalue()


class OfficeReadTest(unittest.TestCase):
    def test_own_xlsx_roundtrip_candidates_not_declared(self):
        matches = [_match("jpush", ["package:cn.jpush.android"]),
                   _match("umeng-push",
                          ["meta-shared:UMENG_APPKEY"])]
        with TemporaryDirectory() as td:
            p = Path(td) / "申报.xlsx"
            p.write_bytes(to_declaration_xlsx(matches, "app.apk"))
            rows = read_declared_rows(p)
        self.assertEqual([r.name for r in rows], ["极光推送"])
        self.assertTrue(rows[0].privacy_url.startswith("https://"))

    def test_store_template_xlsx(self):
        with TemporaryDirectory() as td:
            p = Path(td) / "模板.xlsx"
            p.write_bytes(_store_template_xlsx())
            rows = read_declared_rows(p)
        self.assertEqual([r.name for r in rows],
                         ["极光推送", "友盟统计"])
        # 显示文字是「隐私政策」，真链接在超链接里
        self.assertEqual(
            rows[0].privacy_url,
            "https://www.jiguang.cn/license/privacy")
        # 数字格子读成整数样子，不是 123456.0；空栏是空串
        self.assertEqual(rows[1].purpose, "123456")
        self.assertEqual(rows[1].vendor, "")

    def test_own_docx_roundtrip(self):
        with TemporaryDirectory() as td:
            docx = Path(td) / "申报.docx"
            self.assertEqual(main(
                ["scan", str(SAMPLE), "--format", "docx",
                 "-o", str(docx)]), 0)
            rows = read_declared_rows(docx)
            self.assertEqual(
                main(["check", str(SAMPLE), str(docx)]), 0)
        self.assertEqual(len(rows), 3)

    def test_csv_candidate_section_not_declared(self):
        # 自己导出的 csv 低置信区在标记下面，读回来整区
        # 不算已申报（以前候选行会被读成申报行）
        text = ("SDK 名称,提供方,使用目的,收集个人信息类型,"
                "隐私政策链接,检测置信度\n"
                "极光推送,厂商,推送,设备标识信息,"
                "https://example.com,high\n\n"
                "待人工确认（低置信候选，勿直接申报）\n"
                "SDK 名称,提供方,使用目的,收集个人信息类型,"
                "隐私政策链接,检测置信度\n"
                "友盟推送,厂商,推送,设备标识信息,"
                "https://example.com,low\n")
        rows = parse_declared_rows(text, "declared.csv")
        self.assertEqual([r.name for r in rows], ["极光推送"])

    def test_unknown_prefix_table_not_declared_rows(self):
        text = ("| SDK 名称 | 提供方 | 使用目的 | "
                "收集个人信息类型 | 隐私政策链接 | 检测置信度 |\n"
                "|---|---|---|---|---|---|\n"
                "| 极光推送 | 厂商 | 推送 | 设备标识信息 | "
                "https://example.com | high |\n"
                "| 包前缀 | 类数 | 样例类 |\n"
                "|---|---|---|\n"
                "| com.example.foo | 42 | com.example.foo.Bar |\n")
        rows = parse_declared_rows(text, "declared.md")
        self.assertEqual([r.name for r in rows], ["极光推送"])

    def test_broken_and_old_formats_error(self):
        with TemporaryDirectory() as td:
            bad = Path(td) / "申报.xlsx"
            bad.write_bytes(b"not a zip")
            with self.assertRaises(ValueError):
                read_office_rows(bad)
            old = Path(td) / "申报.xls"
            old.write_bytes(b"\xd0\xcf\x11\xe0")
            with self.assertRaisesRegex(ValueError, "另存"):
                read_declared_rows(old)
            # XML 实体声明直接拒，别让模板玩膨胀
            evil = Path(td) / "evil.xlsx"
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr(
                    "xl/worksheets/sheet1.xml",
                    '<?xml version="1.0"?><!DOCTYPE x '
                    '[<!ENTITY a "xxxxxxxxxx">]>'
                    "<worksheet/>")
            evil.write_bytes(buf.getvalue())
            with self.assertRaisesRegex(ValueError, "entity"):
                read_office_rows(evil)


class OfficeRoundtripCliTest(unittest.TestCase):
    def test_scan_xlsx_needs_output_and_check_fix_xlsx(self):
        self.assertEqual(main(
            ["scan", str(SAMPLE), "--format", "xlsx"]), 2)
        with TemporaryDirectory() as td:
            out = Path(td) / "申报.xlsx"
            self.assertEqual(main(
                ["scan", str(SAMPLE), "--format", "xlsx",
                 "-o", str(out)]), 0)
            self.assertEqual(
                main(["check", str(SAMPLE), str(out)]), 0)
            fixed = Path(td) / "fixed.xlsx"
            self.assertEqual(main(
                ["check", str(SAMPLE),
                 str(SAMPLE / "declared.csv"),
                 "--fix", str(fixed)]), 0)
            # 修好的 xlsx 拿回来再对一遍，该绿
            self.assertEqual(
                main(["check", str(SAMPLE), str(fixed)]), 0)

    def test_policy_with_table_rejected(self):
        with TemporaryDirectory() as td:
            out = Path(td) / "申报.xlsx"
            out.write_bytes(to_declaration_xlsx([], "app.apk"))
            self.assertEqual(main(
                ["check", str(SAMPLE), str(out), "--policy"]), 2)


if __name__ == "__main__":
    unittest.main()
