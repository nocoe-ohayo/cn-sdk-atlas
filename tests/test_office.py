"""申报表 docx/html：交材料用的格式，口径跟 Markdown 一致。

docx 是手写 zip+XML，测试解开验结构和内容；转义
必须挡住厂商名里的 <script>/& 这类东西；低置信
候选单独一节、表尾丑话不许因为格式正式就藏起来。
"""

import io
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (Match, fixed_to_docx, fixed_to_html,
                          load_dataset, to_declaration_docx,
                          to_declaration_html)
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.declared import FixedDeclaration

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}
ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample-app"


def _match(sdk_id, evidence):
    return Match(sdk=BY_ID[sdk_id], evidence=evidence)


def _docx_text(data: bytes) -> str:
    z = zipfile.ZipFile(io.BytesIO(data))
    assert "[Content_Types].xml" in z.namelist()
    doc = z.read("word/document.xml").decode("utf-8")
    ET.fromstring(doc)  # XML 不合法 Word 直接拒开
    ET.fromstring(z.read("word/styles.xml"))
    ET.fromstring(z.read("[Content_Types].xml"))
    return doc


class DocxTest(unittest.TestCase):
    def test_declaration_table_and_notes(self):
        matches = [_match("jpush", ["gradle:cn.jiguang.sdk:jpush@5.2.0"]),
                   _match("bugly", ["pod:Bugly@2.6.1"])]
        doc = _docx_text(to_declaration_docx(
            matches, "app.apk", warnings=["一条警告"],
            source_kind="lockfile"))
        for needle in ("第三方 SDK 申报清单：app.apk", "极光推送",
                       "Bugly 崩溃", "SDK 名称", "隐私政策链接",
                       "一条警告", "指纹匹配自动生成",
                       "本表来自依赖清单"):
            self.assertIn(needle, doc)
        self.assertIn("tblHeader", doc)  # 表头跨页重复
        self.assertIn('w:orient="landscape"', doc)

    def test_low_confidence_separate_section(self):
        # 共用 meta-key 候选是 low，不进正式表
        matches = [_match("jpush", ["meta-shared:JPUSH_APPKEY"])]
        doc = _docx_text(to_declaration_docx(matches, "app.apk"))
        self.assertIn("待人工确认（低置信候选，勿直接申报）", doc)
        self.assertIn("未检测到可确认的第三方 SDK", doc)

    def test_empty_scan_honest_note(self):
        doc = _docx_text(to_declaration_docx(
            [], "app.apk", source_kind="lockfile"))
        self.assertIn("不等于没集成", doc)

    def test_xml_escaping(self):
        evil = dict(BY_ID["jpush"])
        evil["name_zh"] = '<script>alert(1)</script>&"x"'
        evil["vendor"] = "a<b>c&d\x01e"
        doc = _docx_text(to_declaration_docx(
            [Match(sdk=evil, evidence=["package:cn.jpush.android"])],
            "app.apk"))
        self.assertNotIn("<script>", doc)
        self.assertIn("&lt;script&gt;", doc)
        self.assertIn("a&lt;b&gt;c&amp;d e", doc)

    def test_permissions_section(self):
        matches = [_match("jpush", ["package:cn.jpush.android"])]
        doc = _docx_text(to_declaration_docx(
            matches, "app.apk",
            permissions=["android.permission.INTERNET",
                         "android.permission.CAMERA"]))
        self.assertIn("权限清单（2 个，敏感 1 个）", doc)
        self.assertIn("⚠️ 敏感 android.permission.CAMERA", doc)

    def test_fixed_docx(self):
        fixed = FixedDeclaration(rows=[[
            "极光推送", "深圳市和讯华谷信息技术有限公司（极光）",
            "消息推送", "设备标识信息",
            "https://www.jiguang.cn/license/privacy", "high"]])
        doc = _docx_text(fixed_to_docx(fixed))
        self.assertIn("极光推送", doc)
        self.assertIn("修好版", doc)


class HtmlTest(unittest.TestCase):
    def test_declaration_html(self):
        matches = [_match("jpush", ["gradle:cn.jiguang.sdk:jpush@5.2.0"])]
        page = to_declaration_html(matches, "app.apk",
                                   source_kind="lockfile")
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        for needle in ("极光推送", "<table>", "<thead>",
                       "@page", "指纹匹配自动生成"):
            self.assertIn(needle, page)

    def test_html_escaping(self):
        evil = dict(BY_ID["jpush"])
        evil["name_zh"] = "<script>alert(1)</script>"
        page = to_declaration_html(
            [Match(sdk=evil, evidence=["package:cn.jpush.android"])],
            "app.apk")
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)

    def test_fixed_html(self):
        fixed = FixedDeclaration(rows=[[
            "极光推送", "厂商", "推送", "设备标识信息",
            "https://example.com", "high"]],
            kept_missing=["旧 SDK"])
        page = fixed_to_html(fixed)
        self.assertIn("极光推送", page)
        self.assertIn("原样保留", page)


class OfficeCliTest(unittest.TestCase):
    def test_scan_docx_needs_output(self):
        self.assertEqual(
            main(["scan", str(SAMPLE), "--format", "docx"]), 2)

    def test_scan_docx_and_html_files(self):
        with TemporaryDirectory() as td:
            docx = Path(td) / "申报.docx"
            self.assertEqual(main(
                ["scan", str(SAMPLE), "--format", "docx",
                 "-o", str(docx)]), 0)
            self.assertIn("极光推送", _docx_text(
                docx.read_bytes()))
            page = Path(td) / "申报.html"
            self.assertEqual(main(
                ["scan", str(SAMPLE), "--format", "html",
                 "-o", str(page)]), 0)
            self.assertIn("Bugly 崩溃",
                          page.read_text(encoding="utf-8"))

    def test_check_fix_docx_html(self):
        with TemporaryDirectory() as td:
            for name in ("fixed.docx", "fixed.html"):
                out = Path(td) / name
                code = main(["check", str(SAMPLE),
                             str(SAMPLE / "declared.csv"),
                             "--fix", str(out)])
                self.assertEqual(code, 0, name)
                self.assertTrue(out.exists(), name)
            self.assertIn("Bugly 崩溃", _docx_text(
                (Path(td) / "fixed.docx").read_bytes()))

    def test_scan_docx_permissions_ok_csv_still_rejected(self):
        with TemporaryDirectory() as td:
            out = Path(td) / "申报.docx"
            self.assertEqual(main(
                ["scan", str(SAMPLE), "--format", "docx",
                 "--permissions", "-o", str(out)]), 0)
            self.assertEqual(main(
                ["scan", str(SAMPLE), "--format", "csv",
                 "--permissions"]), 2)


if __name__ == "__main__":
    unittest.main()
