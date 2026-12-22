import json
import tempfile
import unittest
from pathlib import Path

from cn_sdk_atlas import load_dataset
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.declared import check_declared, parse_declared
from cn_sdk_atlas.detector import Match

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}


def match(sdk_id, evidence):
    return Match(sdk=BY_ID[sdk_id], evidence=[evidence])


MATCHES = [
    match("jpush", "package:cn.jpush.android"),
    match("wechat", "package:com.tencent.mm.opensdk"),
    match("umeng-push", "meta-shared:UMENG_APPKEY"),  # low 候选
]


class DeclaredTest(unittest.TestCase):
    def test_parse_formats(self):
        self.assertEqual(
            parse_declared("极光推送\n# 注释\njpush\n"),
            ["极光推送", "jpush"])
        self.assertEqual(
            parse_declared("SDK 名称,提供方\n极光推送,极光\n"),
            ["极光推送"])
        self.assertEqual(
            parse_declared("SDK 名称\t提供方\n极光推送\t极光\n"),
            ["极光推送"])
        self.assertEqual(
            parse_declared("| SDK 名称 | 提供方 |\n"
                           "|---|---|\n| 极光推送 | 极光 |\n"),
            ["极光推送"])
        self.assertEqual(
            parse_declared(json.dumps(
                [{"id": "jpush"}, {"name_zh": "微信开放平台"}])),
            ["jpush", "微信开放平台"])
        self.assertEqual(
            parse_declared(json.dumps(
                {"matches": [{"id": "jpush"}]})),
            ["jpush"])

    def test_parse_empty_errors(self):
        for text in ("", "  \n", "[]", "| SDK 名称 |\n|---|\n"):
            with self.assertRaises(ValueError, msg=repr(text)):
                parse_declared(text)

    def test_check_undeclared_and_missing(self):
        r = check_declared(
            MATCHES,
            ["极光推送 (JPush)", "友盟统计", "某个不存在的SDK"],
            SDKS)
        # 微信检出了没申报
        self.assertEqual([m.sdk["id"] for m in r.undeclared],
                         ["wechat"])
        self.assertEqual([m.sdk["id"] for m in r.ok], ["jpush"])
        missing = dict(r.declared_missing)
        self.assertEqual(missing["友盟统计"], "umeng-analytics")
        self.assertIsNone(missing["某个不存在的SDK"])
        # low 候选单独放，不算未申报也不算已申报
        self.assertEqual([m.sdk["id"] for m in r.candidates],
                         ["umeng-push"])

    def test_name_matching_variants(self):
        for declared in ("jpush", "JPush", "极光推送",
                         "极光推送 (JPush)"):
            r = check_declared(MATCHES[:1], [declared], SDKS)
            self.assertEqual(len(r.ok), 1, declared)
            self.assertEqual(r.undeclared, [], declared)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "pubspec.lock").write_text(
                "packages:\n"
                "  jpush_flutter:\n"
                "    dependency: \"direct main\"\n"
                "    version: \"3.3.5\"\n"
                "  fluwx:\n"
                "    dependency: \"direct main\"\n"
                "    version: \"5.7.5\"\n"
                "sdks:\n  dart: \">=3.0.0\"\n",
                encoding="utf-8")
            declared = root / "declared.txt"
            declared.write_text("极光推送\n", encoding="utf-8")
            # 微信漏报 -> exit 1
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(declared)]), 1)
            # --allow 放行微信 -> exit 0，报告里照样列
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(declared), "--allow", "wechat"]), 0)
            # --no-fail 只报告
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(declared), "--no-fail"]), 0)
            declared.write_text("极光推送\n微信开放平台\n",
                                encoding="utf-8")
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(declared)]), 0)
            # 申报文件不存在 -> exit 2
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(root / "nope.csv")]), 2)


if __name__ == "__main__":
    unittest.main()
