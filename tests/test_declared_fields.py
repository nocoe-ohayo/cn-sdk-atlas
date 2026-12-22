import json
import tempfile
import unittest
from pathlib import Path

from cn_sdk_atlas import load_dataset, to_declaration_csv
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.declared import (
    DeclaredRow, check_declared, check_to_json,
    check_to_markdown, parse_declared, parse_declared_rows)
from cn_sdk_atlas.detector import Match

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}
JPUSH = BY_ID["jpush"]
MATCHES = [Match(sdk=JPUSH, evidence=["package:cn.jpush.android"])]


def check(rows, matches=MATCHES):
    return check_declared(matches, [r.name for r in rows],
                          SDKS, rows=rows)


def good_row(**over):
    row = DeclaredRow(
        name="极光推送", vendor=JPUSH["vendor"],
        purpose=JPUSH["purpose"],
        data_types="设备标识信息、推送标识信息、网络信息",
        privacy_url=JPUSH["privacy_url"])
    for k, v in over.items():
        setattr(row, k, v)
    return row


class DeclaredFieldsTest(unittest.TestCase):
    def test_good_row_no_issues(self):
        self.assertEqual(check([good_row()]).field_issues, [])

    def test_brand_short_vendor_ok_wrong_vendor_warns(self):
        self.assertEqual(
            check([good_row(vendor="极光")]).field_issues, [])
        issues = check([good_row(vendor="某不知名公司")]) \
            .field_issues
        self.assertEqual([(i.field, i.severity) for i in issues],
                         [("vendor", "warn")])

    def test_empty_fields_are_errors(self):
        issues = check([good_row(vendor="", purpose="待补充",
                                 data_types="",
                                 privacy_url="待补充（请填）")]) \
            .field_issues
        self.assertEqual(len(issues), 4)
        self.assertTrue(all(i.severity == "error"
                            for i in issues))

    def test_missing_columns_not_checked(self):
        # 纯文本清单只有名字，没栏就不查字段
        r = check([DeclaredRow(name="极光推送")])
        self.assertEqual(r.field_issues, [])
        self.assertEqual(len(r.ok), 1)

    def test_data_types_missing_extra_unknown(self):
        issues = check([good_row(
            data_types="设备标识信息、位置信息、玄学信息")]) \
            .field_issues
        self.assertEqual(len(issues), 3)
        text = " ".join(i.message for i in issues)
        self.assertIn("少报了", text)
        self.assertIn("推送标识信息", text)
        self.assertIn("多报了 位置信息", text)
        self.assertIn("玄学信息", text)
        self.assertTrue(all(i.severity == "warn"
                            for i in issues))

    def test_data_types_english_ids_ok(self):
        row = good_row(
            data_types="device_id, push_token, network")
        self.assertEqual(check([row]).field_issues, [])

    def test_privacy_url_mismatch_and_http(self):
        issues = check([good_row(
            privacy_url="https://example.com/privacy")]) \
            .field_issues
        self.assertEqual([(i.field, i.severity) for i in issues],
                         [("privacy_url", "warn")])
        issues = check([good_row(
            privacy_url="http://example.com/privacy")]) \
            .field_issues
        self.assertEqual(issues[0].severity, "error")

    def test_portal_url_warns(self):
        portal = next(s for s in SDKS
                      if s["privacy_url_scope"] == "portal"
                      and s["privacy_url"])
        row = DeclaredRow(
            name=portal["name_zh"], vendor=portal["vendor"],
            purpose=portal["purpose"],
            data_types="、".join(portal["data_types"]),
            privacy_url=portal["privacy_url"]
            + "（厂商隐私门户，非 SDK 专属页，请核对）")
        r = check_declared([], [row.name], SDKS, rows=[row])
        self.assertEqual(len(r.field_issues), 1)
        self.assertIn("门户", r.field_issues[0].message)

    def test_duplicate_row_warns(self):
        issues = check([good_row(), good_row()]).field_issues
        self.assertEqual([(i.field, i.severity) for i in issues],
                         [("row", "warn")])

    def test_parse_csv_with_header_fields(self):
        text = ("SDK 名称,提供方,使用目的,收集个人信息类型,"
                "隐私政策链接\n"
                f"极光推送,{JPUSH['vendor']},消息推送,"
                f"设备标识信息,{JPUSH['privacy_url']}\n")
        rows = parse_declared_rows(text)
        self.assertEqual(rows[0].vendor, JPUSH["vendor"])
        self.assertEqual(rows[0].data_types, "设备标识信息")
        self.assertEqual(parse_declared(text), ["极光推送"])

    def test_parse_own_export_roundtrip(self):
        # 自己导出的申报表拿回来对账：低置信区整区不算
        # 已申报（标记写着勿直接申报，确认完剪到正式区
        # 才算；以前候选行被读成申报行，--fix 还会把
        # low 候选原样写进修好版正式表）。字段基本对得上
        matches = MATCHES + [Match(
            sdk=BY_ID["umeng-push"],
            evidence=["meta-shared:UMENG_APPKEY"])]
        text = to_declaration_csv(matches)
        rows = parse_declared_rows(text)
        self.assertEqual([r.name for r in rows], ["极光推送"])
        r = check_declared(matches, [x.name for x in rows],
                           SDKS, rows=rows)
        errors = [i for i in r.field_issues
                  if i.severity == "error"]
        self.assertEqual(errors, [])

    def test_parse_json_fields(self):
        rows = parse_declared_rows(json.dumps([{
            "id": "jpush", "vendor": JPUSH["vendor"],
            "data_types": JPUSH["data_types"],
            "privacy_url": JPUSH["privacy_url"]}]))
        self.assertEqual(rows[0].name, "jpush")
        self.assertIn("device_id", rows[0].data_types)

    def test_markdown_and_json_include_issues(self):
        r = check([good_row(vendor="")])
        md = check_to_markdown(r, "app.apk")
        self.assertIn("字段问题 1 处", md)
        payload = json.loads(check_to_json(r))
        self.assertEqual(payload["field_issues"][0]["severity"],
                         "error")

    def test_cli_field_error_exit_1_warn_exit_0(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "pubspec.lock").write_text(
                "packages:\n  jpush_flutter:\n"
                "    dependency: \"direct main\"\n"
                "    version: \"3.3.5\"\n"
                "sdks:\n  dart: \">=3.0.0\"\n",
                encoding="utf-8")
            declared = root / "declared.csv"
            header = ("SDK 名称,提供方,使用目的,"
                      "收集个人信息类型,隐私政策链接\n")
            # 链接空着 -> error -> exit 1
            declared.write_text(
                header + f"极光推送,{JPUSH['vendor']},消息推送,"
                "设备标识信息、推送标识信息、网络信息,\n",
                encoding="utf-8")
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(declared)]), 1)
            # --no-fail 只报告
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(declared), "--no-fail"]), 0)
            # 只有 warn（数据类型少报）-> exit 0
            declared.write_text(
                header + f"极光推送,{JPUSH['vendor']},消息推送,"
                f"设备标识信息,{JPUSH['privacy_url']}\n",
                encoding="utf-8")
            self.assertEqual(
                main(["check", str(root / "pubspec.lock"),
                      str(declared)]), 0)


if __name__ == "__main__":
    unittest.main()
