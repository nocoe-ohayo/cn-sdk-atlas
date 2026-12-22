import csv
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (DeclaredRow, Match,
                          build_fixed_declaration, fixed_to_csv,
                          fixed_to_markdown, fixed_to_tsv,
                          load_dataset, parse_declared_rows)
from cn_sdk_atlas.cli import main
from tests.apkutil import build_axml, make_apk

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}
UMENG = "Lcom/umeng/analytics/MobclickAgent;"
JPUSH = "Lcn/jpush/android/api/JPushInterface;"


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def _match(sdk_id, evidence=("package:x",)):
    return Match(sdk=BY_ID[sdk_id], evidence=list(evidence))


class TestBuildFixed(unittest.TestCase):
    def test_adds_undeclared_and_fills_blanks(self):
        rows = [DeclaredRow(name="友盟统计", vendor="",
                            purpose="我自己写的用途",
                            data_types="",
                            privacy_url="待补充（请填官方隐私政策链接）")]
        fixed = build_fixed_declaration(
            [_match("umeng-analytics"), _match("jpush")],
            rows, SDKS)
        self.assertEqual(fixed.added, ["jpush"])
        self.assertEqual(len(fixed.rows), 2)
        umeng_row = fixed.rows[0]
        self.assertEqual(umeng_row[0], "友盟统计")
        self.assertIn("友盟同欣", umeng_row[1])       # 空栏填了
        self.assertEqual(umeng_row[2], "我自己写的用途")  # 手填不动
        self.assertIn("设备标识信息", umeng_row[3])
        self.assertTrue(umeng_row[4].startswith("https://"))
        self.assertEqual(len(fixed.filled), 3)
        self.assertEqual(fixed.remaining_errors, [])

    def test_user_fields_never_overwritten(self):
        # 链接比数据集新、数据类型少报（可选功能没开），
        # 都保留原样，提醒归 check 报告，不许覆盖
        rows = [DeclaredRow(
            name="极光推送", vendor="极光",
            purpose="推送", data_types="推送标识信息",
            privacy_url="https://example.com/my-newer-policy")]
        fixed = build_fixed_declaration([_match("jpush")],
                                        rows, SDKS)
        self.assertEqual(fixed.rows[0][1], "极光")
        self.assertEqual(fixed.rows[0][3], "推送标识信息")
        self.assertEqual(fixed.rows[0][4],
                         "https://example.com/my-newer-policy")
        self.assertEqual(fixed.filled, [])

    def test_duplicates_dropped_by_id_not_spelling(self):
        rows = [DeclaredRow(name="极光推送"),
                DeclaredRow(name="jpush"),
                DeclaredRow(name="JPush")]
        fixed = build_fixed_declaration([_match("jpush")],
                                        rows, SDKS)
        self.assertEqual(len(fixed.rows), 1)
        self.assertEqual(len(fixed.dropped_duplicates), 2)

    def test_missing_and_unresolved_kept_not_deleted(self):
        # 扫不到不等于没接，删不删人决定，工具不许偷删
        rows = [DeclaredRow(name="Bugly 崩溃"),
                DeclaredRow(name="我自研的SDK", vendor="我司")]
        fixed = build_fixed_declaration(
            [_match("umeng-analytics")], rows, SDKS)
        names = [r[0] for r in fixed.rows]
        self.assertEqual(names,
                         ["Bugly 崩溃", "我自研的SDK", "友盟统计"])
        self.assertEqual(fixed.kept_missing, ["Bugly 崩溃"])
        self.assertEqual(fixed.kept_unresolved, ["我自研的SDK"])
        self.assertIn("未检出", fixed.rows[0][5])
        self.assertIn("未收录", fixed.rows[1][5])
        # 自研那行字段空着，修完还剩 error，要人补
        self.assertTrue(fixed.remaining_errors)

    def test_low_candidate_not_added(self):
        low = Match(sdk=BY_ID["janalytics"],
                    evidence=["meta-shared:JPUSH_APPKEY"])
        self.assertEqual(low.confidence, "low")
        fixed = build_fixed_declaration(
            [_match("jpush"), low], [], SDKS)
        self.assertEqual(fixed.added, ["jpush"])

    def test_plain_text_rows_get_full_fields(self):
        rows = parse_declared_rows("极光推送\n")
        fixed = build_fixed_declaration([_match("jpush")],
                                        rows, SDKS)
        self.assertTrue(all(fixed.rows[0][:5]))
        # 纯文本本来没栏，不算「填了空栏」刷数
        self.assertEqual(fixed.filled, [])

    def test_unfillable_privacy_url_is_remaining_error(self):
        # 诸葛IO 数据集里没核实到链接，填不了就明说
        fixed = build_fixed_declaration(
            [_match("zhugeio")], [], SDKS)
        self.assertEqual(
            [i.field for i in fixed.remaining_errors],
            ["privacy_url"])

    def test_serializers_escape_and_neutralize_formulas(self):
        rows = [DeclaredRow(name="=2+2的SDK", vendor="a|b")]
        fixed = build_fixed_declaration([], rows, SDKS)
        csv_text = fixed_to_csv(fixed)
        parsed = list(csv.reader(io.StringIO(csv_text)))
        self.assertEqual(parsed[0][0], "SDK 名称")
        self.assertTrue(parsed[1][0].startswith("'="))
        self.assertIn("\t", fixed_to_tsv(fixed))
        self.assertIn(r"a\|b", fixed_to_markdown(fixed))


class TestFixCli(unittest.TestCase):
    def _setup(self, td, declared_text, descriptors=(UMENG, JPUSH)):
        apk = Path(td) / "app.apk"
        make_apk(apk, descriptors=list(descriptors),
                 manifest=build_axml())
        declared = Path(td) / "declared.csv"
        declared.write_text(declared_text, encoding="utf-8")
        return apk, declared

    def test_fix_writes_table_and_then_check_passes(self):
        with TemporaryDirectory() as td:
            apk, declared = self._setup(
                td, "SDK 名称,提供方,使用目的,收集个人信息类型,"
                    "隐私政策链接,检测置信度\n"
                    "友盟统计,,统计,,待补充,\n")
            fixed_path = Path(td) / "declared-fixed.csv"
            rc, out, err = _run(["check", str(apk), str(declared),
                                 "--fix", str(fixed_path)])
            # 漏报补上了、空栏填上了，修完不红
            self.assertEqual(rc, 0, out + err)
            self.assertIn("修好的申报表已写出", out)
            text = fixed_path.read_text(encoding="utf-8")
            self.assertIn("极光推送", text)
            self.assertIn("友盟同欣", text)
            # 拿修好的表再 check 一遍，应该干净通过
            rc, out, _ = _run(["check", str(apk), str(fixed_path)])
            self.assertEqual(rc, 0, out)

    def test_fix_remaining_error_still_exit_1(self):
        with TemporaryDirectory() as td:
            apk, declared = self._setup(
                td, "极光推送\n",
                descriptors=(JPUSH,
                             "Lcom/zhuge/analysis/ZhugeSDK;"))
            fixed_path = Path(td) / "fixed.tsv"
            rc, out, _ = _run(["check", str(apk), str(declared),
                               "--fix", str(fixed_path)])
            self.assertEqual(rc, 1)
            self.assertIn("修完还剩", out)
            self.assertIn("诸葛IO",
                          fixed_path.read_text(encoding="utf-8"))
            rc, _, _ = _run(["check", str(apk), str(declared),
                             "--fix", str(fixed_path), "--no-fail"])
            self.assertEqual(rc, 0)

    def test_fix_refuses_overwrite_declared_and_bad_suffix(self):
        with TemporaryDirectory() as td:
            apk, declared = self._setup(td, "极光推送\n")
            before = declared.read_text(encoding="utf-8")
            rc, _, _ = _run(["check", str(apk), str(declared),
                             "--fix", str(declared)])
            self.assertEqual(rc, 2)
            self.assertEqual(declared.read_text(encoding="utf-8"),
                             before)
            rc, _, err = _run(["check", str(apk), str(declared),
                               "--fix", str(Path(td) / "fixed.json")])
            self.assertEqual(rc, 2)
            self.assertIn(".csv", err)
            report = Path(td) / "report.md"
            rc, _, _ = _run(["check", str(apk), str(declared),
                             "--fix", str(report),
                             "-o", str(report)])
            self.assertEqual(rc, 2)

    def test_fix_markdown_and_json_report(self):
        with TemporaryDirectory() as td:
            apk, declared = self._setup(td, "友盟统计\n")
            fixed_path = Path(td) / "fixed.md"
            rc, out, _ = _run(["check", str(apk), str(declared),
                               "--fix", str(fixed_path),
                               "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            self.assertEqual(payload["fixed"]["added"], ["jpush"])
            self.assertIn("| 极光推送 |",
                          fixed_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
