import json
import tempfile
import unittest
from pathlib import Path

from cn_sdk_atlas import load_dataset
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.detector import Match, ScanResult
from cn_sdk_atlas.matrix import (
    build_matrix, check_expectations, matrix_to_csv,
    matrix_to_json, matrix_to_markdown)

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}


def scan(*specs, warnings=()):
    matches = []
    for spec in specs:
        sdk_id, _, version = spec.partition("@")
        matches.append(Match(sdk=BY_ID[sdk_id],
                             evidence=["package:x"],
                             version=version or None))
    return ScanResult(matches=matches, warnings=list(warnings))


def low_scan(sdk_id):
    return ScanResult(matches=[Match(
        sdk=BY_ID[sdk_id], evidence=["meta-shared:X"])])


class MatrixTest(unittest.TestCase):
    def setUp(self):
        self.named = [
            ("free.apk", scan("jpush", "bugly")),
            ("paid.apk", scan("jpush", "bugly", "pangle")),
            ("app.ipa", scan("jpush@5.2.0")),
        ]
        self.result = build_matrix(self.named)

    def test_rows_and_presence(self):
        rows = {r.sdk["id"]: r for r in self.result.rows}
        self.assertEqual(set(rows), {"jpush", "bugly", "pangle"})
        self.assertEqual(rows["jpush"].present_count, 3)
        self.assertEqual(rows["pangle"].present_count, 1)
        self.assertIsNone(rows["pangle"].cells[0])
        self.assertEqual([r.sdk["id"] for r in
                          self.result.in_all], ["jpush"])
        self.assertEqual(len(self.result.in_some), 2)

    def test_needs_two_inputs(self):
        with self.assertRaises(ValueError):
            build_matrix(self.named[:1])

    def test_only_diff_hides_uniform(self):
        named = [("a.apk", scan("jpush", "bugly")),
                 ("b.apk", scan("jpush", "pangle"))]
        r = build_matrix(named, only_diff=True)
        self.assertEqual({row.sdk["id"] for row in r.rows},
                         {"bugly", "pangle"})
        self.assertEqual(r.hidden_uniform, 1)
        self.assertEqual(r.hidden_ids, ["jpush"])

    def test_only_diff_version_difference_kept(self):
        named = [("a", scan("jpush@5.1.0")),
                 ("b", scan("jpush@5.2.0"))]
        r = build_matrix(named, only_diff=True)
        self.assertEqual(len(r.rows), 1)
        self.assertEqual(r.hidden_uniform, 0)

    def test_expect_and_forbid(self):
        self.assertEqual(
            check_expectations(self.result, {"jpush"}, set()), [])
        v = check_expectations(self.result, {"bugly"},
                               {"pangle"})
        self.assertEqual(len(v), 2)
        self.assertIn("app.ipa", v[0])
        self.assertIn("paid.apk", v[1])

    def test_expect_absent_everywhere(self):
        v = check_expectations(self.result, {"wechat"}, set())
        self.assertEqual(len(v), 1)
        self.assertIn("每个输入都没", v[0])

    def test_low_does_not_satisfy_expect_or_trip_forbid(self):
        named = [("a.apk", scan("jpush")),
                 ("b.apk", low_scan("umeng-push"))]
        r = build_matrix(named)
        v = check_expectations(r, {"umeng-push"}, set())
        self.assertEqual(len(v), 1)
        self.assertEqual(
            check_expectations(r, set(), {"umeng-push"}), [])

    def test_only_diff_gate_not_fooled(self):
        named = [("a.apk", scan("jpush")),
                 ("b.apk", scan("jpush"))]
        r = build_matrix(named, only_diff=True)
        self.assertEqual(r.rows, [])
        # 藏起来的行：expect 算满足，forbid 算违规，
        # 根本没检出的 expect 照样违规
        self.assertEqual(check_expectations(r, {"jpush"}, set()),
                         [])
        self.assertEqual(
            len(check_expectations(r, set(), {"jpush"})), 1)
        self.assertEqual(
            len(check_expectations(r, {"wechat"}, set())), 1)

    def test_markdown(self):
        md = matrix_to_markdown(
            self.result,
            check_expectations(self.result, set(), {"pangle"}))
        self.assertIn("| 极光推送 (jpush) | high | high | "
                      "high@5.2.0 |", md)
        self.assertIn("只有部分输入有", md)
        self.assertIn("门禁没过", md)
        self.assertIn("广告标识信息", md)  # paid 的数据类型

    def test_csv_and_json(self):
        text = matrix_to_csv(self.result)
        lines = text.strip().splitlines()
        self.assertEqual(lines[0],
                         "SDK 名称,id,类别,free.apk,paid.apk,app.ipa")
        self.assertTrue(any(",pangle,ads,,high," in ln
                            for ln in lines))
        payload = json.loads(matrix_to_json(self.result, ["x"]))
        self.assertEqual(payload["inputs"],
                         ["free.apk", "paid.apk", "app.ipa"])
        self.assertEqual(payload["violations"], ["x"])
        row = next(r for r in payload["rows"]
                   if r["id"] == "jpush")
        self.assertEqual(row["cells"][2]["version"], "5.2.0")

    def test_warnings_carried_with_label(self):
        named = [("a.apk", scan("jpush", warnings=["包有问题"])),
                 ("b.apk", scan("jpush"))]
        md = matrix_to_markdown(build_matrix(named))
        self.assertIn("a.apk：包有问题", md)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for sub, pods in (("free", "Bugly"),
                              ("paid", "Bugly")):
                (root / sub).mkdir()
                (root / sub / "Podfile.lock").write_text(
                    f"PODS:\n  - {pods} (2.5.9)\n\n"
                    f"DEPENDENCIES:\n  - {pods}\n",
                    encoding="utf-8")
            out = root / "matrix.md"
            args = ["matrix", str(root / "free" / "Podfile.lock"),
                    str(root / "paid" / "Podfile.lock"),
                    "-o", str(out)]
            self.assertEqual(main(args), 0)
            text = out.read_text(encoding="utf-8")
            # 同名文件带父目录区分
            self.assertIn("free/Podfile.lock", text)
            self.assertIn("paid/Podfile.lock", text)
            # forbid 命中 exit 1，id 写错 exit 2，一个输入 exit 2
            self.assertEqual(main(args[:-2] + ["--forbid",
                                               "bugly"]), 1)
            self.assertEqual(main(args[:-2] + ["--expect",
                                               "nope"]), 2)
            self.assertEqual(
                main(["matrix", str(root / "free"
                                    / "Podfile.lock")]), 2)
            self.assertEqual(
                main(["matrix", str(root / "nope.apk"),
                      str(root / "paid" / "Podfile.lock")]), 2)


if __name__ == "__main__":
    unittest.main()
