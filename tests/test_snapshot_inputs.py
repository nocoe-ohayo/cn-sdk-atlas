"""基线快照当通用输入：check/privacy/matrix/sbom 都认。

以前快照只有 diff 能吃。CI 里只存了 baseline.json、
旧包早删了，对账/隐私标签/矩阵还得把包找回来，没道理。
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cn_sdk_atlas import load_dataset, looks_like_snapshot, to_json
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.ios import scan_any_detailed

SDKS = load_dataset()

PODFILE_LOCK = """PODS:
  - JPush (5.2.0)
  - Bugly (2.5.9)

DEPENDENCIES:
  - JPush (~> 5.0)
  - Bugly

COCOAPODS: 1.14.0
"""


class SnapshotInputTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        lock = self.write("Podfile.lock", PODFILE_LOCK)
        result = scan_any_detailed(lock, SDKS)
        self.baseline = self.write("baseline.json", to_json(
            result.matches, result.warnings,
            result.unknown_prefixes, None,
            permissions=["android.permission.CAMERA"],
            permissions_known=True,
            source_kind="apk",
            domains=["ads.example.cn"]))

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_scan_any_reads_snapshot(self):
        result = scan_any_detailed(self.baseline, SDKS)
        self.assertEqual(result.kind, "snapshot")
        by_id = {m.sdk["id"]: m for m in result.matches}
        self.assertEqual(set(by_id), {"jpush", "bugly"})
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertEqual(by_id["jpush"].confidence, "high")
        self.assertEqual(result.permissions,
                         ["android.permission.CAMERA"])
        self.assertEqual(result.domains, ["ads.example.cn"])

    def test_cli_scan_snapshot_notes_it_is_old_record(self):
        code, out, _ = self.run_cli(
            ["scan", str(self.baseline)])
        self.assertEqual(code, 0)
        self.assertIn("极光推送", out)
        self.assertIn("不是现扫的包", out)
        code, out, _ = self.run_cli(
            ["scan", str(self.baseline),
             "--format", "declaration"])
        self.assertEqual(code, 0)
        self.assertIn("本表来自基线快照记录", out)

    def test_cli_check_against_snapshot(self):
        declared = self.write("declared.txt", "极光推送\n")
        code, out, _ = self.run_cli(
            ["check", str(self.baseline), str(declared)])
        self.assertEqual(code, 1)  # Bugly 漏报
        self.assertIn("Bugly", out)
        declared = self.write(
            "declared2.txt", "极光推送\nBugly 崩溃\n")
        code, _, _ = self.run_cli(
            ["check", str(self.baseline), str(declared)])
        self.assertEqual(code, 0)

    def test_cli_privacy_and_sbom_from_snapshot(self):
        code, out, _ = self.run_cli(
            ["privacy", str(self.baseline)])
        self.assertEqual(code, 0)
        self.assertIn("极光推送", out)
        code, out, _ = self.run_cli(
            ["sbom", str(self.baseline)])
        self.assertEqual(code, 0)
        doc = json.loads(out)
        versions = {c["name"]: c.get("version")
                    for c in doc["components"]}
        self.assertTrue(any(v == "5.2.0"
                            for v in versions.values()))

    def test_cli_matrix_snapshot_vs_lockfile(self):
        lock = self.write("new/Podfile.lock", PODFILE_LOCK)
        code, out, _ = self.run_cli(
            ["matrix", str(self.baseline), str(lock)])
        self.assertEqual(code, 0)
        self.assertIn("baseline.json", out)
        self.assertIn("极光推送", out)

    def test_snapshot_reexport_roundtrip(self):
        out_path = self.dir / "baseline2.json"
        code, _, _ = self.run_cli(
            ["scan", str(self.baseline), "--format", "json",
             "--permissions", "-o", str(out_path)])
        self.assertEqual(code, 0)
        doc = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual({m["id"] for m in doc["matches"]},
                         {"jpush", "bugly"})
        self.assertEqual(doc["permissions"],
                         ["android.permission.CAMERA"])
        self.assertEqual(doc["domains"], ["ads.example.cn"])
        # 再导出保留当初扫的类型，不然之后 diff 权限比不了
        self.assertEqual(doc["source_kind"], "apk")

    def test_bare_array_snapshot_and_permission_gate(self):
        bare = self.write("bare.json", json.dumps([{
            "id": "jpush", "confidence": "high",
            "evidence": ["package:cn.jpush.android"]}]))
        code, out, _ = self.run_cli(["scan", str(bare)])
        self.assertEqual(code, 0)
        self.assertIn("极光推送", out)
        # 裸数组没记权限，权限门禁不许假装过
        code, _, _ = self.run_cli(
            ["scan", str(bare),
             "--forbid-permission",
             "android.permission.CAMERA"])
        self.assertEqual(code, 2)
        # 记了权限的快照，门禁照常红
        code, _, _ = self.run_cli(
            ["scan", str(self.baseline),
             "--forbid-permission",
             "android.permission.CAMERA"])
        self.assertEqual(code, 1)

    def test_malformed_snapshot_like_json_rejected(self):
        bad = self.write("bad.json",
                         '{"matches": [{"id": 42}]}')
        self.assertTrue(looks_like_snapshot(bad))
        code, _, err = self.run_cli(["scan", str(bad)])
        self.assertEqual(code, 2)
        self.assertIn("snapshot", err)

    def test_unrelated_json_not_treated_as_snapshot(self):
        other = self.write("config.json",
                           '{"name": "my-app", "version": 1}')
        self.assertFalse(looks_like_snapshot(other))
        # package.json 还是 RN 清单那条路，不被快照抢
        pkg = self.write(
            "package.json",
            json.dumps({"name": "app", "version": "1.0.0",
                        "dependencies": {
                            "jpush-react-native": "2.8.3"}}))
        result = scan_any_detailed(pkg, SDKS)
        self.assertEqual({m.sdk["id"] for m in result.matches},
                         {"jpush"})


if __name__ == "__main__":
    unittest.main()
