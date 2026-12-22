import json
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import cn_sdk_atlas
from cn_sdk_atlas.cli import main
from tests.apkutil import build_axml, make_apk


class TestCli(unittest.TestCase):
    def test_version_flag(self):
        # argparse 的 version action 是打印完直接 exit 0
        with self.assertRaises(SystemExit) as cm:
            main(["--version"])
        self.assertEqual(cm.exception.code, 0)

    def test_version_matches_pyproject(self):
        # pyproject 和 __init__ 各写一份版本号，改一个忘另一个就翻车
        text = (Path(__file__).parent.parent / "pyproject.toml").read_text()
        m = re.search(r'^version = "([^"]+)"', text, re.M)
        self.assertEqual(m.group(1), cn_sdk_atlas.__version__)

    def _apk(self, td, **kw):
        apk = Path(td) / "app.apk"
        make_apk(apk, **kw)
        return apk

    def test_output_refuses_to_overwrite_apk(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td, descriptors=["Lcom/example/Main;"])
            before = apk.read_bytes()
            rc = main(["scan", str(apk), "-o", str(apk)])
            self.assertEqual(rc, 2)
            self.assertEqual(apk.read_bytes(), before)  # APK 没被毁

    def test_output_refuses_to_overwrite_dataset(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td, descriptors=["Lcom/example/Main;"])
            data = Path(td) / "sdks.json"
            data.write_text(json.dumps({"sdks": []}), encoding="utf-8")
            rc = main(["scan", str(apk), "--data", str(data), "-o", str(data)])
            self.assertEqual(rc, 2)
            self.assertIn("sdks", data.read_text(encoding="utf-8"))

    def test_fail_on_exit_code(self):
        with TemporaryDirectory() as td:
            apk = self._apk(
                td, descriptors=["Lcom/umeng/analytics/MobclickAgent;"])
            self.assertEqual(main(["scan", str(apk)]), 0)
            self.assertEqual(main(["scan", str(apk), "--fail-on", "high"]), 1)
            self.assertEqual(main(["scan", str(apk), "--fail-on", "low"]), 1)

    def test_fail_on_not_triggered_by_low_candidate(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td, manifest=build_axml(["JPUSH_APPKEY"]))
            # 只有 low 候选，--fail-on medium 不该红
            self.assertEqual(main(["scan", str(apk), "--fail-on", "medium"]), 0)
            self.assertEqual(main(["scan", str(apk), "--fail-on", "low"]), 1)

    def test_allow_known_sdk_does_not_trip_fail_on(self):
        with TemporaryDirectory() as td:
            apk = self._apk(
                td, descriptors=["Lcom/umeng/analytics/MobclickAgent;",
                                  "Lcn/jpush/android/api/JPushInterface;"])
            # 只放行一个，另一个照样红
            self.assertEqual(main(["scan", str(apk), "--fail-on", "high",
                                   "--allow", "umeng-analytics"]), 1)
            # 逗号分隔 + 重复 --allow 都行
            self.assertEqual(main(["scan", str(apk), "--fail-on", "high",
                                   "--allow", "umeng-analytics,jpush"]), 0)
            self.assertEqual(main(["scan", str(apk), "--fail-on", "high",
                                   "--allow", "umeng-analytics",
                                   "--allow", "jpush"]), 0)

    def test_allow_file_with_comments(self):
        with TemporaryDirectory() as td:
            apk = self._apk(
                td, descriptors=["Lcom/umeng/analytics/MobclickAgent;"])
            allow = Path(td) / "allow.txt"
            allow.write_text("# 已申报\numeng-analytics  # 友盟\n\n",
                             encoding="utf-8")
            self.assertEqual(main(["scan", str(apk), "--fail-on", "high",
                                   "--allow-file", str(allow)]), 0)

    def test_allow_unknown_id_is_error_not_silent(self):
        # id 拼错静默忽略 = 以为放行了其实没有，CI 红得莫名其妙
        with TemporaryDirectory() as td:
            apk = self._apk(td, descriptors=["Lcom/example/Main;"])
            self.assertEqual(main(["scan", str(apk),
                                   "--allow", "umeng-analytic"]), 2)
            self.assertEqual(main(["scan", str(apk), "--allow-file",
                                   str(Path(td) / "nope.txt")]), 2)

    def test_allow_output_refuses_to_overwrite_allow_file(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td, descriptors=["Lcom/example/Main;"])
            allow = Path(td) / "allow.txt"
            allow.write_text("jpush\n", encoding="utf-8")
            rc = main(["scan", str(apk), "--allow-file", str(allow),
                       "-o", str(allow)])
            self.assertEqual(rc, 2)
            self.assertEqual(allow.read_text(encoding="utf-8"), "jpush\n")

    def test_scan_csv_tsv_sarif_formats(self):
        with TemporaryDirectory() as td:
            apk = self._apk(
                td, descriptors=["Lcn/jpush/android/api/JPushInterface;"])
            for fmt, needle in (("csv", "SDK 名称,提供方"),
                                ("tsv", "SDK 名称\t提供方"),
                                ("sarif", '"version": "2.1.0"')):
                out = Path(td) / f"out.{fmt}"
                rc = main(["scan", str(apk), "--format", fmt,
                           "-o", str(out)])
                self.assertEqual(rc, 0, fmt)
                text = out.read_text(encoding="utf-8")
                self.assertIn(needle, text, fmt)
                self.assertIn("极光推送" if fmt != "sarif" else "jpush",
                              text, fmt)
            sarif = json.loads((Path(td) / "out.sarif").read_text(
                encoding="utf-8"))
            self.assertEqual(
                sarif["runs"][0]["results"][0]["ruleId"], "jpush")

    def test_diff_allow_added_sdk_but_not_permission(self):
        with TemporaryDirectory() as td:
            old = Path(td) / "old.apk"
            new = Path(td) / "new.apk"
            make_apk(old, descriptors=["Lcom/example/Main;"])
            make_apk(new, descriptors=[
                "Lcom/example/Main;",
                "Lcn/jpush/android/api/JPushInterface;"])
            self.assertEqual(main(["diff", str(old), str(new),
                                   "--fail-on-change"]), 1)
            self.assertEqual(main(["diff", str(old), str(new),
                                   "--fail-on-change",
                                   "--allow", "jpush"]), 0)

    def test_bad_dataset_friendly_error(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td, descriptors=["Lcom/example/Main;"])
            data = Path(td) / "bad.json"
            data.write_text('{"sdks": [{"id": "x"}]}', encoding="utf-8")
            self.assertEqual(
                main(["scan", str(apk), "--data", str(data)]), 2)

    def test_missing_apk_exit_2(self):
        self.assertEqual(main(["scan", "/nonexistent/app.apk"]), 2)


class TestVersion(unittest.TestCase):
    def test_pyproject_version_matches_package(self):
        # pyproject 和 __init__ 各写一份版本号，漂移过一次（0.1.0 vs
        # 0.2.0），钉住别再分家
        pyproject = (Path(__file__).resolve().parent.parent
                     / "pyproject.toml").read_text(encoding="utf-8")
        m = re.search(r'^version = "([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), cn_sdk_atlas.__version__)


if __name__ == "__main__":
    unittest.main()
