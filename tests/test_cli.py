import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas.cli import main
from tests.apkutil import build_axml, make_apk


class TestCli(unittest.TestCase):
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

    def test_bad_dataset_friendly_error(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td, descriptors=["Lcom/example/Main;"])
            data = Path(td) / "bad.json"
            data.write_text('{"sdks": [{"id": "x"}]}', encoding="utf-8")
            self.assertEqual(
                main(["scan", str(apk), "--data", str(data)]), 2)

    def test_missing_apk_exit_2(self):
        self.assertEqual(main(["scan", "/nonexistent/app.apk"]), 2)


if __name__ == "__main__":
    unittest.main()
