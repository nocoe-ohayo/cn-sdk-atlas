import json
import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.apkutil import build_axml, make_apk

ROOT = Path(__file__).resolve().parent.parent

NODE_SCRIPT = """
const fs = require("fs");
const { scanApk } = require(process.argv[1]);
const sdks = JSON.parse(fs.readFileSync(process.argv[3], "utf8")).sdks;
const buf = fs.readFileSync(process.argv[2]);
scanApk(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), sdks)
  .then(r => console.log(JSON.stringify({
    ids: r.matches.map(m => m.sdk.id),
    conf: Object.fromEntries(r.matches.map(m => [m.sdk.id, m.confidence])),
    warnings: r.warnings,
  })))
  .catch(e => { console.error(e); process.exit(1); });
"""


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestDemoJs(unittest.TestCase):
    def run_js(self, **kw):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, **kw)
            out = subprocess.run(
                ["node", "-e", NODE_SCRIPT, str(ROOT / "docs" / "scanner.js"),
                 str(apk), str(ROOT / "docs" / "sdks.json")],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(out.returncode, 0, out.stderr)
            return json.loads(out.stdout)

    def test_js_matches_python_rules(self):
        r = self.run_js(
            descriptors=["Lcom/umeng/analytics/MobclickAgent;",
                         "Lcom/tencent/bugly/crashreport/CrashReport;"],
            manifest=build_axml(["UMENG_APPKEY", "com.baidu.lbsapi.API_KEY"]),
            sos=["libBaiduMapSDK_base.so"])
        self.assertIn("umeng-analytics", r["ids"])
        self.assertIn("bugly", r["ids"])
        self.assertNotIn("umeng-push", r["ids"])       # 共用 key 影子滤掉
        self.assertEqual(r["conf"]["baidu-map"], "high")       # so+meta
        self.assertEqual(r["conf"]["baidu-location"], "low")   # 共用 key 候选

    def test_js_string_constant_not_evidence(self):
        r = self.run_js(
            descriptors=["Lcom/example/Main;"],
            extra_strings=["Lcom/umeng/analytics/MobclickAgent;"])
        self.assertNotIn("umeng-analytics", r["ids"])


class TestDocsDatasetSync(unittest.TestCase):
    def test_docs_copy_in_sync(self):
        # demo 页用 docs/sdks.json（Pages 只发布 docs/），
        # 和 data/ 不一致 = 网页扫的和 CLI 扫的不是一套指纹
        docs = json.loads((ROOT / "docs" / "sdks.json").read_text(encoding="utf-8"))
        data = json.loads((ROOT / "data" / "sdks.json").read_text(encoding="utf-8"))
        self.assertEqual(docs, data)


if __name__ == "__main__":
    unittest.main()
