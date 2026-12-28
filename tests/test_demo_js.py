import json
import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (load_dataset, to_declaration,
                          to_declaration_tsv)
from cn_sdk_atlas.detector import Match
from tests.apkutil import build_axml, build_dex, make_apk

ROOT = Path(__file__).resolve().parent.parent

NODE_SCRIPT = """
const fs = require("fs");
const { scanApk } = require(process.argv[1]);
const sdks = JSON.parse(fs.readFileSync(process.argv[3], "utf8")).sdks;
const buf = fs.readFileSync(process.argv[2]);
scanApk(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), sdks)
  .then(r => console.log(JSON.stringify({
    ids: r.matches.map(m => m.sdk.id),
    unknown: r.unknownPrefixes,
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
        # 共用 key 的兄弟降 low 候选，不删除（真实共存别误杀）
        self.assertEqual(r["conf"]["umeng-push"], "low")
        self.assertEqual(r["conf"]["baidu-map"], "high")       # so+meta
        self.assertEqual(r["conf"]["baidu-location"], "low")   # 共用 key 候选
        self.assertEqual(r["unknown"], [])  # 已知/平台前缀不报候选

    def test_js_generic_meta_does_not_pad_to_high(self):
        # 通用 key 名（PUSH_APPID）不构成第二证据，
        # 引用+通用 key 跟 Python 版一样只给 medium
        r = self.run_js(
            dex_blob=build_dex(
                ["Lcom/example/Main;"],
                referenced=["Lcom/igexin/sdk/PushManager;"]),
            manifest=build_axml(meta_keys=["PUSH_APPID"]))
        self.assertEqual(r["conf"]["getui"], "medium")

    def test_js_unknown_prefixes(self):
        # 未知前缀发现 JS/Python 同规则：成片未知包报候选，
        # 已知 SDK、androidx、混淆短名不报
        r = self.run_js(descriptors=[
            "Lcom/acme/tracker/Tracker;", "Lcom/acme/tracker/Config;",
            "Lcom/acme/tracker/internal/Queue;",
            "Landroidx/core/app/A;", "Landroidx/core/app/B;",
            "Landroidx/core/app/C;", "La/b/C;", "La/b/D;", "La/b/E;"])
        self.assertEqual([c["prefix"] for c in r["unknown"]],
                         ["com.acme.tracker"])
        self.assertEqual(r["unknown"][0]["class_count"], 3)

    def test_js_string_constant_not_evidence(self):
        r = self.run_js(
            descriptors=["Lcom/example/Main;"],
            extra_strings=["Lcom/umeng/analytics/MobclickAgent;"])
        self.assertNotIn("umeng-analytics", r["ids"])

    def test_js_declaration_matches_cli(self):
        # 浏览器导出和 CLI --format declaration 必须逐字一致，
        # 不然网页上下载的申报表和 CLI 吐的是两套口径
        cases = [
            ("jpush", ["package:cn.jpush.android", "meta:JPUSH_APPKEY"]),
            ("bugly", ["so:libBugly.so"]),                     # medium + 门户链接
            ("zhugeio", ["package:com.zhuge.analysis"]),  # 无链接待补充
            ("janalytics", ["meta:JPUSH_APPKEY",
                            "meta-shared:JPUSH_APPKEY (ambiguous, also matches jpush)"]),
        ]
        script = """
const fs = require("fs");
const { toDeclaration, declarationTsv, unknownIssueUrl } = require(process.argv[1]);
const sdks = JSON.parse(fs.readFileSync(process.argv[2], "utf8")).sdks;
const byId = Object.fromEntries(sdks.map(s => [s.id, s]));
const cases = JSON.parse(process.argv[3]);
const matches = cases.map(([id, evidence]) => ({ sdk: byId[id], evidence }));
const fake = [{ sdk: { name_zh: "=2+2", vendor: "v\\tx", purpose: "p\\nq",
                       data_types: ["device_id"], privacy_url: "",
                       privacy_url_scope: "none", category: "ads" },
                evidence: ["package:com.example"] }];
const unknown = [{ prefix: "com.acme.tracker", class_count: 3,
                   sample_classes: ["com.acme.tracker.Tracker"] }];
console.log(JSON.stringify({
  md: toDeclaration(matches, "app.apk", ["测试警告 |x|"], unknown),
  issueUrl: unknownIssueUrl(unknown),
  tsv: declarationTsv(matches),
  tsvFake: declarationTsv(fake),
}));
"""
        out = subprocess.run(
            ["node", "-e", script, str(ROOT / "docs" / "scanner.js"),
             str(ROOT / "docs" / "sdks.json"), json.dumps(cases)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        r = json.loads(out.stdout)

        sdks = {s["id"]: s for s in load_dataset()}
        unknown = [{"prefix": "com.acme.tracker", "class_count": 3,
                    "sample_classes": ["com.acme.tracker.Tracker"]}]
        expected = to_declaration(
            [Match(sdk=sdks[i], evidence=ev) for i, ev in cases],
            "app.apk", ["测试警告 |x|"], unknown)
        self.assertEqual(r["md"], expected)
        self.assertIn("未知包前缀候选", r["md"])
        self.assertIn("github.com/nocoe-ohayo/cn-sdk-atlas/issues/new",
                      r["issueUrl"])

        # TSV：浏览器版和 CLI 版逐字一致，网页复制的和命令行吐的
        # 不能是两套口径
        self.assertEqual(r["tsv"], to_declaration_tsv(
            [Match(sdk=sdks[i], evidence=ev) for i, ev in cases]))
        # TSV：六栏表头、正式清单在前、低置信隔离在后
        main, _, tail = r["tsv"].partition("待人工确认（低置信候选，勿直接申报）")
        self.assertTrue(main.startswith(
            "SDK 名称\t提供方\t使用目的\t收集个人信息类型\t隐私政策链接\t检测置信度\n"))
        self.assertIn("极光推送", main)
        self.assertNotIn("极光统计", main)
        self.assertIn("极光统计", tail)
        self.assertIn("low（共用 meta-key 候选）", tail)
        # TSV 公式注入 / tab 换行伪造行要被掐掉
        self.assertIn("'=2+2", r["tsvFake"])
        self.assertNotIn("v\tx", r["tsvFake"])
        self.assertEqual(len(r["tsvFake"].strip().splitlines()), 2)


class TestDocsDatasetSync(unittest.TestCase):
    def test_docs_copy_in_sync(self):
        # demo 页用 docs/sdks.json（Pages 只发布 docs/），
        # 和 data/ 不一致 = 网页扫的和 CLI 扫的不是一套指纹
        docs = json.loads((ROOT / "docs" / "sdks.json").read_text(encoding="utf-8"))
        data = json.loads((ROOT / "data" / "sdks.json").read_text(encoding="utf-8"))
        self.assertEqual(docs, data)


if __name__ == "__main__":
    unittest.main()
