"""R8 mapping/seeds 扫描：混淆包的瞎区靠构建产物补。

mapping 里是原始类名，包名前缀指纹直接能对。usage.txt
是被删掉的类，扫它结论是反的，必须拒绝。
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cn_sdk_atlas import (coverage, diff_apks, load_dataset,
                          scan_mapping_detailed, to_json)
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.ios import scan_any_detailed
from cn_sdk_atlas.snapshot import load_snapshot

SDKS = load_dataset()

MAPPING = """# compiler: R8
# compiler_version: 8.2.42
com.example.app.MainActivity -> a.a:
    void onCreate(android.os.Bundle) -> onCreate
    cn.jpush.android.api.JPushInterface getJpush() -> a
cn.jpush.android.api.JPushInterface -> b.b:
    void init(android.content.Context) -> a
cn.jpush.android.service.PushService -> b.c:
com.umeng.analytics.MobclickAgent -> c.a:
com.umeng.analytics.MobclickAgent$1 -> c.b:
com.tencent.bugly.crashreport.CrashReport -> d.a:
com.unknownvendor.sdk.Foo -> e.a:
com.unknownvendor.sdk.Bar -> e.b:
com.unknownvendor.sdk.Baz -> e.c:
"""

SEEDS = """com.example.app.MainActivity
cn.jpush.android.service.PushService
com.example.app.MainActivity: void onCreate(android.os.Bundle)
com.tencent.bugly.crashreport.CrashReport: void initCrashReport(android.content.Context)
"""


class R8MappingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def test_mapping_high_evidence_and_unknown(self):
        p = self.write("mapping.txt", MAPPING)
        result = scan_mapping_detailed(p, SDKS)
        by_id = {m.sdk["id"]: m for m in result.matches}
        self.assertEqual(set(by_id),
                         {"jpush", "umeng-analytics", "bugly"})
        for m in result.matches:
            self.assertEqual(m.confidence, "high")
            self.assertTrue(all(
                e.startswith("mapping:") for e in m.evidence))
        self.assertIn("R8 mapping",
                      by_id["jpush"].confidence_label)
        self.assertEqual(result.kind, "mapping")
        self.assertFalse(result.permissions_known)
        # 没收录的成片包前缀照样报未知候选
        prefixes = {c["prefix"]
                    for c in result.unknown_prefixes}
        self.assertIn("com.unknownvendor.sdk", prefixes)

    def test_member_lines_do_not_count(self):
        # 成员签名里引用了极光的类，但类行没有它：
        # 引用不等于装了，mapping 里也不能这么算
        p = self.write("mapping.txt",
                       "com.example.app.MainActivity -> a.a:\n"
                       "    cn.jpush.android.api.JPushInterface"
                       " getJpush() -> a\n")
        result = scan_mapping_detailed(p, SDKS)
        self.assertEqual(result.matches, [])

    def test_seeds(self):
        p = self.write("seeds.txt", SEEDS)
        result = scan_mapping_detailed(p, SDKS)
        by_id = {m.sdk["id"]: m for m in result.matches}
        self.assertEqual(set(by_id), {"jpush", "bugly"})
        self.assertTrue(all(
            e.startswith("seeds:")
            for m in result.matches for e in m.evidence))
        self.assertEqual(by_id["jpush"].confidence, "high")

    def test_usage_refused(self):
        p = self.write("usage.txt",
                       "cn.jpush.android.api.JPushInterface\n")
        with self.assertRaises(ValueError) as cm:
            scan_mapping_detailed(p, SDKS)
        self.assertIn("REMOVED", str(cm.exception))
        # CLI 也得 exit 2，不能掉进 apk 扫描报怪错
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["scan", str(p)]), 2)

    def test_garbage_and_empty_refused(self):
        p = self.write("mapping.txt", "hello world\nfoo bar\n")
        with self.assertRaises(ValueError):
            scan_mapping_detailed(p, SDKS)
        p = self.write("seeds.txt", "# nothing here\n")
        with self.assertRaises(ValueError):
            scan_mapping_detailed(p, SDKS)

    def test_renamed_mapping_sniffed(self):
        p = self.write("release-obfuscation.txt", MAPPING)
        result = scan_any_detailed(p, SDKS)
        self.assertEqual(result.kind, "mapping")
        self.assertIn("jpush",
                      {m.sdk["id"] for m in result.matches})

    def test_directory_merges_mapping_with_warning(self):
        self.write("app/build/outputs/mapping/release/"
                   "mapping.txt", MAPPING)
        self.write("app/build/outputs/mapping/release/"
                   "usage.txt",
                   "com.alipay.sdk.app.PayTask\n")
        result = scan_any_detailed(self.dir / "app", SDKS)
        ids = {m.sdk["id"] for m in result.matches}
        self.assertIn("jpush", ids)
        # usage.txt 里的支付宝是被删掉的，不许报
        self.assertNotIn("alipay", ids)
        self.assertTrue(any("旧" in w and "mapping" in w
                            for w in result.warnings))
        jpush = [m for m in result.matches
                 if m.sdk["id"] == "jpush"][0]
        self.assertTrue(any("release/mapping.txt" in e
                            for e in jpush.evidence))

    def test_cli_scan_and_declaration(self):
        p = self.write("mapping.txt", MAPPING)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["scan", str(p)]), 0)
        self.assertIn("极光推送", out.getvalue())
        self.assertIn("-keep 保住原名", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                main(["scan", str(p),
                      "--format", "declaration"]), 0)
        self.assertIn("本表来自扫 mapping/seeds",
                      out.getvalue())

    def test_diff_two_mappings(self):
        old = self.write("old/mapping.txt",
                         "com.umeng.analytics.MobclickAgent"
                         " -> a.a:\n")
        new = self.write("new/mapping.txt", MAPPING)
        diff = diff_apks(old, new, SDKS)
        self.assertEqual({m.sdk["id"] for m in diff.added},
                         {"jpush", "bugly"})
        self.assertEqual(diff.removed, [])
        self.assertFalse(diff.permissions_known)

    def test_snapshot_roundtrip_source_kind(self):
        p = self.write("mapping.txt", MAPPING)
        result = scan_mapping_detailed(p, SDKS)
        snap = self.write("baseline.json", to_json(
            result.matches, result.warnings,
            result.unknown_prefixes, None,
            permissions=[], permissions_known=False,
            source_kind=result.kind, domains=[]))
        loaded = load_snapshot(snap, SDKS)
        self.assertEqual(loaded.snapshot_source_kind,
                         "mapping")
        self.assertIn("jpush",
                      {m.sdk["id"] for m in loaded.matches})

    def test_show_coverage_mentions_mapping(self):
        jpush = [s for s in SDKS if s["id"] == "jpush"][0]
        cov = coverage(jpush)
        self.assertIn("cn.jpush.android",
                      cov["r8 mapping/seeds"])


if __name__ == "__main__":
    unittest.main()
