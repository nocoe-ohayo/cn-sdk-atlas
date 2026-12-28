"""ProGuard/R8 keep 规则扫描：打包前靠包名模式认。

规则是人手贴的，单独一条只给 medium；太宽的规则
（com.umeng.**）分不清产品只给 low；注释、成员块里
的引用、否定模式都不算集成。
"""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import load_dataset, scan_keep_rules
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.ios import scan_any_detailed
from cn_sdk_atlas.r8mapping import scan_keep_rules_detailed

SDKS = load_dataset()


def _scan(text, name="proguard-rules.pro"):
    with TemporaryDirectory() as td:
        p = Path(td) / name
        p.write_text(text, encoding="utf-8")
        return scan_keep_rules_detailed(p, SDKS)


def _by_id(result):
    return {m.sdk["id"]: m for m in result.matches}


class KeepRulesTest(unittest.TestCase):
    def test_specific_keep_medium(self):
        r = _scan("-keep class cn.jpush.android.** { *; }\n")
        m = _by_id(r)["jpush"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("keep:cn.jpush.android.**", m.evidence)
        self.assertIn("删 SDK 后剩的", m.confidence_label)

    def test_broad_rule_low_candidates(self):
        # 友盟官方规则就是 com.umeng.**，统计/推送/分享
        # 分不清，三个都只给 low，不替人猜
        r = _scan("-keep class com.umeng.** { *; }\n")
        got = _by_id(r)
        self.assertEqual(set(got), {"umeng-analytics",
                                    "umeng-push",
                                    "umeng-share"})
        self.assertTrue(all(m.confidence == "low"
                            for m in got.values()))
        self.assertTrue(any("太宽" in w for w in r.warnings))

    def test_broad_single_product_medium(self):
        # cn.jpush.** 底下只有一个产品，报它 medium
        r = _scan("-keep class cn.jpush.** { *; }\n")
        self.assertEqual(_by_id(r)["jpush"].confidence,
                         "medium")

    def test_dontwarn_weak(self):
        r = _scan("-dontwarn com.tencent.bugly.**\n")
        m = _by_id(r)["bugly"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("keep-warn:com.tencent.bugly.**",
                      m.evidence)

    def test_comments_members_negation_not_evidence(self):
        r = _scan(
            "# -keep class com.kwad.sdk.** { *; }\n"
            "-keepclassmembers class com.example.Main {\n"
            "    com.sensorsdata.analytics.SensorsDataAPI api;\n"
            "}\n"
            "-keep class !com.tencent.bugly.** { *; }\n"
            "-keep class com.example.myapp.** { *; }\n")
        self.assertEqual(r.matches, [])
        self.assertTrue(any("没认出" in w
                            for w in r.warnings))

    def test_extends_and_flags_and_modifiers(self):
        r = _scan(
            "-keep,allowshrinking public class "
            "com.example.PushService extends "
            "cn.jpush.android.service.JCommonService\n"
            "-keepclasseswithmembers,includedescriptorclasses "
            "class com.tencent.bugly.** { *; }\n"
            "-keep !public class com.kwad.sdk.** { *; }\n")
        got = _by_id(r)
        self.assertIn("jpush", got)
        self.assertIn("bugly", got)
        self.assertIn("kuaishou-ads", got)

    def test_exact_class_and_continuation(self):
        r = _scan("-keep class com.umeng.analytics.\\\n"
                  "MobclickAgent { *; }\n")
        self.assertIn("umeng-analytics", _by_id(r))

    def test_not_rules_file_errors(self):
        with TemporaryDirectory() as td:
            p = Path(td) / "notes.pro"
            p.write_text("just some notes\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                scan_keep_rules(p, SDKS)

    def test_sniff_renamed(self):
        r = _scan("-keep class cn.jpush.android.** { *; }\n"
                  "-dontwarn com.tencent.bugly.**\n",
                  name="rules.txt")
        self.assertEqual(set(_by_id(r)), {"jpush", "bugly"})

    def test_directory_merge_and_build_skipped(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            (root / "app").mkdir()
            (root / "app" / "build.gradle").write_text(
                "dependencies { implementation "
                "'cn.jiguang.sdk:jpush:5.2.0' }\n",
                encoding="utf-8")
            (root / "app" / "proguard-rules.pro").write_text(
                "-keep class cn.jpush.android.** { *; }\n"
                "-keep class com.tencent.bugly.** { *; }\n",
                encoding="utf-8")
            # build 里的合并产物不扫，免得旧构建冒充源码
            (root / "app" / "build").mkdir()
            (root / "app" / "build" / "consumer-rules.pro") \
                .write_text(
                    "-keep class com.kwad.sdk.** { *; }\n",
                    encoding="utf-8")
            r = scan_any_detailed(root, SDKS)
        got = _by_id(r)
        # gradle + keep 双证据，jpush high
        self.assertEqual(got["jpush"].confidence, "high")
        self.assertEqual(got["bugly"].confidence, "medium")
        self.assertNotIn("kuaishou-ads", got)

    def test_cli_scan_pro(self):
        with TemporaryDirectory() as td:
            p = Path(td) / "consumer-rules.pro"
            p.write_text(
                "-keep class com.umeng.analytics.** { *; }\n",
                encoding="utf-8")
            self.assertEqual(main(["scan", str(p)]), 0)
            self.assertEqual(
                main(["scan", str(p), "--format",
                      "declaration"]), 0)


class KeepMultilineTest(unittest.TestCase):
    def test_spec_spanning_lines(self):
        # -keep class 换行写类名、implements 换行，
        # 以前只认一行，整条漏掉
        r = _scan(
            "-keep class\n"
            "    com.umeng.analytics.** { *; }\n"
            "-keep class com.example.Foo\n"
            "    implements cn.jpush.android.api.I\n"
            "{\n    *;\n}\n")
        self.assertEqual(set(_by_id(r)),
                         {"umeng-analytics", "jpush"})

    def test_multiple_interfaces(self):
        r = _scan(
            "-keep class com.example.Foo implements "
            "com.umeng.analytics.I, cn.jpush.android.api.I2\n")
        self.assertEqual(set(_by_id(r)),
                         {"umeng-analytics", "jpush"})

    def test_dontwarn_broad_single_owner(self):
        # cn.jpush.** 宽一层但只指向极光一家，
        # 以前 -dontwarn 这条直接丢
        r = _scan("-dontwarn cn.jpush.**\n")
        m = _by_id(r)["jpush"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("keep-warn:cn.jpush.**", m.evidence)


if __name__ == "__main__":
    unittest.main()
