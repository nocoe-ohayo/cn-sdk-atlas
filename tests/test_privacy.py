import json
import tempfile
import unittest
from pathlib import Path

from cn_sdk_atlas import load_dataset
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.detector import Match
from cn_sdk_atlas.privacy import (
    build_privacy_report, privacy_to_json, privacy_to_markdown)

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}


def match(sdk_id, evidence="package:x"):
    return Match(sdk=BY_ID[sdk_id], evidence=[evidence])


def entry(report, category, type_):
    for e in report["entries"]:
        if e["category"] == category and e["type"] == type_:
            return e
    return None


class PrivacyTest(unittest.TestCase):
    def test_apple_ads_tracking_and_purpose(self):
        r = build_privacy_report([match("pangle")], "apple")
        e = entry(r, "Identifiers", "Device ID")
        self.assertIsNotNone(e)
        self.assertTrue(e["tracking"])
        self.assertEqual(e["purposes"],
                         ["Third-Party Advertising"])
        self.assertEqual(set(e["source_data_types"]),
                         {"device_id", "ad_id"})
        loc = entry(r, "Location", "Precise Location")
        self.assertTrue(any("精确/粗略" in n
                            for n in loc["notes"]))

    def test_google_mapping_and_network_unmapped(self):
        r = build_privacy_report([match("jpush")], "google")
        e = entry(r, "Device or other IDs",
                  "Device or other IDs")
        self.assertEqual(e["purposes"],
                         ["Developer communications"])
        # network 在 Google 没对应项：列出来，不丢
        self.assertEqual([u["data_type"] for u in r["unmapped"]],
                         ["network"])
        self.assertEqual(r["unmapped"][0]["sdks"], ["jpush"])

    def test_apple_network_mapped_other_data(self):
        r = build_privacy_report([match("jpush")], "apple")
        self.assertIsNotNone(
            entry(r, "Other Data", "Other Data Types"))
        self.assertEqual(r["unmapped"], [])

    def test_aggregation_across_sdks(self):
        r = build_privacy_report(
            [match("jpush"), match("getui"),
             match("umeng-analytics")], "apple")
        e = entry(r, "Identifiers", "Device ID")
        self.assertEqual([s["id"] for s in e["sources"]],
                         ["getui", "jpush", "umeng-analytics"])
        self.assertIn("Analytics", e["purposes"])
        self.assertIn("App Functionality", e["purposes"])
        # 非广告 SDK 的 device_id 不自动标追踪
        self.assertFalse(e["tracking"])

    def test_low_candidate_excluded_but_listed(self):
        low = match("umeng-push", "meta-shared:UMENG_APPKEY")
        self.assertEqual(low.confidence, "low")
        r = build_privacy_report([low], "apple")
        self.assertEqual(r["entries"], [])
        self.assertEqual([c["id"] for c in r["candidates"]],
                         ["umeng-push"])

    def test_medium_source_flagged(self):
        med = match("bugly", "so:libBugly.so")
        self.assertEqual(med.confidence, "medium")
        md = privacy_to_markdown([med], "app.apk", "apple")
        self.assertIn("medium，请确认", md)
        self.assertIn("Crash Data", md)

    def test_unknown_data_type_unmapped_not_crash(self):
        sdk = dict(BY_ID["jpush"], data_types=["telepathy"])
        r = build_privacy_report(
            [Match(sdk=sdk, evidence=["package:x"])], "apple")
        self.assertEqual(r["unmapped"][0]["data_type"],
                         "telepathy")

    def test_every_dataset_data_type_covered(self):
        # 数据集里出现的数据类型，映射表要么有对应项，
        # 要么明确进 unmapped，不能静默消失
        for platform in ("apple", "google"):
            for s in SDKS:
                r = build_privacy_report([match(s["id"])],
                                         platform)
                covered = set()
                for e in r["entries"]:
                    covered.update(e["source_data_types"])
                covered.update(u["data_type"]
                               for u in r["unmapped"])
                self.assertEqual(covered, set(s["data_types"]),
                                 (platform, s["id"]))

    def test_needs_confirmation_present(self):
        for platform, needle in (("apple", "Linked to You"),
                                 ("google", "shared")):
            r = build_privacy_report([], platform)
            self.assertTrue(any(needle in x for x in
                                r["needs_confirmation"]))

    def test_bad_platform(self):
        with self.assertRaises(ValueError):
            build_privacy_report([], "huawei")

    def test_json_both_and_single(self):
        both = json.loads(privacy_to_json([match("pangle")]))
        self.assertEqual(set(both), {"apple", "google"})
        single = json.loads(
            privacy_to_json([match("pangle")], "google"))
        self.assertEqual(single["platform"], "google")
        self.assertIsNotNone(entry(
            single, "App activity", "Installed apps"))

    def test_markdown_both_sections_and_honest_notes(self):
        md = privacy_to_markdown([match("pangle")], "app.ipa")
        self.assertIn("Apple App Privacy", md)
        self.assertIn("Google Play Data safety", md)
        self.assertIn("没逐个", md)
        self.assertIn("Used to Track You", md)

    def test_empty_matches(self):
        md = privacy_to_markdown([], "app.apk", "apple")
        self.assertIn("草稿是空的", md)
        self.assertIn("你自己代码", md)

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            lock = root / "Podfile.lock"
            lock.write_text(
                "PODS:\n  - Bugly (2.5.9)\n\n"
                "DEPENDENCIES:\n  - Bugly\n", encoding="utf-8")
            out = root / "privacy.md"
            self.assertEqual(
                main(["privacy", str(lock), "-o", str(out)]), 0)
            text = out.read_text(encoding="utf-8")
            self.assertIn("Crash Data", text)
            # -o 写回输入文件要拦
            self.assertEqual(
                main(["privacy", str(lock), "-o", str(lock)]), 2)
            self.assertEqual(
                main(["privacy", str(root / "nope.apk")]), 2)


if __name__ == "__main__":
    unittest.main()
