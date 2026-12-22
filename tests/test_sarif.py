import json
import unittest

import cn_sdk_atlas
from cn_sdk_atlas import load_dataset, to_sarif
from cn_sdk_atlas.detector import Match


def _match(sdk_id, evidence):
    sdk = next(s for s in load_dataset() if s["id"] == sdk_id)
    return Match(sdk=sdk, evidence=evidence)


class TestSarif(unittest.TestCase):
    def _doc(self, *a, **kw):
        return json.loads(to_sarif(*a, **kw))

    def test_structure_and_levels(self):
        doc = self._doc([
            _match("jpush", ["package:cn.jpush.android"]),      # high
            _match("bugly", ["so:libBugly.so"]),                # medium
            _match("janalytics", ["meta:JPUSH_APPKEY",
                                  "meta-shared:JPUSH_APPKEY (ambiguous)"]),
        ], "app.apk")
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "cn-sdk-atlas")
        self.assertEqual(driver["version"], cn_sdk_atlas.__version__)
        rule_ids = [r["id"] for r in driver["rules"]]
        self.assertEqual(rule_ids, ["jpush", "bugly", "janalytics"])
        levels = {r["ruleId"]: r["level"] for r in run["results"]}
        # 置信度分级：实锤 error、弱证据 warning、候选只配 note
        self.assertEqual(levels, {"jpush": "error", "bugly": "warning",
                                  "janalytics": "note"})
        for r in run["results"]:
            self.assertIn(r["ruleId"], rule_ids)
            uri = r["locations"][0]["physicalLocation"][
                "artifactLocation"]["uri"]
            self.assertEqual(uri, "app.apk")
            self.assertTrue(r["message"]["text"])
            self.assertEqual(
                r["partialFingerprints"]["cn-sdk-atlas/sdk-id"],
                r["ruleId"])
        jpush = run["results"][0]
        self.assertEqual(jpush["properties"]["confidence"], "high")
        self.assertEqual(jpush["properties"]["evidence"],
                         ["package:cn.jpush.android"])
        self.assertTrue(
            jpush["properties"]["privacy_url"].startswith("https://"))

    def test_empty_is_valid_sarif(self):
        doc = self._doc([], "app.apk")
        run = doc["runs"][0]
        self.assertEqual(run["results"], [])
        self.assertEqual(run["tool"]["driver"]["rules"], [])

    def test_unknown_prefix_is_note_not_conclusion(self):
        unknown = [{"prefix": "com.acme.tracker", "class_count": 3,
                    "sample_classes": ["com.acme.tracker.Tracker"]}]
        doc = self._doc([], "app.apk", unknown=unknown)
        run = doc["runs"][0]
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]],
                         ["unknown-package-prefix"])
        r = run["results"][0]
        self.assertEqual(r["level"], "note")
        self.assertIn("com.acme.tracker", r["message"]["text"])
        self.assertEqual(r["properties"]["class_count"], 3)

    def test_warnings_become_notifications(self):
        # 扫描不完整不能只留在 stderr，不然 code scanning 上
        # 一片绿、其实半个包没扫到
        doc = self._doc([], "app.apk", warnings=["dex 太大跳过了"])
        notes = doc["runs"][0]["invocations"][0][
            "toolExecutionNotifications"]
        self.assertEqual(notes[0]["level"], "warning")
        self.assertIn("dex 太大", notes[0]["message"]["text"])

    def test_allowed_gets_suppression_not_deletion(self):
        doc = self._doc([_match("jpush", ["package:cn.jpush.android"])],
                        "app.apk", allowed={"jpush"})
        r = doc["runs"][0]["results"][0]
        self.assertEqual(r["suppressions"][0]["kind"], "external")
        self.assertTrue(r["properties"]["allowed"])
        # 没 allow 的不带 suppressions
        doc2 = self._doc([_match("jpush", ["package:cn.jpush.android"])],
                         "app.apk")
        self.assertNotIn("suppressions", doc2["runs"][0]["results"][0])

    def test_non_https_privacy_url_dropped(self):
        sdk = dict(_match("jpush", ["package:cn.jpush.android"]).sdk)
        sdk["privacy_url"] = "javascript:alert(1)"
        doc = self._doc([Match(sdk=sdk,
                               evidence=["package:cn.jpush.android"])],
                        "app.apk")
        self.assertNotIn("privacy_url",
                         doc["runs"][0]["results"][0]["properties"])


if __name__ == "__main__":
    unittest.main()
