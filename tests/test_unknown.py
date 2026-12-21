import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qs, urlparse

from cn_sdk_atlas.cli import main
from cn_sdk_atlas.detector import (
    load_dataset, scan_apk, scan_apk_detailed, to_declaration, to_json,
    to_markdown, unknown_issue_url,
)
from tests.apkutil import make_apk

ROOT = Path(__file__).resolve().parent.parent
SDKS = load_dataset(ROOT / "data" / "sdks.json")

UNKNOWN_DESCS = [
    "Lcom/acme/tracker/Tracker;",
    "Lcom/acme/tracker/Config;",
    "Lcom/acme/tracker/internal/Queue;",
    "Lcom/acme/tracker/internal/Uploader;",
]


class TestUnknownPrefixes(unittest.TestCase):
    def scan(self, descriptors):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=descriptors)
            return scan_apk_detailed(apk, SDKS)

    def test_unknown_candidate_found(self):
        result = self.scan(UNKNOWN_DESCS + [
            "Lcom/umeng/analytics/MobclickAgent;"])
        prefixes = [c["prefix"] for c in result.unknown_prefixes]
        self.assertEqual(prefixes, ["com.acme.tracker"])
        cand = result.unknown_prefixes[0]
        self.assertEqual(cand["class_count"], 4)
        self.assertTrue(cand["sample_classes"])

    def test_known_platform_and_obfuscated_excluded(self):
        result = self.scan([
            # 已知 SDK 前缀
            "Lcom/umeng/analytics/A;", "Lcom/umeng/analytics/B;",
            "Lcom/umeng/analytics/C;",
            # 平台/通用库
            "Landroidx/core/app/A;", "Landroidx/core/app/B;",
            "Landroidx/core/app/C;",
            "Lokhttp3/internal/A;", "Lokhttp3/internal/B;",
            "Lokhttp3/internal/C;",
            # 混淆短包名
            "La/b/C;", "La/b/D;", "La/b/E;",
            # 不成片（<3 类）不报
            "Lcom/acme/tracker/Only;", "Lcom/acme/tracker/Two;",
        ])
        self.assertEqual(result.unknown_prefixes, [])

    def test_outputs_carry_candidates_and_issue_link(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=UNKNOWN_DESCS)
            matches = scan_apk(apk, SDKS)
        self.assertTrue(matches.unknown_prefixes)
        md = to_markdown(matches, "app.apk")
        self.assertIn("未知包前缀候选", md)
        self.assertIn("com.acme.tracker", md)
        self.assertIn("github.com/nocoe-ohayo/cn-sdk-atlas/issues/new", md)
        decl = to_declaration(matches, "app.apk")
        # 候选节在正式清单之外，且标明勿直接申报
        self.assertIn("未知包前缀候选（数据集未收录，勿直接申报）", decl)
        payload = json.loads(to_json(matches))
        self.assertEqual(payload["unknown_prefixes"][0]["prefix"],
                         "com.acme.tracker")
        self.assertIn("issues/new", payload["unknown_issue_url"])

    def test_issue_url_prefilled_and_encoded(self):
        url = unknown_issue_url([{
            "prefix": "com.acme.tracker", "class_count": 4,
            "sample_classes": ["com.acme.tracker.Tracker"]}])
        parsed = urlparse(url)
        self.assertEqual(parsed.netloc, "github.com")
        self.assertTrue(parsed.path.endswith("/issues/new"))
        qs = parse_qs(parsed.query)
        self.assertIn("com.acme.tracker", qs["title"][0])
        self.assertIn("com.acme.tracker", qs["body"][0])
        self.assertIn("官方隐私政策链接", qs["body"][0])
        self.assertEqual(unknown_issue_url([]), "")

    def test_cli_no_unknown_flag(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=UNKNOWN_DESCS)
            out = Path(td) / "out.md"
            self.assertEqual(
                main(["scan", str(apk), "-o", str(out)]), 0)
            self.assertIn("未知包前缀候选", out.read_text(encoding="utf-8"))
            self.assertEqual(
                main(["scan", str(apk), "--no-unknown", "-o", str(out)]), 0)
            self.assertNotIn("未知包前缀候选", out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
