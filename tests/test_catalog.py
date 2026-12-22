"""数据集反查：show 一个 SDK、list 筛选。

别名表散在五个模块里，接 SDK 前查覆盖、扫不到时查
是不是压根没登记别名，都得有个地方一次看全。
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from cn_sdk_atlas import (
    coverage, find_sdks, load_dataset, sdk_aliases,
    show_to_json, show_to_markdown,
)
from cn_sdk_atlas.cli import main

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}


class CatalogTest(unittest.TestCase):
    def test_aliases_across_platforms(self):
        aliases = sdk_aliases("jpush")
        self.assertIn(("JPush", False), aliases["ios"])
        self.assertIn(("cn.jiguang.sdk:jpush", False),
                      aliases["gradle"])
        self.assertIn(("jpush_flutter", False), aliases["pub"])
        self.assertIn(("jpush-react-native", False),
                      aliases["npm"])
        self.assertIn(("jpush", False), aliases["harmony"])
        # 弱证据别名标出来
        self.assertIn(("UMCommon", True),
                      sdk_aliases("umeng-analytics")["ios"])

    def test_find_by_alias_prefix_so_and_name(self):
        self.assertEqual(find_sdks(SDKS, "Bugly")[0]["id"],
                         "bugly")
        self.assertEqual(
            find_sdks(SDKS, "com.umeng.analytics")[0]["id"],
            "umeng-analytics")
        self.assertEqual(find_sdks(SDKS, "libjpush.so")[0]["id"],
                         "jpush")
        self.assertEqual(find_sdks(SDKS, "极光推送")[0]["id"],
                         "jpush")
        # JPUSH_APPKEY 三兄弟共用，三个都查出来
        self.assertEqual(
            {s["id"] for s in find_sdks(SDKS, "JPUSH_APPKEY")},
            {"jpush", "janalytics", "jiguang-verify"})
        # 友盟一查三个，不替人猜
        self.assertEqual(
            {s["id"] for s in find_sdks(SDKS, "友盟")},
            {"umeng-analytics", "umeng-push", "umeng-share"})
        self.assertEqual(find_sdks(SDKS, "不存在的xyz"), [])

    def test_show_markdown_and_json(self):
        md = show_to_markdown(BY_ID["jpush"], SDKS)
        self.assertIn("深圳市和讯华谷信息技术有限公司", md)
        self.assertIn("JPUSH_APPKEY`（跟 janalytics", md)
        self.assertIn("jpush_flutter", md)
        doc = json.loads(show_to_json(BY_ID["jpush"], SDKS))
        self.assertEqual(doc["id"], "jpush")
        self.assertIn("janalytics",
                      doc["shared_meta_keys"]["JPUSH_APPKEY"])
        self.assertTrue(doc["aliases"]["ios"])

    def test_coverage_honest_about_gaps(self):
        cov = coverage(BY_ID["xiaomi-push"])
        self.assertIn("认不出", cov["ios 清单/ipa"])
        self.assertIn("认不出", cov["flutter pub"])
        self.assertIn("com.xiaomi.mipush", cov["apk/aab/aar"])
        # 每个 SDK 每个面都得有句话，不许空白装全覆盖
        for s in SDKS:
            for surface, basis in coverage(s).items():
                self.assertTrue(basis.strip(),
                                f"{s['id']} {surface}")

    def test_cli_show_and_ambiguous(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["show", "Bugly"]), 0)
        self.assertIn("Bugly 崩溃", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["show", "友盟"]), 2)
        self.assertIn("umeng-analytics", out.getvalue())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["show", "不存在的xyz"]), 2)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                main(["show", "jpush", "--format", "json"]), 0)
        self.assertEqual(json.loads(out.getvalue())["id"],
                         "jpush")

    def test_cli_list_filters(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["list"]), 0)
        self.assertIn(f"{len(SDKS)} SDKs in dataset.",
                      out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                main(["list", "--category", "ads",
                      "--data-type", "location"]), 0)
        text = out.getvalue()
        self.assertIn("pangle", text)
        self.assertNotIn("jpush", text)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(
                main(["list", "--search", "极光",
                      "--format", "json"]), 0)
        ids = {s["id"] for s in json.loads(out.getvalue())}
        self.assertEqual(ids, {"jpush", "janalytics",
                               "jiguang-verify"})
        with redirect_stderr(io.StringIO()):
            self.assertEqual(
                main(["list", "--category", "nope"]), 2)
            self.assertEqual(
                main(["list", "--data-type", "nope"]), 2)


if __name__ == "__main__":
    unittest.main()
