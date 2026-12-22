"""隐私政策正文对账：check --policy。

申报表之外政策正文也要同步。精确提到具体 SDK 才算，
只提品牌（友盟/腾讯）不算，否定句不算，html 存下来的
政策页和 GBK 的 txt 都能读。
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (
    check_policy, load_dataset, policy_to_json,
    policy_to_markdown, read_policy_text,
)
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.detector import Match
from tests.apkutil import make_apk

SDKS = load_dataset()
BY_ID = {s["id"]: s for s in SDKS}


def match(sdk_id):
    return Match(sdk=BY_ID[sdk_id],
                 evidence=["package:"
                           + BY_ID[sdk_id]["package_prefixes"][0]])


POLICY = """隐私政策
一、我们接入了极光推送 SDK（深圳市和讯华谷信息技术有限公司），用于向您发送通知。
二、统计方面使用友盟提供的服务，收集设备标识。
三、崩溃分析使用 Bugly。
四、我们不使用穿山甲广告，也未接入百度地图。
五、定位功能由高德定位 SDK 提供。
六、本应用还接入了神策数据，用于行为分析。
"""


class PolicyTest(unittest.TestCase):
    def check(self, ids, text=POLICY):
        return check_policy([match(i) for i in ids], text, SDKS)

    def test_exact_brand_and_negation(self):
        r = self.check(["jpush", "umeng-analytics", "bugly",
                        "pangle", "amap-location", "amap"])
        self.assertEqual({m.sdk["id"] for m in r.ok},
                         {"jpush", "bugly", "amap-location"})
        # 友盟只提品牌、穿山甲在否定句、高德定位不冒充
        # 高德地图，都算没提
        self.assertEqual({m.sdk["id"] for m in r.undeclared},
                         {"umeng-analytics", "pangle", "amap"})
        vague = [b for b in r.brand_mentions
                 if b["term"] == "友盟"]
        self.assertEqual(len(vague), 1)
        self.assertIn("umeng-analytics", vague[0]["sdk_ids"])
        neg = {m.sdk_id for m in r.negated_mentions}
        self.assertEqual(neg, {"pangle", "baidu-map"})
        # 神策数据政策提了但没检出
        self.assertEqual(r.declared_missing,
                         [("神策数据", "sensors")])

    def test_mention_context_shown(self):
        r = self.check(["jpush"])
        md = policy_to_markdown(r, "app.apk")
        self.assertIn("政策写法「极光推送」", md)
        self.assertIn("用于向您发送通知", md)
        doc = json.loads(policy_to_json(r))
        self.assertTrue(doc["policy"])
        self.assertEqual(doc["mentions"]["jpush"][0]["term"],
                         "极光推送")

    def test_ascii_word_boundary(self):
        # amapx 不是 amap，buglyx 不是 Bugly
        r = self.check(["amap", "bugly"],
                       "我们使用 amapx 和 buglyx 两个自研库。")
        self.assertEqual(len(r.undeclared), 2)
        r = self.check(["amap", "bugly"],
                       "We use AMap SDK and Tencent Bugly.")
        self.assertEqual(len(r.ok), 2)

    def test_privacy_url_counts_as_mention(self):
        url = BY_ID["jpush"]["privacy_url"]
        r = self.check(["jpush"],
                       f"第三方 SDK 隐私政策见 {url} 。")
        self.assertEqual([m.sdk["id"] for m in r.ok], ["jpush"])

    def test_low_candidate_not_undeclared(self):
        low = Match(sdk=BY_ID["umeng-push"],
                    evidence=["meta-shared:UMENG_APPKEY"])
        r = check_policy([low], "隐私政策正文。", SDKS)
        self.assertEqual(r.undeclared, [])
        self.assertEqual(len(r.candidates), 1)

    def test_empty_policy_errors(self):
        with self.assertRaises(ValueError):
            check_policy([], "  \n", SDKS)

    def test_read_html_and_gbk(self):
        with TemporaryDirectory() as d:
            html = Path(d) / "policy.html"
            html.write_text(
                "<html><head><style>.x{}</style>"
                "<script>var s='极光推送';</script></head>"
                "<body><h1>隐私政策</h1>"
                "<p>我们接入了<b>极光推送</b> SDK。</p>"
                "<p>统计使用友盟统计&amp;分析。</p>"
                "</body></html>", encoding="utf-8")
            text = read_policy_text(html)
            # script 里的不算政策正文
            self.assertEqual(text.count("极光推送"), 1)
            r = check_policy([match("jpush"),
                              match("umeng-analytics")],
                             text, SDKS)
            self.assertEqual(len(r.ok), 2)

            gbk = Path(d) / "隐私政策.txt"
            gbk.write_bytes("我们接入了极光推送 SDK。"
                            .encode("gbk"))
            self.assertIn("极光推送", read_policy_text(gbk))

    def test_cli_policy_exit_codes(self):
        with TemporaryDirectory() as d:
            apk = Path(d) / "app.apk"
            make_apk(apk, descriptors=[
                "Lcn/jpush/android/api/JPushInterface;",
                "Lcom/umeng/analytics/MobclickAgent;",
            ])
            policy = Path(d) / "policy.md"
            policy.write_text(POLICY, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["check", str(apk), str(policy),
                             "--policy"])
            # 友盟统计只提了品牌，exit 1
            self.assertEqual(code, 1)
            self.assertIn("只提了品牌", out.getvalue())
            with redirect_stdout(io.StringIO()):
                code = main(["check", str(apk), str(policy),
                             "--policy",
                             "--allow", "umeng-analytics"])
            self.assertEqual(code, 0)
            # --fix 跟 --policy 不能一起
            with redirect_stderr(io.StringIO()):
                code = main(["check", str(apk), str(policy),
                             "--policy", "--fix",
                             str(Path(d) / "fixed.csv")])
            self.assertEqual(code, 2)

    def test_cli_html_auto_policy(self):
        with TemporaryDirectory() as d:
            apk = Path(d) / "app.apk"
            make_apk(apk, descriptors=[
                "Lcn/jpush/android/api/JPushInterface;"])
            policy = Path(d) / "policy.html"
            policy.write_text(
                "<html><body><p>我们接入了极光推送 SDK。"
                "</p></body></html>", encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["check", str(apk), str(policy)])
            self.assertEqual(code, 0)
            self.assertIn("隐私政策对账", out.getvalue())


if __name__ == "__main__":
    unittest.main()
