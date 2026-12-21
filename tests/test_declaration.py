import unittest

from cn_sdk_atlas import load_dataset, to_declaration
from cn_sdk_atlas.detector import Match


def _match(sdk_id, evidence):
    sdk = next(s for s in load_dataset() if s["id"] == sdk_id)
    return Match(sdk=sdk, evidence=evidence)


class TestDeclaration(unittest.TestCase):
    def test_table_columns_and_chinese_types(self):
        out = to_declaration([_match("jpush", ["package:cn.jpush.android"])], "app.apk")
        self.assertIn("第三方 SDK 申报清单：app.apk", out)
        self.assertIn("| SDK 名称 | 提供方 | 使用目的 | 收集个人信息类型 | 隐私政策链接 |", out)
        self.assertIn("极光推送", out)
        self.assertIn("消息推送", out)          # purpose
        self.assertIn("设备标识信息", out)       # data_types 翻中文
        self.assertIn("https://www.jiguang.cn/license/privacy", out)

    def test_missing_privacy_url_marked_not_faked(self):
        # pangle 的 privacy_url 没核实过，留空；导出必须标待补充而不是编一个
        out = to_declaration([_match("pangle", ["package:com.bytedance.sdk.openadsdk"])])
        self.assertIn("待补充（请填官方隐私政策链接）", out)

    def test_low_confidence_candidates_separate(self):
        cand = _match("janalytics", ["meta:JPUSH_APPKEY",
                                     "meta-shared:JPUSH_APPKEY (ambiguous, also matches jpush)"])
        self.assertEqual(cand.confidence, "low")
        out = to_declaration([_match("jpush", ["package:cn.jpush.android"]), cand])
        main, _, tail = out.partition("待人工确认")
        self.assertIn("极光推送", main)
        self.assertNotIn("极光统计", main)   # 候选不能混进正式清单
        self.assertIn("极光统计", tail)

    def test_empty(self):
        self.assertIn("未检测到可确认的第三方 SDK", to_declaration([]))


if __name__ == "__main__":
    unittest.main()
