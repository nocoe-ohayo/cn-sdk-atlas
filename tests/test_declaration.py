import csv
import io
import unittest

from cn_sdk_atlas import (load_dataset, to_declaration,
                          to_declaration_csv, to_declaration_tsv)
from cn_sdk_atlas.detector import Match


def _match(sdk_id, evidence):
    sdk = next(s for s in load_dataset() if s["id"] == sdk_id)
    return Match(sdk=sdk, evidence=evidence)


class TestDeclaration(unittest.TestCase):
    def test_table_columns_and_chinese_types(self):
        out = to_declaration([_match("jpush", ["package:cn.jpush.android"])], "app.apk")
        self.assertIn("第三方 SDK 申报清单：app.apk", out)
        self.assertIn("| SDK 名称 | 提供方 | 使用目的 | 收集个人信息类型 | 隐私政策链接 | 检测置信度 |", out)
        self.assertIn("极光推送", out)
        self.assertIn("消息推送", out)          # purpose
        self.assertIn("设备标识信息", out)       # data_types 翻中文
        self.assertIn("https://www.jiguang.cn/license/privacy", out)
        # jpush 的链接是明确覆盖该 SDK 的政策页，不该带门户标注
        self.assertNotIn("厂商隐私门户", out)
        self.assertIn("high（包名命中）", out)

    def test_medium_row_distinguishable_from_high(self):
        # 只有 .so 命中的 medium 行必须和包名实锤的 high 行长得不一样，
        # 不然抄进申报表就是多报
        out = to_declaration([
            _match("jpush", ["package:cn.jpush.android"]),
            _match("bugly", ["so:libBugly.so"]),
        ])
        rows = {line.split("|")[1].strip(): line
                for line in out.splitlines() if line.startswith("| ")
                and "SDK 名称" not in line and "---" not in line}
        self.assertIn("high", rows["极光推送"])
        self.assertIn("medium（仅 .so 命中，请人工确认）", rows["Bugly 崩溃"])

    def test_portal_privacy_url_annotated_not_passed_off(self):
        # bugly 的链接是 privacy.qq.com 门户根路径，不是 SDK 专属页，
        # 申报表里必须标注，不能冒充专属页
        out = to_declaration([_match("bugly", ["package:com.tencent.bugly"])])
        self.assertIn("https://privacy.qq.com/（厂商隐私门户，非 SDK 专属页，请核对）", out)

    def test_missing_privacy_url_marked_not_faked(self):
        # zhugeio 的 privacy_url 没核实到官方页，留空；导出必须标待补充而不是编一个
        out = to_declaration([_match("zhugeio", ["package:com.zhuge.analysis"])])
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
        self.assertIn("low", tail)           # 候选节也要标置信度

    def test_empty(self):
        self.assertIn("未检测到可确认的第三方 SDK", to_declaration([]))


class TestDeclarationSheet(unittest.TestCase):
    def _cand(self):
        return _match("janalytics", ["meta:JPUSH_APPKEY",
                                     "meta-shared:JPUSH_APPKEY (ambiguous, also matches jpush)"])

    def test_tsv_six_columns_low_isolated(self):
        out = to_declaration_tsv(
            [_match("jpush", ["package:cn.jpush.android"]), self._cand()])
        main, _, tail = out.partition("待人工确认（低置信候选，勿直接申报）")
        rows = [r.split("\t") for r in main.strip().splitlines()]
        self.assertEqual(rows[0], ["SDK 名称", "提供方", "使用目的",
                                   "收集个人信息类型", "隐私政策链接",
                                   "检测置信度"])
        self.assertEqual(len(rows[1]), 6)
        self.assertIn("极光推送", main)
        self.assertNotIn("极光统计", main)
        self.assertIn("极光统计", tail)
        self.assertTrue(out.endswith("\n"))

    def test_csv_round_trips_through_csv_reader(self):
        out = to_declaration_csv(
            [_match("jpush", ["package:cn.jpush.android"]), self._cand()])
        rows = list(csv.reader(io.StringIO(out)))
        self.assertEqual(rows[0][0], "SDK 名称")
        self.assertEqual(rows[1][0], "极光推送")
        self.assertEqual(len(rows[1]), 6)
        # 低置信隔离：空行 + 标题 + 重复表头 + 候选行
        self.assertEqual(rows[2], [])
        self.assertIn("待人工确认", rows[3][0])
        self.assertEqual(rows[4][0], "SDK 名称")
        self.assertEqual(rows[5][0], "极光统计")

    def test_csv_quotes_commas_and_quotes(self):
        # 厂商名里塞逗号引号，拼字符串的 CSV 会劈列，csv 模块不会
        sdk = dict(_match("jpush", ["package:cn.jpush.android"]).sdk)
        sdk["vendor"] = 'a,"b",c'
        out = to_declaration_csv([Match(sdk=sdk,
                                        evidence=["package:cn.jpush.android"])])
        rows = list(csv.reader(io.StringIO(out)))
        self.assertEqual(rows[1][1], 'a,"b",c')
        self.assertEqual(len(rows[1]), 6)

    def test_sheet_formula_injection_neutralized(self):
        # =2+2 粘进 Excel 会被当公式算，tab/换行能伪造整行
        sdk = dict(_match("jpush", ["package:cn.jpush.android"]).sdk)
        sdk.update(name_zh="=2+2", vendor="v\tx", purpose="p\nq")
        m = Match(sdk=sdk, evidence=["package:cn.jpush.android"])
        for out in (to_declaration_tsv([m]), to_declaration_csv([m])):
            self.assertIn("'=2+2", out)
            self.assertNotIn("v\tx", out)
            self.assertEqual(len(out.strip().splitlines()), 2)
        # 前导空格也挡不住 Excel 认公式
        sdk["name_zh"] = "  @SUM(A1)"
        self.assertIn("'  @SUM(A1)", to_declaration_tsv([m]))

    def test_allowed_row_still_present_and_marked(self):
        # allowlist 只免 CI 门禁，申报表里行不能消失、还得标明仍需申报
        ms = [_match("jpush", ["package:cn.jpush.android"])]
        for out in (to_declaration_tsv(ms, {"jpush"}),
                    to_declaration_csv(ms, {"jpush"}),
                    to_declaration(ms, allowed={"jpush"})):
            self.assertIn("极光推送", out)
            self.assertIn("allowlisted，仍需申报", out)

    def test_empty_sheet_is_just_header(self):
        self.assertEqual(len(to_declaration_tsv([]).strip().splitlines()), 1)
        self.assertEqual(len(to_declaration_csv([]).strip().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
