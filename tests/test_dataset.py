import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = json.loads((ROOT / "data" / "sdks.json").read_text(encoding="utf-8"))
SDKS = DATA["sdks"]

REQUIRED = {"id", "name_zh", "name_en", "vendor", "category",
            "package_prefixes", "so_files", "meta_data_keys", "data_types",
            "purpose", "privacy_url", "privacy_url_scope"}


class TestDataset(unittest.TestCase):
    def test_at_least_40(self):
        self.assertGreaterEqual(len(SDKS), 40)

    def test_unique_ids(self):
        ids = [s["id"] for s in SDKS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_required_fields_and_fingerprint(self):
        for s in SDKS:
            self.assertTrue(REQUIRED <= set(s), s["id"])
            # 每条至少得有一个能匹配的东西，不然就是摆设
            self.assertTrue(
                s["package_prefixes"] or s["so_files"]
                or s["meta_data_keys"] or s.get("web_hosts"), s["id"]
            )
            for p in s["package_prefixes"]:
                self.assertRegex(p, r"^[a-zA-Z][\w]*(\.[\w]+)+$", (s["id"], p))
            for so in s["so_files"]:
                self.assertTrue(so.endswith(".so"), (s["id"], so))
                # 通用库不许当指纹（libsqlite.so 误报融云的教训）
                self.assertNotIn(so, {"libsqlite.so", "libc++_shared.so",
                                      "libssl.so", "libcrypto.so",
                                      "libnativeloader.so", "liblbs.so"}, s["id"])
                # 版本号写死在文件名里一升级就漏报，用 glob（v*.so）
                self.assertNotRegex(so, r"_v\d+(_\d+)*\.so$", (s["id"], so))

    def test_no_duplicate_prefix_across_sdks(self):
        # 同一个前缀挂在两个 SDK 上会双报；真有这种情况先想清楚再改测试
        seen = {}
        for s in SDKS:
            for p in s["package_prefixes"]:
                self.assertNotIn(p, seen, f"{p}: {seen.get(p)} vs {s['id']}")
                seen[p] = s["id"]


    def test_no_unverified_so_fingerprints(self):
        # 这几个 so 名查无出处（疑似按 lib+SDK名 拼造），不许再加回来；
        # gatewayauth 是阿里云号码认证，别挂回闪验
        banned = {"libkwad.so", "libgetuiext.so", "libgetui.so",
                  "libtalkingdata.so", "libSunflower.so"}
        for s in SDKS:
            self.assertFalse(banned & set(s["so_files"]), s["id"])
        by_id = {s["id"]: s for s in SDKS}
        self.assertNotIn("com.mobile.auth.gatewayauth",
                         by_id["shanyan"]["package_prefixes"])
        self.assertIn("com.mobile.auth.gatewayauth",
                      by_id["aliyun-pnvs"]["package_prefixes"])
        # 乐固新版 so 带版本号，裸名会漏检
        self.assertEqual(by_id["tencent-legu"]["so_files"],
                         ["libshella*.so", "libshellx*.so"])
        # com.kwai 太宽，会误伤 KOOM 等快手其他组件
        self.assertNotIn("com.kwai", by_id["kuaishou-ads"]["package_prefixes"])


    def test_purpose_and_privacy_url(self):
        # purpose 每条都要有（申报表必填栏）；privacy_url 可以空（没核实过
        # 就别编），但填了必须是 https 链接
        for s in SDKS:
            self.assertTrue(s["purpose"].strip(), s["id"])
            if s["privacy_url"]:
                self.assertTrue(s["privacy_url"].startswith("https://"), s["id"])

    def test_privacy_url_scope(self):
        # scope 必须和链接对得上：none <=> 没链接；sdk/portal 必须有链接。
        # 厂商门户根路径（privacy.qq.com 这种）不许标 sdk 冒充专属页——
        # 之前 README 宣称「31 条核实过的官方页」，实际大半是门户根路径。
        portal_roots = {"https://privacy.qq.com/", "https://privacy.baidu.com/",
                        "https://privacy.mi.com/"}
        for s in SDKS:
            self.assertIn(s["privacy_url_scope"], {"sdk", "portal", "none"}, s["id"])
            if s["privacy_url_scope"] == "none":
                self.assertEqual(s["privacy_url"], "", s["id"])
            else:
                self.assertTrue(s["privacy_url"].startswith("https://"), s["id"])
            if s["privacy_url"] in portal_roots:
                self.assertEqual(s["privacy_url_scope"], "portal", s["id"])

    def test_purpose_data_types_not_category_template(self):
        # purpose 曾经 56 条只有 27 个唯一值（类别模板复制），
        # 现在每条都写清是哪个 SDK；huawei-hms 不能只报推送（HMS Core
        # 还有账号/定位等 Kit）；IM/RTC 的聊天内容/音视频是经 SDK 传输的
        # 用户内容，写成「收集」是多报。
        self.assertEqual(len({s["purpose"] for s in SDKS}), len(SDKS))
        by_id = {s["id"]: s for s in SDKS}
        hms = by_id["huawei-hms"]
        self.assertNotEqual(hms["category"], "push")
        self.assertTrue({"account", "location"} <= set(hms["data_types"]))
        for sid in ("rongcloud", "hyphenate", "netease-nim", "tencent-im"):
            self.assertNotIn("chat_content", by_id[sid]["data_types"], sid)
        for sid in ("agora", "zego", "tencent-trtc"):
            self.assertFalse({"audio", "video"} & set(by_id[sid]["data_types"]), sid)

    def test_high_frequency_sdks_present(self):
        # P1 补的高频缺失：ShareSDK/微博/数美/MSA OAID/TPNS/荣耀推送/秒验
        by_id = {s["id"]: s for s in SDKS}
        for sid in ("mob-sharesdk", "weibo-sdk", "shumei", "msa-oaid",
                    "tpns", "honor-push", "mob-secverify"):
            self.assertIn(sid, by_id)
        self.assertIn("com.bun.miitmdid", by_id["msa-oaid"]["package_prefixes"])
        self.assertIn("XG_V2_ACCESS_ID", by_id["tpns"]["meta_data_keys"])
        # com.mob 太宽（Mob 全家桶共用），ShareSDK 只认 cn.sharesdk
        self.assertNotIn("com.mob", by_id["mob-sharesdk"]["package_prefixes"])
        # 没核到官方隐私页的保持 none，不许编 URL 充数
        none_ids = {s["id"] for s in SDKS if s["privacy_url_scope"] == "none"}
        self.assertEqual(none_ids,
                         {"zhugeio", "bangbang-hardening", "honor-push"})

    def test_packaged_copy_in_sync(self):
        # pip 安装带的是包内副本，两份不一致 = 装完用的数据和仓库里看的不一样
        packaged = (ROOT / "cn_sdk_atlas" / "data" / "sdks.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(packaged), DATA)


if __name__ == "__main__":
    unittest.main()
