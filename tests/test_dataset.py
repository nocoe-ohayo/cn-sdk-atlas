import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = json.loads((ROOT / "data" / "sdks.json").read_text(encoding="utf-8"))
SDKS = DATA["sdks"]

REQUIRED = {"id", "name_zh", "name_en", "vendor", "category",
            "package_prefixes", "so_files", "meta_data_keys", "data_types",
            "purpose", "privacy_url"}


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
                s["package_prefixes"] or s["so_files"] or s["meta_data_keys"], s["id"]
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

    def test_packaged_copy_in_sync(self):
        # pip 安装带的是包内副本，两份不一致 = 装完用的数据和仓库里看的不一样
        packaged = (ROOT / "cn_sdk_atlas" / "data" / "sdks.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(packaged), DATA)


if __name__ == "__main__":
    unittest.main()
