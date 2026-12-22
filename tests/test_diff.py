import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import diff_apks, diff_to_json, diff_to_markdown, load_dataset
from cn_sdk_atlas.cli import main
from tests.apkutil import build_axml, build_dex, build_proto_manifest, make_aab, make_apk

SDKS = load_dataset()
MAIN = "Lcom/example/Main;"
UMENG = "Lcom/umeng/analytics/MobclickAgent;"
PANGLE = "Lcom/bytedance/sdk/openadsdk/TTAdSdk;"
INTERNET = "android.permission.INTERNET"
FINE_LOC = "android.permission.ACCESS_FINE_LOCATION"
CAMERA = "android.permission.CAMERA"


def _apk(td, name, **kw):
    path = Path(td) / name
    make_apk(path, **kw)
    return path


class TestDiff(unittest.TestCase):
    def test_added_sdk_permission_domain_and_data_type(self):
        # 经典场景：更新悄悄塞了广告 SDK + 定位权限 + 新域名
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk", descriptors=[MAIN, UMENG],
                       manifest=build_axml(permissions=[INTERNET]),
                       extra_strings=["https://api.example.com/v1"])
            new = _apk(td, "new.apk", descriptors=[MAIN, UMENG, PANGLE],
                       manifest=build_axml(permissions=[INTERNET, FINE_LOC]),
                       extra_strings=["https://api.example.com/v1",
                                      "https://ads.tracker.example.cn/x"])
            d = diff_apks(old, new, SDKS)
            self.assertEqual([m.sdk["id"] for m in d.added], ["pangle"])
            self.assertEqual(d.removed, [])
            self.assertEqual(d.permissions_added, [FINE_LOC])
            self.assertEqual(d.permissions_removed, [])
            self.assertEqual(d.domains_added, ["ads.tracker.example.cn"])
            self.assertEqual(d.domains_removed, [])
            # 穿山甲带来的 location/app_list/ad_id 旧版都没有
            self.assertIn("location", d.new_data_types)
            self.assertIn("app_list", d.new_data_types)
            self.assertTrue(d.has_changes)
            md = diff_to_markdown(d)
            self.assertIn("新增 SDK", md)
            self.assertIn("敏感权限", md)  # 定位权限标出来
            self.assertIn("ads.tracker.example.cn", md)

    def test_removed_sdk_permission_domain(self):
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk", descriptors=[MAIN, PANGLE],
                       manifest=build_axml(permissions=[INTERNET, CAMERA]),
                       extra_strings=["https://ads.example.com/"])
            new = _apk(td, "new.apk", descriptors=[MAIN],
                       manifest=build_axml(permissions=[INTERNET]))
            d = diff_apks(old, new, SDKS)
            self.assertEqual([m.sdk["id"] for m in d.removed], ["pangle"])
            self.assertEqual(d.permissions_removed, [CAMERA])
            self.assertEqual(d.domains_removed, ["ads.example.com"])
            self.assertIn("location", d.gone_data_types)

    def test_no_change(self):
        with TemporaryDirectory() as td:
            kw = dict(descriptors=[MAIN, UMENG],
                      manifest=build_axml(permissions=[INTERNET]),
                      extra_strings=["https://api.example.com/"])
            d = diff_apks(_apk(td, "a.apk", **kw), _apk(td, "b.apk", **kw),
                          SDKS)
            self.assertFalse(d.has_changes)
            self.assertIn("没区别", diff_to_markdown(d))

    def test_confidence_change_medium_to_high(self):
        # 旧版只有 dex 类型引用（medium），新版类真定义进来了（high）
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk",
                       dex_blob=build_dex([MAIN], referenced=[UMENG]),
                       manifest=build_axml())
            new = _apk(td, "new.apk", descriptors=[MAIN, UMENG],
                       manifest=build_axml())
            d = diff_apks(old, new, SDKS)
            self.assertEqual(d.added, [])
            self.assertEqual(len(d.changed), 1)
            self.assertEqual(d.changed[0][0].confidence, "medium")
            self.assertEqual(d.changed[0][1].confidence, "high")
            self.assertTrue(d.has_changes)

    def test_domain_extraction_rules(self):
        # 只认带 scheme 的 URL；裸域名/userinfo/端口别乱认
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk", descriptors=[MAIN],
                       manifest=build_axml())
            new = _apk(td, "new.apk", descriptors=[MAIN],
                       manifest=build_axml(),
                       extra_strings=[
                           "https://API.Example.COM:8443/v1",
                           "http://user:pw@tracker.example.cn/x",
                           "www.bare-domain.example.com",
                           "com.example.notadomain",
                           "wss://push.example.net/socket",
                       ])
            d = diff_apks(old, new, SDKS)
            self.assertEqual(d.domains_added,
                             ["api.example.com", "push.example.net",
                              "tracker.example.cn"])

    def test_plain_manifest_permissions_and_placement(self):
        # 明文 manifest：挂 manifest 底下的算，塞进 application 的不算
        xml = (b'<?xml version="1.0"?>'
               b'<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
               b' package="com.example.myapp">'
               b'<uses-permission android:name="android.permission.CAMERA"/>'
               b'<application>'
               b'<uses-permission android:name="android.permission.RECORD_AUDIO"/>'
               b'</application></manifest>')
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk", descriptors=[MAIN],
                       manifest=build_axml())
            new = _apk(td, "new.apk", descriptors=[MAIN], manifest=xml)
            d = diff_apks(old, new, SDKS)
            self.assertEqual(d.permissions_added, [CAMERA])

    def test_aab_diff_permissions(self):
        # AAB 的 proto manifest 里权限一样要认
        with TemporaryDirectory() as td:
            old = Path(td) / "old.aab"
            new = Path(td) / "new.aab"
            make_aab(old, {"base": {
                "descriptors": [MAIN],
                "manifest": build_proto_manifest(permissions=[INTERNET])}})
            make_aab(new, {"base": {
                "descriptors": [MAIN, PANGLE],
                "manifest": build_proto_manifest(
                    permissions=[INTERNET, FINE_LOC])}})
            d = diff_apks(old, new, SDKS)
            self.assertEqual([m.sdk["id"] for m in d.added], ["pangle"])
            self.assertEqual(d.permissions_added, [FINE_LOC])

    def test_unparseable_manifest_permissions_unknown(self):
        # manifest 烂了：权限看不见，diff 不许把「看不见」报成结论
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk", descriptors=[MAIN],
                       manifest=build_axml(permissions=[INTERNET]))
            new = _apk(td, "new.apk", descriptors=[MAIN],
                       manifest=b"not xml at all \x00\x01")
            d = diff_apks(old, new, SDKS)
            self.assertFalse(d.permissions_known)
            self.assertIn("权限清单不完整", diff_to_markdown(d))
            self.assertFalse(json.loads(diff_to_json(d))["permissions_known"])

    def test_json_structure(self):
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk", descriptors=[MAIN],
                       manifest=build_axml(permissions=[INTERNET]))
            new = _apk(td, "new.apk", descriptors=[MAIN, PANGLE],
                       manifest=build_axml(permissions=[INTERNET, FINE_LOC]),
                       extra_strings=["https://ads.example.com/"])
            out = json.loads(diff_to_json(diff_apks(old, new, SDKS)))
            self.assertTrue(out["has_changes"])
            self.assertEqual(out["added_sdks"][0]["id"], "pangle")
            self.assertEqual(out["sensitive_permissions_added"], [FINE_LOC])
            self.assertEqual(out["domains_added"], ["ads.example.com"])
            self.assertIn("location", out["new_data_types"])

    def test_unknown_prefix_added(self):
        # 数据集里没有的包成片出现，新版才有 -> 单独报
        mystery = [f"Lcom/mystery/sdk/Thing{i};" for i in range(4)]
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk", descriptors=[MAIN],
                       manifest=build_axml())
            new = _apk(td, "new.apk", descriptors=[MAIN] + mystery,
                       manifest=build_axml())
            d = diff_apks(old, new, SDKS)
            self.assertIn("com.mystery.sdk",
                          [c["prefix"] for c in d.unknown_added])
            self.assertTrue(d.has_changes)


class TestDiffCli(unittest.TestCase):
    def _pair(self, td):
        old = _apk(td, "old.apk", descriptors=[MAIN],
                   manifest=build_axml())
        new = _apk(td, "new.apk", descriptors=[MAIN, PANGLE],
                   manifest=build_axml(permissions=[FINE_LOC]))
        return old, new

    def test_cli_diff_and_fail_on_change(self):
        with TemporaryDirectory() as td:
            old, new = self._pair(td)
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(main(["diff", str(old), str(new)]), 0)
            self.assertIn("新增 SDK", buf.getvalue())
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["diff", str(old), str(new), "--fail-on-change"]), 1)
                # 同一个包跟自己比，没变化，门禁不红
                self.assertEqual(
                    main(["diff", str(old), str(old), "--fail-on-change"]), 0)

    def test_cli_diff_json(self):
        with TemporaryDirectory() as td:
            old, new = self._pair(td)
            buf = io.StringIO()
            with redirect_stdout(buf):
                main(["diff", str(old), str(new), "--format", "json"])
            self.assertEqual(json.loads(buf.getvalue())["added_sdks"][0]["id"],
                             "pangle")

    def test_cli_diff_missing_file_exit_2(self):
        self.assertEqual(main(["diff", "/nonexistent/old.apk",
                               "/nonexistent/new.apk"]), 2)

    def test_cli_diff_output_refuses_to_overwrite_input(self):
        with TemporaryDirectory() as td:
            old, new = self._pair(td)
            before = new.read_bytes()
            self.assertEqual(
                main(["diff", str(old), str(new), "-o", str(new)]), 2)
            self.assertEqual(new.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
