import json
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas.detector import (
    load_dataset, scan_apk, scan_apk_detailed, to_declaration, to_json,
    to_markdown,
)
from tests.apkutil import build_axml, build_dex, build_elf, make_apk

ROOT = Path(__file__).resolve().parent.parent
SDKS = load_dataset(ROOT / "data" / "sdks.json")


class TestScan(unittest.TestCase):
    def scan(self, **kw):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, **kw)
            return scan_apk(apk, SDKS)

    def test_package_prefix_slash_form(self):
        # 真实 dex：描述符长 32+ 时 uleb128 长度前缀是可打印 ASCII，
        # 旧的字符串扫描会粘连漏报，类型表解析不能漏
        matches = self.scan(descriptors=[
            "Lcom/umeng/analytics/MobclickAgent;",
            "Lcn/jpush/android/api/JPushInterface;",
            "Lcom/tencent/bugly/crashreport/CrashReport;",
        ])
        ids = {m.sdk["id"] for m in matches}
        self.assertTrue({"umeng-analytics", "jpush", "bugly"} <= ids)

    def test_string_constant_is_not_evidence(self):
        # 字符串常量里写个类名不算装了 SDK，只认 type_ids
        matches = self.scan(
            descriptors=["Lcom/example/myapp/MainActivity;"],
            extra_strings=["Lcom/umeng/analytics/MobclickAgent;",
                           "com.tencent.bugly.CrashReport"])
        ids = {m.sdk["id"] for m in matches}
        self.assertNotIn("umeng-analytics", ids)
        self.assertNotIn("bugly", ids)

    def test_fake_dex_ignored(self):
        matches = self.scan(dex_blob=b"Lcom/umeng/analytics/MobclickAgent;\x00")
        self.assertNotIn("umeng-analytics", {m.sdk["id"] for m in matches})
        self.assertTrue(any("不是合法 dex" in w for w in matches.warnings))

    def test_so_and_meta_evidence(self):
        manifest = build_axml(["JPUSH_APPKEY"])
        matches = self.scan(manifest=manifest, sos=["libBugly.so"])
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertIn("bugly", by_id)
        self.assertEqual(by_id["bugly"].confidence, "medium")  # 只有 .so
        self.assertTrue(any(e.startswith("meta:") for e in by_id["jpush"].evidence))

    def test_fake_so_not_evidence(self):
        # 0 字节空 .so、assets 里塞的、abi 对不上的，都不算
        matches = self.scan(sos=[
            ("lib/arm64-v8a/libBugly.so", b""),
            ("assets/libBugly.so", build_elf()),
            ("lib/arm64-v8a/liblocSDK8.so", build_elf(machine=62)),  # x86_64 塞 arm64 目录
        ])
        ids = {m.sdk["id"] for m in matches}
        self.assertNotIn("bugly", ids)
        self.assertNotIn("baidu-location", ids)

    def test_shared_meta_key_no_false_positive(self):
        # 装了友盟统计（包名+UMENG_APPKEY）：友盟推送只靠共用 key，
        # 不能当确认的报，但也不能直接滤掉——真共存时推送 dex 被
        # 混淆就只剩这个 key。降 low 候选隔离展示。
        matches = self.scan(
            descriptors=["Lcom/umeng/analytics/MobclickAgent;"],
            manifest=build_axml(["UMENG_APPKEY"]))
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertEqual(by_id["umeng-analytics"].confidence, "high")
        self.assertEqual(by_id["umeng-push"].confidence, "low")
        decl = to_declaration(matches, "app.apk")
        main, _, _tail = decl.partition("待人工确认")
        self.assertNotIn("友盟推送", main)

    def test_libsqlite_alone_is_not_rongcloud(self):
        matches = self.scan(sos=["libsqlite.so"])
        self.assertNotIn("rongcloud", {m.sdk["id"] for m in matches})

    def test_amap_versioned_so_glob(self):
        for so in ("libAMapSDK_MAP_v7_9_0.so", "libAMapSDK_MAP_v10_1_2.so"):
            matches = self.scan(sos=[so])
            by_id = {m.sdk["id"]: m for m in matches}
            self.assertIn("amap", by_id, so)
            self.assertIn(f"so:{so}", by_id["amap"].evidence)

    def test_umeng_push_unique_meta_key_not_filtered(self):
        # 统计有包名实锤 + 推送独有 UMENG_MESSAGE_SECRET，推送是真装了
        matches = self.scan(
            descriptors=["Lcom/umeng/analytics/MobclickAgent;"],
            manifest=build_axml(["UMENG_APPKEY", "UMENG_MESSAGE_SECRET"]))
        ids = {m.sdk["id"] for m in matches}
        self.assertIn("umeng-analytics", ids)
        self.assertIn("umeng-push", ids)

    def test_unique_meta_key_disambiguates_siblings(self):
        # JPUSH_CHANNEL 只有极光推送有：推送实锤；统计/认证只靠共用
        # key 降 low 候选（可能真共存，别直接滤没了）
        matches = self.scan(manifest=build_axml(["JPUSH_APPKEY", "JPUSH_CHANNEL"]))
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertEqual(by_id["jpush"].confidence, "medium")
        self.assertEqual(by_id["janalytics"].confidence, "low")
        self.assertEqual(by_id["jiguang-verify"].confidence, "low")

    def test_so_confirmed_sibling_demotes_shared_key(self):
        # 百度地图靠 .so 实锤 + 共用 key：百度定位只靠共用 key，
        # 降 low 候选，不能 medium 进申报正式清单
        matches = self.scan(
            manifest=build_axml(["com.baidu.lbsapi.API_KEY"]),
            sos=["libBaiduMapSDK_base.so"])
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertEqual(by_id["baidu-map"].confidence, "high")  # so+meta
        self.assertIn("双证据", by_id["baidu-map"].confidence_label)
        self.assertEqual(by_id["baidu-location"].confidence, "low")
        decl = to_declaration(matches, "app.apk")
        main, _, _tail = decl.partition("待人工确认")
        self.assertNotIn("百度定位", main)

    def test_generic_meta_key_alone_is_low(self):
        # PUSH_APPID 名字太泛，单独出现不能断言装了个推
        matches = self.scan(manifest=build_axml(["PUSH_APPID"]))
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertEqual(by_id["getui"].confidence, "low")
        # 三个泛名 key 凑齐也不行：自有推送配置一样会这么起名
        matches = self.scan(manifest=build_axml(
            ["PUSH_APPID", "PUSH_APPKEY", "PUSH_APPSECRET"]))
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertEqual(by_id["getui"].confidence, "low")

    def test_manifest_component_class_scan(self):
        # dex 混淆了、Manifest 组件类名还在（utf8 池 + 长类名）：
        # 但 dex 里没有任何这个包的类，组件证据只能给 medium
        # （手写一条假 service 就能凑，split/加固也长这样）
        manifest = build_axml([
            "com.example.myapp",
            "cn.jpush.android.service.PushService",
            "com.umeng.message.UmengMessageBootReceiver",
        ], utf8=True)
        matches = self.scan(
            descriptors=["La/a;", "Lb/b;"], manifest=manifest)
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertIn("jpush", by_id)
        self.assertIn("umeng-push", by_id)
        self.assertEqual(by_id["jpush"].confidence, "medium")
        self.assertIn("Manifest 组件", by_id["jpush"].confidence_label)

    def test_plain_xml_manifest(self):
        manifest = b'''<?xml version="1.0"?>
        <manifest xmlns:android="http://schemas.android.com/apk/res/android"
            package="com.example.myapp">
          <application>
            <service android:name="cn.jpush.android.service.PushService"/>
            <meta-data android:name="JPUSH_APPKEY" android:value="x"/>
          </application>
        </manifest>'''
        matches = self.scan(manifest=manifest)
        self.assertIn("jpush", {m.sdk["id"] for m in matches})

    def test_obfuscation_warning(self):
        descs = [f"La{i%7}/{'abcdefghij'[i%10]};" for i in range(40)]
        matches = self.scan(descriptors=descs)
        self.assertTrue(any("混淆" in w for w in matches.warnings))
        self.assertIn("混淆", to_markdown(matches, "app.apk"))

    def test_zip_bomb_dex_skipped(self):
        # 200MiB 全零 dex 压进 APK 只有几百 K，不能解进内存
        with TemporaryDirectory() as td:
            apk = Path(td) / "bomb.apk"
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("classes.dex", b"\x00" * (200 * 1024 * 1024))
                zf.writestr("AndroidManifest.xml", build_axml(["JPUSH_APPKEY"]))
            result = scan_apk_detailed(apk, SDKS)
        self.assertTrue(any("跳过" in w for w in result.warnings))
        # bomb 条目跳过不连累 manifest 扫描
        self.assertIn("jpush", {m.sdk["id"] for m in result.matches})

    def test_assets_fake_dex_and_manifest_ignored(self):
        matches = self.scan(
            descriptors=["Lcom/example/Main;"],
            extra={"assets/classes2.dex": build_dex(
                       ["Lcom/umeng/analytics/MobclickAgent;"]),
                   "assets/AndroidManifest.xml": build_axml(["JPUSH_APPKEY"])})
        ids = {m.sdk["id"] for m in matches}
        self.assertNotIn("umeng-analytics", ids)
        self.assertNotIn("jpush", ids)

    def test_hardening_warning_in_markdown(self):
        matches = self.scan(sos=["libjiagu.so"])
        self.assertIn("加固", to_markdown(matches, "app.apk"))

    def test_empty_apk_no_matches(self):
        matches = self.scan(descriptors=["Lcom/example/myapp/MainActivity;"])
        self.assertEqual(matches, [])
        # 未检测到要提醒混淆漏报，不能给人「肯定没集成」的错觉
        self.assertIn("混淆", to_markdown(matches, "app.apk"))

    def test_markdown_and_json_output(self):
        matches = self.scan(
            descriptors=["Lcom/tencent/bugly/crashreport/CrashReport;"])
        md = to_markdown(matches, "app.apk")
        self.assertIn("| SDK |", md)
        self.assertIn("Bugly", md)
        payload = json.loads(to_json(matches))
        if isinstance(payload, dict):  # 有警告时包一层
            payload = payload["matches"]
        self.assertEqual(payload[0]["id"], "bugly")
        self.assertEqual(payload[0]["confidence"], "high")
        self.assertEqual(payload[0]["privacy_url_scope"], "portal")

    def test_declaration_injection_escaped(self):
        # apk 名/字段里塞换行+竖线不能伪造申报行
        matches = self.scan(
            descriptors=["Lcom/tencent/bugly/crashreport/CrashReport;"])
        evil = "app.apk\n| 假SDK | 假厂商 | x | y | z | high |"
        decl = to_declaration(matches, evil)
        self.assertNotIn("\n| 假SDK", decl)
        md = to_markdown(matches, evil)
        self.assertNotIn("\n| 假SDK", md)

    def test_package_prefix_boundary(self):
        matches = self.scan(descriptors=[
            "Lcom/kwaishou/video/Main;",
            "Lcom/umeng/analyticsx/Foo;",   # 前缀后不是 / 边界
        ], extra_strings=["com.umeng.analytics", "see com.tencent.bugly docs"])
        ids = {m.sdk["id"] for m in matches}
        self.assertNotIn("kuaishou-ads", ids)
        self.assertNotIn("umeng-analytics", ids)
        self.assertNotIn("bugly", ids)

    def test_shared_meta_only_is_low_candidate(self):
        # 只有 JPUSH_APPKEY：极光三兄弟无法区分，标 low 候选
        matches = self.scan(manifest=build_axml(["JPUSH_APPKEY"]))
        self.assertTrue(matches)
        for m in matches:
            self.assertEqual(m.confidence, "low", m.sdk["id"])
            self.assertTrue(any(e.startswith("meta-shared:") for e in m.evidence))
        self.assertIn("候选", to_markdown(matches, "app.apk"))


if __name__ == "__main__":
    unittest.main()
