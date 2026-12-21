import io
import json
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas.detector import load_dataset, scan_apk, to_json, to_markdown

ROOT = Path(__file__).resolve().parent.parent
SDKS = load_dataset(ROOT / "data" / "sdks.json")


def make_apk(path: Path, dex_text: bytes = b"", manifest_text: bytes = b"", sos=()):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("classes.dex", dex_text)
        zf.writestr("AndroidManifest.xml", manifest_text)
        for so in sos:
            zf.writestr(f"lib/arm64-v8a/{so}", b"\x7fELF fake")


class TestScan(unittest.TestCase):
    def scan(self, **kw):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, **kw)
            return scan_apk(apk, SDKS)

    def test_package_prefix_slash_form(self):
        # dex 里真实长这样
        matches = self.scan(dex_text=b"Lcom/umeng/analytics/MobclickAgent;\x00Lcn/jpush/android/api/JPushInterface;")
        ids = {m.sdk["id"] for m in matches}
        self.assertIn("umeng-analytics", ids)
        self.assertIn("jpush", ids)

    def test_so_and_meta_evidence(self):
        manifest = "JPUSH_APPKEY".encode("utf-16-le")  # 二进制 manifest 常见编码
        matches = self.scan(manifest_text=manifest, sos=["libBugly.so"])
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertIn("bugly", by_id)
        self.assertEqual(by_id["bugly"].confidence, "medium")  # 只有 .so
        self.assertTrue(any(e.startswith("meta:") for e in by_id["jpush"].evidence))

    def test_shared_meta_key_no_false_positive(self):
        # 装了友盟统计（包名+UMENG_APPKEY），不该把友盟推送也报出来
        manifest = "UMENG_APPKEY".encode("utf-16-le")
        matches = self.scan(
            dex_text=b"Lcom/umeng/analytics/MobclickAgent;", manifest_text=manifest
        )
        ids = {m.sdk["id"] for m in matches}
        self.assertIn("umeng-analytics", ids)
        self.assertNotIn("umeng-push", ids)

    def test_libsqlite_alone_is_not_rongcloud(self):
        # 回归：融云曾挂 libsqlite.so，带 sqlite 的 App 全误报
        matches = self.scan(sos=["libsqlite.so"])
        self.assertNotIn("rongcloud", {m.sdk["id"] for m in matches})

    def test_amap_versioned_so_glob(self):
        # 高德 .so 带版本号，任意版本都该命中
        for so in ("libAMapSDK_MAP_v7_9_0.so", "libAMapSDK_MAP_v10_1_2.so"):
            matches = self.scan(sos=[so])
            by_id = {m.sdk["id"]: m for m in matches}
            self.assertIn("amap", by_id, so)
            self.assertIn(f"so:{so}", by_id["amap"].evidence)

    def test_umeng_push_unique_meta_key_not_filtered(self):
        # 回归：统计有包名实锤 + 推送独有 UMENG_MESSAGE_SECRET 命中，
        # 推送是真装了，不能被共用 key 的过滤逻辑误删
        manifest = "UMENG_APPKEY\x00UMENG_MESSAGE_SECRET".encode("utf-16-le")
        matches = self.scan(
            dex_text=b"Lcom/umeng/analytics/MobclickAgent;", manifest_text=manifest
        )
        ids = {m.sdk["id"] for m in matches}
        self.assertIn("umeng-analytics", ids)
        self.assertIn("umeng-push", ids)

    def test_hardening_warning_in_markdown(self):
        matches = self.scan(sos=["libjiagu.so"])
        self.assertIn("加固", to_markdown(matches, "app.apk"))

    def test_empty_apk_no_matches(self):
        self.assertEqual(self.scan(dex_text=b"Lcom/example/myapp/MainActivity;"), [])

    def test_markdown_and_json_output(self):
        matches = self.scan(dex_text=b"Lcom/tencent/bugly/crashreport/CrashReport;")
        md = to_markdown(matches, "app.apk")
        self.assertIn("| SDK |", md)
        self.assertIn("Bugly", md)
        payload = json.loads(to_json(matches))
        self.assertEqual(payload[0]["id"], "bugly")
        self.assertEqual(payload[0]["confidence"], "high")  # 包名命中
        # privacy.qq.com 是厂商门户不是 SDK 专属页，json 里也要如实标
        self.assertEqual(payload[0]["privacy_url_scope"], "portal")

    def test_markdown_empty(self):
        self.assertIn("No known", to_markdown([]))


    def test_package_prefix_boundary(self):
        # 子串不算：com.kwaishou 不是 com.kwai，裸包名字符串也不算装了
        matches = self.scan(dex_text=b"Lcom/kwaishou/video/Main;\x00com.umeng.analytics\x00see com.tencent.bugly docs")
        ids = {m.sdk["id"] for m in matches}
        self.assertNotIn("kuaishou-ads", ids)
        self.assertNotIn("umeng-analytics", ids)
        self.assertNotIn("bugly", ids)

    def test_dotted_class_name_hit(self):
        matches = self.scan(dex_text=b"com.umeng.analytics.MobclickAgent")
        self.assertIn("umeng-analytics", {m.sdk["id"] for m in matches})

    def test_shared_meta_only_is_low_candidate(self):
        # 只有 JPUSH_APPKEY：极光三兄弟无法区分，标 low 候选别整组断言
        manifest = "JPUSH_APPKEY".encode("utf-16-le")
        matches = self.scan(manifest_text=manifest)
        self.assertTrue(matches)
        for m in matches:
            self.assertEqual(m.confidence, "low", m.sdk["id"])
            self.assertTrue(any(e.startswith("meta-shared:") for e in m.evidence))
        self.assertIn("候选", to_markdown(matches, "app.apk"))


if __name__ == "__main__":
    unittest.main()
