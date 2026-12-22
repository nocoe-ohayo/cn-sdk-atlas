"""源码 AndroidManifest.xml 扫描：打包前靠组件/meta-key 认。

源码 manifest 不是合并后的那份，依赖库带进来的不在
里面；tools:node="remove" 是明确删掉的，queries 里
查别人包名不是集成，这两样认了就是误报。
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cn_sdk_atlas import (coverage, diff_apks, load_dataset,
                          scan_manifest_detailed)
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.ios import scan_any_detailed
from cn_sdk_atlas.snapshot import load_snapshot

SDKS = load_dataset()

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools"
    package="com.example.app">
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.CAMERA"
        tools:node="remove"/>
    <queries>
        <package android:name="com.tencent.mm"/>
    </queries>
    <application android:name=".App">
        <activity android:name=".MainActivity"/>
        <service android:name="cn.jpush.android.service.PushService"/>
        <meta-data android:name="JPUSH_APPKEY" android:value="x"/>
        <meta-data android:name="UMENG_APPKEY" android:value="y"
            tools:node="remove"/>
        <!-- <service android:name="com.tencent.bugly.beta.BetaActivity"/> -->
    </application>
</manifest>
"""


def write(tmp, rel, text):
    p = Path(tmp) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


class TestSrcManifest(unittest.TestCase):
    def scan(self, text=MANIFEST, name="AndroidManifest.xml"):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(tmp, name, text)
            return scan_manifest_detailed(p, SDKS)

    def test_component_plus_meta_is_high(self):
        r = self.scan()
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertEqual(by_id["jpush"].confidence, "high")
        self.assertIn("manifest-src-class:cn.jpush.android",
                      by_id["jpush"].evidence)
        # 共用 key 的兄弟还是 low 候选，不跟着实锤
        self.assertEqual(by_id["janalytics"].confidence, "low")
        self.assertEqual(r.kind, "manifest")
        self.assertTrue(r.permissions_known)
        self.assertFalse(r.unknown_known)

    def test_remove_and_queries_and_comment_not_evidence(self):
        r = self.scan()
        ids = {m.sdk["id"] for m in r.matches}
        self.assertNotIn("umeng-analytics", ids)  # remove 的 key
        self.assertNotIn("bugly", ids)            # 注释里的
        self.assertNotIn("wechat", ids)           # queries 查的
        self.assertNotIn("android.permission.CAMERA",
                         r.permissions)
        self.assertIn("android.permission.INTERNET",
                      r.permissions)
        self.assertTrue(any("remove" in w for w in r.warnings))

    def test_component_alone_is_medium(self):
        text = MANIFEST.replace(
            '<meta-data android:name="JPUSH_APPKEY" '
            'android:value="x"/>', "")
        r = self.scan(text)
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertEqual(by_id["jpush"].confidence, "medium")
        self.assertIn("源码", by_id["jpush"].confidence_label)

    def test_disabled_component_marked(self):
        text = MANIFEST.replace(
            '<service android:name="cn.jpush.android.service.'
            'PushService"/>',
            '<service android:name="cn.jpush.android.service.'
            'PushService" android:enabled="false"/>')
        r = self.scan(text)
        ev = {m.sdk["id"]: m.evidence for m in r.matches}
        self.assertTrue(any("enabled=false" in e
                            for e in ev["jpush"]))

    def test_instrumentation_not_counted(self):
        text = MANIFEST.replace(
            "</application>",
            '</application>\n    <instrumentation '
            'android:name="com.tencent.bugly.Runner" '
            'android:targetPackage="com.example.app"/>')
        r = self.scan(text)
        self.assertNotIn("bugly",
                         {m.sdk["id"] for m in r.matches})

    def test_relative_component_resolved_by_package(self):
        text = MANIFEST.replace("package=\"com.example.app\"",
                                "package=\"cn.jpush.android\"")
        text = text.replace(
            'android:name="cn.jpush.android.service.PushService"',
            'android:name=".service.PushService"')
        r = self.scan(text)
        self.assertIn("jpush", {m.sdk["id"] for m in r.matches})

    def test_not_a_manifest_rejected(self):
        with self.assertRaises(ValueError):
            self.scan("<project></project>")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "AndroidManifest.xml"
            p.write_bytes(b"\x03\x00\x08\x00" + b"\x00" * 64)
            with self.assertRaises(ValueError):
                scan_manifest_detailed(p, SDKS)

    def test_renamed_manifest_sniffed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(tmp, "manifest-copy.xml", MANIFEST)
            r = scan_any_detailed(p, SDKS)
            self.assertEqual(r.kind, "manifest")

    def test_directory_merges_and_skips_build_and_test(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "app/src/main/AndroidManifest.xml",
                  MANIFEST)
            write(tmp, "app/build/intermediates/AndroidManifest.xml",
                  MANIFEST.replace("cn.jpush.android",
                                   "com.tencent.bugly"))
            write(tmp, "app/src/androidTest/AndroidManifest.xml",
                  MANIFEST.replace("cn.jpush.android",
                                   "com.tencent.bugly"))
            r = scan_any_detailed(tmp, SDKS)
            ids = {m.sdk["id"] for m in r.matches}
            self.assertIn("jpush", ids)
            self.assertNotIn("bugly", ids)
            ev = [e for m in r.matches for e in m.evidence]
            self.assertTrue(any("main/AndroidManifest.xml" in e
                                for e in ev))

    def test_diff_two_manifests_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = write(tmp, "old/AndroidManifest.xml", MANIFEST)
            new = write(tmp, "new/AndroidManifest.xml",
                        MANIFEST.replace(
                            "android.permission.INTERNET",
                            "android.permission.ACCESS_FINE_LOCATION"))
            d = diff_apks(old, new, SDKS)
            self.assertEqual(
                d.permissions_added,
                ["android.permission.ACCESS_FINE_LOCATION"])
            self.assertTrue(d.permissions_known)

    def test_snapshot_roundtrip_keeps_kind(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(tmp, "app/src/main/AndroidManifest.xml",
                      MANIFEST)
            out = Path(tmp) / "baseline.json"
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                rc = main(["scan", str(p), "--format", "json",
                           "--permissions", "-o", str(out)])
            self.assertEqual(rc, 0)
            doc = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(doc["source_kind"], "manifest")
            snap = load_snapshot(out, SDKS)
            self.assertEqual(snap.snapshot_source_kind,
                             "manifest")

    def test_cli_permission_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(tmp, "AndroidManifest.xml", MANIFEST)
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                rc = main(["scan", str(p),
                           "--forbid-permission",
                           "android.permission.INTERNET"])
            self.assertEqual(rc, 1)

    def test_coverage_mentions_surface(self):
        sdk = next(s for s in SDKS if s["id"] == "jpush")
        cov = coverage(sdk)
        self.assertIn("androidmanifest 源码", cov)
        self.assertIn("cn.jpush.android",
                      cov["androidmanifest 源码"])


if __name__ == "__main__":
    unittest.main()
