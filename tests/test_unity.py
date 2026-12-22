"""Unity 工程扫描：UPM manifest/lock、embedded 包、EDM4U。

游戏那边国产 SDK 两条路：UPM 包写在 Packages/manifest.json，
C# 插件配 EDM4U 的 *Dependencies.xml 打包时拉原生 SDK。
以前丢 Unity 工程进来这两份都不认。git 依赖 URL 里可能
带 token，证据里不许抄原文。
"""

import io
import json
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (
    find_unity_files, load_dataset, scan_any_detailed,
    scan_unity_detailed, unity_file_kind,
)
from cn_sdk_atlas.cli import main
from tests.apkutil import build_elf

SDKS = load_dataset()

MANIFEST = json.dumps({
    "dependencies": {
        "com.unity.ugui": "2.0.0",
        "com.unity.modules.androidjni": "1.0.0",
        "cn.jiguang.jpush": "5.0.0",
        "com.umeng.push": "7.0.0",
        "com.amap.location": "6.0.0",
        "com.tencent.bugly":
            "https://secret-token@github.com/x/y.git#v2.5.9",
        "com.local.wechat": "file:../wechat-pkg",
    },
    "scopedRegistries": [{
        "name": "OpenUPM", "url": "https://package.openupm.com",
        "scopes": ["com.example"],
    }],
})

LOCK = json.dumps({
    "dependencies": {
        "com.unity.ugui": {
            "version": "2.0.0", "depth": 0, "source": "registry",
            "dependencies": {}, "url": "https://packages.unity.com",
        },
        "cn.jiguang.jpush": {
            "version": "5.0.0", "depth": 0, "source": "registry",
            "dependencies": {"cn.jiguang.jcore": "5.0.0"},
        },
        "com.tencent.bugly": {
            "version": "2.5.9", "depth": 1, "source": "git",
            "dependencies": {},
        },
    },
})

EDM4U = """<?xml version="1.0" encoding="utf-8"?>
<dependencies>
  <androidPackages>
    <androidPackage spec="cn.jiguang.sdk:jpush:5.2.0">
      <repositories>
        <repository>https://repo1.maven.org/maven2/</repository>
      </repositories>
    </androidPackage>
    <androidPackage spec="com.umeng.umsdk:common:9.6.0" />
    <androidPackage spec="com.google.android.gms:play-services-base:18.0.0" />
  </androidPackages>
  <iosPods>
    <iosPod name="Bugly" version="~&gt; 2.5" minTargetSdk="12.0" />
    <iosPod name="UMCommon" version="7.5.0" />
    <iosPod name="SDWebImage" version="5.0" />
  </iosPods>
</dependencies>
"""


def class_bytes():
    return b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 32


def bugly_aar(path: Path):
    jar = io.BytesIO()
    with zipfile.ZipFile(jar, "w") as zf:
        zf.writestr("com/tencent/bugly/crashreport/CrashReport.class",
                    class_bytes())
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("classes.jar", jar.getvalue())
        zf.writestr("jni/arm64-v8a/libBugly.so", build_elf())
    return path


class UnityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def ids(self, result):
        return {m.sdk["id"]: m for m in result.matches}

    def test_manifest_brand_and_combos(self):
        p = self.write("Packages/manifest.json", MANIFEST)
        got = self.ids(scan_unity_detailed(p, SDKS))
        self.assertEqual(got["jpush"].confidence, "high")
        self.assertEqual(got["jpush"].version, "5.0.0")
        # umeng+push 分到推送，amap+location 分到定位
        self.assertIn("umeng-push", got)
        self.assertNotIn("umeng-analytics", got)
        self.assertIn("amap-location", got)
        self.assertNotIn("amap", got)
        # Unity 自带包不报
        self.assertEqual(
            set(got), {"jpush", "umeng-push", "amap-location",
                       "bugly", "wechat"})

    def test_git_url_never_in_evidence(self):
        p = self.write("Packages/manifest.json", MANIFEST)
        got = self.ids(scan_unity_detailed(p, SDKS))
        ev = " ".join(got["bugly"].evidence)
        self.assertIn("(git)", ev)
        self.assertNotIn("secret-token", ev)
        self.assertIsNone(got["bugly"].version)
        ev = " ".join(got["wechat"].evidence)
        self.assertIn("(file)", ev)
        self.assertNotIn("../wechat-pkg", ev)

    def test_substring_brand_only_medium(self):
        # myjpushwrapper 只是子串沾边；但 manifest 里同时有
        # 真 jpush 包，合并后 jpush 是 high。单独扫才 medium
        p = self.write("Packages/manifest.json", json.dumps(
            {"dependencies": {"com.example.myjpushwrapper": "0.1.0"}}))
        got = self.ids(scan_unity_detailed(p, SDKS))
        self.assertEqual(got["jpush"].confidence, "medium")
        self.assertIn("upm-name:", got["jpush"].evidence[0])

    def test_lock_transitive_and_source(self):
        p = self.write("Packages/packages-lock.json", LOCK)
        got = self.ids(scan_unity_detailed(p, SDKS))
        self.assertEqual(got["jpush"].version, "5.0.0")
        self.assertNotIn("transitive",
                         " ".join(got["jpush"].evidence))
        self.assertEqual(got["bugly"].version, "2.5.9")
        ev = " ".join(got["bugly"].evidence)
        self.assertIn("transitive", ev)
        self.assertIn("git", ev)

    def test_embedded_package(self):
        p = self.write("Packages/com.tencent.bugly/package.json",
                       json.dumps({
                           "name": "com.tencent.bugly",
                           "version": "2.5.9",
                           "displayName": "Bugly",
                           "dependencies": {
                               "cn.jiguang.jpush": "5.0.0"},
                       }))
        # 单扫走 scan_any 也得认 embedded，不能当 npm 包扫
        got = self.ids(scan_any_detailed(p, SDKS))
        self.assertEqual(got["bugly"].version, "2.5.9")
        self.assertIn("embedded",
                      " ".join(got["bugly"].evidence))
        self.assertIn("transitive",
                      " ".join(got["jpush"].evidence))

    def test_edm4u_coords_and_pods(self):
        p = self.write("Assets/JPush/Editor/JPushDependencies.xml",
                       EDM4U)
        got = self.ids(scan_unity_detailed(p, SDKS))
        self.assertEqual(got["jpush"].confidence, "high")
        self.assertEqual(got["jpush"].version, "5.2.0")
        self.assertIn("edm4u:cn.jiguang.sdk:jpush@5.2.0",
                      got["jpush"].evidence)
        # 友盟 common / UMCommon 是共用件，只给 medium
        self.assertEqual(got["umeng-analytics"].confidence,
                         "medium")
        # Bugly pod 约束版本不编确切版本，UMCommon 的
        # 确切版本跟它走（同一个 SDK 只有一个版本时）
        self.assertEqual(got["bugly"].confidence, "high")
        self.assertIsNone(got["bugly"].version)
        self.assertNotIn("gdt", got)

    def test_edm4u_doctype_rejected(self):
        p = self.write("XDependencies.xml",
                       '<?xml version="1.0"?>\n'
                       '<!DOCTYPE d [<!ENTITY x "y">]>\n'
                       "<dependencies><iosPods>"
                       '<iosPod name="Bugly" />'
                       "</iosPods></dependencies>")
        with self.assertRaises(ValueError):
            scan_unity_detailed(p, SDKS)

    def test_not_unity_files_rejected(self):
        p = self.write("manifest.json",
                       json.dumps({"name": "my pwa",
                                   "icons": []}))
        self.assertIsNone(unity_file_kind(p))
        with self.assertRaises(ValueError):
            scan_unity_detailed(p, SDKS)
        p = self.write("RandomDependencies.xml",
                       "<dependencies><foo /></dependencies>")
        with self.assertRaises(ValueError):
            scan_unity_detailed(p, SDKS)

    def test_renamed_manifest_sniffed(self):
        p = self.write("upm-deps.json", MANIFEST)
        got = self.ids(scan_any_detailed(p, SDKS))
        self.assertIn("jpush", got)

    def test_project_dir_merges_and_skips_library(self):
        self.write("Packages/manifest.json", MANIFEST)
        self.write("Assets/JPush/Editor/JPushDependencies.xml",
                   EDM4U)
        self.write("Packages/com.tencent.bugly/package.json",
                   json.dumps({"name": "com.tencent.bugly",
                               "version": "2.5.9"}))
        # Library/PackageCache 是生成缓存：里面的 aar 和
        # package.json 不该跟 manifest 重复报
        bugly_aar(self.dir / "Library/PackageCache"
                  / "com.tencent.bugly@2.5.9/Plugins/bugly.aar")
        self.write("Library/PackageCache/com.tencent.bugly@2.5.9"
                   "/package.json",
                   json.dumps({"name": "com.tencent.bugly",
                               "version": "2.5.9",
                               "dependencies": {}}))
        # Assets/Plugins 里的本体照样合并
        bugly_aar(self.dir / "Assets/Plugins/Android/bugly.aar")

        files = find_unity_files(self.dir)
        self.assertEqual(len(files), 3)
        result = scan_any_detailed(self.dir, SDKS)
        got = self.ids(result)
        self.assertIn("jpush", got)
        self.assertIn("bugly", got)
        ev = " ".join(got["bugly"].evidence)
        self.assertIn("bugly.aar", ev)  # Assets 本体合并了
        # 缓存那份没进来：包名证据只出现一次
        self.assertEqual(
            ev.count("package:com.tencent.bugly (bugly.aar)"), 1)
        self.assertEqual(result.kind, "lockfile")

    def test_cli_scan_unity_project(self):
        self.write("Packages/manifest.json", MANIFEST)
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["scan", str(self.dir),
                         "--format", "json"])
        self.assertEqual(code, 0)
        doc = json.loads(out.getvalue())
        ids = {m["id"] for m in doc}
        self.assertIn("jpush", ids)
        self.assertIn("bugly", ids)


if __name__ == "__main__":
    unittest.main()
