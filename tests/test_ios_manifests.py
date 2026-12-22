"""iOS 声明清单：Podfile / Package.swift / Cartfile。

锁文件还没生成时靠声明认。约束不是确切版本，证据照实
写，version 只在精确 pin 时填；git URL 不进证据。
"""

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from cn_sdk_atlas import load_dataset
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.ios import scan_any_detailed, scan_lockfile_detailed

SDKS = load_dataset()

PODFILE = """source 'https://cdn.cocoapods.org/'
platform :ios, '13.0'
use_frameworks!

target 'MyApp' do
  pod 'JPush', '~> 5.0'
  pod 'UMCommon'
  pod 'UMShare/Social/WeChat', '7.1.0'
  pod 'Bugly', :path => '../Vendor/Bugly'
  pod 'Alamofire', '~> 5.8'
  # pod 'GTSDK'  # 注释掉的不算
  pod 'SensorsAnalyticsSDK',
      :git => 'https://secret-token@github.com/sensorsdata/sa-sdk-ios.git',
      :tag => '4.0.0'
end

target 'MyAppTests' do
  pod 'GTSDK'
end
"""

PACKAGE_SWIFT = """// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyApp",
    dependencies: [
        .package(url: "https://github.com/sensorsdata/sa-sdk-ios.git",
                 from: "4.0.0"),
        .package(url: "https://secret-token@github.com/rongcloud/rongcloud-im-ios-sdk.git",
                 .upToNextMinor(from: "5.0.0")),
        .package(url: "https://github.com/Alamofire/Alamofire.git",
                 from: "5.8.0"),
        .package(path: "../Vendor/Bugly"),
        .package(path: "../Vendor/SomeLocalThing"),
    ]
)
"""

CARTFILE = """github "sensorsdata/sa-sdk-ios" ~> 4.0
github "Alamofire/Alamofire" ~> 5.8
git "https://secret-token@github.com/rongcloud/rongcloud-im-ios-sdk.git" "main"
binary "https://example.com/Bugly.json" == 2.5.9
"""


class IosManifestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def by_id(self, result):
        return {m.sdk["id"]: m for m in result.matches}

    def test_podfile_decl(self):
        p = self.write("Podfile", PODFILE)
        result = scan_lockfile_detailed(p, SDKS)
        by_id = self.by_id(result)
        self.assertEqual(
            set(by_id),
            {"jpush", "umeng-analytics", "umeng-share",
             "bugly", "sensors", "getui"})
        jpush = by_id["jpush"]
        self.assertEqual(jpush.confidence, "high")
        self.assertIn("podfile:JPush@~>5.0", jpush.evidence)
        # 约束不是确切版本，不编
        self.assertIsNone(jpush.version)
        # 精确 pin 才填 version
        self.assertEqual(by_id["umeng-share"].version,
                         "7.1.0")
        # 本地 path pod 名字照样认
        self.assertTrue(any("(path)" in e
                            for e in by_id["bugly"].evidence))
        # UMCommon 共用基础库只给 medium
        self.assertEqual(by_id["umeng-analytics"].confidence,
                         "medium")
        # test target 里的只给 medium 并标出来
        getui = by_id["getui"]
        self.assertEqual(getui.confidence, "medium")
        self.assertTrue(any("test target" in e
                            for e in getui.evidence))
        # git URL 里的 token 不许进证据
        for m in result.matches:
            for e in m.evidence:
                self.assertNotIn("secret-token", e)
                self.assertNotIn("github.com", e)

    def test_package_swift_decl(self):
        p = self.write("Package.swift", PACKAGE_SWIFT)
        result = scan_lockfile_detailed(p, SDKS)
        by_id = self.by_id(result)
        self.assertEqual(set(by_id),
                         {"sensors", "rongcloud", "bugly"})
        self.assertIn(
            "package-swift:sensorsdata/sa-sdk-ios@from:4.0.0",
            by_id["sensors"].evidence)
        self.assertIsNone(by_id["sensors"].version)
        self.assertTrue(any("(path)" in e
                            for e in by_id["bugly"].evidence))
        # 认不出的本地 path 依赖要警告，不静默
        self.assertTrue(any("本地 path" in w
                            for w in result.warnings))
        for m in result.matches:
            for e in m.evidence:
                self.assertNotIn("secret-token", e)

    def test_package_swift_exact_and_branch(self):
        p = self.write("Package.swift", """// swift-tools-version:5.9
let package = Package(name: "X", dependencies: [
  .package(url: "https://github.com/sensorsdata/sa-sdk-ios.git", exact: "4.1.0"),
  .package(url: "https://github.com/rongcloud/rongcloud-im-ios-sdk.git", branch: "dev"),
])
""")
        by_id = self.by_id(scan_lockfile_detailed(p, SDKS))
        self.assertEqual(by_id["sensors"].version, "4.1.0")
        self.assertIsNone(by_id["rongcloud"].version)
        self.assertTrue(any("@branch:dev" in e for e in
                            by_id["rongcloud"].evidence))

    def test_cartfile_decl(self):
        p = self.write("Cartfile", CARTFILE)
        result = scan_lockfile_detailed(p, SDKS)
        by_id = self.by_id(result)
        self.assertEqual(set(by_id),
                         {"sensors", "rongcloud", "bugly"})
        self.assertIsNone(by_id["sensors"].version)
        self.assertEqual(by_id["bugly"].version, "2.5.9")
        for m in result.matches:
            for e in m.evidence:
                self.assertNotIn("secret-token", e)

    def test_garbage_refused(self):
        for name, text in [
                ("Podfile", "hello world\nfoo bar\n"),
                ("Package.swift", "hello world\n"),
                ("Cartfile", "hello world\n")]:
            p = self.write(name, text)
            with self.assertRaises(ValueError, msg=name):
                scan_lockfile_detailed(p, SDKS)

    def test_empty_but_valid_manifest(self):
        # 没接任何 pod 的 Podfile 是合法的，报空不报错
        p = self.write("Podfile",
                       "platform :ios, '13.0'\n"
                       "target 'MyApp' do\nend\n")
        result = scan_lockfile_detailed(p, SDKS)
        self.assertEqual(result.matches, [])

    def test_renamed_manifests_sniffed(self):
        p = self.write("ios-deps.txt", PODFILE)
        result = scan_any_detailed(p, SDKS)
        self.assertIn("jpush", self.by_id(result))
        p = self.write("swift-deps.txt", PACKAGE_SWIFT)
        result = scan_any_detailed(p, SDKS)
        self.assertIn("sensors", self.by_id(result))
        p = self.write("carthage-deps.txt", CARTFILE)
        result = scan_any_detailed(p, SDKS)
        self.assertIn("bugly", self.by_id(result))

    def test_directory_merges_decl_and_lock(self):
        self.write("app/Podfile", PODFILE)
        self.write("app/Podfile.lock", """PODS:
  - JPush (5.2.0)
  - JCore (5.2.0)

DEPENDENCIES:
  - JPush (~> 5.0)

SPEC CHECKSUMS:
  JPush: abc

PODFILE CHECKSUM: def

COCOAPODS: 1.14.0
""")
        result = scan_any_detailed(self.dir / "app", SDKS)
        jpush = self.by_id(result)["jpush"]
        # 声明和锁文件证据合并，确切版本来自锁文件
        self.assertTrue(any(e.startswith("podfile:")
                            for e in jpush.evidence))
        self.assertTrue(any(e.startswith("pod:")
                            for e in jpush.evidence))
        self.assertEqual(jpush.version, "5.2.0")

    def test_cli_scan_podfile(self):
        p = self.write("Podfile", PODFILE)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["scan", str(p)]), 0)
        self.assertIn("极光推送", out.getvalue())
        with redirect_stderr(io.StringIO()):
            bad = self.write("bad/Podfile", "???\n")
            self.assertEqual(main(["scan", str(bad)]), 2)


if __name__ == "__main__":
    unittest.main()
