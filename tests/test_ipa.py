"""iOS 本体扫描：ipa / app / xcframework / framework。

锁文件扫不到的那批：手动拖进工程的 xcframework、打好的
ipa。framework 名字照 ios.py 别名表认，但要验真 Mach-O，
空目录改名只能 medium，跟假 .so/假 class 一个口径。
"""

import io
import json
import plistlib
import struct
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (
    diff_apks, find_ios_binaries, ios_binary_kind, load_dataset,
    scan_any_detailed, scan_ios_binary, scan_ios_binary_detailed,
    to_cyclonedx, to_declaration, to_markdown, to_sarif,
)
from cn_sdk_atlas.cli import main

SDKS = load_dataset()


def macho():
    # mach_header_64 小端：magic + arm64 + dylib
    return struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6,
                       0, 0, 0, 0) + b"\x00" * 64


def fat_macho():
    return struct.pack(">II", 0xCAFEBABE, 2) + b"\x00" * 64


def plist(doc):
    return plistlib.dumps(doc)


def framework_entries(name, version=None, binary=None, ident=None,
                      privacy_domains=None):
    root = f"Payload/Demo.app/Frameworks/{name}.framework"
    entries = {f"{root}/{name}": macho() if binary is None else binary}
    doc = {"CFBundleExecutable": name,
           "CFBundleIdentifier": ident or f"org.cocoapods.{name}"}
    if version:
        doc["CFBundleShortVersionString"] = version
    entries[f"{root}/Info.plist"] = plist(doc)
    if privacy_domains is not None:
        entries[f"{root}/PrivacyInfo.xcprivacy"] = plist(
            {"NSPrivacyTracking": True,
             "NSPrivacyTrackingDomains": privacy_domains})
    return entries


def make_ipa(path, frameworks=(), usage=(), extra=None, skad=0):
    doc = {"CFBundleExecutable": "Demo",
           "CFBundleIdentifier": "com.example.demo"}
    for key in usage:
        doc[key] = "because"
    if skad:
        doc["SKAdNetworkItems"] = [
            {"SKAdNetworkIdentifier": f"id{i}.skadnetwork"}
            for i in range(skad)]
    entries = {"Payload/Demo.app/Info.plist": plist(doc),
               "Payload/Demo.app/Demo": macho()}
    for fw in frameworks:
        entries.update(fw)
    entries.update(extra or {})
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def write_framework(root: Path, name, version=None, binary=None):
    fw = root / f"{name}.framework"
    fw.mkdir(parents=True)
    (fw / name).write_bytes(macho() if binary is None else binary)
    doc = {"CFBundleExecutable": name,
           "CFBundlePackageType": "FMWK",
           "CFBundleIdentifier": f"org.cocoapods.{name}"}
    if version:
        doc["CFBundleShortVersionString"] = version
    (fw / "Info.plist").write_bytes(plist(doc))
    return fw


class IpaScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self, result):
        return {m.sdk["id"]: m for m in result.matches}

    def test_ipa_framework_version_privacy_and_usage(self):
        p = make_ipa(
            self.dir / "app.ipa",
            frameworks=[framework_entries(
                "Bugly", version="2.5.9",
                privacy_domains=["Tracker.Example.com"])],
            usage=["NSLocationWhenInUseUsageDescription",
                   "NSUserTrackingUsageDescription",
                   "NSCameraUsageDescription"],
            skad=2)
        r = scan_ios_binary_detailed(p, SDKS)
        self.assertEqual(r.kind, "iosbin")
        bugly = self.ids(r)["bugly"]
        self.assertEqual(bugly.confidence, "high")
        self.assertEqual(bugly.version, "2.5.9")
        self.assertIn("framework:Bugly@2.5.9 (PrivacyInfo.xcprivacy)",
                      bugly.evidence)
        self.assertEqual(r.domains, ["tracker.example.com"])
        self.assertTrue(r.permissions_known)
        self.assertIn("NSUserTrackingUsageDescription", r.permissions)
        self.assertTrue(any("SKAdNetworkItems" in w
                            for w in r.warnings))

    def test_shared_base_framework_is_medium(self):
        p = make_ipa(self.dir / "app.ipa",
                     frameworks=[framework_entries("UMCommon")])
        r = scan_any_detailed(p, SDKS)
        m = self.ids(r)["umeng-analytics"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("framework-shared:UMCommon", m.evidence)

    def test_fake_binary_name_only_medium(self):
        # 目录叫 Bugly、里面是假货：只能 medium，还要警告
        p = make_ipa(self.dir / "app.ipa", frameworks=[
            framework_entries("Bugly", binary=b"not a macho at all")])
        r = scan_ios_binary_detailed(p, SDKS)
        m = self.ids(r)["bugly"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("framework-name:Bugly", m.evidence)
        self.assertIsNone(m.version)
        self.assertTrue(any("没找到合法的" in w for w in r.warnings))

    def test_empty_framework_dir_name_only(self):
        p = make_ipa(self.dir / "app.ipa", extra={
            "Payload/Demo.app/Frameworks/JPush.framework/Info.plist":
                plist({"CFBundleExecutable": "JPush"})})
        r = scan_ios_binary_detailed(p, SDKS)
        self.assertEqual(self.ids(r)["jpush"].confidence, "medium")

    def test_renamed_framework_recovered_by_plist(self):
        # 目录改成 Vendor，可执行文件和 plist 还写着 Bugly
        entries = framework_entries("Bugly", version="2.5.9")
        renamed = {k.replace("Bugly.framework", "Vendor.framework"): v
                   for k, v in entries.items()}
        p = make_ipa(self.dir / "app.ipa", frameworks=[renamed])
        r = scan_ios_binary_detailed(p, SDKS)
        self.assertEqual(self.ids(r)["bugly"].confidence, "high")

    def test_bundle_id_prefix_match(self):
        # 名字全改了，bundle id 是厂商命名空间也认
        root = "Payload/Demo.app/Frameworks/Vendor.framework"
        p = make_ipa(self.dir / "app.ipa", extra={
            f"{root}/Vendor": macho(),
            f"{root}/Info.plist": plist(
                {"CFBundleExecutable": "Vendor",
                 "CFBundleIdentifier": "com.tencent.bugly.crash"})})
        r = scan_ios_binary_detailed(p, SDKS)
        m = self.ids(r)["bugly"]
        self.assertEqual(m.confidence, "high")
        self.assertIn("bundle-id:com.tencent.bugly.crash", m.evidence)

    def test_fat_macho_and_nested_framework(self):
        inner = ("Payload/Demo.app/PlugIns/Share.appex/Frameworks/"
                 "GTSDK.framework")
        p = make_ipa(self.dir / "app.ipa", extra={
            f"{inner}/GTSDK": fat_macho(),
            f"{inner}/Info.plist": plist(
                {"CFBundleExecutable": "GTSDK"}),
            "Payload/Demo.app/PlugIns/Share.appex/Info.plist": plist(
                {"CFBundleExecutable": "Share",
                 "NSPhotoLibraryUsageDescription": "pick"})})
        r = scan_ios_binary_detailed(p, SDKS)
        self.assertEqual(self.ids(r)["getui"].confidence, "high")
        # appex 的用途串也算权限，diff 时别漏
        self.assertIn("NSPhotoLibraryUsageDescription", r.permissions)

    def test_unmatched_framework_warned_swift_ignored(self):
        p = make_ipa(self.dir / "app.ipa",
                     frameworks=[framework_entries("MyLib")],
                     extra={"Payload/Demo.app/Frameworks/"
                            "libswiftCore.dylib": macho()})
        r = scan_ios_binary_detailed(p, SDKS)
        self.assertEqual(r.matches, [])
        self.assertTrue(any("MyLib" in w and "没匹配上" in w
                            for w in r.warnings))
        self.assertFalse(any("libswift" in w for w in r.warnings))

    def test_no_frameworks_warns_static_linked_invisible(self):
        p = make_ipa(self.dir / "app.ipa")
        r = scan_ios_binary_detailed(p, SDKS)
        self.assertTrue(any("静态链接" in w for w in r.warnings))
        md = to_markdown(r.matches, "app.ipa", r.warnings,
                         source_kind=r.kind)
        self.assertIn("静态链接进主二进制", md)

    def test_renamed_ipa_sniffed_and_apk_not_stolen(self):
        p = make_ipa(self.dir / "download.bin",
                     frameworks=[framework_entries("Bugly")])
        r = scan_any_detailed(p, SDKS)
        self.assertEqual(r.kind, "iosbin")
        self.assertIn("bugly", self.ids(r))
        # 有 dex 的 zip 是 apk，哪怕里面塞了 xcframework 目录
        from tests.apkutil import make_apk
        apk = self.dir / "app.apk"
        make_apk(apk, descriptors=["Lcom/example/Main;"],
                 extra={"assets/Bugly.xcframework/ios-arm64/"
                        "Bugly.framework/Bugly": macho()})
        self.assertEqual(scan_any_detailed(apk, SDKS).kind, "apk")

    def test_vendor_zip_with_xcframework(self):
        p = self.dir / "sdk-download.zip"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("Bugly.xcframework/Info.plist", plist(
                {"AvailableLibraries": []}))
            zf.writestr("Bugly.xcframework/ios-arm64/"
                        "Bugly.framework/Bugly", macho())
            zf.writestr("Bugly.xcframework/ios-arm64/"
                        "Bugly.framework/Info.plist",
                        plist({"CFBundleExecutable": "Bugly",
                               "CFBundleShortVersionString": "2.5.9"}))
        r = scan_any_detailed(p, SDKS)
        self.assertEqual(self.ids(r)["bugly"].version, "2.5.9")

    def test_not_an_ipa_raises(self):
        p = self.dir / "fake.ipa"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("hello.txt", "hi")
        with self.assertRaises(ValueError):
            scan_ios_binary_detailed(p, SDKS)


class BundleDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self, result):
        return {m.sdk["id"]: m for m in result.matches}

    def test_framework_dir(self):
        fw = write_framework(self.dir, "Bugly", version="2.5.9")
        r = scan_any_detailed(fw, SDKS)
        self.assertEqual(r.kind, "iosbin")
        self.assertEqual(self.ids(r)["bugly"].version, "2.5.9")
        # 本体没有用途串信息，别装作知道权限
        self.assertFalse(r.permissions_known)

    def test_xcframework_slices_merged(self):
        xc = self.dir / "Bugly.xcframework"
        for slice_name in ("ios-arm64", "ios-arm64_x86_64-simulator"):
            write_framework(xc / slice_name, "Bugly", version="2.5.9")
        (xc / "Info.plist").write_bytes(plist({"AvailableLibraries": [
            {"LibraryIdentifier": "ios-arm64",
             "LibraryPath": "Bugly.framework"}]}))
        r = scan_any_detailed(xc, SDKS)
        bugly = self.ids(r)["bugly"]
        self.assertEqual(bugly.confidence, "high")
        self.assertEqual(bugly.version, "2.5.9")
        self.assertEqual(len(bugly.evidence), 1)  # 两个 slice 去重

    def test_xcframework_static_lib_slice(self):
        xc = self.dir / "GTSDK.xcframework" / "ios-arm64"
        xc.mkdir(parents=True)
        (xc / "libGTSDK.a").write_bytes(b"!<arch>\n" + b"\x00" * 32)
        r = scan_any_detailed(self.dir / "GTSDK.xcframework", SDKS)
        m = self.ids(r)["getui"]
        self.assertEqual(m.confidence, "high")
        self.assertIn("static-lib:libGTSDK.a", m.evidence)

    def test_app_dir(self):
        app = self.dir / "Demo.app"
        (app / "Frameworks").mkdir(parents=True)
        write_framework(app / "Frameworks", "Bugly")
        (app / "Info.plist").write_bytes(plist(
            {"CFBundleExecutable": "Demo",
             "CFBundlePackageType": "APPL",
             "NSCameraUsageDescription": "scan"}))
        (app / "Demo").write_bytes(macho())
        r = scan_any_detailed(app, SDKS)
        self.assertIn("bugly", self.ids(r))
        self.assertEqual(r.permissions, ["NSCameraUsageDescription"])
        self.assertTrue(r.permissions_known)

    def test_standalone_static_lib(self):
        p = self.dir / "libGTSDK.a"
        p.write_bytes(b"!<arch>\n" + b"\x00" * 32)
        r = scan_any_detailed(p, SDKS)
        self.assertEqual(self.ids(r)["getui"].confidence, "high")
        fake = self.dir / "libBugly.a"
        fake.write_bytes(b"hello")
        r2 = scan_any_detailed(fake, SDKS)
        self.assertEqual(self.ids(r2)["bugly"].confidence, "medium")

    def test_project_dir_merges_lockfile_and_xcframework(self):
        (self.dir / "Podfile.lock").write_text(
            "PODS:\n  - JPush (5.2.0)\n\nDEPENDENCIES:\n"
            "  - JPush\n", encoding="utf-8")
        vendor = self.dir / "Vendor"
        vendor.mkdir()
        write_framework(vendor, "Bugly", version="2.5.9")
        # Pods 里的是生成物，锁文件已经报了，不重复扫
        write_framework(self.dir / "Pods", "GTSDK")
        r = scan_any_detailed(self.dir, SDKS)
        self.assertIn("jpush", self.ids(r))
        self.assertIn("bugly", self.ids(r))
        self.assertNotIn("getui", self.ids(r))
        self.assertTrue(any("Bugly.framework" in ev
                            for ev in self.ids(r)["bugly"].evidence))

    def test_find_ios_binaries_skips_bundle_internals(self):
        xc = self.dir / "Bugly.xcframework"
        write_framework(xc / "ios-arm64", "Bugly")
        found = find_ios_binaries(self.dir)
        self.assertEqual(found, [xc])
        self.assertEqual(ios_binary_kind("x.IPA"), "ipa")
        self.assertIsNone(ios_binary_kind("x.apk"))

    def test_scan_wrapper(self):
        fw = write_framework(self.dir, "Bugly")
        matches = scan_ios_binary(fw, SDKS)
        self.assertIn("bugly", {m.sdk["id"] for m in matches})


class IpaDiffAndOutputsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_diff_ipa_sdk_usage_and_tracking_domain(self):
        old = make_ipa(self.dir / "old.ipa",
                       frameworks=[framework_entries("Bugly")])
        new = make_ipa(
            self.dir / "new.ipa",
            frameworks=[framework_entries(
                "Bugly", version="2.6.0"),
                framework_entries(
                    "GTSDK",
                    privacy_domains=["push.example.com"])],
            usage=["NSLocationWhenInUseUsageDescription",
                   "NSUserTrackingUsageDescription"])
        d = diff_apks(old, new, SDKS)
        self.assertEqual([m.sdk["id"] for m in d.added], ["getui"])
        self.assertIn("NSUserTrackingUsageDescription",
                      d.permissions_added)
        self.assertTrue(d.permissions_known)
        self.assertEqual(d.domains_added, ["push.example.com"])
        from cn_sdk_atlas import diff_to_markdown
        md = diff_to_markdown(d)
        self.assertIn("敏感权限", md)
        self.assertIn("push.example.com", md)

    def test_diff_ipa_vs_xcframework_no_fake_permission_diff(self):
        ipa = make_ipa(self.dir / "app.ipa",
                       frameworks=[framework_entries("Bugly")],
                       usage=["NSCameraUsageDescription"])
        fw = write_framework(self.dir, "Bugly")
        d = diff_apks(fw, ipa, SDKS)
        # xcframework 那边根本没有用途串信息，不能报新增权限
        self.assertEqual(d.permissions_added, [])
        self.assertFalse(d.permissions_known)

    def test_declaration_sarif_sbom(self):
        p = make_ipa(self.dir / "app.ipa", frameworks=[
            framework_entries("Bugly", version="2.5.9"),
            framework_entries("UMCommon")])
        r = scan_ios_binary_detailed(p, SDKS)
        decl = to_declaration(r.matches, "app.ipa", r.warnings,
                              source_kind=r.kind)
        self.assertIn("Bugly", decl)
        self.assertIn("静态链接进主二进制", decl)
        sarif = json.loads(to_sarif(r.matches, "app.ipa", r.warnings))
        levels = {x["ruleId"]: x["level"]
                  for x in sarif["runs"][0]["results"]}
        self.assertEqual(levels["bugly"], "error")
        self.assertEqual(levels["umeng-analytics"], "warning")
        sbom = json.loads(to_cyclonedx(r.matches, "app.ipa",
                                       r.warnings))
        bugly = [c for c in sbom["components"]
                 if c["name"] == "Tencent Bugly"][0]
        self.assertEqual(bugly["version"], "2.5.9")

    def test_cli_scan_ipa_allow_and_fail_on(self):
        p = make_ipa(self.dir / "app.ipa",
                     frameworks=[framework_entries("Bugly")])
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["scan", str(p), "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("Bugly", out.getvalue())
        with redirect_stdout(io.StringIO()):
            code = main(["scan", str(p), "--fail-on", "high",
                         "--allow", "bugly"])
        self.assertEqual(code, 0)

    def test_cli_refuses_overwrite_inside_bundle(self):
        fw = write_framework(self.dir, "Bugly")
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            code = main(["scan", str(fw), "-o",
                         str(fw / "Info.plist")])
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite", err.getvalue())


if __name__ == "__main__":
    unittest.main()
