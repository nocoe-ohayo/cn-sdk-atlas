"""Xcode 工程 project.pbxproj 扫描。

SPM 依赖用 Xcode 界面加的，声明只在 pbxproj 里；
手动拖的 framework 也只留个文件引用。URL 里的 token
不许进证据，系统 framework 不算，test target 独占
的和没挂 build phase 的引用要标出来。
"""

import tempfile
import unittest
from pathlib import Path

from cn_sdk_atlas import load_dataset, scan_pbxproj_detailed
from cn_sdk_atlas.ios import scan_any_detailed

SDKS = load_dataset()

PBXPROJ = """// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		AA01 /* Bugly.framework in Frameworks */ = {isa = PBXBuildFile; fileRef = AA02 /* Bugly.framework */; };
		AA03 /* UIKit.framework in Frameworks */ = {isa = PBXBuildFile; fileRef = AA04 /* UIKit.framework */; };
		AA02 /* Bugly.framework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.framework; path = Vendor/Bugly.framework; sourceTree = "<group>"; };
		AA04 /* UIKit.framework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.framework; name = UIKit.framework; path = System/Library/Frameworks/UIKit.framework; sourceTree = SDKROOT; };
		AA05 /* JPush.xcframework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/JPush.xcframework; sourceTree = "<group>"; };
		AA06 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			files = (
				AA01 /* Bugly.framework in Frameworks */,
				AA03 /* UIKit.framework in Frameworks */,
			);
		};
		AA07 /* MyApp */ = {
			isa = PBXNativeTarget;
			buildPhases = ( AA06 /* Frameworks */, );
			name = MyApp;
			packageProductDependencies = ( AA08 /* SensorsAnalyticsSDK */, );
			productType = "com.apple.product-type.application";
		};
		AA09 /* MyAppTests */ = {
			isa = PBXNativeTarget;
			buildPhases = ( );
			name = MyAppTests;
			packageProductDependencies = ( AA10 /* JPush */, );
			productType = "com.apple.product-type.bundle.unit-test";
		};
		AA11 /* XCRemoteSwiftPackageReference "sa-sdk-ios" */ = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://secret-token@github.com/SensorsData/sa-sdk-ios.git";
			requirement = { kind = upToNextMajorVersion; minimumVersion = 4.9.0; };
		};
		AA12 /* XCRemoteSwiftPackageReference "jpush-ios" */ = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/jpush/jpush-ios.git";
			requirement = { kind = exactVersion; version = 5.2.0; };
		};
		AA08 /* SensorsAnalyticsSDK */ = {
			isa = XCSwiftPackageProductDependency;
			package = AA11;
			productName = SensorsAnalyticsSDK;
		};
		AA10 /* JPush */ = {
			isa = XCSwiftPackageProductDependency;
			package = AA12;
			productName = JPush;
		};
	};
	rootObject = AA07;
}
"""


def write(tmp, rel, text):
    p = Path(tmp) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


class TestPbxproj(unittest.TestCase):
    def scan(self, text=PBXPROJ):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(tmp, "MyApp.xcodeproj/project.pbxproj",
                      text)
            return scan_pbxproj_detailed(p, SDKS)

    def test_spm_product_high_constraint_not_version(self):
        r = self.scan()
        by_id = {m.sdk["id"]: m for m in r.matches}
        sensors = by_id["sensors"]
        self.assertEqual(sensors.confidence, "high")
        self.assertIsNone(sensors.version)
        self.assertIn(
            "pbxproj-spm:SensorsData/sa-sdk-ios"
            "@upToNextMajorVersion:4.9.0", sensors.evidence)

    def test_url_token_not_in_evidence(self):
        r = self.scan()
        ev = " ".join(e for m in r.matches for e in m.evidence)
        self.assertNotIn("secret-token", ev)
        self.assertNotIn("https://", ev)

    def test_test_target_product_is_medium(self):
        r = self.scan()
        by_id = {m.sdk["id"]: m for m in r.matches}
        # JPush 同时有孤儿 xcframework 引用，两条都是
        # medium 证据，合起来还是 medium
        self.assertEqual(by_id["jpush"].confidence, "medium")
        ev = " ".join(by_id["jpush"].evidence)
        self.assertIn("pbxproj-spm-test", ev)
        self.assertIn("test target", ev)

    def test_framework_name_medium_system_skipped(self):
        r = self.scan()
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertEqual(by_id["bugly"].confidence, "medium")
        self.assertIn("framework-name:Bugly.framework",
                      by_id["bugly"].evidence)
        ev = " ".join(e for m in r.matches for e in m.evidence)
        self.assertNotIn("UIKit", ev)

    def test_orphan_reference_noted(self):
        r = self.scan()
        ev = " ".join(e for m in r.matches for e in m.evidence)
        self.assertIn("not in a build phase", ev)

    def test_exact_version_fills_version(self):
        text = PBXPROJ.replace(
            "packageProductDependencies = ( AA10 /* JPush */, );",
            "packageProductDependencies = ( );").replace(
            "packageProductDependencies = ( AA08 "
            "/* SensorsAnalyticsSDK */, );",
            "packageProductDependencies = ( AA08, AA10, );")
        r = self.scan(text)
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertEqual(by_id["jpush"].version, "5.2.0")

    def test_unclaimed_package_by_repo_name(self):
        text = PBXPROJ.replace("productName = SensorsAnalyticsSDK;",
                               "productName = SomethingElse;")
        r = self.scan(text)
        # product 认不出时靠仓库名兜底
        self.assertIn("sensors",
                      {m.sdk["id"] for m in r.matches})

    def test_local_package_path(self):
        text = PBXPROJ.replace(
            'repositoryURL = "https://secret-token@github.com/'
            'SensorsData/sa-sdk-ios.git";',
            'relativePath = "../Vendor/SensorsAnalyticsSDK";')
        text = text.replace("XCRemoteSwiftPackageReference",
                            "XCLocalSwiftPackageReference", 1)
        r = self.scan(text)
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertIn("sensors", by_id)
        self.assertTrue(any("(path)" in e
                            for e in by_id["sensors"].evidence))

    def test_not_pbxproj_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(tmp, "project.pbxproj", "{ not a plist")
            with self.assertRaises(ValueError):
                scan_pbxproj_detailed(p, SDKS)
            p2 = write(tmp, "Info.plist",
                       '<?xml version="1.0"?><plist></plist>')
            with self.assertRaises(ValueError):
                scan_pbxproj_detailed(p2, SDKS)

    def test_xcodeproj_dir_and_project_dir_merge(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "MyApp.xcodeproj/project.pbxproj",
                  PBXPROJ)
            write(tmp, "Pods/Pods.xcodeproj/project.pbxproj",
                  PBXPROJ.replace("Bugly", "GTSDK"))
            r = scan_any_detailed(
                Path(tmp) / "MyApp.xcodeproj", SDKS)
            self.assertIn("bugly",
                          {m.sdk["id"] for m in r.matches})
            r2 = scan_any_detailed(tmp, SDKS)
            ids = {m.sdk["id"] for m in r2.matches}
            self.assertIn("bugly", ids)
            self.assertNotIn("getui", ids)  # Pods 工程跳过
            ev = [e for m in r2.matches for e in m.evidence]
            self.assertTrue(any(
                "MyApp.xcodeproj/project.pbxproj" in e
                for e in ev))


if __name__ == "__main__":
    unittest.main()
