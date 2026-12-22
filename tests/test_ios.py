"""iOS 依赖清单扫描：Podfile.lock / Package.resolved / Cartfile.resolved。

锁文件是构建系统解析出来的确切版本，证据带版本号、置信度
high；UMCommon 这种共用基础库只给 medium。清单要能走完
scan 的全套输出（申报/SARIF/allow/CI 门禁），坏清单要报错
而不是静默报空——拿着空清单去申报最坑。
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (
    diff_apks, diff_to_json, load_dataset, scan_any_detailed,
    scan_lockfile, scan_lockfile_detailed, to_cyclonedx,
    to_declaration, to_json, to_markdown, to_sarif, to_spdx,
)
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.ios import _ALIASES, _REPO_ALIASES, _norm

PODFILE = """PODS:
  - Ads-Global (6.2.0.6):
    - Ads-Global/BUAdSDK (= 6.2.0.6)
  - Alamofire (5.8.1)
  - JCore (5.2.0)
  - JPush (5.2.0):
    - JCore (= 5.2.0)
  - RongCloudIM/IMLib (5.6.2)
  - UMCommon (7.5.2):
    - UMDevice (= 3.4.0)
  - UMPush (4.0.3):
    - UMCommon (= 7.5.2)

DEPENDENCIES:
  - Ads-Global
  - JPush
  - RongCloudIM/IMLib
  - UMPush

SPEC CHECKSUMS:
  Ads-Global: abc

COCOAPODS: 1.15.2
"""

PACKAGE_V2 = json.dumps({
    "pins": [
        {"identity": "alamofire", "kind": "remoteSourceControl",
         "location": "https://github.com/Alamofire/Alamofire",
         "state": {"revision": "a" * 40, "version": "5.8.1"}},
        {"identity": "sensorsanalyticssdk",
         "kind": "remoteSourceControl",
         "location": "https://github.com/sensorsdata/SensorsAnalyticsSDK",
         "state": {"revision": "b" * 40, "version": "4.5.0"}},
        {"identity": "sa-sdk-ios", "kind": "remoteSourceControl",
         "location": "https://github.com/sensorsdata/sa-sdk-ios.git",
         "state": {"revision": "c" * 40, "version": "4.5.0"}},
        {"identity": "agorartcengine_ios",
         "kind": "remoteSourceControl",
         "location": "https://github.com/AgoraIO/AgoraRtcEngine_iOS",
         "state": {"branch": "main", "revision": "d" * 40}},
    ],
    "version": 2,
})

PACKAGE_V1 = json.dumps({
    "object": {"pins": [
        {"package": "Bugly",
         "repositoryURL": "https://github.com/Tencent/Bugly",
         "state": {"branch": None, "revision": "e" * 40,
                   "version": "2.6.1"}},
    ]},
    "version": 1,
})

CARTFILE = """github "Alamofire/Alamofire" "5.8.1"
github "rongcloud/rongcloud-im-ios-sdk" "5.6.2"
git "https://example.com/libs/GDTMobSDK.git" "4.14.0"
binary "https://example.com/specs/Bugly.json" "2.6.1"
"""


def _write(td, name, text):
    p = Path(td) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


class TestPodfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdks = load_dataset()

    def test_pods_detected_with_versions(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Podfile.lock", PODFILE)
            result = scan_lockfile_detailed(p, self.sdks)
        by_id = {m.sdk["id"]: m for m in result.matches}
        self.assertEqual(set(by_id), {"pangle", "jpush", "rongcloud",
                                      "umeng-analytics", "umeng-push"})
        self.assertEqual(by_id["pangle"].version, "6.2.0.6")
        self.assertEqual(by_id["pangle"].confidence, "high")
        self.assertIn("pod:Ads-Global@6.2.0.6 (direct)",
                      by_id["pangle"].evidence)
        # 子规格顶层条目认根 pod
        self.assertIn("pod:RongCloudIM/IMLib@5.6.2 (direct)",
                      by_id["rongcloud"].evidence)
        self.assertEqual(result.kind, "lockfile")
        self.assertFalse(result.permissions_known)

    def test_shared_base_pod_is_medium_not_high(self):
        # UMCommon 接推送也会带进来，单独出现不能实锤友盟统计
        with TemporaryDirectory() as td:
            p = _write(td, "Podfile.lock", PODFILE)
            by_id = {m.sdk["id"]: m
                     for m in scan_lockfile(p, self.sdks)}
        m = by_id["umeng-analytics"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("共用基础库", m.confidence_label)
        self.assertEqual(by_id["umeng-push"].confidence, "high")

    def test_transitive_pod_not_marked_direct(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Podfile.lock", PODFILE)
            by_id = {m.sdk["id"]: m
                     for m in scan_lockfile(p, self.sdks)}
        self.assertNotIn("(direct)", by_id["umeng-analytics"].evidence[0])

    def test_unknown_pods_ignored_not_reported(self):
        # Alamofire 这种普通库不进未知候选，不然全是噪音
        with TemporaryDirectory() as td:
            p = _write(td, "Podfile.lock", PODFILE)
            result = scan_lockfile_detailed(p, self.sdks)
        self.assertEqual(result.unknown_prefixes, [])
        self.assertNotIn("Alamofire", to_markdown(result.matches))

    def test_empty_pods_is_valid_zero(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Podfile.lock",
                       "PODS:\n\nDEPENDENCIES:\n\nCOCOAPODS: 1.15.2\n")
            result = scan_lockfile_detailed(p, self.sdks)
        self.assertEqual(result.matches, [])

    def test_garbage_podfile_rejected(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Podfile.lock", "hello\nworld\n")
            with self.assertRaises(ValueError):
                scan_lockfile_detailed(p, self.sdks)


class TestPackageResolved(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdks = load_dataset()

    def test_v2_pins_identity_and_repo(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Package.resolved", PACKAGE_V2)
            by_id = {m.sdk["id"]: m
                     for m in scan_lockfile(p, self.sdks)}
        self.assertEqual(set(by_id), {"sensors", "agora"})
        # identity 和仓库名两条证据合并，版本一致不警告
        self.assertEqual(by_id["sensors"].version, "4.5.0")
        self.assertEqual(len(by_id["sensors"].evidence), 2)
        # branch 钉的没有版本，证据写 branch，version 留空不编
        self.assertIsNone(by_id["agora"].version)
        self.assertIn("spm:agorartcengine_ios@branch:main",
                      by_id["agora"].evidence)

    def test_v1_pins(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Package.resolved", PACKAGE_V1)
            matches = scan_lockfile(p, self.sdks)
        self.assertEqual([m.sdk["id"] for m in matches], ["bugly"])
        self.assertEqual(matches[0].version, "2.6.1")

    def test_bad_json_rejected(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Package.resolved", "{not json")
            with self.assertRaises(ValueError):
                scan_lockfile_detailed(p, self.sdks)

    def test_json_without_pins_rejected(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Package.resolved", '{"sdks": []}')
            with self.assertRaises(ValueError):
                scan_lockfile_detailed(p, self.sdks)


class TestCartfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdks = load_dataset()

    def test_github_git_binary(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Cartfile.resolved", CARTFILE)
            by_id = {m.sdk["id"]: m
                     for m in scan_lockfile(p, self.sdks)}
        self.assertEqual(set(by_id), {"rongcloud", "gdt", "bugly"})
        self.assertEqual(by_id["gdt"].version, "4.14.0")
        self.assertIn("carthage:rongcloud/rongcloud-im-ios-sdk@5.6.2",
                      by_id["rongcloud"].evidence)

    def test_unparsed_lines_warn(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Cartfile.resolved",
                       CARTFILE + "这行是乱写的\n")
            result = scan_lockfile_detailed(p, self.sdks)
        self.assertTrue(any("跳过" in w for w in result.warnings))

    def test_garbage_cartfile_rejected(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Cartfile.resolved", "hello\n")
            with self.assertRaises(ValueError):
                scan_lockfile_detailed(p, self.sdks)


class TestDispatchAndMerge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdks = load_dataset()

    def test_renamed_lockfile_sniffed_by_content(self):
        with TemporaryDirectory() as td:
            p = _write(td, "deps-backup.txt", PODFILE)
            result = scan_any_detailed(p, self.sdks)
        self.assertEqual(result.kind, "lockfile")
        self.assertTrue(result.matches)

    def test_directory_merges_lockfiles(self):
        with TemporaryDirectory() as td:
            _write(td, "Podfile.lock", PODFILE)
            _write(td, "App.xcworkspace/xcshareddata/swiftpm/"
                       "Package.resolved", PACKAGE_V1)
            # Pods/ 里是生成物，不该重复扫
            _write(td, "Pods/Podfile.lock", PODFILE)
            result = scan_any_detailed(td, self.sdks)
        ids = {m.sdk["id"] for m in result.matches}
        self.assertIn("bugly", ids)      # SPM 那份的
        self.assertIn("pangle", ids)     # Podfile 那份的
        pangle = [m for m in result.matches
                  if m.sdk["id"] == "pangle"][0]
        self.assertEqual(len(pangle.evidence), 1)  # 没被 Pods/ 重复

    def test_directory_without_lockfiles_rejected(self):
        with TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                scan_any_detailed(td, self.sdks)

    def test_conflicting_versions_warn_and_blank(self):
        with TemporaryDirectory() as td:
            _write(td, "Podfile.lock",
                   "PODS:\n  - Bugly (2.6.1)\n\nDEPENDENCIES:\n"
                   "  - Bugly\n")
            _write(td, "Cartfile.resolved",
                   'binary "https://example.com/Bugly.json" "2.5.0"\n')
            result = scan_any_detailed(td, self.sdks)
        m = result.matches[0]
        self.assertIsNone(m.version)
        self.assertTrue(any("多个版本" in w for w in result.warnings))
        self.assertEqual(len(m.evidence), 2)

    def test_alias_table_points_at_real_dataset_ids(self):
        ids = {s["id"] for s in self.sdks}
        for alias, (sdk_id, _weak) in {**_ALIASES,
                                       **_REPO_ALIASES}.items():
            self.assertIn(sdk_id, ids, alias)
        # 归一化后不能撞名，撞了后写的静默盖掉先写的
        norms = [_norm(a) for a in _ALIASES]
        self.assertEqual(len(norms), len(set(norms)))


class TestOutputsAndCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sdks = load_dataset()

    def _matches(self, td):
        p = _write(td, "Podfile.lock", PODFILE)
        return p, scan_lockfile(p, self.sdks)

    def test_declaration_and_json_carry_lockfile_wording(self):
        with TemporaryDirectory() as td:
            _p, matches = self._matches(td)
            decl = to_declaration(matches, "Podfile.lock")
            payload = json.loads(to_json(matches))
        self.assertIn("high（iOS 依赖清单命中）", decl)
        self.assertIn("链进了上架的 target", decl)
        pangle = [x for x in payload if x["id"] == "pangle"][0]
        self.assertEqual(pangle["version"], "6.2.0.6")

    def test_empty_lockfile_wording_not_apk(self):
        out = to_markdown([], "Podfile.lock", source_kind="lockfile")
        self.assertIn("xcframework", out)
        self.assertNotIn("混淆/加固", out)

    def test_sarif_and_sbom_carry_version(self):
        with TemporaryDirectory() as td:
            _p, matches = self._matches(td)
            sarif = json.loads(to_sarif(matches, "Podfile.lock"))
            cdx = json.loads(to_cyclonedx(matches, "Podfile.lock"))
            spdx = json.loads(to_spdx(matches, "Podfile.lock"))
        results = sarif["runs"][0]["results"]
        pangle = [r for r in results if r["ruleId"] == "pangle"][0]
        self.assertEqual(pangle["properties"]["version"], "6.2.0.6")
        self.assertEqual(pangle["locations"][0]["physicalLocation"]
                         ["artifactLocation"]["uri"], "Podfile.lock")
        comp = [c for c in cdx["components"]
                if c["name"] == "Pangle / CSJ Ads"][0]
        self.assertEqual(comp["version"], "6.2.0.6")
        self.assertTrue(comp["purl"].endswith("@6.2.0.6"))
        pkg = [p for p in spdx["packages"]
               if p["name"] == "Pangle / CSJ Ads"][0]
        self.assertEqual(pkg["versionInfo"], "6.2.0.6")

    def test_cli_scan_fail_on_and_allow(self):
        with TemporaryDirectory() as td:
            p, _m = self._matches(td)
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(
                    main(["scan", str(p), "--fail-on", "high"]), 1)
                # 全放行就不红，但报告照样有
                self.assertEqual(main([
                    "scan", str(p), "--fail-on", "high",
                    "--allow", "pangle,jpush,rongcloud,umeng-push,"
                               "umeng-analytics"]), 0)

    def test_cli_bad_lockfile_exit_2(self):
        with TemporaryDirectory() as td:
            p = _write(td, "Podfile.lock", "garbage\n")
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                self.assertEqual(main(["scan", str(p)]), 2)

    def test_cli_output_refuses_to_overwrite_lockfile_in_dir(self):
        with TemporaryDirectory() as td:
            p, _m = self._matches(td)
            before = p.read_text(encoding="utf-8")
            with redirect_stdout(io.StringIO()), \
                    redirect_stderr(io.StringIO()):
                rc = main(["scan", td, "-o", str(p)])
            self.assertEqual(rc, 2)
            self.assertEqual(p.read_text(encoding="utf-8"), before)

    def test_diff_lockfiles_version_change(self):
        old = PODFILE
        new = PODFILE.replace("Ads-Global (6.2.0.6)",
                              "Ads-Global (6.3.0.0)") \
                     .replace("JPush (5.2.0)", "JAnalytics (2.0.0)")
        with TemporaryDirectory() as td:
            o = _write(td, "old/Podfile.lock", old)
            n = _write(td, "new/Podfile.lock", new)
            diff = diff_apks(o, n, self.sdks)
            payload = json.loads(diff_to_json(diff))
        self.assertEqual([m.sdk["id"] for m in diff.added],
                         ["janalytics"])
        self.assertEqual([m.sdk["id"] for m in diff.removed], ["jpush"])
        changed = {new_m.sdk["id"] for _o, new_m in diff.changed}
        self.assertIn("pangle", changed)  # 只升了版本也算变化
        self.assertFalse(diff.permissions_known)
        entry = [c for c in payload["confidence_changed"]
                 if c["id"] == "pangle"][0]
        self.assertEqual(entry["version_from"], "6.2.0.6")
        self.assertEqual(entry["version_to"], "6.3.0.0")


if __name__ == "__main__":
    unittest.main()
