"""桌面依赖扫描：NuGet/vcpkg/Conan。

按包名品牌词认，词段命中 high、子串沾边 medium；
测试工程/host/build 依赖不进上架包只给 medium；
Directory.Packages.props 只是版本目录不报 SDK；
服务端 API 客户端也会命中的丑话必须在警告里。
"""

import json
import tempfile
import unittest
from pathlib import Path

from cn_sdk_atlas import (desktop_kind, load_dataset,
                          scan_any_detailed, scan_desktop,
                          scan_desktop_detailed)

SDKS = load_dataset()


def _write(td, name, text):
    p = Path(td) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def _by_id(result):
    return {m.sdk["id"]: m for m in result.matches}


CSPROJ = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0-windows</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Tencent.Bugly" Version="2.6.1" />
    <PackageReference Include="WeChatSDK">
      <Version>1.0.0</Version>
    </PackageReference>
    <PackageReference Include="JPush"
                      Version="[5.0,6.0)" />
    <PackageReference Include="mybuglywrapper" Version="0.1.0" />
  </ItemGroup>
</Project>
"""


class CsprojTest(unittest.TestCase):
    def test_segment_hit_high_substring_medium(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", CSPROJ)
            result = scan_desktop_detailed(p, SDKS)
            by_id = _by_id(result)
            self.assertEqual(by_id["bugly"].confidence, "high")
            self.assertEqual(by_id["wechat"].confidence, "high")
            ev = " ".join(by_id["bugly"].evidence)
            self.assertIn("nuget:Tencent.Bugly@2.6.1", ev)
            # 子串沾边的单独一份证据是 medium 口径的 kind
            self.assertIn("nuget-name:mybuglywrapper@0.1.0", ev)
            # 版本区间照实写证据、version 留空并警告
            self.assertIn("[5.0,6.0)",
                          by_id["jpush"].evidence[0])
            self.assertIsNone(by_id["jpush"].version)
            self.assertTrue(any("版本区间" in w
                                for w in result.warnings))

    def test_substring_only_is_medium(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", """<Project>
              <ItemGroup>
                <PackageReference Include="mybuglywrapper"
                                  Version="0.1.0" />
              </ItemGroup></Project>""")
            m = _by_id(scan_desktop_detailed(p, SDKS))["bugly"]
            self.assertEqual(m.confidence, "medium")
            self.assertIn("沾品牌词", m.confidence_label)

    def test_camel_segments_and_combos(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", """<Project>
              <ItemGroup>
                <PackageReference Include="Umeng.Push"
                                  Version="1.0.0" />
                <PackageReference Include="RongCloudIM"
                                  Version="5.0.0" />
              </ItemGroup></Project>""")
            by_id = _by_id(scan_desktop_detailed(p, SDKS))
            self.assertIn("umeng-push", by_id)
            self.assertNotIn("umeng-analytics", by_id)
            self.assertIn("rongcloud", by_id)

    def test_no_brand_no_match(self):
        # tencent 单独出现分不清哪个产品，不报；
        # Debugly 只是子串里带 bugly，最多 medium 候选
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", """<Project>
              <ItemGroup>
                <PackageReference Include="Tencent.Cloud"
                                  Version="1.0.0" />
                <PackageReference Include="Debugly"
                                  Version="1.0.0" />
              </ItemGroup></Project>""")
            by_id = _by_id(scan_desktop_detailed(p, SDKS))
            self.assertEqual(set(by_id), {"bugly"})
            self.assertEqual(by_id["bugly"].confidence,
                             "medium")

    def test_test_project_medium(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.Tests.csproj", """<Project>
              <PropertyGroup>
                <IsTestProject>true</IsTestProject>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Tencent.Bugly"
                                  Version="2.6.1" />
              </ItemGroup></Project>""")
            m = _by_id(scan_desktop_detailed(p, SDKS))["bugly"]
            self.assertEqual(m.confidence, "medium")
            self.assertIn("nuget-test:", m.evidence[0])

    def test_test_sdk_reference_marks_test_project(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.Tests.csproj", """<Project>
              <ItemGroup>
                <PackageReference
                    Include="Microsoft.NET.Test.Sdk"
                    Version="17.0.0" />
                <PackageReference Include="JPush"
                                  Version="5.2.0" />
              </ItemGroup></Project>""")
            m = _by_id(scan_desktop_detailed(p, SDKS))["jpush"]
            self.assertEqual(m.confidence, "medium")

    def test_old_style_xmlns(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", """<?xml version="1.0"?>
<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup>
    <PackageReference Include="Tencent.Bugly" Version="2.6.1" />
  </ItemGroup>
</Project>""")
            self.assertIn("bugly", _by_id(
                scan_desktop_detailed(p, SDKS)))

    def test_cpm_props_supplies_version(self):
        with tempfile.TemporaryDirectory() as td:
            _write(td, "Directory.Packages.props", """<Project>
              <ItemGroup>
                <PackageVersion Include="Tencent.Bugly"
                                Version="2.6.1" />
              </ItemGroup></Project>""")
            p = _write(td, "src/App/App.csproj", """<Project>
              <ItemGroup>
                <PackageReference Include="Tencent.Bugly" />
              </ItemGroup></Project>""")
            m = _by_id(scan_desktop_detailed(p, SDKS))["bugly"]
            self.assertEqual(m.version, "2.6.1")

    def test_props_alone_reports_nothing(self):
        # 版本目录写了不等于真引用，报出来就是误报
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "Directory.Packages.props",
                       """<Project><ItemGroup>
                <PackageVersion Include="Tencent.Bugly"
                                Version="2.6.1" />
              </ItemGroup></Project>""")
            result = scan_desktop_detailed(p, SDKS)
            self.assertEqual(result.matches, [])
            self.assertTrue(any("版本目录" in w
                                for w in result.warnings))

    def test_no_version_warns(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", """<Project>
              <ItemGroup>
                <PackageReference Include="Tencent.Bugly" />
              </ItemGroup></Project>""")
            result = scan_desktop_detailed(p, SDKS)
            self.assertTrue(any("没写版本" in w
                                for w in result.warnings))

    def test_bad_xml_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", "not xml at all")
            with self.assertRaises(ValueError):
                scan_desktop_detailed(p, SDKS)

    def test_renamed_csproj_sniffed(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "project.xml", CSPROJ)
            result = scan_any_detailed(p, SDKS)
            self.assertIn("bugly", _by_id(result))


class NugetLockTest(unittest.TestCase):
    def test_direct_transitive_project(self):
        doc = {"version": 1, "dependencies": {"net8.0": {
            "Tencent.Bugly": {"type": "Direct",
                              "requested": "[2.6.1, )",
                              "resolved": "2.6.1"},
            "JPush": {"type": "Transitive",
                      "resolved": "5.2.0"},
            "MyApp.Core": {"type": "Project"},
            "Newtonsoft.Json": {"type": "Direct",
                                "resolved": "13.0.3"},
        }}}
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "packages.lock.json",
                       json.dumps(doc))
            by_id = _by_id(scan_desktop_detailed(p, SDKS))
            self.assertEqual(by_id["bugly"].version, "2.6.1")
            self.assertEqual(by_id["bugly"].confidence, "high")
            self.assertIn("(transitive)",
                          by_id["jpush"].evidence[0])

    def test_not_lock_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "packages.lock.json",
                       json.dumps({"name": "x"}))
            with self.assertRaises(ValueError):
                scan_desktop_detailed(p, SDKS)

    def test_packages_config_dev_medium(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "packages.config", """<?xml version="1.0"?>
<packages>
  <package id="Tencent.Bugly" version="2.6.1" />
  <package id="JPush" version="5.2.0"
           developmentDependency="true" />
</packages>""")
            by_id = _by_id(scan_desktop_detailed(p, SDKS))
            self.assertEqual(by_id["bugly"].confidence, "high")
            self.assertEqual(by_id["jpush"].confidence, "medium")


class VcpkgTest(unittest.TestCase):
    def test_string_object_host_override(self):
        doc = {"name": "myapp", "dependencies": [
            "fmt",
            {"name": "agora-rtc", "version>=": "4.2.0"},
            {"name": "bugly-tools", "host": True},
            "rongcloud-im",
        ], "overrides": [
            {"name": "rongcloud-im", "version": "5.6.2"}]}
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "vcpkg.json", json.dumps(doc))
            result = scan_desktop_detailed(p, SDKS)
            by_id = _by_id(result)
            self.assertEqual(by_id["agora"].confidence, "high")
            self.assertIsNone(by_id["agora"].version)
            self.assertIn(">=4.2.0", by_id["agora"].evidence[0])
            self.assertEqual(by_id["bugly"].confidence, "medium")
            self.assertEqual(by_id["rongcloud"].version, "5.6.2")

    def test_no_dependencies_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "vcpkg.json",
                       json.dumps({"name": "x"}))
            with self.assertRaises(ValueError):
                scan_desktop_detailed(p, SDKS)


class ConanTest(unittest.TestCase):
    def test_txt_sections_and_user_channel_hidden(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "conanfile.txt", """[requires]
rongcloud-im/5.6.2@myorg/stable
fmt/10.2.1
# jpush/5.2.0 注释掉的不算
[build_requires]
bugly-uploader/1.0
[options]
jpush:shared=True
""")
            by_id = _by_id(scan_desktop_detailed(p, SDKS))
            self.assertEqual(by_id["rongcloud"].confidence,
                             "high")
            self.assertNotIn("myorg",
                             by_id["rongcloud"].evidence[0])
            self.assertEqual(by_id["bugly"].confidence, "medium")
            self.assertNotIn("jpush", by_id)

    def test_py_requires_forms(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "conanfile.py", '''
from conan import ConanFile

class Pkg(ConanFile):
    requires = "agora-rtc/4.2.0", "fmt/10.2.1"
    build_requires = "bugly-uploader/1.0"

    def requirements(self):
        self.requires("rongcloud-im/5.6.2")
        # self.requires("jpush/5.2.0")
        self.requires(f"zego/{self.version}")
''')
            result = scan_desktop_detailed(p, SDKS)
            by_id = _by_id(result)
            self.assertIn("agora", by_id)
            self.assertIn("rongcloud", by_id)
            self.assertEqual(by_id["bugly"].confidence, "medium")
            self.assertNotIn("jpush", by_id)
            self.assertNotIn("zego", by_id)
            self.assertTrue(any("没解析" in w
                                for w in result.warnings))

    def test_txt_without_requires_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "conanfile.txt",
                       "[generators]\nCMakeDeps\n")
            with self.assertRaises(ValueError):
                scan_desktop_detailed(p, SDKS)


class DesktopDispatchTest(unittest.TestCase):
    def test_kind_by_name(self):
        self.assertEqual(desktop_kind("a/b/App.csproj"),
                         "csproj")
        self.assertEqual(desktop_kind("vcpkg.json"),
                         "vcpkg.json")
        self.assertIsNone(desktop_kind("package.json"))

    def test_dir_merge_with_cpm(self):
        with tempfile.TemporaryDirectory() as td:
            _write(td, "Directory.Packages.props", """<Project>
              <ItemGroup>
                <PackageVersion Include="Tencent.Bugly"
                                Version="2.6.1" />
              </ItemGroup></Project>""")
            _write(td, "src/App/App.csproj", """<Project>
              <ItemGroup>
                <PackageReference Include="Tencent.Bugly" />
              </ItemGroup></Project>""")
            _write(td, "vcpkg.json", json.dumps(
                {"dependencies": ["agora-rtc"]}))
            result = scan_any_detailed(Path(td), SDKS)
            by_id = _by_id(result)
            self.assertEqual(by_id["bugly"].version, "2.6.1")
            self.assertIn("agora", by_id)

    def test_server_client_caveat_in_warnings(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "App.csproj", CSPROJ)
            result = scan_desktop_detailed(p, SDKS)
            self.assertTrue(any("服务端 API 客户端" in w
                                for w in result.warnings))

    def test_scan_desktop_matchlist(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "vcpkg.json", json.dumps(
                {"dependencies": ["agora-rtc"]}))
            matches = scan_desktop(p, SDKS)
            self.assertEqual([m.sdk["id"] for m in matches],
                             ["agora"])
            self.assertTrue(matches.warnings)


if __name__ == "__main__":
    unittest.main()
