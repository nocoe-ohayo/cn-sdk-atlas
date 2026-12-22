"""Android 依赖清单扫描：gradle.lockfile / build.gradle(.kts) /
libs.versions.toml / pom.xml。

iOS 那边扫锁文件，Android 这边以前只能扫打好的包。坐标认
SDK 两条路：手攒的精确坐标表（照厂商公开接入文档）+ groupId
就是包名前缀。构建期用的（classpath/compileOnly/BOM/插件）
不算集成，注释掉的不算，test/debug 的只给 medium。
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (
    diff_apks, load_dataset, scan_any_detailed, scan_dep_file,
    to_cyclonedx, to_declaration, to_json, to_markdown, to_sarif,
)
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.gradle import _COORDS, _lookup_coord, _prefix_index

LOCKFILE = """# This is a Gradle generated file for dependency locking.
cn.jiguang.sdk:jcore:5.2.0=releaseRuntimeClasspath
cn.jiguang.sdk:jpush:5.2.0=releaseRuntimeClasspath
com.amap.api:3dmap-location-search:10.1.200_loc6.4.9_sea9.7.4=releaseRuntimeClasspath
com.tencent.bugly:crashreport:4.1.9=debugRuntimeClasspath,releaseRuntimeClasspath
com.umeng.umsdk:common:9.6.0=releaseRuntimeClasspath
com.umeng.umsdk:push:6.6.0=releaseRuntimeClasspath
androidx.core:core:1.13.1=releaseRuntimeClasspath
empty=
"""

BUILD_GRADLE = """
buildscript {
    dependencies {
        classpath 'com.huawei.agconnect:agcp:1.9.1.301'
        classpath 'com.sensorsdata.analytics.android:android-gradle-plugin2:4.3.6'
    }
}
dependencies {
    implementation 'com.pangle.cn:ads-sdk-pro:7.8.1.5'
    implementation "com.qq.e.union:union:4.712.1582"
    api 'cn.rongcloud.sdk:im_lib:5.6.2'
    implementation platform('com.growingio.android:autotracker-bom:4.7.0')
    implementation 'com.growingio.android:autotracker'
    compileOnly 'com.tencent.mm.opensdk:wechat-sdk-android:6.8.24'
    testImplementation 'com.tencent.bugly:crashreport:4.1.9'
    debugImplementation 'com.getui:gtsdk:3.3.17.0'
    kapt 'com.alibaba.sdk.android:oss-android-sdk:2.9.5'
    // implementation 'com.alipay.sdk:alipaysdk-android:15.8.32'
    /* implementation 'com.qiniu:qiniu-android-sdk:8.9.0' */
    implementation group: 'io.hyphenate', name: 'hyphenate-chat', version: '4.14.0'
    implementation "com.baidu.lbsyun:BaiduMapSDK_Location:${baiduLocVersion}"
    implementation 'com.example:my-lib:1.0.0'
}
"""

BUILD_KTS = """
dependencies {
    implementation("im.zego:express-video:3.17.0")
    implementation("io.agora.rtc:full-sdk:4.5.0")
    implementation(mapOf("group" to "com.meizu.flyme.internet",
                         "name" to "push-internal", "version" to "4.1.0"))
    testImplementation("com.tencent.imsdk:imsdk-plus:8.1.6129")
}
"""

CATALOG = """
[versions]
jpush = "5.2.0"
amap = "10.1.200"

[libraries]
jpush = { module = "cn.jiguang.sdk:jpush", version.ref = "jpush" }
amap-location = { group = "com.amap.api", name = "location", version = "6.4.9" }
bugly = "com.tencent.bugly:crashreport:4.1.9"
androidx-core = { module = "androidx.core:core", version = "1.13.1" }

[bundles]
ads = ["jpush"]
"""

POM = """<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0</version>
  <properties>
    <jpush.version>5.2.0</jpush.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.alipay.sdk</groupId>
        <artifactId>alipaysdk-android</artifactId>
        <version>15.8.32</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>cn.jiguang.sdk</groupId>
      <artifactId>jpush</artifactId>
      <version>${jpush.version}</version>
    </dependency>
    <dependency>
      <groupId>com.qiniu</groupId>
      <artifactId>qiniu-android-sdk</artifactId>
      <version>8.9.0</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.tencent.mm.opensdk</groupId>
      <artifactId>wechat-sdk-android</artifactId>
      <version>6.8.24</version>
      <scope>provided</scope>
    </dependency>
  </dependencies>
</project>
"""


def _write(directory, name, text):
    p = Path(directory) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def _by_id(result):
    return {m.sdk["id"]: m for m in result.matches}


class TestLockfile(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def test_lockfile_exact_versions_and_shared(self):
        with TemporaryDirectory() as d:
            p = _write(d, "gradle.lockfile", LOCKFILE)
            r = scan_any_detailed(p, self.sdks)
        by_id = _by_id(r)
        # jcore 是共用基础库，不映射；androidx 不是国产 SDK
        self.assertEqual(set(by_id), {"jpush", "amap", "amap-location",
                                      "bugly", "umeng-analytics",
                                      "umeng-push"})
        self.assertEqual(by_id["jpush"].confidence, "high")
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertIn("gradle:cn.jiguang.sdk:jpush@5.2.0",
                      by_id["jpush"].evidence)
        # 高德合包一个坐标两个 SDK
        self.assertEqual(by_id["amap"].version,
                         "10.1.200_loc6.4.9_sea9.7.4")
        self.assertEqual(by_id["amap-location"].confidence, "high")
        # 友盟 common 单独出现只给 medium 候选，push 是实锤
        self.assertEqual(by_id["umeng-analytics"].confidence, "medium")
        self.assertIn("共用基础库", by_id["umeng-analytics"].confidence_label)
        self.assertEqual(by_id["umeng-push"].confidence, "high")
        self.assertEqual(r.kind, "lockfile")
        self.assertFalse(r.permissions_known)

    def test_lockfile_test_only_is_medium(self):
        text = ("com.tencent.bugly:crashreport:4.1.9="
                "testDebugUnitTestRuntimeClasspath,"
                "androidTestDebugRuntimeClasspath\n"
                "cn.jiguang.sdk:jpush:5.2.0=debugRuntimeClasspath\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "gradle.lockfile", text),
                                  self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["bugly"].confidence, "medium")
        self.assertIn("test/debug", by_id["bugly"].confidence_label)
        self.assertEqual(by_id["jpush"].confidence, "medium")

    def test_renamed_lockfile_sniffed(self):
        with TemporaryDirectory() as d:
            p = _write(d, "deps.txt", LOCKFILE)
            r = scan_any_detailed(p, self.sdks)
        self.assertIn("jpush", _by_id(r))

    def test_bad_lockfile_errors(self):
        with TemporaryDirectory() as d:
            p = _write(d, "gradle.lockfile", "这不是锁文件\n")
            with self.assertRaises(ValueError):
                scan_any_detailed(p, self.sdks)


class TestBuildGradle(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def test_groovy_declared(self):
        with TemporaryDirectory() as d:
            _write(d, "gradle.properties", "baiduLocVersion=9.6.9\n")
            p = _write(d, "build.gradle", BUILD_GRADLE)
            r = scan_any_detailed(p, self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["pangle"].confidence, "high")
        self.assertEqual(by_id["pangle"].version, "7.8.1.5")
        self.assertIn("gdt", by_id)
        self.assertIn("rongcloud", by_id)
        self.assertIn("hyphenate", by_id)
        # gradle.properties 里的变量解析出来了
        self.assertEqual(by_id["baidu-location"].version, "9.6.9")
        # GrowingIO 的 BOM 不算，autotracker 本体算、没版本
        self.assertIn("growingio", by_id)
        self.assertIsNone(by_id["growingio"].version)
        # test/debug 配置只给 medium
        self.assertEqual(by_id["bugly"].confidence, "medium")
        self.assertEqual(by_id["getui"].confidence, "medium")
        # compileOnly 不打包、注释掉的不算、classpath 插件不算、
        # kapt 注解处理器不算
        for absent in ("wechat", "alipay", "qiniu", "huawei-hms",
                       "sensors", "aliyun-oss"):
            self.assertNotIn(absent, by_id, absent)

    def test_kotlin_dsl(self):
        with TemporaryDirectory() as d:
            p = _write(d, "build.gradle.kts", BUILD_KTS)
            r = scan_any_detailed(p, self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["zego"].version, "3.17.0")
        # groupId 就是包名前缀的靠规则认
        self.assertIn("agora", by_id)
        self.assertIn("meizu-push", by_id)
        self.assertEqual(by_id["tencent-im"].confidence, "medium")

    def test_dynamic_version_no_exact(self):
        text = ("dependencies {\n"
                "    implementation 'com.alipay.sdk:alipaysdk-android:+@aar'\n"
                "    implementation 'com.tencent.liteav:LiteAVSDK_Live:latest.release'\n"
                "    implementation 'com.tencent.liteav:LiteAVSDK_TRTC:12.2.0'\n"
                "}\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "build.gradle", text),
                                  self.sdks)
        by_id = _by_id(r)
        self.assertIn("alipay", by_id)
        self.assertIsNone(by_id["alipay"].version)
        self.assertTrue(any("动态版本" in w for w in r.warnings))
        # LiteAV 直播版不是 TRTC，TRTC 版才是
        self.assertEqual(by_id["tencent-trtc"].version, "12.2.0")

    def test_catalog_refs_warn_when_alone(self):
        text = ("dependencies {\n"
                "    implementation libs.jpush\n"
                "    implementation libs.bugly\n"
                "}\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "build.gradle", text),
                                  self.sdks)
        self.assertEqual(r.matches, [])
        self.assertTrue(any("libs" in w for w in r.warnings))

    def test_not_a_build_file_errors(self):
        with TemporaryDirectory() as d:
            p = _write(d, "build.gradle", "随便写点啥\n")
            with self.assertRaises(ValueError):
                scan_any_detailed(p, self.sdks)


class TestCatalogAndPom(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def test_version_catalog(self):
        with TemporaryDirectory() as d:
            p = _write(d, "libs.versions.toml", CATALOG)
            r = scan_any_detailed(p, self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertEqual(by_id["amap-location"].version, "6.4.9")
        self.assertEqual(by_id["bugly"].version, "4.1.9")

    def test_pom(self):
        with TemporaryDirectory() as d:
            p = _write(d, "pom.xml", POM)
            r = scan_any_detailed(p, self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertIn("maven:cn.jiguang.sdk:jpush@5.2.0",
                      by_id["jpush"].evidence)
        self.assertEqual(by_id["qiniu"].confidence, "medium")
        # dependencyManagement 只是管版本、provided 不打包
        self.assertNotIn("alipay", by_id)
        self.assertNotIn("wechat", by_id)

    def test_bad_pom_errors(self):
        with TemporaryDirectory() as d:
            p = _write(d, "pom.xml", "<html>不是 pom</html>")
            with self.assertRaises(ValueError):
                scan_any_detailed(p, self.sdks)


class TestDirectoryAndOutputs(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def test_directory_merges_android_and_ios(self):
        with TemporaryDirectory() as d:
            _write(d, "app/build.gradle",
                   "dependencies {\n"
                   "    implementation libs.jpush\n"
                   "}\n")
            _write(d, "gradle/libs.versions.toml", CATALOG)
            _write(d, "ios/Podfile.lock",
                   "PODS:\n  - JPush (5.2.0)\n\nDEPENDENCIES:\n"
                   "  - JPush\n")
            _write(d, "app/build/generated/build.gradle",
                   "dependencies {\n"
                   "    implementation 'com.alipay.sdk:alipaysdk-android:15.8.32'\n"
                   "}\n")
            r = scan_any_detailed(Path(d), self.sdks)
        by_id = _by_id(r)
        # catalog 被带上，libs.jpush 不再报未解析；build/ 生成物跳过
        self.assertNotIn("alipay", by_id)
        self.assertFalse(any("libs" in w for w in r.warnings))
        # 同一 SDK 两边证据合并，版本一致不警告
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertTrue(any(e.startswith("pod:")
                            for e in by_id["jpush"].evidence))
        self.assertTrue(any(e.startswith("gradle:")
                            for e in by_id["jpush"].evidence))
        self.assertIn("bugly", by_id)

    def test_directory_without_dep_files_errors(self):
        with TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                scan_any_detailed(Path(d), self.sdks)

    def test_multiple_versions_warn_and_blank(self):
        with TemporaryDirectory() as d:
            _write(d, "app/build.gradle",
                   "dependencies { implementation "
                   "'cn.jiguang.sdk:jpush:5.2.0' }\n")
            _write(d, "lib/build.gradle",
                   "dependencies { implementation "
                   "'cn.jiguang.sdk:jpush:4.9.0' }\n")
            r = scan_any_detailed(Path(d), self.sdks)
        m = _by_id(r)["jpush"]
        self.assertIsNone(m.version)
        self.assertTrue(any("多个版本" in w for w in r.warnings))

    def test_outputs_carry_version(self):
        with TemporaryDirectory() as d:
            p = _write(d, "gradle.lockfile", LOCKFILE)
            r = scan_any_detailed(p, self.sdks)
        md = to_markdown(r.matches, "gradle.lockfile", r.warnings,
                         source_kind=r.kind)
        self.assertIn("gradle:cn.jiguang.sdk:jpush@5.2.0", md)
        self.assertIn("依赖清单/声明证明", md)
        decl = to_declaration(r.matches, "gradle.lockfile",
                              source_kind=r.kind)
        self.assertIn("high（Gradle/Maven 依赖清单命中）", decl)
        payload = json.loads(to_json(r.matches))
        jpush = [m for m in payload if m["id"] == "jpush"][0]
        self.assertEqual(jpush["version"], "5.2.0")
        sbom = json.loads(to_cyclonedx(r.matches, "gradle.lockfile"))
        versions = {c["name"]: c.get("version")
                    for c in sbom["components"]}
        self.assertIn("5.2.0", versions.values())
        sarif = json.loads(to_sarif(r.matches, "gradle.lockfile"))
        self.assertTrue(sarif["runs"][0]["results"])

    def test_diff_lockfiles_version_change(self):
        with TemporaryDirectory() as d:
            old = _write(d, "old/gradle.lockfile",
                         "cn.jiguang.sdk:jpush:4.9.0="
                         "releaseRuntimeClasspath\n")
            new = _write(d, "new/gradle.lockfile",
                         "cn.jiguang.sdk:jpush:5.2.0="
                         "releaseRuntimeClasspath\n"
                         "com.getui:gtsdk:3.3.17.0="
                         "releaseRuntimeClasspath\n")
            diff = diff_apks(old, new, self.sdks)
        self.assertEqual([m.sdk["id"] for m in diff.added], ["getui"])
        self.assertEqual(len(diff.changed), 1)
        self.assertFalse(diff.permissions_known)

    def test_cli_scan_and_gate(self):
        with TemporaryDirectory() as d:
            p = _write(d, "gradle.lockfile", LOCKFILE)
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["scan", str(p), "--fail-on", "high",
                             "--allow", "jpush,amap,amap-location,"
                             "bugly,umeng-push"])
            self.assertEqual(code, 0)
            self.assertIn("极光推送", out.getvalue())
            with redirect_stdout(io.StringIO()):
                code = main(["scan", str(p), "--fail-on", "high"])
            self.assertEqual(code, 1)

    def test_cli_bad_dep_file_exit2(self):
        with TemporaryDirectory() as d:
            p = _write(d, "pom.xml", "不是 xml")
            with redirect_stderr(io.StringIO()):
                code = main(["scan", str(p)])
            self.assertEqual(code, 2)

    def test_scan_dep_file_library_api(self):
        with TemporaryDirectory() as d:
            p = _write(d, "gradle.lockfile", LOCKFILE)
            matches = scan_dep_file(p, self.sdks)
        self.assertTrue(matches)
        self.assertEqual(matches.warnings, [])


class TestCoordTable(unittest.TestCase):
    def test_coords_point_at_real_sdks(self):
        sdks = load_dataset()
        ids = {s["id"] for s in sdks}
        for coord, hits in _COORDS.items():
            for sdk_id, _weak in hits:
                self.assertIn(sdk_id, ids, coord)

    def test_group_rule_and_guards(self):
        prefixes = _prefix_index(load_dataset())
        # groupId 就是包名前缀
        self.assertEqual(_lookup_coord("com.huawei.hms", "push",
                                       prefixes),
                         [("huawei-hms", False)])
        # 父级 groupId + artifact 拼成前缀
        self.assertEqual(_lookup_coord("com.amap.api", "location",
                                       prefixes),
                         [("amap-location", False)])
        # 无关库不误报，BOM/插件不报
        self.assertEqual(_lookup_coord("androidx.core", "core",
                                       prefixes), [])
        self.assertEqual(_lookup_coord("com.growingio.android",
                                       "autotracker-bom", prefixes), [])
        self.assertEqual(_lookup_coord("com.huawei.agconnect", "agcp",
                                       prefixes), [])


if __name__ == "__main__":
    unittest.main()
