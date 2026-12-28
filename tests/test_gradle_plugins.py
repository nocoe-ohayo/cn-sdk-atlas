"""Gradle 插件声明 + settings.gradle 扫描。

神策/GrowingIO 无埋点插件、华为 AGConnect、MobSDK 这几家
插件就是接入的一半，Mob 的依赖干脆是插件按配置块塞的，
清单里没有坐标。以前只扫坐标，这批全漏。插件在构建期跑，
单独出现只给 medium，Mob 分不清产品只给 low 候选。
settings 里声明的自定义 version catalog 顺着扫。
"""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (
    Match, find_sdks, load_dataset, scan_any_detailed,
    sdk_aliases, to_declaration,
)


def _write(directory, name, text):
    p = Path(directory) / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def _by_id(result):
    return {m.sdk["id"]: m for m in result.matches}


class TestPluginDecls(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def test_plugins_block_groovy_medium(self):
        text = (
            "plugins {\n"
            "    id 'com.android.application'\n"
            "    id 'com.sensorsdata.analytics.android' "
            "version '4.0.6' apply false\n"
            "    id 'com.growingio.android.autotracker' "
            "version '4.5.2' apply false\n"
            "}\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "build.gradle", text),
                                  self.sdks)
        by_id = _by_id(r)
        self.assertEqual(set(by_id), {"sensors", "growingio"})
        # 插件单独出现只给 medium，版本是插件的不是 SDK 的
        self.assertEqual(by_id["sensors"].confidence, "medium")
        self.assertIsNone(by_id["sensors"].version)
        self.assertIn(
            "gradle-plugin:com.sensorsdata.analytics.android"
            "@4.0.6", by_id["sensors"].evidence)
        self.assertIn("插件声明", by_id["sensors"].confidence_label)

    def test_plugins_block_kotlin_and_apply_legacy(self):
        text = (
            "plugins {\n"
            "    id(\"com.android.application\")\n"
            "    id(\"com.huawei.agconnect\")\n"
            "}\n"
            "apply(plugin = \"com.sensorsdata.analytics.android\")\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(
                _write(d, "build.gradle.kts", text), self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["huawei-hms"].confidence, "medium")
        self.assertIn("sensors", by_id)

        text = ("apply plugin: 'com.android.application'\n"
                "apply plugin: 'com.huawei.agconnect'\n"
                "dependencies { implementation "
                "'com.huawei.hms:push:6.12.0.300' }\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "build.gradle", text),
                                  self.sdks)
        by_id = _by_id(r)
        # 依赖实锤时 high，插件证据跟着一起留
        self.assertEqual(by_id["huawei-hms"].confidence, "high")
        self.assertTrue(any(e.startswith("gradle-plugin:")
                            for e in by_id["huawei-hms"].evidence))
        self.assertTrue(any(e.startswith("gradle:")
                            for e in by_id["huawei-hms"].evidence))

    def test_commented_plugin_and_classpath_not_counted(self):
        text = (
            "buildscript {\n"
            "    dependencies {\n"
            "        classpath 'com.huawei.agconnect:agcp:1.9.1.301'\n"
            "        classpath "
            "'com.sensorsdata.analytics.android:"
            "android-gradle-plugin2:4.0.6'\n"
            "    }\n"
            "}\n"
            "plugins {\n"
            "    id 'com.android.application'\n"
            "    // id 'com.growingio.android.autotracker'\n"
            "}\n"
            "/* apply plugin: 'com.mob.sdk' */\n"
            "dependencies { implementation "
            "'cn.jiguang.sdk:jpush:5.2.0' }\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "build.gradle", text),
                                  self.sdks)
        # classpath 坐标和注释掉的声明都不算集成
        self.assertEqual(set(_by_id(r)), {"jpush"})

    def test_id_outside_plugins_block_not_plugin(self):
        text = ("dependencies { implementation "
                "'cn.jiguang.sdk:jpush:5.2.0' }\n"
                "someConfig { id 'com.huawei.agconnect' }\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "build.gradle", text),
                                  self.sdks)
        self.assertNotIn("huawei-hms", _by_id(r))

    def test_alias_ref_alone_warns_unresolved(self):
        text = ("plugins {\n"
                "    alias(libs.plugins.agcp) apply false\n"
                "}\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(_write(d, "build.gradle", text),
                                  self.sdks)
        self.assertEqual(r.matches, [])
        self.assertTrue(any("libs" in w for w in r.warnings))


class TestMobPlugin(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def _scan(self, text):
        with TemporaryDirectory() as d:
            return scan_any_detailed(
                _write(d, "build.gradle", text), self.sdks)

    def test_mob_alone_both_low_candidates(self):
        r = self._scan("apply plugin: 'com.mob.sdk'\n")
        by_id = _by_id(r)
        self.assertEqual(set(by_id),
                         {"mob-sharesdk", "mob-secverify"})
        for m in by_id.values():
            self.assertEqual(m.confidence, "low")
            self.assertIn("分不清", m.confidence_label)
        # low 候选不进申报表正式区
        table = to_declaration(r.matches, "build.gradle")
        self.assertIn("低置信", table)

    def test_mob_config_block_picks_product(self):
        r = self._scan(
            "apply plugin: 'com.mob.sdk'\n"
            "MobSDK {\n"
            "    appKey \"x\"\n"
            "    SecVerify {}\n"
            "}\n")
        by_id = _by_id(r)
        self.assertEqual(set(by_id), {"mob-secverify"})
        self.assertEqual(by_id["mob-secverify"].confidence,
                         "medium")

    def test_mob_both_blocks_both_medium(self):
        r = self._scan(
            "plugins { id 'com.mob.sdk' }\n"
            "MobSDK {\n"
            "    ShareSDK { devInfo { Wechat {} } }\n"
            "    SecVerify {}\n"
            "}\n")
        by_id = _by_id(r)
        self.assertEqual(set(by_id),
                         {"mob-sharesdk", "mob-secverify"})
        for m in by_id.values():
            self.assertEqual(m.confidence, "medium")


class TestCatalogPlugins(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def test_catalog_plugins_section(self):
        text = (
            "[versions]\n"
            "agcp = \"1.9.1.301\"\n\n"
            "[libraries]\n"
            "jpush = \"cn.jiguang.sdk:jpush:5.2.0\"\n\n"
            "[plugins]\n"
            "agcp = { id = \"com.huawei.agconnect\", "
            "version.ref = \"agcp\" }\n"
            "sensors = \"com.sensorsdata.analytics.android:4.0.6\"\n"
            "android-app = { id = \"com.android.application\", "
            "version = \"8.5.0\" }\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(
                _write(d, "libs.versions.toml", text), self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["huawei-hms"].confidence, "medium")
        self.assertIn("gradle-plugin:com.huawei.agconnect@1.9.1.301",
                      by_id["huawei-hms"].evidence)
        self.assertIn(
            "gradle-plugin:com.sensorsdata.analytics.android@4.0.6",
            by_id["sensors"].evidence)
        self.assertEqual(by_id["jpush"].confidence, "high")

    def test_catalog_only_plugins_no_error(self):
        text = ("[plugins]\n"
                 "agcp = { id = \"com.huawei.agconnect\", "
                 "version = \"1.9.1.301\" }\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(
                _write(d, "libs.versions.toml", text), self.sdks)
        self.assertIn("huawei-hms", _by_id(r))


SETTINGS = """\
pluginManagement {
    repositories { google(); mavenCentral() }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    versionCatalogs {
        create("deps") {
            from(files("gradle/deps.versions.toml"))
        }
    }
}
rootProject.name = "demo"
include ':app'
"""

CUSTOM_CATALOG = """\
[versions]
agcp = "1.9.1.301"

[libraries]
jpush = "cn.jiguang.sdk:jpush:5.2.0"

[plugins]
agcp = { id = "com.huawei.agconnect", version.ref = "agcp" }
"""


class TestSettingsGradle(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def test_settings_follows_custom_catalog(self):
        with TemporaryDirectory() as d:
            _write(d, "gradle/deps.versions.toml", CUSTOM_CATALOG)
            r = scan_any_detailed(
                _write(d, "settings.gradle", SETTINGS), self.sdks)
        by_id = _by_id(r)
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertEqual(by_id["huawei-hms"].confidence, "medium")

    def test_settings_missing_catalog_warns(self):
        with TemporaryDirectory() as d:
            r = scan_any_detailed(
                _write(d, "settings.gradle", SETTINGS), self.sdks)
        self.assertEqual(r.matches, [])
        self.assertTrue(any("deps.versions.toml" in w
                            for w in r.warnings))

    def test_settings_absolute_catalog_not_followed(self):
        text = SETTINGS.replace(
            "gradle/deps.versions.toml", "/etc/deps.versions.toml")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(
                _write(d, "settings.gradle", text), self.sdks)
        self.assertEqual(r.matches, [])
        self.assertTrue(r.warnings)

    def test_settings_plain_project_empty_ok(self):
        text = ("pluginManagement { repositories { google() } }\n"
                 "rootProject.name = \"demo\"\n"
                 "include ':app'\n")
        with TemporaryDirectory() as d:
            r = scan_any_detailed(
                _write(d, "settings.gradle", text), self.sdks)
        self.assertEqual(r.matches, [])

    def test_settings_garbage_errors(self):
        with TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                scan_any_detailed(
                    _write(d, "settings.gradle", "随便写点啥\n"),
                    self.sdks)

    def test_renamed_settings_sniffed(self):
        with TemporaryDirectory() as d:
            _write(d, "gradle/deps.versions.toml", CUSTOM_CATALOG)
            r = scan_any_detailed(
                _write(d, "settings.txt", SETTINGS), self.sdks)
        self.assertIn("jpush", _by_id(r))

    def test_directory_merges_settings_and_app(self):
        with TemporaryDirectory() as d:
            _write(d, "settings.gradle", SETTINGS)
            _write(d, "gradle/deps.versions.toml", CUSTOM_CATALOG)
            _write(d, "app/build.gradle",
                   "plugins {\n"
                   "    id 'com.android.application'\n"
                   "    alias(libs.plugins.agcp)\n"
                   "    id 'com.sensorsdata.analytics.android'\n"
                   "}\n"
                   "dependencies { implementation deps.jpush }\n")
            r = scan_any_detailed(Path(d), self.sdks)
        by_id = _by_id(r)
        self.assertEqual(set(by_id),
                         {"jpush", "huawei-hms", "sensors"})
        # catalog 带上了，alias(libs.*) 不再报未解析
        self.assertFalse(any("libs" in w for w in r.warnings))


class TestPluginConfidenceRules(unittest.TestCase):
    def test_plugin_does_not_pad_to_high(self):
        # 插件 + 共用基础库凑不出 high，跟 keep 规则一个口径
        m = Match(sdk={}, evidence=[
            "gradle-plugin:com.sensorsdata.analytics.android",
            "gradle-shared:com.sensorsdata.analytics.android:x"])
        self.assertEqual(m.confidence, "medium")

    def test_mob_shared_plus_meta_still_low(self):
        m = Match(sdk={}, evidence=[
            "gradle-plugin-shared:com.mob.sdk", "meta:MOB_APPKEY"])
        self.assertEqual(m.confidence, "low")

    def test_show_aliases_and_find(self):
        self.assertIn(("com.huawei.agconnect", False),
                      sdk_aliases("huawei-hms")["gradle-plugin"])
        self.assertIn(("com.mob.sdk", True),
                      sdk_aliases("mob-secverify")["gradle-plugin"])
        found = find_sdks(load_dataset(), "com.mob.sdk")
        self.assertEqual({s["id"] for s in found},
                         {"mob-sharesdk", "mob-secverify"})


class TestMobCrossFile(unittest.TestCase):
    """插件声明和 MobSDK {} 配置块不在同一份文件时
    跨文件定产品：根目录 apply false + app 模块写
    ShareSDK，以前确认的那个还被共用证据拉成 low，
    秒验也留着当候选。"""

    def setUp(self):
        self.sdks = load_dataset()

    def test_root_plugin_app_config_block(self):
        with TemporaryDirectory() as d:
            _write(d, "build.gradle",
                   "plugins { id 'com.mob.sdk' "
                   "version '2024.1' apply false }\n")
            _write(d, "app/build.gradle",
                   "MobSDK { ShareSDK { devInfo { } } }\n"
                   "dependencies {}\n")
            r = scan_any_detailed(Path(d), self.sdks)
        by_id = _by_id(r)
        self.assertEqual(set(by_id), {"mob-sharesdk"})
        self.assertEqual(by_id["mob-sharesdk"].confidence,
                         "medium")


class TestSettingsCatalogEscape(unittest.TestCase):
    """settings 里 catalog 路径 ../ 跳出工程、软链接
    指到工程外，都不跟——扫工程不读工程外的文件。"""

    def setUp(self):
        self.sdks = load_dataset()

    def _settings(self, ref):
        return ("dependencyResolutionManagement { "
                "versionCatalogs { create(\"deps\") { "
                f"from(files(\"{ref}\")) }} }} }}\n")

    def test_dotdot_escape_not_followed(self):
        with TemporaryDirectory() as d:
            _write(d, "outside.toml",
                   '[libraries]\njpush = '
                   '"cn.jiguang.sdk:jpush:5.0.0"\n')
            p = _write(d, "proj/settings.gradle",
                       self._settings("../outside.toml"))
            r = scan_any_detailed(p, self.sdks)
        self.assertEqual(r.matches, [])
        self.assertTrue(any("不在工程目录" in w
                            for w in r.warnings))

    def test_symlink_escape_not_followed(self):
        with TemporaryDirectory() as d:
            outside = _write(d, "outside.toml",
                             '[libraries]\njpush = '
                             '"cn.jiguang.sdk:jpush:5.0.0"\n')
            proj = Path(d) / "proj"
            proj.mkdir()
            (proj / "link.toml").symlink_to(outside)
            p = _write(d, "proj/settings.gradle",
                       self._settings("link.toml"))
            r = scan_any_detailed(p, self.sdks)
        self.assertEqual(r.matches, [])


class TestGradleParsingFixes(unittest.TestCase):
    def setUp(self):
        self.sdks = load_dataset()

    def _scan(self, name, text):
        with TemporaryDirectory() as d:
            return scan_any_detailed(
                _write(d, name, text), self.sdks)

    def test_kotlin_nested_block_comment(self):
        # Kotlin 块注释能嵌套，内层 */ 之后还在注释里
        r = self._scan(
            "build.gradle.kts",
            "/* outer\n/* inner */\n"
            "dependencies { implementation("
            "\"cn.jiguang.sdk:jpush:5.0.0\") }\n"
            "still comment */\n"
            "dependencies { implementation("
            "\"com.tencent.bugly:crashreport:4.0\") }\n")
        self.assertEqual(set(_by_id(r)), {"bugly"})

    def test_catalog_brace_in_comment_and_quoted_key(self):
        r = self._scan(
            "libs.versions.toml",
            "[libraries] # { deps\n"
            '"my.jpush" = "cn.jiguang.sdk:jpush:5.0"\n'
            'bugly = "com.tencent.bugly:crashreport:4.0" '
            '# pinned }\n')
        self.assertEqual(set(_by_id(r)), {"jpush", "bugly"})

    def test_unresolved_var_mid_version_not_exact(self):
        r = self._scan(
            "build.gradle",
            "dependencies { implementation "
            "'cn.jiguang.sdk:jpush:5.0-$buildNum' }\n")
        m = _by_id(r)["jpush"]
        self.assertIsNone(m.version)
        self.assertTrue(any("动态版本" in w
                            for w in r.warnings))

    def test_provided_config_not_packaged(self):
        r = self._scan(
            "build.gradle",
            "dependencies { provided "
            "'cn.jiguang.sdk:jpush:5.0.0' }\n")
        self.assertEqual(r.matches, [])

    def test_plugin_plus_broad_keep_stays_medium(self):
        # 已确认的 medium 证据不能被共用候选拉成 low
        m = Match(sdk={}, evidence=[
            "gradle-plugin:com.huawei.agconnect",
            "keep-shared:com.huawei.**"])
        self.assertEqual(m.confidence, "medium")

    def test_generic_meta_does_not_pad_ref_to_high(self):
        m = Match(sdk={}, evidence=[
            "package-ref:com.igexin.sdk", "meta:PUSH_APPID"])
        self.assertEqual(m.confidence, "medium")


if __name__ == "__main__":
    unittest.main()
