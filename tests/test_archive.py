"""本地 .aar/.jar 本体扫描。

清单扫不到的那批：implementation files('libs/xxx.aar')、
厂商官网下载丢进 libs 的。打开本体看 .class 包名、aar 的
manifest meta-data、jni/*.so、pom.properties 坐标。
假 class（空文件改名）、假 .so 不算证据，跟 APK 一个口径。
"""

import io
import json
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (
    archive_kind, diff_apks, find_archives, load_dataset,
    scan_any_detailed, scan_archive, scan_archive_detailed,
    to_cyclonedx, to_declaration, to_markdown, to_sarif,
)
from cn_sdk_atlas.cli import main
from tests.apkutil import build_elf

SDKS = load_dataset()


def class_bytes(major=52):
    return b"\xca\xfe\xba\xbe\x00\x00" + major.to_bytes(2, "big") \
        + b"\x00" * 32


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def jar_entries(*classes):
    return {c.replace(".", "/") + ".class": class_bytes()
            for c in classes}


def write(path: Path, entries):
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="cn.jpush.android">
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS"/>
    <application>
        <meta-data android:name="JPUSH_APPKEY" android:value="x"/>
        <service android:name="cn.jpush.android.service.PushService"/>
    </application>
</manifest>
"""


def jpush_aar(path: Path, version="5.2.0"):
    classes = zip_bytes(jar_entries(
        "cn.jpush.android.api.JPushInterface",
        "cn.jpush.android.service.PushService"))
    return write(path, {
        "classes.jar": classes,
        "AndroidManifest.xml": MANIFEST,
        "jni/arm64-v8a/libjpush.so": build_elf(),
        "META-INF/MANIFEST.MF":
            f"Manifest-Version: 1.0\nImplementation-Version: {version}\n",
        "R.txt": "int string app_name 0x7f000001\n",
    })


class ArchiveScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self, result):
        return {m.sdk["id"]: m for m in result.matches}

    def test_aar_package_meta_so_and_version(self):
        r = scan_archive_detailed(jpush_aar(self.dir / "jpush.aar"), SDKS)
        self.assertEqual(r.kind, "archive")
        jpush = self.ids(r)["jpush"]
        self.assertEqual(jpush.confidence, "high")
        self.assertIn("package:cn.jpush.android", jpush.evidence)
        self.assertIn("meta:JPUSH_APPKEY", jpush.evidence)
        self.assertIn("so:libjpush.so", jpush.evidence)
        # 只确认了一个 SDK，MANIFEST.MF 的版本敢安上去
        self.assertEqual(jpush.version, "5.2.0")
        self.assertEqual(r.permissions,
                         ["android.permission.POST_NOTIFICATIONS"])
        self.assertTrue(r.permissions_known)
        # 共用 JPUSH_APPKEY 的兄弟只给 low 候选，不实锤
        self.assertEqual(self.ids(r)["janalytics"].confidence, "low")

    def test_jar_classes_only(self):
        p = write(self.dir / "bugly.jar", jar_entries(
            "com.tencent.bugly.crashreport.CrashReport",
            "com.tencent.bugly.Bugly"))
        r = scan_archive_detailed(p, SDKS)
        bugly = self.ids(r)["bugly"]
        self.assertEqual(bugly.confidence, "high")
        self.assertIsNone(bugly.version)  # 没版本线索就不编
        self.assertFalse(r.permissions_known)  # jar 没有 manifest

    def test_scan_archive_wrapper_and_kind(self):
        p = jpush_aar(self.dir / "x.aar")
        self.assertEqual(archive_kind(p), "aar")
        self.assertEqual(archive_kind("y.JAR"), "jar")
        self.assertIsNone(archive_kind("z.apk"))
        matches = scan_archive(p, SDKS)
        self.assertIn("jpush", {m.sdk["id"] for m in matches})

    def test_renamed_archive_sniffed_by_content(self):
        p = jpush_aar(self.dir / "vendor-lib.bin")
        r = scan_any_detailed(p, SDKS)
        self.assertEqual(r.kind, "archive")
        self.assertIn("jpush", self.ids(r))
        p2 = write(self.dir / "mystery.dat",
                   jar_entries("com.tencent.bugly.Bugly"))
        self.assertIn("bugly", self.ids(scan_any_detailed(p2, SDKS)))

    def test_apk_not_stolen_by_archive_sniff(self):
        # 有 dex 的 zip 是包不是库，哪怕里面躺着 .class
        from tests.apkutil import make_apk
        p = self.dir / "app.apk"
        make_apk(p, descriptors=["Lcom/example/Main;"],
                 extra={"cn/jpush/android/Fake.class": class_bytes()})
        r = scan_any_detailed(p, SDKS)
        self.assertEqual(r.kind, "apk")
        self.assertNotIn("jpush", self.ids(r))

    def test_fake_class_files_ignored(self):
        p = write(self.dir / "fake.jar", {
            "cn/jpush/android/api/JPushInterface.class": b"",
            "cn/jpush/android/service/PushService.class": b"not a class",
            "com/tencent/bugly/Bugly.class": class_bytes(major=999),
        })
        r = scan_archive_detailed(p, SDKS)
        self.assertEqual(r.matches, [])
        self.assertTrue(any("不是合法 class" in w for w in r.warnings))

    def test_fake_so_ignored(self):
        classes = zip_bytes(jar_entries("com.example.Main"))
        p = write(self.dir / "x.aar", {
            "classes.jar": classes,
            "AndroidManifest.xml": "<manifest package=\"com.example\"/>",
            "jni/arm64-v8a/libjpush.so": b"",
            "jni/armeabi-v7a/libBugly.so": build_elf(machine=183),
        })
        r = scan_archive_detailed(p, SDKS)
        self.assertNotIn("jpush", self.ids(r))
        # arm64 的 ELF 塞进 armeabi 目录，abi 对不上不算
        self.assertNotIn("bugly", self.ids(r))
        self.assertTrue(any("不是合法 ELF" in w for w in r.warnings))

    def test_libs_nested_jar_and_fat_jar(self):
        inner = zip_bytes(jar_entries("com.tencent.bugly.Bugly"))
        p = write(self.dir / "bundle.aar", {
            "classes.jar": zip_bytes(jar_entries("com.example.Main")),
            "libs/bugly.jar": inner,
            "AndroidManifest.xml": "<manifest package=\"com.example\"/>",
        })
        self.assertIn("bugly",
                      self.ids(scan_archive_detailed(p, SDKS)))
        fat = write(self.dir / "fat.jar", {
            **jar_entries("com.example.Main"),
            "lib/bugly.jar": inner,
        })
        self.assertIn("bugly",
                      self.ids(scan_archive_detailed(fat, SDKS)))

    def test_pom_properties_coordinate_and_version(self):
        # 类名被 relocate 过，包名指纹瞎了，坐标是唯一线索
        p = write(self.dir / "relocated.jar", {
            **jar_entries("a.b.c.Main", "a.b.c.Helper"),
            "META-INF/maven/cn.jiguang.sdk/jpush/pom.properties":
                "groupId=cn.jiguang.sdk\nartifactId=jpush\n"
                "version=5.2.0\n",
        })
        r = scan_archive_detailed(p, SDKS)
        jpush = self.ids(r)["jpush"]
        self.assertEqual(jpush.confidence, "high")
        self.assertEqual(jpush.version, "5.2.0")
        self.assertTrue(any(e.startswith("maven:cn.jiguang.sdk:jpush@")
                            for e in jpush.evidence))

    def test_pom_properties_shared_base_is_medium(self):
        p = write(self.dir / "umeng-common.jar", {
            **jar_entries("com.example.Main"),
            "META-INF/maven/com.umeng.umsdk/common/pom.properties":
                "groupId=com.umeng.umsdk\nartifactId=common\n"
                "version=9.6.0\n",
        })
        r = scan_archive_detailed(p, SDKS)
        umeng = self.ids(r)["umeng-analytics"]
        self.assertEqual(umeng.confidence, "medium")
        self.assertEqual(umeng.version, "9.6.0")

    def test_manifest_version_not_assigned_to_two_sdks(self):
        p = write(self.dir / "both.jar", {
            **jar_entries("cn.jpush.android.api.JPushInterface",
                          "com.tencent.bugly.Bugly"),
            "META-INF/MANIFEST.MF":
                "Implementation-Version: 1.0.0\n",
        })
        r = scan_archive_detailed(p, SDKS)
        self.assertIsNone(self.ids(r)["jpush"].version)
        self.assertIsNone(self.ids(r)["bugly"].version)

    def test_multi_release_and_module_info(self):
        p = write(self.dir / "mr.jar", {
            "module-info.class": class_bytes(),
            "META-INF/versions/11/com/tencent/bugly/Bugly.class":
                class_bytes(),
        })
        self.assertIn("bugly",
                      self.ids(scan_archive_detailed(p, SDKS)))

    def test_unknown_prefix_candidates(self):
        p = write(self.dir / "unknown.jar", jar_entries(
            "com.mysteryvendor.sdk.Core",
            "com.mysteryvendor.sdk.Helper",
            "com.mysteryvendor.sdk.net.Client"))
        r = scan_archive_detailed(p, SDKS)
        self.assertEqual([c["prefix"] for c in r.unknown_prefixes],
                         ["com.mysteryvendor.sdk"])

    def test_assets_payload_warned_not_scanned(self):
        inner = zip_bytes(jar_entries("cn.jpush.android.api.JPushInterface"))
        p = write(self.dir / "x.aar", {
            "classes.jar": zip_bytes(jar_entries("com.example.Main")),
            "assets/plugin.jar": inner,
            "AndroidManifest.xml": "<manifest package=\"com.example\"/>",
        })
        r = scan_archive_detailed(p, SDKS)
        self.assertNotIn("jpush", self.ids(r))
        self.assertTrue(any("未扫描的代码载荷" in w
                            for w in r.warnings))

    def test_empty_aar_warns_not_silent(self):
        p = write(self.dir / "res-only.aar", {
            "res/values/values.xml": "<resources/>",
            "AndroidManifest.xml": "<manifest package=\"com.example\"/>",
        })
        r = scan_archive_detailed(p, SDKS)
        self.assertEqual(r.matches, [])
        self.assertTrue(any("没扫到任何合法 .class" in w
                            for w in r.warnings))

    def test_not_an_archive_raises(self):
        p = self.dir / "notes.txt"
        p.write_text("hello", encoding="utf-8")
        with self.assertRaises(ValueError):
            scan_archive_detailed(p, SDKS)
        bad = self.dir / "bad.aar"
        bad.write_bytes(b"not a zip")
        with self.assertRaises(Exception):
            scan_archive_detailed(bad, SDKS)

    def test_duplicate_entries_both_scanned(self):
        p = self.dir / "dup.jar"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("com/example/Main.class", class_bytes())
            zf.writestr("com/example/Main.class",
                        class_bytes())  # 同名第二份
            zf.writestr("com/tencent/bugly/Bugly.class", class_bytes())
        r = scan_archive_detailed(p, SDKS)
        self.assertIn("bugly", self.ids(r))
        self.assertTrue(any("重复条目" in w for w in r.warnings))

    def test_obfuscated_classes_warned(self):
        entries = {f"x/y/{c}.class": class_bytes()
                   for c in "abcdefghijklmnopqrstuvwxyzabcd"}
        p = write(self.dir / "obf.jar", entries)
        r = scan_archive_detailed(p, SDKS)
        self.assertTrue(any("混淆" in w for w in r.warnings))

    def test_directory_merges_manifest_and_local_archive(self):
        app = self.dir / "my-app"
        (app / "app").mkdir(parents=True)
        (app / "app" / "build.gradle").write_text(
            "dependencies { implementation 'com.tencent.bugly:"
            "crashreport:4.1.9'\n"
            "implementation files('libs/jpush.aar') }\n",
            encoding="utf-8")
        jpush_aar(app / "app" / "libs" / "jpush.aar")
        # build/ 里的是构建产物，不该重复扫
        jpush_aar(app / "app" / "build" / "jpush.aar")
        r = scan_any_detailed(app, SDKS)
        self.assertIn("bugly", self.ids(r))   # 清单来的
        jpush = self.ids(r)["jpush"]          # 本体来的
        self.assertEqual(jpush.version, "5.2.0")
        self.assertTrue(any("(jpush.aar)" in e for e in jpush.evidence))
        # build 里的那份没扫，证据只出现一遍
        pkg_ev = [e for e in jpush.evidence
                  if e.startswith("package:")]
        self.assertEqual(len(pkg_ev), 1)

    def test_directory_only_archives(self):
        libs = self.dir / "libs"
        jpush_aar(libs / "jpush.aar")
        write(libs / "bugly.jar",
              jar_entries("com.tencent.bugly.Bugly"))
        r = scan_any_detailed(libs, SDKS)
        self.assertEqual(r.kind, "archive")
        self.assertIn("jpush", self.ids(r))
        self.assertIn("bugly", self.ids(r))
        self.assertEqual(len(find_archives(libs)), 2)

    def test_directory_broken_archive_warned_not_fatal(self):
        libs = self.dir / "libs"
        libs.mkdir()
        (libs / "broken.aar").write_bytes(b"not a zip")
        jpush_aar(libs / "jpush.aar")
        r = scan_any_detailed(libs, SDKS)
        self.assertIn("jpush", self.ids(r))
        self.assertTrue(any("broken.aar" in w for w in r.warnings))

    def test_diff_aar_versions_and_permissions(self):
        old = jpush_aar(self.dir / "old.aar", version="5.1.0")
        classes = zip_bytes(jar_entries(
            "cn.jpush.android.api.JPushInterface",
            "cn.jpush.android.service.PushService",
            "com.tencent.bugly.Bugly"))
        new = write(self.dir / "new.aar", {
            "classes.jar": classes,
            "AndroidManifest.xml": MANIFEST.replace(
                "</manifest>",
                '<uses-permission android:name='
                '"android.permission.ACCESS_FINE_LOCATION"/>'
                "</manifest>"),
            "META-INF/MANIFEST.MF": "Implementation-Version: 5.2.0\n",
        })
        diff = diff_apks(old, new, SDKS)
        self.assertIn("bugly", {m.sdk["id"] for m in diff.added})
        self.assertEqual(diff.permissions_added,
                         ["android.permission.ACCESS_FINE_LOCATION"])
        self.assertTrue(diff.permissions_known)

    def test_declaration_and_markdown_archive_caveat(self):
        r = scan_archive_detailed(jpush_aar(self.dir / "j.aar"), SDKS)
        decl = to_declaration(r.matches, "j.aar", r.warnings,
                              r.unknown_prefixes, source_kind=r.kind)
        self.assertIn("极光推送", decl)
        self.assertIn("扫 aar/jar 本体", decl)
        md = to_markdown([], "x.jar", source_kind="archive")
        self.assertIn("不等于它", md)

    def test_sbom_and_sarif_carry_version(self):
        r = scan_archive_detailed(jpush_aar(self.dir / "j.aar"), SDKS)
        sbom = json.loads(to_cyclonedx(r.matches, "j.aar"))
        comp = [c for c in sbom["components"]
                if "jpush" in c["bom-ref"]][0]
        self.assertEqual(comp["version"], "5.2.0")
        sarif = json.loads(to_sarif(r.matches, "j.aar"))
        self.assertTrue(sarif["runs"][0]["results"])

    def test_cli_scan_aar_fail_on_and_allow(self):
        p = jpush_aar(self.dir / "jpush.aar")
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["scan", str(p), "--fail-on", "high"])
        self.assertEqual(code, 1)
        self.assertIn("极光推送", out.getvalue())
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["scan", str(p), "--fail-on", "high",
                         "--allow", "jpush"])
        self.assertEqual(code, 0)

    def test_cli_sbom_aar(self):
        p = jpush_aar(self.dir / "jpush.aar")
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["sbom", str(p)])
        self.assertEqual(code, 0)
        self.assertIn("5.2.0", out.getvalue())

    def test_cli_refuses_overwrite_archive_in_dir(self):
        libs = self.dir / "libs"
        target = jpush_aar(libs / "jpush.aar")
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(["scan", str(libs), "-o", str(target)])
        self.assertEqual(code, 2)
        self.assertIn("refusing to overwrite", err.getvalue())


class NestedArchiveFixesTest(unittest.TestCase):
    def test_jar_embedding_aar_scanned(self):
        # fat jar 里嵌 aar 是打包本地库的常见形状，
        # 以前静默漏掉，里面的 SDK 全瞎
        aar = zip_bytes({
            "classes.jar": zip_bytes(jar_entries(
                "cn.jpush.android.api.JPushInterface")),
            "AndroidManifest.xml": MANIFEST,
        })
        with TemporaryDirectory() as td:
            p = write(Path(td) / "fat.jar", {
                **jar_entries("com.example.Main"),
                "libs/jpush.aar": aar,
            })
            r = scan_archive_detailed(p, SDKS)
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertIn("jpush", by_id)
        self.assertEqual(by_id["jpush"].confidence, "high")

    def test_manifest_mf_section_version_ignored(self):
        # per-entry 分节里的版本是别的条目的，
        # 不能安给整个包唯一检出的 SDK
        with TemporaryDirectory() as td:
            p = write(Path(td) / "x.jar", {
                **jar_entries(
                    "cn.jpush.android.api.JPushInterface"),
                "META-INF/MANIFEST.MF":
                    "Manifest-Version: 1.0\n\n"
                    "Name: com/example/\n"
                    "Implementation-Version: 9.9.9-other\n",
            })
            r = scan_archive_detailed(p, SDKS)
        m = {x.sdk["id"]: x for x in r.matches}["jpush"]
        self.assertIsNone(m.version)

    def test_pom_properties_colon_separator(self):
        with TemporaryDirectory() as td:
            p = write(Path(td) / "y.jar", {
                **jar_entries("com.example.Main"),
                "META-INF/maven/cn.jiguang.sdk/jpush/"
                "pom.properties":
                    "groupId: cn.jiguang.sdk\n"
                    "artifactId: jpush\n"
                    "version: 5.0.0\n",
            })
            r = scan_archive_detailed(p, SDKS)
        m = {x.sdk["id"]: x for x in r.matches}["jpush"]
        self.assertEqual(m.version, "5.0.0")


if __name__ == "__main__":
    unittest.main()
