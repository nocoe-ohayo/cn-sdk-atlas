"""AAB 支持：模块布局 + protobuf manifest。

样本是按官方 AAB 布局和 aapt2 Resources.proto 的 XmlNode
schema 手工构造的（tests/apkutil.make_aab / build_proto_manifest），
不是真机打出来的 bundle——构造器带了 source/resource_id/
compiled_item 这些真文件里有的字段，但没拿真实 Play 包验过，
这点 README 里也写了。真包扫出怪结果请开 issue。
"""

import io
import json
import shutil
import subprocess
import unittest
import warnings as py_warnings
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import load_dataset, scan_aab, scan_aab_detailed, scan_apk
from cn_sdk_atlas.cli import main
from tests.apkutil import (
    _pb_attr, _pb_element, _pb_len, _pb_node, _pb_str, _pb_varint,
    build_axml, build_dex, build_elf, build_proto_manifest,
    make_aab, make_apk,
)

ROOT = Path(__file__).resolve().parent.parent
SDKS = load_dataset(ROOT / "data" / "sdks.json")

UMENG = "Lcom/umeng/analytics/MobclickAgent;"
BUGLY = "Lcom/tencent/bugly/crashreport/CrashReport;"
ALIPAY = "Lcom/alipay/sdk/app/PayTask;"
MAIN = "Lcom/example/myapp/MainActivity;"


def ids(result):
    return {m.sdk["id"]: m for m in result.matches}


class TestAabScan(unittest.TestCase):
    def scan(self, modules=None, extra=None):
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, modules=modules, extra=extra)
            return scan_aab_detailed(aab, SDKS)

    def test_base_module_all_evidence_kinds(self):
        r = self.scan({"base": dict(
            descriptors=[UMENG, MAIN],
            manifest=build_proto_manifest(
                meta_keys=["UMENG_APPKEY"],
                components=["com.tencent.bugly.beta.BetaService"]),
            sos=["libBugly.so"])})
        m = ids(r)
        self.assertEqual(m["umeng-analytics"].confidence, "high")
        self.assertIn("package:com.umeng.analytics",
                      m["umeng-analytics"].evidence)
        self.assertIn("meta:UMENG_APPKEY", m["umeng-analytics"].evidence)
        # 组件类名 + .so 双证据 high；dex 里没 bugly 类，
        # 组件证据单独看是 manifest-class-ref（弱证据）
        self.assertEqual(m["bugly"].confidence, "high")
        self.assertIn("manifest-class-ref:com.tencent.bugly",
                      m["bugly"].evidence)
        self.assertIn("so:libBugly.so", m["bugly"].evidence)
        self.assertEqual(r.warnings, [])

    def test_feature_module_sdk_counts(self):
        # SDK 只在动态功能模块里：一样要申报，不能只扫 base
        r = self.scan({
            "base": dict(descriptors=[MAIN],
                         manifest=build_proto_manifest()),
            "feature_pay": dict(
                descriptors=[ALIPAY],
                manifest=build_proto_manifest(meta_keys=["JPUSH_CHANNEL"])),
        })
        m = ids(r)
        self.assertIn("alipay", m)
        self.assertEqual(m["jpush"].confidence, "medium")  # 独有 meta-key
        self.assertTrue(any("feature_pay" in w for w in r.warnings),
                        r.warnings)

    def test_same_content_apk_and_aab_agree(self):
        with TemporaryDirectory() as td:
            apk, aab = Path(td) / "app.apk", Path(td) / "app.aab"
            make_apk(apk, descriptors=[UMENG, BUGLY],
                     manifest=build_axml(["UMENG_APPKEY"]),
                     sos=["libBugly.so"])
            make_aab(aab, {"base": dict(
                descriptors=[UMENG, BUGLY],
                manifest=build_proto_manifest(meta_keys=["UMENG_APPKEY"]),
                sos=["libBugly.so"])})
            a = scan_apk(apk, SDKS)
            b = scan_aab(aab, SDKS)
        self.assertEqual(
            [(m.sdk["id"], m.confidence, m.evidence) for m in a],
            [(m.sdk["id"], m.confidence, m.evidence) for m in b])

    def test_multidex_and_multi_abi(self):
        r = self.scan({"base": dict(
            dex_blobs={"classes.dex": build_dex([MAIN]),
                       "classes2.dex": build_dex([UMENG])},
            manifest=build_proto_manifest(),
            sos=[("base/lib/x86_64/libBugly.so", build_elf(machine=62)),
                 ("base/lib/armeabi-v7a/libBugly.so", build_elf(machine=40))])})
        m = ids(r)
        self.assertIn("umeng-analytics", m)
        self.assertIn("so:libBugly.so", m["bugly"].evidence)

    def test_fake_paths_not_evidence(self):
        # assets/BUNDLE-METADATA 里塞的 dex Android 不加载，
        # base/lib 里的假 ELF 也不算；但 root/lib 的 .so 会被
        # 搬到生成 APK 的 lib/ 下，是真证据（见下面断言）
        r = self.scan(
            {"base": dict(descriptors=[MAIN],
                          manifest=build_proto_manifest(),
                          sos=[("base/lib/arm64-v8a/libBugly.so", b"fake")])},
            extra={
                "base/assets/dex/classes.dex": build_dex([UMENG]),
                "base/root/lib/arm64-v8a/libBugly.so": build_elf(),
                "BUNDLE-METADATA/dex/classes.dex": build_dex([BUGLY]),
                "base/res/raw/classes.dex": build_dex([ALIPAY]),
            })
        # 只有 root/lib 的真 ELF 算数（bugly medium），
        # assets/res/BUNDLE-METADATA 里的 dex 全不算
        self.assertEqual({m.sdk["id"] for m in r.matches}, {"bugly"})
        self.assertTrue(any("不是合法 ELF" in w for w in r.warnings))
        self.assertTrue(any("代码载荷" in w for w in r.warnings))

    def test_bundle_like_without_config_not_scanned(self):
        # 没 BundleConfig.pb 就不认模块路径：APK 里塞 base/dex
        # 冒充 bundle 证据这条路堵死，并明确警告
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("classes.dex", build_dex([UMENG]))
                zf.writestr("AndroidManifest.xml", build_axml([]))
                zf.writestr("base/dex/classes.dex", build_dex([BUGLY]))
            r = scan_aab_detailed(apk, SDKS)
        self.assertIn("umeng-analytics", ids(r))
        self.assertNotIn("bugly", ids(r))
        self.assertTrue(any("BundleConfig.pb" in w for w in r.warnings))

    def test_empty_bundle_warns(self):
        r = self.scan({})
        self.assertEqual(r.matches, [])
        self.assertTrue(any("未找到 classes" in w for w in r.warnings))
        self.assertTrue(any("未找到 AndroidManifest" in w for w in r.warnings))

    def test_duplicate_module_dex_both_scanned(self):
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            with py_warnings.catch_warnings():
                py_warnings.simplefilter("ignore")
                with zipfile.ZipFile(aab, "w") as zf:
                    zf.writestr("BundleConfig.pb", b"\x0a\x04test")
                    zf.writestr("base/dex/classes.dex", build_dex([UMENG]))
                    zf.writestr("base/dex/classes.dex", build_dex([BUGLY]))
                    zf.writestr("base/manifest/AndroidManifest.xml",
                                build_proto_manifest())
            r = scan_aab_detailed(aab, SDKS)
        # 重复条目两份都扫：只扫第一份，第二份正好藏 SDK
        self.assertIn("umeng-analytics", ids(r))
        self.assertIn("bugly", ids(r))
        self.assertTrue(any("重复条目" in w for w in r.warnings))

    def test_extension_does_not_matter(self):
        # 改名成 .apk 的 bundle 照样按 AAB 扫，靠内容认
        with TemporaryDirectory() as td:
            p = Path(td) / "app.apk"
            make_aab(p, {"base": dict(
                descriptors=[UMENG], manifest=build_proto_manifest())})
            r = scan_apk(p, SDKS)
        self.assertIn("umeng-analytics", {m.sdk["id"] for m in r})


class TestProtoManifest(unittest.TestCase):
    def scan_manifest(self, manifest):
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, {"base": dict(descriptors=[MAIN],
                                        manifest=manifest)})
            return scan_aab_detailed(aab, SDKS)

    def test_value_text_and_foreign_ns_not_evidence(self):
        # meta-data 的 value 里写个 key、文本节点里写个 key、
        # app:name 冒充 android:name——都不算装了 SDK
        auto_ns = "http://schemas.android.com/apk/res-auto"
        manifest = build_proto_manifest(
            meta_keys=["SOME_KEY"],
            meta_values={"SOME_KEY": "JPUSH_CHANNEL"},
            extra_children=[
                _pb_len(2, b"UMENG_APPKEY"),  # XmlNode.text
                _pb_node(_pb_element("meta-data", [
                    _pb_attr("name", "JPUSH_CHANNEL", ns=auto_ns)])),
                _pb_node(_pb_element("service", [
                    _pb_attr("name", "com.tencent.bugly.BetaService",
                             ns=auto_ns)])),
            ])
        r = self.scan_manifest(manifest)
        self.assertEqual(r.matches, [], r.warnings)

    def test_relative_component_and_target_activity(self):
        manifest = build_proto_manifest(
            package="com.tencent",
            components=[".bugly.beta.BetaService"],
            extra_children=[_pb_node(_pb_element("activity-alias", [
                _pb_attr("name", "com.example.Alias"),
                _pb_attr("targetActivity",
                         "com.umeng.analytics.MobclickActivity"),
            ]))])
        m = ids(self.scan_manifest(manifest))
        # dex 里没这两个包的类，组件证据降为 ref（medium）
        self.assertIn("manifest-class-ref:com.tencent.bugly",
                      m["bugly"].evidence)
        self.assertIn("manifest-class-ref:com.umeng.analytics",
                      m["umeng-analytics"].evidence)

    def test_unknown_fields_skipped(self):
        # 以后 aapt2 给 XmlNode 加字段，老解析器别整份罢工
        manifest = build_proto_manifest(meta_keys=["JPUSH_CHANNEL"])
        manifest += _pb_len(99, b"future") + _pb_varint(98 << 3) + _pb_varint(1)
        m = ids(self.scan_manifest(manifest))
        self.assertIn("jpush", m)

    def test_truncated_proto_falls_back_with_warning(self):
        good = build_proto_manifest(meta_keys=["UMENG_APPKEY"])
        # 截掉尾巴：key 字符串完整，结构烂掉
        r = self.scan_manifest(good[:-10])
        self.assertTrue(any("无法解析" in w for w in r.warnings), r.warnings)
        # 退回字符串扫描捞不回 exact key（长度字节粘连），
        # 警告里说了可能漏报；至少不能凭烂 manifest 凑出 high
        self.assertNotIn("high", {m.confidence for m in r.matches})

    def test_garbage_and_wrong_root_fall_back(self):
        for blob in (b"\xff\xff\xff\xff", _pb_node(_pb_element("application"))):
            r = self.scan_manifest(blob)
            self.assertTrue(any("无法解析" in w for w in r.warnings),
                            (blob, r.warnings))
            self.assertEqual(r.matches, [])

    def test_android_ns_must_be_exact(self):
        # res-auto 也带 schemas.android.com 字样，以前子串检查
        # 会把 app:name 当 android:name（AXML/proto 共用这条）
        from cn_sdk_atlas.detector import _is_android_ns
        self.assertTrue(_is_android_ns(
            "http://schemas.android.com/apk/res/android"))
        self.assertFalse(_is_android_ns(
            "http://schemas.android.com/apk/res-auto"))
        self.assertFalse(_is_android_ns("http://example.com/android"))

    def test_deep_nesting_does_not_crash(self):
        node = _pb_node(_pb_element("div"))
        for _ in range(200):
            node = _pb_node(_pb_element("div", children=[node]))
        r = self.scan_manifest(build_proto_manifest(extra_children=[node]))
        self.assertTrue(any("无法解析" in w for w in r.warnings), r.warnings)


class TestAabCli(unittest.TestCase):
    def test_cli_scan_aab_json_and_fail_on(self):
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, {"base": dict(
                descriptors=[UMENG],
                manifest=build_proto_manifest(meta_keys=["UMENG_APPKEY"]))})
            out = io.StringIO()
            with redirect_stdout(out):
                rc = main(["scan", str(aab), "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            rows = payload["matches"] if isinstance(payload, dict) else payload
            self.assertIn("umeng-analytics", {row["id"] for row in rows})
            with redirect_stdout(io.StringIO()):
                self.assertEqual(
                    main(["scan", str(aab), "--fail-on", "high"]), 1)


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestAabJsParity(unittest.TestCase):
    NODE_SCAN = """
const fs = require("fs");
const { scanApk } = require(process.argv[1]);
const sdks = JSON.parse(fs.readFileSync(process.argv[3], "utf8")).sdks;
const buf = fs.readFileSync(process.argv[2]);
scanApk(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), sdks)
  .then(r => console.log(JSON.stringify({
    rows: r.matches.map(m => [m.sdk.id, m.confidence, m.evidence]),
    warnings: r.warnings,
    unknown: r.unknownPrefixes,
  })))
  .catch(e => { console.error(e); process.exit(1); });
"""

    def run_both(self, path):
        out = subprocess.run(
            ["node", "-e", self.NODE_SCAN, str(ROOT / "docs" / "scanner.js"),
             str(path), str(ROOT / "docs" / "sdks.json")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        js = json.loads(out.stdout)
        py = scan_aab_detailed(path, SDKS)
        self.assertEqual(js["rows"],
                         [[m.sdk["id"], m.confidence, m.evidence]
                          for m in py.matches])
        self.assertEqual(js["warnings"], py.warnings)
        self.assertEqual(js["unknown"], py.unknown_prefixes)
        return js

    def test_js_aab_matches_python(self):
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, {
                "base": dict(
                    descriptors=[UMENG, MAIN],
                    manifest=build_proto_manifest(
                        meta_keys=["UMENG_APPKEY"],
                        components=["com.tencent.bugly.beta.BetaService"]),
                    sos=["libBugly.so"]),
                "feature_pay": dict(descriptors=[ALIPAY],
                                    manifest=build_proto_manifest()),
            }, extra={"base/assets/dex/classes.dex": build_dex([BUGLY])})
            js = self.run_both(aab)
        self.assertIn("alipay", {row[0] for row in js["rows"]})

    def test_js_malformed_proto_matches_python(self):
        good = build_proto_manifest(meta_keys=["UMENG_APPKEY"])
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, {"base": dict(
                descriptors=[MAIN], manifest=good[:-10])})
            js = self.run_both(aab)
        self.assertTrue(any("无法解析" in w for w in js["warnings"]))


if __name__ == "__main__":
    unittest.main()
