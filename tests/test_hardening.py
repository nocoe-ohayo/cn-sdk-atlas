"""第二轮深挖的回归测试：藏匿手法、假证据、别名膨胀、JS parity。

每条都是先构造出能骗过旧版的样本再修的：
- APK 根目录塞空 BundleConfig.pb，整包被当 AAB、SDK 整片漏报
- classes1.dex / 20 字节假 ELF / 注释里的 meta-data 凑证据
- 无命名空间的 name、queries 里塞 service，系统不认扫描器认
- 字符串池/类型表偏移全指向同一条长串，几十 KB 膨胀成几百 MB
- JS 版不验 CRC、本地头文件名和中央目录对不上也照读
"""

import json
import shutil
import struct
import subprocess
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

from cn_sdk_atlas import detector
from cn_sdk_atlas.detector import (
    Match, load_dataset, scan_apk_detailed, to_declaration, to_markdown,
)
from tests import apkutil
from tests.apkutil import (
    build_axml, build_dex, build_elf, build_proto_manifest, make_aab,
    make_apk,
)

ROOT = Path(__file__).resolve().parent.parent
SDKS = load_dataset(ROOT / "data" / "sdks.json")
UMENG = "Lcom/umeng/analytics/MobclickAgent;"

NODE_SCAN = """
const fs = require("fs");
const { scanApk } = require(process.argv[1]);
const sdks = JSON.parse(fs.readFileSync(process.argv[3], "utf8")).sdks;
const buf = fs.readFileSync(process.argv[2]);
scanApk(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), sdks)
  .then(r => console.log(JSON.stringify({
    ids: r.matches.map(m => m.sdk.id),
    conf: Object.fromEntries(r.matches.map(m => [m.sdk.id, m.confidence])),
    warnings: r.warnings,
  })))
  .catch(e => { console.error(e); process.exit(1); });
"""


def run_js(apk):
    out = subprocess.run(
        ["node", "-e", NODE_SCAN, str(ROOT / "docs" / "scanner.js"),
         str(apk), str(ROOT / "docs" / "sdks.json")],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def scan_entries(entries, sdks=SDKS):
    with TemporaryDirectory() as td:
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, blob in entries:
                zf.writestr(name, blob)
        return scan_apk_detailed(apk, sdks)


def ids(result):
    return {m.sdk["id"] for m in result.matches}


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestBundleConfigPlant(unittest.TestCase):
    def test_empty_bundleconfig_does_not_hide_apk(self):
        # 往 APK 根目录塞个空 BundleConfig.pb，旧版整包当 AAB，
        # 根目录 dex/manifest 全不扫，一个 SDK 都报不出来
        entries = [("BundleConfig.pb", b""),
                   ("classes.dex", build_dex([UMENG])),
                   ("AndroidManifest.xml",
                    build_axml(meta_keys=["UMENG_APPKEY"]))]
        r = scan_entries(entries)
        self.assertIn("umeng-analytics", ids(r))
        self.assertTrue(any("BundleConfig.pb" in w and "APK" in w
                            for w in r.warnings))
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                for name, blob in entries:
                    zf.writestr(name, blob)
            js = run_js(apk)
        self.assertIn("umeng-analytics", js["ids"])
        self.assertTrue(any("BundleConfig.pb" in w for w in js["warnings"]))

    def test_module_name_traversal_not_a_module(self):
        r = scan_entries([("BundleConfig.pb", b"x"),
                          ("../dex/classes.dex", build_dex([UMENG])),
                          ("../manifest/AndroidManifest.xml",
                           build_proto_manifest())])
        self.assertNotIn("umeng-analytics", ids(r))


class TestDexNamingAndShape(unittest.TestCase):
    def test_classes0_1_01_not_loaded_by_android(self):
        for name in ("classes0.dex", "classes1.dex", "classes01.dex"):
            r = scan_entries([(name, build_dex([UMENG])),
                              ("AndroidManifest.xml", build_axml())])
            self.assertNotIn("umeng-analytics", ids(r), name)
            self.assertTrue(any("no dex" in w for w in r.warnings), name)
        # 编号必须从 classes.dex 开始连续：ART 缺号就停，
        # 只有 classes2/classes10 的 dex 根本不加载
        for name in ("classes2.dex", "classes10.dex"):
            r = scan_entries([(name, build_dex([UMENG])),
                              ("AndroidManifest.xml", build_axml())])
            self.assertNotIn("umeng-analytics", ids(r), name)
            self.assertTrue(any("编号不连续" in w for w in r.warnings), name)
        r = scan_entries([("classes.dex", build_dex([UMENG])),
                          ("AndroidManifest.xml", build_axml())])
        self.assertIn("umeng-analytics", ids(r))

    def test_array_descriptor_counts_dotted_does_not(self):
        # 只引用了 SDK 类的数组型，type_ids 里是 [Lcom/...;，
        # 类本身不在包里：算引用证据 medium，不算 package high
        r = scan_entries([("classes.dex", build_dex(
                              ["Lcom/example/Main;"],
                              referenced=["[L" + UMENG[1:]])),
                          ("AndroidManifest.xml", build_axml())])
        m = {x.sdk["id"]: x for x in r.matches}["umeng-analytics"]
        self.assertEqual(m.confidence, "medium")
        self.assertTrue(any(e.startswith("package-ref:")
                            for e in m.evidence))
        # 点分写法和带连字符的段在 dex 里不存在，是伪造描述符
        for bad in ("Lcom.umeng.analytics.Foo;",
                    "Lcom/umeng/analytics/Foo-Bar;",
                    "Lcom//umeng/Foo;"):
            r = scan_entries([("classes.dex", build_dex([bad])),
                              ("AndroidManifest.xml", build_axml())])
            self.assertNotIn("umeng-analytics", ids(r), bad)

    def test_truncated_dex_file_size_lie(self):
        dex = bytearray(build_dex([UMENG]))
        struct.pack_into("<I", dex, 32, len(dex) + 100000)  # file_size 撒谎
        r = scan_entries([("classes.dex", bytes(dex)),
                          ("AndroidManifest.xml", build_axml())])
        self.assertNotIn("umeng-analytics", ids(r))
        self.assertTrue(any("不是合法 dex" in w for w in r.warnings))


class TestFakeElf(unittest.TestCase):
    def test_tiny_et_rel_header_not_so_evidence(self):
        elf = bytearray(20)
        elf[:4] = b"\x7fELF"
        elf[4], elf[5], elf[6] = 2, 1, 1
        struct.pack_into("<H", elf, 16, 1)    # ET_REL，.o 改名
        struct.pack_into("<H", elf, 18, 183)
        r = scan_entries([
            ("classes.dex", build_dex([])),
            ("AndroidManifest.xml",
             build_axml(meta_keys=["JPUSH_APPKEY", "JPUSH_CHANNEL"])),
            ("lib/arm64-v8a/libjpush.so", bytes(elf))])
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertNotIn("so:libjpush.so", by_id["jpush"].evidence)

    def test_elf_class_must_match_abi(self):
        # 64 位头塞进 armeabi-v7a 目录不算；32 位真头算
        for blob, want in ((build_elf(machine=183), False),
                           (build_elf(machine=40), True)):
            r = scan_entries([
                ("classes.dex", build_dex([])),
                ("AndroidManifest.xml", build_axml()),
                ("lib/armeabi-v7a/libjpush.so", blob)])
            self.assertEqual("jpush" in ids(r), want)


class TestManifestNamespaceAndPlacement(unittest.TestCase):
    def test_axml_no_namespace_name_not_evidence(self):
        cases = [
            ({"meta_keys": ["UMENG_APPKEY"]}, {"meta_android": False}),
            ({"components": ["com.umeng.analytics.Foo"]},
             {"comp_android": False}),
            ({"meta_keys": ["UMENG_APPKEY"],
              "components": ["com.umeng.analytics.Foo"]},
             {"element_ns": "urn:evil"}),
            ({"meta_keys": ["UMENG_APPKEY"],
              "components": ["com.umeng.analytics.Foo"]},
             {"in_queries": True}),
        ]
        for evidence, kw in cases:
            manifest = build_axml(**evidence, **kw)
            r = scan_entries([("classes.dex", build_dex([])),
                              ("AndroidManifest.xml", manifest)])
            self.assertNotIn("umeng-analytics", ids(r), kw)

    def test_axml_fake_placement_plus_garbage_no_pool_fallback(self):
        # 假位置的 meta-data + 附一个烂 chunk：旧版 broken 且无证据
        # 就退回字符串池，把 UMENG_APPKEY 又捞回来
        manifest = build_axml(meta_keys=["UMENG_APPKEY"],
                              in_queries=True) \
            + b"\x02\x01\x10\x00\xff\xff\xff\x7f"
        r = scan_entries([("classes.dex", build_dex([])),
                          ("AndroidManifest.xml", manifest)])
        self.assertNotIn("umeng-analytics", ids(r))

    def test_proto_no_namespace_and_queries(self):
        manifest = build_proto_manifest(extra_children=[
            apkutil._pb_node(apkutil._pb_element(
                "meta-data",
                [apkutil._pb_attr("name", "UMENG_APPKEY", ns="")])),
            apkutil._pb_node(apkutil._pb_element(
                "queries", [], [apkutil._pb_node(apkutil._pb_element(
                    "service",
                    [apkutil._pb_attr("name",
                                      "com.umeng.analytics.Foo")]))])),
        ])
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, modules={"base": {
                "descriptors": [], "manifest": manifest}})
            r = scan_apk_detailed(aab, SDKS)
        self.assertNotIn("umeng-analytics", ids(r))

    def test_proto_meta_under_activity_still_counts(self):
        # meta-data 挂 activity 底下是合法的，别误杀
        manifest = build_proto_manifest(extra_children=[
            apkutil._pb_node(apkutil._pb_element(
                "activity",
                [apkutil._pb_attr("name", "com.example.Main")],
                [apkutil._pb_node(apkutil._pb_element(
                    "meta-data",
                    [apkutil._pb_attr("name", "UMENG_APPKEY")]))])),
        ])
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, modules={"base": {
                "descriptors": [], "manifest": manifest}})
            r = scan_apk_detailed(aab, SDKS)
        self.assertIn("umeng-analytics", ids(r))

    def test_plain_xml_injection_variants(self):
        cases = [
            '<!-- <meta-data android:name="UMENG_APPKEY"/> -->',
            '<meta-data username="UMENG_APPKEY"/>',
            '<meta-data app:name="UMENG_APPKEY"/>',
            '<meta-data name="UMENG_APPKEY"/>',
            '<![CDATA[<meta-data android:name="UMENG_APPKEY"/>]]>',
        ]
        for inner in cases:
            xml = (f'<manifest package="com.x"><application>{inner}'
                   f'</application></manifest>').encode()
            r = scan_entries([("classes.dex", build_dex([])),
                              ("AndroidManifest.xml", xml)])
            self.assertNotIn("umeng-analytics", ids(r), inner)
        # service 挂 queries 底下、注释掉的 service 都不算
        for xml in (
                '<manifest package="com.x"><queries>'
                '<service android:name="com.umeng.analytics.Foo"/>'
                '</queries><application/></manifest>',
                '<manifest package="com.x"><application>'
                '<!-- <service android:name="com.umeng.analytics.Foo"/> -->'
                '</application></manifest>'):
            r = scan_entries([("classes.dex", build_dex([])),
                              ("AndroidManifest.xml", xml.encode())])
            self.assertNotIn("umeng-analytics", ids(r), xml)

    def test_plain_xml_value_with_gt_before_name(self):
        # 属性值里带 > 以前会把标签正则截断，android:name 漏报
        xml = (b'<manifest package="com.x"><application>'
               b'<meta-data android:value="a>b" '
               b'android:name="UMENG_APPKEY"/>'
               b'</application></manifest>')
        r = scan_entries([("classes.dex", build_dex([])),
                          ("AndroidManifest.xml", xml)])
        self.assertIn("umeng-analytics", ids(r))


class TestAliasBombs(unittest.TestCase):
    def test_pool_offsets_alias_one_string(self):
        # 偏移表全指向同一条 8000 字字符串：缓存后是同一对象，
        # 不缓存是几万份拷贝（实测 96KB manifest 解出 160MB）
        count, slen = 20000, 8000
        data = struct.pack("<H", slen) + b"A\x00" * slen + b"\x00\x00"
        header = 28
        strings_start = header + 4 * count
        size = strings_start + len(data)
        chunk = struct.pack("<HHI", 1, header, size) \
            + struct.pack("<IIIII", count, 0, 0, strings_start, 0) \
            + b"\x00\x00\x00\x00" * count + data
        pool = detector._axml_pool(chunk, 0, size, header)
        self.assertIs(pool[0], pool[1])
        self.assertEqual(len(pool[0]), slen)

    def test_dex_type_ids_alias_one_descriptor(self):
        desc = "L" + "a/" * 500 + "Foo;"
        n = 50000
        header = 112
        data_off = header + 4 + 4 * n
        raw = desc.encode()
        # uleb128 长度
        ln, uleb = len(desc), bytearray()
        while True:
            b = ln & 0x7F
            ln >>= 7
            uleb.append(b | 0x80 if ln else b)
            if not ln:
                break
        sdata = bytes(uleb) + raw + b"\x00"
        head = bytearray(header)
        head[0:8] = b"dex\n035\x00"
        struct.pack_into("<I", head, 32, data_off + len(sdata))
        struct.pack_into("<I", head, 36, header)
        struct.pack_into("<I", head, 40, 0x12345678)
        struct.pack_into("<II", head, 56, 1, header)
        struct.pack_into("<II", head, 64, n, header + 4)
        blob = bytes(head) + struct.pack("<I", data_off) \
            + b"\x00\x00\x00\x00" * n + sdata
        defined, referenced = detector._dex_descriptors(blob)
        self.assertEqual(len(referenced), 1)
        self.assertEqual(defined, [])  # 没 class_defs，只是引用

    def test_oversized_reads_charge_budget(self):
        # 超限中止的解压也要记账，不然一百个模块各解一遍 64MiB，
        # 总量上限形同虚设
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
                for i in range(3):
                    zf.writestr(f"m{i}/dex/classes.dex", b"A" * 1000)
            budget, warnings = [0], []
            with mock.patch.object(detector, "MAX_TOTAL_BYTES", 1500), \
                    zipfile.ZipFile(apk) as zf:
                infos = zf.infolist()
                self.assertIsNotNone(detector._read_capped(
                    zf, infos[0], 1000, budget, warnings))
                self.assertIsNone(detector._read_capped(
                    zf, infos[1], 1000, budget, warnings))
                self.assertGreaterEqual(budget[0], 1500)
                # 预算耗尽后第三个直接跳过，不再解压
                self.assertIsNone(detector._read_capped(
                    zf, infos[2], 1000, budget, warnings))
                self.assertTrue(any("已达上限" in w for w in warnings))


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestJsZipIntegrity(unittest.TestCase):
    def _stored_apk(self, td):
        apk = Path(td) / "app.apk"
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("classes.dex", build_dex([UMENG]))
            zf.writestr("AndroidManifest.xml", build_axml())
        return apk

    def test_js_crc_mismatch_not_evidence(self):
        with TemporaryDirectory() as td:
            apk = self._stored_apk(td)
            data = bytearray(apk.read_bytes())
            i = data.find(b"MobclickAgent")
            data[i] ^= 1  # 改字节不改 CRC：Python 跳过，JS 以前照报
            apk.write_bytes(bytes(data))
            js = run_js(apk)
            py = scan_apk_detailed(apk, SDKS)
        self.assertNotIn("umeng-analytics", js["ids"])
        self.assertNotIn("umeng-analytics", ids(py))

    def test_js_local_name_mismatch_not_evidence(self):
        with TemporaryDirectory() as td:
            apk = self._stored_apk(td)
            data = bytearray(apk.read_bytes())
            i = data.find(b"classes.dex")  # 本地头那份
            data[i + 10] = ord("y")
            apk.write_bytes(bytes(data))
            js = run_js(apk)
        self.assertNotIn("umeng-analytics", js["ids"])


class TestDatasetValidation(unittest.TestCase):
    def _load(self, mutate):
        import copy
        sdk = copy.deepcopy(SDKS[0])
        mutate(sdk)
        with TemporaryDirectory() as td:
            path = Path(td) / "sdks.json"
            path.write_text(json.dumps({"sdks": [sdk]}), encoding="utf-8")
            return load_dataset(path)

    def test_bad_fingerprints_rejected_loudly(self):
        cases = [
            lambda s: s.update(package_prefixes=[123]),
            lambda s: s.update(package_prefixes=[""]),
            lambda s: s.update(package_prefixes=["com.umeng."]),
            lambda s: s.update(package_prefixes=["com..umeng"]),
            lambda s: s.update(so_files=["libx.so", "libx.so"]),
            lambda s: s.update(privacy_url="javascript:alert(1)"),
            lambda s: s.update(meta_data_keys=["A B"]),
        ]
        for mutate in cases:
            with self.assertRaises(ValueError):
                self._load(mutate)

    def test_duplicate_id_rejected(self):
        with TemporaryDirectory() as td:
            path = Path(td) / "sdks.json"
            path.write_text(json.dumps({"sdks": [SDKS[0], SDKS[0]]}),
                            encoding="utf-8")
            with self.assertRaises(ValueError):
                load_dataset(path)

    def test_empty_prefix_no_manifest_hit(self):
        # 绕过 load_dataset 直接传 dict，空前缀也不能被相对组件名凑中
        sdk = dict(SDKS[0], package_prefixes=[""], so_files=[],
                   meta_data_keys=[])
        manifest = build_axml(components=[".PushService"], package="")
        r = scan_entries([("classes.dex", build_dex([])),
                          ("AndroidManifest.xml", manifest)], sdks=[sdk])
        self.assertEqual(r.matches, [])


class TestDeclarationInjection(unittest.TestCase):
    def test_unicode_separators_and_bidi_escaped(self):
        sdk = dict(SDKS[0], name_zh="x\u2028| 伪造行", vendor="v\u202e逆")
        out = to_declaration([Match(sdk=sdk, evidence=["package:com.x"])],
                             "app.apk")
        self.assertNotIn("\u2028", out)
        self.assertNotIn("\u202e", out)
        self.assertNotIn("\n| 伪造行", out)

    def test_javascript_privacy_url_not_in_declaration(self):
        sdk = dict(SDKS[0], privacy_url="javascript:alert(1)",
                   privacy_url_scope="sdk")
        out = to_declaration([Match(sdk=sdk, evidence=["package:com.x"])])
        self.assertNotIn("javascript:", out)

    def test_glob_brackets_are_literal(self):
        sdk = dict(SDKS[0], package_prefixes=[], meta_data_keys=[],
                   so_files=["lib[B]ugly.so"])
        r = scan_entries([("classes.dex", build_dex([])),
                          ("AndroidManifest.xml", build_axml()),
                          ("lib/arm64-v8a/libBugly.so", build_elf())],
                         sdks=[sdk])
        self.assertEqual(r.matches, [])


class TestPlainXmlEntitiesAndBinding(unittest.TestCase):
    def test_entity_in_meta_key_decoded(self):
        xml = (b'<manifest package="com.x"><application>'
               b'<meta-data android:name="UMENG&#95;APPKEY"/>'
               b'</application></manifest>')
        r = scan_entries([("classes.dex", build_dex([])),
                          ("AndroidManifest.xml", xml)])
        self.assertIn("umeng-analytics", ids(r))

    def test_android_prefix_bound_elsewhere_not_evidence(self):
        xml = (b'<manifest package="com.x" xmlns:android="urn:evil">'
               b'<application>'
               b'<meta-data android:name="UMENG_APPKEY"/>'
               b'</application></manifest>')
        r = scan_entries([("classes.dex", build_dex([])),
                          ("AndroidManifest.xml", xml)])
        self.assertNotIn("umeng-analytics", ids(r))

    def test_generic_meta_does_not_corroborate_so(self):
        sdk = dict(SDKS[0], package_prefixes=[],
                   so_files=["libjpush.so"],
                   meta_data_keys=["PUSH_APPID"])
        r = scan_entries([
            ("classes.dex", build_dex([])),
            ("AndroidManifest.xml",
             build_axml(meta_keys=["PUSH_APPID"])),
            ("lib/arm64-v8a/libjpush.so", build_elf())], sdks=[sdk])
        self.assertEqual(r.matches[0].confidence, "medium")


if __name__ == "__main__":
    unittest.main()
