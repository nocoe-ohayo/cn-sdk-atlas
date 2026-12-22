"""第三轮深挖：藏匿手法和误报的回归测试。

每条都是先构造出能骗过旧版的样本再修的：
- type_ids 里只有引用、类不在包里（compileOnly/adapter），
  旧版报 package high
- AAB 根目录塞干净 classes.dex / APK 里塞 BundleConfig+base/，
  只扫一套布局，另一套藏 SDK
- 重复条目只扫第一份，第二份藏 SDK
- 塞 10 万个垃圾条目把 dex 挤出扫描上限
- dex 编号缺号（classes+classes3）旧版照认，ART 根本不加载
- xapk/apks 套娃整包漏报；assets 里藏插件 dex 一声不吭
- root/ 里会被搬到 APK 根目录的 dex 旧版不认
- glob 正则回溯、明文 XML 标签正则回溯，构造样本能挂死
- 数据集/文件名里的孤代理让申报表写出时编码崩溃
"""

import io
import json
import shutil
import subprocess
import unittest
import warnings as py_warnings
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import detector
from cn_sdk_atlas.detector import (
    Match, load_dataset, scan_apk_detailed, to_json, to_markdown,
)
from tests.apkutil import (
    build_axml, build_dex, build_elf, build_proto_manifest,
)

ROOT = Path(__file__).resolve().parent.parent
SDKS = load_dataset(ROOT / "data" / "sdks.json")
UMENG = "Lcom/umeng/analytics/MobclickAgent;"
BUGLY = "Lcom/tencent/bugly/crashreport/CrashReport;"
MAIN = "Lcom/example/Main;"

NODE_SCAN = """
const fs = require("fs");
const { scanApk } = require(process.argv[1]);
const sdks = JSON.parse(fs.readFileSync(process.argv[3], "utf8")).sdks;
const buf = fs.readFileSync(process.argv[2]);
scanApk(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength), sdks)
  .then(r => console.log(JSON.stringify({
    ids: r.matches.map(m => m.sdk.id),
    conf: Object.fromEntries(r.matches.map(m => [m.sdk.id, m.confidence])),
    evidence: Object.fromEntries(r.matches.map(m => [m.sdk.id, m.evidence])),
    warnings: r.warnings,
  })))
  .catch(e => { console.error(e); process.exit(1); });
"""


def run_js(path):
    out = subprocess.run(
        ["node", "-e", NODE_SCAN, str(ROOT / "docs" / "scanner.js"),
         str(path), str(ROOT / "docs" / "sdks.json")],
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def write_zip(path, entries):
    with py_warnings.catch_warnings():
        py_warnings.simplefilter("ignore")  # 重复条目样本故意的
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, blob in entries:
                zf.writestr(name, blob)


def scan_entries(entries):
    with TemporaryDirectory() as td:
        apk = Path(td) / "app.apk"
        write_zip(apk, entries)
        return scan_apk_detailed(apk, SDKS)


def ids(r):
    return {m.sdk["id"] for m in r.matches}


def by_id(r):
    return {m.sdk["id"]: m for m in r.matches}


class TestReferencedOnly(unittest.TestCase):
    def test_referenced_only_is_medium_not_high(self):
        # 类只被引用、不在包里：compileOnly 依赖和 mediation
        # adapter 引用没装的广告 SDK 都是这样，旧版报 high
        r = scan_entries([
            ("classes.dex", build_dex([MAIN], referenced=[UMENG])),
            ("AndroidManifest.xml", build_axml())])
        m = by_id(r)["umeng-analytics"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("package-ref:com.umeng.analytics", m.evidence)
        self.assertIn("类型引用", m.confidence_label)

    def test_defined_is_high_and_ref_plus_so_is_high(self):
        r = scan_entries([
            ("classes.dex", build_dex([MAIN, UMENG],
                                      referenced=[BUGLY])),
            ("AndroidManifest.xml", build_axml()),
            ("lib/arm64-v8a/libBugly.so", build_elf())])
        self.assertEqual(by_id(r)["umeng-analytics"].confidence, "high")
        # 引用 + .so 双证据够硬，但标签不能冒充包名命中
        bugly = by_id(r)["bugly"]
        self.assertEqual(bugly.confidence, "high")
        self.assertIn("双证据", bugly.confidence_label)

    def test_fake_manifest_component_is_medium(self):
        # 手写一条假 service 声明、dex 里没这个包的类：
        # 旧版 manifest-class high 直接进申报表
        r = scan_entries([
            ("classes.dex", build_dex([MAIN])),
            ("AndroidManifest.xml", build_axml(
                components=["com.umeng.analytics.FakeService"]))])
        m = by_id(r)["umeng-analytics"]
        self.assertEqual(m.confidence, "medium")
        self.assertIn("manifest-class-ref:com.umeng.analytics",
                      m.evidence)

    def test_referenced_unknown_package_not_candidate(self):
        # 未知候选只看定义类：引用的外部包不在包里，
        # 报成未收录 SDK 候选是误导
        r = scan_entries([
            ("classes.dex", build_dex([MAIN], referenced=[
                "Lcom/acme/tracker/Tracker;",
                "Lcom/acme/tracker/Config;",
                "Lcom/acme/tracker/internal/Queue;"])),
            ("AndroidManifest.xml", build_axml())])
        self.assertEqual(r.unknown_prefixes, [])


class TestLayoutHiding(unittest.TestCase):
    def test_hybrid_both_layouts_scanned(self):
        # BundleConfig + 根目录干净 APK + base/ 里藏 SDK：
        # 只扫一套的话整片漏报
        r = scan_entries([
            ("BundleConfig.pb", b"x"),
            ("classes.dex", build_dex([MAIN])),
            ("AndroidManifest.xml", build_axml()),
            ("base/dex/classes.dex", build_dex([UMENG])),
            ("base/manifest/AndroidManifest.xml",
             build_proto_manifest(meta_keys=["UMENG_APPKEY"]))])
        self.assertIn("umeng-analytics", ids(r))
        self.assertTrue(any("两套都扫" in w for w in r.warnings))

    def test_aab_root_relocated_dex_counts(self):
        # root/classes2.dex 会被搬到生成 APK 根目录真加载
        r = scan_entries([
            ("BundleConfig.pb", b"x"),
            ("base/dex/classes.dex", build_dex([MAIN])),
            ("base/root/classes2.dex", build_dex([UMENG])),
            ("base/manifest/AndroidManifest.xml",
             build_proto_manifest())])
        self.assertIn("umeng-analytics", ids(r))

    def test_duplicate_entries_both_scanned(self):
        # 第一份干净、第二份藏 SDK：dex/manifest/.so 都试
        r = scan_entries([
            ("classes.dex", build_dex([MAIN])),
            ("classes.dex", build_dex([UMENG])),
            ("AndroidManifest.xml", build_axml()),
            ("AndroidManifest.xml",
             build_axml(meta_keys=["JPUSH_APPKEY", "JPUSH_CHANNEL"])),
            ("lib/arm64-v8a/libBugly.so", b"junk"),
            ("lib/arm64-v8a/libBugly.so", build_elf())])
        self.assertIn("umeng-analytics", ids(r))
        self.assertIn("jpush", ids(r))
        self.assertIn("bugly", ids(r))
        self.assertTrue(any("重复条目" in w for w in r.warnings))

    def test_dex_gap_not_loaded(self):
        # classes + classes3（缺 2）：ART 缺号就停，classes3 不加载
        r = scan_entries([
            ("classes.dex", build_dex([MAIN])),
            ("classes3.dex", build_dex([UMENG])),
            ("AndroidManifest.xml", build_axml())])
        self.assertNotIn("umeng-analytics", ids(r))
        self.assertTrue(any("编号不连续" in w for w in r.warnings))
        # 连续的 classes2 照扫
        r = scan_entries([
            ("classes.dex", build_dex([MAIN])),
            ("classes2.dex", build_dex([UMENG])),
            ("AndroidManifest.xml", build_axml())])
        self.assertIn("umeng-analytics", ids(r))

    def test_entry_flood_does_not_hide_dex(self):
        # 10 万个垃圾条目在前面，真 dex 排最后：旧版只扫前
        # 10 万条，整包漏报
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_STORED) as zf:
                for i in range(100005):
                    zf.writestr(f"assets/f{i}.txt", b"")
                zf.writestr("classes.dex", build_dex([UMENG]))
                zf.writestr("AndroidManifest.xml", build_axml())
            r = scan_apk_detailed(apk, SDKS)
            self.assertIn("umeng-analytics", ids(r))
            self.assertTrue(any("条目数" in w for w in r.warnings))
            if shutil.which("node"):
                js = run_js(apk)
                self.assertIn("umeng-analytics", js["ids"])
                self.assertEqual(js["warnings"], r.warnings)


class TestNestedAndPayloads(unittest.TestCase):
    def _inner_apk(self, descriptors, meta=()):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("classes.dex", build_dex(descriptors))
            zf.writestr("AndroidManifest.xml",
                        build_axml(meta_keys=list(meta)))
        return buf.getvalue()

    def test_xapk_splits_scanned(self):
        # SDK 在 split 里，base 是干净的
        r = scan_entries([
            ("base.apk", self._inner_apk([MAIN])),
            ("config.arm64_v8a.apk", self._inner_apk([UMENG])),
            ("manifest.json", b"{}")])
        self.assertIn("umeng-analytics", ids(r))
        self.assertTrue(any("split 容器" in w for w in r.warnings))

    def test_apks_splits_dir_scanned(self):
        r = scan_entries([
            ("toc.pb", b"x"),
            ("splits/base-master.apk",
             self._inner_apk([UMENG], meta=["UMENG_APPKEY"]))])
        self.assertIn("umeng-analytics", ids(r))

    def test_assets_payload_warned_not_evidence(self):
        # 真 APK 的 assets 里塞插件 dex/apk：不算证据（不直接
        # 加载），但必须警告，动态加载的 SDK 就藏这儿
        r = scan_entries([
            ("classes.dex", build_dex([MAIN])),
            ("AndroidManifest.xml", build_axml()),
            ("assets/plugin.dex", build_dex([UMENG])),
            ("assets/sdk.apk", self._inner_apk([BUGLY])),
            ("res/raw/libBugly.so", build_elf())])
        self.assertEqual(r.matches, [])
        self.assertTrue(any("代码载荷" in w for w in r.warnings))

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_js_nested_and_hybrid_parity(self):
        with TemporaryDirectory() as td:
            xapk = Path(td) / "app.xapk"
            write_zip(xapk, [
                ("base.apk", self._inner_apk([MAIN])),
                ("split_config.apk", self._inner_apk([UMENG]))])
            py = scan_apk_detailed(xapk, SDKS)
            js = run_js(xapk)
            self.assertEqual(js["ids"], [m.sdk["id"] for m in py.matches])
            self.assertEqual(js["warnings"], py.warnings)


class TestFloodsAndCrashes(unittest.TestCase):
    def test_warnings_capped(self):
        # 200 个模块各塞一个假 libBugly.so：警告封顶汇总，
        # 别刷 200 条淹了申报表
        entries = [("BundleConfig.pb", b"x"),
                   ("base/dex/classes.dex", build_dex([MAIN])),
                   ("base/manifest/AndroidManifest.xml",
                    build_proto_manifest())]
        entries += [(f"m{i}/lib/arm64-v8a/libBugly.so", b"junk")
                    for i in range(200)]
        r = scan_entries(entries)
        self.assertLessEqual(len(r.warnings), detector.MAX_WARNINGS + 1)
        self.assertTrue(any("条警告被省略" in w for w in r.warnings))

    def test_unrelated_so_flood_quiet(self):
        # 无关 .so 不验 ELF、不刷警告
        entries = [("classes.dex", build_dex([MAIN])),
                   ("AndroidManifest.xml", build_axml())]
        entries += [(f"lib/arm64-v8a/libx{i}.so", b"junk")
                    for i in range(2000)]
        r = scan_entries(entries)
        self.assertFalse(any("不是合法 ELF" in w for w in r.warnings))

    def test_glob_no_backtracking(self):
        # 旧版翻正则，12 个 * 就挂死；现在双指针立刻出结果
        pat = "lib" + "*a" * 12 + ".so"
        self.assertTrue(detector._glob_match(pat, "lib" + "a" * 60 + ".so"))
        self.assertFalse(detector._glob_match(pat, "lib" + "a" * 60 + ".sx"))
        self.assertTrue(detector._glob_match("liblocSDK*.so",
                                             "liblocSDK8.so"))
        self.assertFalse(detector._glob_match("libBugly.so", "libbugly.so"))

    def test_plain_xml_alt_android_prefix(self):
        # xmlns:and 绑 android ns + and:name 是合法写法
        xml = (b'<manifest xmlns:and='
               b'"http://schemas.android.com/apk/res/android"'
               b' package="com.example.myapp"><application>'
               b'<meta-data and:name="UMENG_APPKEY" and:value="x"/>'
               b'<service and:name="cn.jpush.android.service.PushService"/>'
               b'</application></manifest>')
        r = scan_entries([("classes.dex", build_dex([MAIN])),
                          ("AndroidManifest.xml", xml)])
        self.assertIn("jpush", ids(r))
        self.assertIn("umeng-analytics", ids(r))

    def test_plain_xml_tag_flood_no_hang(self):
        # "<a <a <a..." 旧版标签正则回溯挂死
        meta, comps, perms = detector._parse_plain_manifest(
            "<manifest>" + "<a " * 200000)
        self.assertEqual((meta, comps, perms), (set(), set(), set()))

    def test_surrogate_dataset_rejected_and_output_safe(self):
        bad = dict(SDKS[0], name_zh="x\ud800y")
        with TemporaryDirectory() as td:
            path = Path(td) / "bad.json"
            path.write_text(json.dumps({"sdks": [bad]}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_dataset(path)
        # 绕过 load_dataset 直接传 dict，输出也不能编码崩溃
        m = [Match(sdk=bad, evidence=["package:com.umeng.analytics"])]
        to_markdown(m, "a\ud800.apk").encode("utf-8")
        to_json(m, warnings=["w\udfff"]).encode("utf-8")


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestJsParityCombined(unittest.TestCase):
    def test_js_matches_python_on_evasion_sample(self):
        # 一包集齐：重复 dex、引用证据、assets 载荷、dex 缺号
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            write_zip(apk, [
                ("classes.dex", build_dex([MAIN], referenced=[BUGLY])),
                ("classes.dex", build_dex([UMENG])),
                ("classes3.dex", build_dex(
                    ["Lcom/alipay/sdk/app/PayTask;"])),
                ("AndroidManifest.xml", build_axml()),
                ("assets/plugin.dex", build_dex([MAIN]))])
            py = scan_apk_detailed(apk, SDKS)
            js = run_js(apk)
        self.assertEqual(js["ids"], [m.sdk["id"] for m in py.matches])
        self.assertEqual(js["conf"],
                         {m.sdk["id"]: m.confidence for m in py.matches})
        self.assertEqual(js["evidence"],
                         {m.sdk["id"]: m.evidence for m in py.matches})
        self.assertEqual(js["warnings"], py.warnings)
        self.assertNotIn("alipay", js["ids"])  # 缺号 dex 不算


if __name__ == "__main__":
    unittest.main()
