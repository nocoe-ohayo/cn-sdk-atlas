"""一串实测踩出来的 bug 的回归测试，省得以后改回去。

未知前缀误报已知 SDK、Manifest 任意字符串凑 high、畸形 AXML
整单失败、无 dex 静默、共用 key 滤真实共存、个推通用 key、
-o 硬链接、Markdown 链接注入、浏览器 zip bomb/ZIP64/假 EOCD、性能。
"""

import json
import os
import shutil
import struct
import subprocess
import time
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas.cli import main
from cn_sdk_atlas.detector import (
    Match, load_dataset, scan_apk, scan_apk_detailed, to_declaration,
    to_markdown,
)
from tests.apkutil import build_axml, build_dex, build_elf, make_apk

ROOT = Path(__file__).resolve().parent.parent
SDKS = load_dataset(ROOT / "data" / "sdks.json")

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
    unknown: r.unknownPrefixes.map(c => c.prefix),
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


class TestUnknownKnownFamilies(unittest.TestCase):
    def test_amap_pangle_alipay_qcloud_not_unknown(self):
        # 组只有三段、已知前缀四段时组是父包，以前全报未知
        descs = [
            "Lcom/amap/api/navi/Navi;", "Lcom/amap/api/track/Track;",
            "Lcom/amap/api/maps2d/Map;",
            "Lcom/bytedance/sdk/openadsdk/TTAd;",
            "Lcom/bytedance/sdk/openadsdk/Config;",
            "Lcom/bytedance/sdk/other/X;",
            "Lcom/alipay/android/app/Pay;", "Lcom/alipay/android/app/Auth;",
            "Lcom/alipay/android/security/Y;",
            "Lcom/tencent/qcloud/tim/Im;", "Lcom/tencent/qcloud/core/Net;",
            "Lcom/tencent/qcloud/cos/Upload;",
            # 真未知还得报
            "Lcom/acme/tracker/A;", "Lcom/acme/tracker/B;",
            "Lcom/acme/tracker/C;",
        ]
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=descs)
            result = scan_apk_detailed(apk, SDKS)
        self.assertEqual([c["prefix"] for c in result.unknown_prefixes],
                         ["com.acme.tracker"])


class TestManifestEvidence(unittest.TestCase):
    def scan(self, **kw):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, **kw)
            return scan_apk(apk, SDKS)

    def test_pool_string_is_not_component(self):
        # 池子里躺个类名字符串（反射常量/meta value）不算装了 SDK
        manifest = build_axml(
            meta_keys=["com.example.REF"],
            extra=["com.umeng.analytics.MobclickAgent",
                   "cn.jpush.android.service.PushService", "JPUSH_APPKEY"])
        matches = self.scan(manifest=manifest)
        self.assertEqual(matches, [])

    def test_plain_xml_value_is_not_evidence(self):
        manifest = b'''<?xml version="1.0"?>
        <manifest package="com.example.myapp">
          <application android:label="com.umeng.analytics.MobclickAgent">
            <meta-data android:name="com.example.REF"
                       android:value="cn.jpush.android.service.PushService"/>
            <meta-data android:name="com.example.KEY"
                       android:value="JPUSH_APPKEY"/>
          </application>
        </manifest>'''
        self.assertEqual(self.scan(manifest=manifest), [])

    def test_malformed_axml_warns_not_crashes(self):
        # 元素后面跟个 size 瞎写的 chunk：跳过+警告，meta 还得捞到
        manifest = build_axml(["JPUSH_APPKEY"]) + b"\x02\x01\x10\x00\xff\xff\xff\x7f"
        matches = self.scan(manifest=manifest)
        self.assertIn("jpush", {m.sdk["id"] for m in matches})
        self.assertTrue(any("畸形" in w for w in matches.warnings))

    def test_pool_only_axml_no_component_high(self):
        # 只剩字符串池（元素被截掉）：key 能捞，组件类名不算 high
        full = build_axml(components=["cn.jpush.android.service.PushService"],
                          meta_keys=["JPUSH_APPKEY"])
        pool_size = struct.unpack_from("<I", full, 12)[0]
        matches = self.scan(manifest=full[:8 + pool_size])
        by_id = {m.sdk["id"]: m for m in matches}
        self.assertNotEqual(by_id["jpush"].confidence, "high")
        self.assertTrue(any("畸形" in w for w in matches.warnings))


class TestMissingPieces(unittest.TestCase):
    def scan_zip(self, entries):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                for name, blob in entries.items():
                    zf.writestr(name, blob)
            return scan_apk_detailed(apk, SDKS)

    def test_no_dex_warns(self):
        r = self.scan_zip({"AndroidManifest.xml": build_axml(["JPUSH_APPKEY"])})
        self.assertTrue(any("未找到 classes" in w for w in r.warnings))

    def test_no_manifest_warns(self):
        r = self.scan_zip({"classes.dex": build_dex(
            ["Lcom/umeng/analytics/MobclickAgent;"])})
        self.assertTrue(any("未找到 AndroidManifest" in w for w in r.warnings))
        self.assertIn("umeng-analytics", {m.sdk["id"] for m in r.matches})

    def test_bundle_like_without_config_warns(self):
        # 没 BundleConfig.pb、也没有根目录 APK 结构、只有模块
        # 结构的，照样按 AAB 扫并警告：删掉 BundleConfig.pb
        # 不该让整包瞎掉。（根目录是 APK 又塞 base/ 的不扫
        # 模块，见 test_aab 的 bundle_like_without_config。）
        r = self.scan_zip({
            "base/dex/classes.dex": build_dex(
                ["Lcom/umeng/analytics/MobclickAgent;"]),
            "base/manifest/AndroidManifest.xml": build_axml(["JPUSH_APPKEY"]),
        })
        self.assertTrue(any("BundleConfig.pb" in w for w in r.warnings))
        self.assertIn("umeng-analytics", {m.sdk["id"] for m in r.matches})


class TestCliHardlink(unittest.TestCase):
    def test_output_hardlink_to_apk_refused(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=["Lcom/example/Main;"])
            before = apk.read_bytes()
            out = Path(td) / "out.md"
            os.link(apk, out)  # 不同路径、同一 inode，resolve 比不出来
            self.assertEqual(main(["scan", str(apk), "-o", str(out)]), 2)
            self.assertEqual(apk.read_bytes(), before)

    def test_output_hardlink_to_dataset_refused(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=["Lcom/example/Main;"])
            data = Path(td) / "sdks.json"
            data.write_text(json.dumps({"sdks": []}), encoding="utf-8")
            out = Path(td) / "out.md"
            os.link(data, out)
            self.assertEqual(
                main(["scan", str(apk), "--data", str(data), "-o", str(out)]), 2)
            self.assertIn("sdks", data.read_text(encoding="utf-8"))


class TestMarkdownLinkInjection(unittest.TestCase):
    def test_link_and_html_escaped(self):
        sdk = dict(next(s for s in SDKS if s["id"] == "bugly"))
        sdk["vendor"] = "[点我](https://evil.example)"
        sdk["purpose"] = "<img src=x onerror=alert(1)>"
        sdk["privacy_url"] = "https://x.example/[a](https://evil.example)"
        m = Match(sdk=sdk, evidence=["package:com.tencent.bugly"])
        md = to_markdown([m], "[x](https://evil.example).apk")
        decl = to_declaration([m], "app.apk")
        for out in (md, decl):
            self.assertNotIn("[点我](https://evil.example)", out)
            self.assertIn("\\[", out)
        self.assertIn("\\<img", decl)  # 转义过，渲染不成标签


class TestPerf(unittest.TestCase):
    def test_big_dex_scan_fast_enough(self):
        # 6 万类以前 2 秒（前缀逐个扫全部类），分桶后 ~0.2 秒；
        # 阈值放宽到 1.5 秒防 CI 抖动，回归回旧写法还是会红
        descs = [f"Lcom/example/app{i % 500}/feature{i % 97}/Class{i};"
                 for i in range(60000)]
        descs.append("Lcom/umeng/analytics/MobclickAgent;")
        with TemporaryDirectory() as td:
            apk = Path(td) / "big.apk"
            make_apk(apk, descriptors=descs,
                     manifest=build_axml(["UMENG_APPKEY"]))
            t = time.perf_counter()
            result = scan_apk_detailed(apk, SDKS)
            elapsed = time.perf_counter() - t
        self.assertIn("umeng-analytics", {m.sdk["id"] for m in result.matches})
        self.assertLess(elapsed, 1.5, f"scan took {elapsed:.2f}s")


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestBrowserZip(unittest.TestCase):
    def test_js_lying_size_zip_bomb_capped(self):
        # 中央目录 size 谎报 1000，实际解出 80MiB：流式上限得掐住，
        # 不能全解进内存再验。manifest 不受连累。
        with TemporaryDirectory() as td:
            apk = Path(td) / "bomb.apk"
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("classes.dex", b"\x00" * (80 * 1024 * 1024))
                zf.writestr("AndroidManifest.xml", build_axml(["JPUSH_APPKEY"]))
            blob = bytearray(apk.read_bytes())
            at = blob.index(b"PK\x01\x02")  # 第一个中央目录条目 = dex
            struct.pack_into("<I", blob, at + 24, 1000)  # 谎报解压大小
            apk.write_bytes(bytes(blob))
            r = run_js(apk)
        self.assertIn("jpush", r["ids"])
        self.assertTrue(any("过大" in w for w in r["warnings"]), r["warnings"])

    def test_js_huge_so_only_head_read(self):
        # 50MiB 的 .so 只读头验 ELF，别整条解出来
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("classes.dex", build_dex(["Lcom/example/Main;"]))
                zf.writestr("AndroidManifest.xml", build_axml([]))
                zf.writestr("lib/arm64-v8a/libBugly.so",
                            build_elf() + b"\x00" * (50 * 1024 * 1024))
            r = run_js(apk)
        self.assertIn("bugly", r["ids"])
        self.assertFalse(any("过大" in w for w in r["warnings"]))

    def test_js_zip64_extra_and_eocd(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
                # force_zip64 让条目带 zip64 extra
                info = zipfile.ZipInfo("classes.dex")
                with zf.open(info, "w", force_zip64=True) as fh:
                    fh.write(build_dex(["Lcom/umeng/analytics/MobclickAgent;"]))
                zf.writestr("AndroidManifest.xml", build_axml(["UMENG_APPKEY"]))
            # 再手工改成 zip64 EOCD：记录+locator 插在普通 EOCD 前，
            # 普通 EOCD 的 count/size/off 全填溢出值
            blob = apk.read_bytes()
            eocd = blob.rindex(b"PK\x05\x06")
            count, cd_size, cd_off = struct.unpack_from("<HII", blob, eocd + 10)[0], \
                *struct.unpack_from("<II", blob, eocd + 12)
            rec = struct.pack("<IQHHIIQQQQ", 0x06064b50, 44, 45, 45,
                              0, 0, count, count, cd_size, cd_off)
            loc = struct.pack("<IIQI", 0x07064b50, 0, eocd, 1)
            tail = bytearray(blob[eocd:])
            struct.pack_into("<H", tail, 10, 0xFFFF)
            struct.pack_into("<I", tail, 12, 0xFFFFFFFF)
            struct.pack_into("<I", tail, 16, 0xFFFFFFFF)
            apk.write_bytes(blob[:eocd] + rec + loc + bytes(tail))
            r = run_js(apk)
            # Python 版同样不能漏
            py = scan_apk(apk, SDKS)
        self.assertIn("umeng-analytics", r["ids"])
        self.assertIn("umeng-analytics", {m.sdk["id"] for m in py})

    def test_js_fake_eocd_in_comment(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("classes.dex", build_dex(
                    ["Lcom/umeng/analytics/MobclickAgent;"]))
                zf.writestr("AndroidManifest.xml", build_axml(["UMENG_APPKEY"]))
                # 注释里塞假 EOCD 签名+垃圾，往回找会先撞上它
                zf.comment = b"PK\x05\x06" + b"\x00" * 18 + b"trailing"
            r = run_js(apk)
        self.assertIn("umeng-analytics", r["ids"])

    def test_js_malformed_axml_not_whole_failure(self):
        # 字符串池 count 谎报到偏移表越界：以前 DataView 抛错整单失败
        manifest = bytearray(build_axml(["JPUSH_APPKEY"]))
        struct.pack_into("<I", manifest, 16, 299999)  # pool count
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=["Lcom/example/Main;"],
                     manifest=bytes(manifest))
            r = run_js(apk)
        self.assertTrue(any("畸形" in w for w in r["warnings"]), r["warnings"])
        self.assertIn("jpush", r["ids"])  # 退回字符串扫描，key 还在

    def test_js_no_dex_bundle_like_and_unknown_family(self):
        # 没 BundleConfig.pb 的纯模块结构 JS 版也照扫并警告，
        # 和 Python 版一致
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.aab"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("base/dex/classes.dex", build_dex(
                    ["Lcom/amap/api/navi/Navi;", "Lcom/amap/api/track/Track;",
                     "Lcom/amap/api/maps2d/Map;"]))
                zf.writestr("base/manifest/AndroidManifest.xml",
                            build_axml(["JPUSH_APPKEY"]))
            r = run_js(apk)
        self.assertTrue(any("BundleConfig.pb" in w for w in r["warnings"]))
        self.assertFalse(any("未找到 classes" in w for w in r["warnings"]))
        self.assertIn("jpush", r["ids"])


if __name__ == "__main__":
    unittest.main()
