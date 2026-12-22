import io
import json
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from cn_sdk_atlas import diff_apks, load_dataset, scan_any_detailed
from cn_sdk_atlas.harmony import scan_harmony_detailed
from tests.apkutil import build_elf

SDKS = load_dataset()

OH_PACKAGE = """\
{
  // 鸿蒙工程的依赖声明，JSON5 允许注释和尾逗号
  "modelVersion": "5.0.0",
  "name": "my_app",
  "dependencies": {
    "@jiguang/jpush": "1.2.0",
    "@amap/amap_lbs_map3d": "^2.0.0",
    "@ohos/hypium": "1.0.0",
    "local_lib": "file:../local_lib.har",
  },
  devDependencies: {
    '@tencent/bugly': '3.0.0',
  },
}
"""

OH_LOCK = """\
{
  "lockfileVersion": 3,
  "specifiers": {
    "@jiguang/jpush": "1.2.0"
  },
  "packages": {
    "@jiguang/jpush@1.2.0": {
      "name": "@jiguang/jpush",
      "version": "1.2.0"
    },
    "wechat-open-sdk@2.0.1": {
      "name": "wechat-open-sdk",
      "version": "2.0.1"
    }
  }
}
"""


def build_hap(permissions=("ohos.permission.INTERNET",),
              abc_strings=("cn.jpush.android.api.JPushInterface",),
              sos=(("libs/arm64-v8a/libjpush.so", True),)):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("module.json", json.dumps({
            "module": {
                "name": "entry",
                "type": "entry",
                "requestPermissions": [
                    {"name": p} for p in permissions],
            }}))
        zf.writestr("ets/modules.abc",
                    b"\x00".join(s.encode() for s in abc_strings))
        for name, real in sos:
            zf.writestr(name, build_elf() if real else b"not elf")
    return buf.getvalue()


class HarmonyTest(unittest.TestCase):
    def scan(self, name, data):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / name
            if isinstance(data, bytes):
                p.write_bytes(data)
            else:
                p.write_text(data, encoding="utf-8")
            return scan_harmony_detailed(p, SDKS)

    def by_id(self, result):
        return {m.sdk["id"]: m for m in result.matches}

    def test_oh_package_json5(self):
        r = self.scan("oh-package.json5", OH_PACKAGE)
        got = self.by_id(r)
        self.assertIn("jpush", got)
        self.assertEqual(got["jpush"].confidence, "high")
        self.assertEqual(got["jpush"].version, "1.2.0")
        self.assertIn("amap", got)
        self.assertIsNone(got["amap"].version)  # ^ 约束不编版本
        # dev 依赖 medium；@ohos 系统包不报
        self.assertEqual(got["bugly"].confidence, "medium")
        self.assertEqual(r.kind, "lockfile")

    def test_oh_package_lock(self):
        got = self.by_id(self.scan("oh-package-lock.json5", OH_LOCK))
        self.assertEqual(got["jpush"].version, "1.2.0")
        self.assertEqual(got["wechat"].version, "2.0.1")

    def test_substring_brand_only_medium(self):
        r = self.scan("oh-package.json5",
                      '{"modelVersion": "5.0.0", "dependencies":'
                      ' {"myjpushwrapper": "0.1.0"}}')
        got = self.by_id(r)
        self.assertEqual(got["jpush"].confidence, "medium")
        self.assertIn("ohpm-name", got["jpush"].evidence[0])

    def test_hap_so_and_abc(self):
        r = self.scan("entry.hap", build_hap(
            permissions=("ohos.permission.INTERNET",
                         "ohos.permission.LOCATION")))
        got = self.by_id(r)
        self.assertEqual(got["jpush"].confidence, "high")
        ev = " ".join(got["jpush"].evidence)
        self.assertIn("so:libjpush.so", ev)
        self.assertIn("abc:cn.jpush.android", ev)
        self.assertEqual(r.kind, "harmony")
        self.assertTrue(r.permissions_known)
        self.assertIn("ohos.permission.LOCATION", r.permissions)

    def test_hap_abc_only_medium_and_fake_so(self):
        r = self.scan("entry.hap", build_hap(
            sos=(("libs/arm64-v8a/libjpush.so", False),)))
        got = self.by_id(r)
        self.assertEqual(got["jpush"].confidence, "medium")
        self.assertTrue(any("ELF" in w for w in r.warnings))

    def test_app_nested_hap(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("pack.info", "{}")
            zf.writestr("entry-default-signed.hap", build_hap())
        got = self.by_id(self.scan("my.app", buf.getvalue()))
        self.assertIn("jpush", got)

    def test_har_tgz(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in (
                    ("package/oh-package.json5",
                     b'{"name": "jpush", "dependencies":'
                     b' {"@jiguang/jpush": "1.2.0"}}'),
                    ("package/libs/arm64-v8a/libjpush.so",
                     build_elf())):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        got = self.by_id(self.scan("jpush.har", buf.getvalue()))
        self.assertIn("jpush", got)

    def test_renamed_hap_sniffed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bundle.bin"
            p.write_bytes(build_hap())
            r = scan_any_detailed(p, SDKS)
            self.assertIn("jpush", self.by_id(r))

    def test_broken_files_error(self):
        for name, data in (
                ("oh-package.json5", "{not json5"),
                ("oh-package.json5", '{"name": "x"}'),
                ("oh-package-lock.json5", '{"lockfileVersion": 3}'),
                ("entry.hap", b"not a zip")):
            with self.assertRaises(ValueError, msg=name):
                self.scan(name, data)

    def test_diff_hap_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            old = Path(d) / "old.hap"
            new = Path(d) / "new.hap"
            old.write_bytes(build_hap())
            new.write_bytes(build_hap(
                permissions=("ohos.permission.INTERNET",
                             "ohos.permission.LOCATION")))
            diff = diff_apks(old, new, SDKS)
            self.assertEqual(diff.permissions_added,
                             ["ohos.permission.LOCATION"])

    def test_dir_merge_harmony_project(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "oh-package.json5").write_text(
                OH_PACKAGE, encoding="utf-8")
            # oh_modules 里的是装好的依赖，不扫
            om = root / "oh_modules" / "foo"
            om.mkdir(parents=True)
            (om / "oh-package.json5").write_text(
                '{"dependencies": {"@tencent/bugly": "3.0.0"}}',
                encoding="utf-8")
            r = scan_any_detailed(root, SDKS)
            got = self.by_id(r)
            self.assertIn("jpush", got)
            # bugly 只在 devDependencies 里（medium），
            # oh_modules 那份没被扫进来凑 high
            self.assertEqual(got["bugly"].confidence, "medium")


if __name__ == "__main__":
    unittest.main()
