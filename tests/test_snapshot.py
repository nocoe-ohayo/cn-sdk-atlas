import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (diff_apks, diff_to_json, diff_to_markdown,
                          is_snapshot_path, load_dataset,
                          load_snapshot)
from cn_sdk_atlas.cli import main
from tests.apkutil import build_axml, make_apk

SDKS = load_dataset()
MAIN = "Lcom/example/Main;"
UMENG = "Lcom/umeng/analytics/MobclickAgent;"
PANGLE = "Lcom/bytedance/sdk/openadsdk/TTAdSdk;"
INTERNET = "android.permission.INTERNET"
CAMERA = "android.permission.CAMERA"
FINE_LOC = "android.permission.ACCESS_FINE_LOCATION"


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def _apk(td, name, descriptors=(MAIN, UMENG), perms=(INTERNET,),
         strings=()):
    path = Path(td) / name
    make_apk(path, descriptors=list(descriptors),
             manifest=build_axml(permissions=list(perms)),
             extra_strings=list(strings))
    return path


def _baseline(td, apk):
    base = Path(td) / "baseline.json"
    rc, _, err = _run(["scan", str(apk), "--format", "json",
                       "--permissions", "-o", str(base)])
    assert rc == 0, err
    return base


class TestSnapshotDiff(unittest.TestCase):
    def test_baseline_round_trip_no_phantom_changes(self):
        # 同一个包存基线再 diff 自己，必须零变化，
        # 域名/未知前缀没记全的话这里全是假新增
        with TemporaryDirectory() as td:
            apk = _apk(td, "app.apk",
                       strings=["https://api.example.com/v1"])
            base = _baseline(td, apk)
            doc = json.loads(base.read_text(encoding="utf-8"))
            self.assertEqual(doc["domains"], ["api.example.com"])
            self.assertEqual(doc["unknown_prefixes"], [])
            d = diff_apks(base, apk, SDKS)
            self.assertFalse(d.has_changes, diff_to_markdown(d))
            self.assertTrue(d.permissions_known)
            self.assertTrue(d.domains_known)

    def test_baseline_catches_new_sdk_permission_domain(self):
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk",
                       strings=["https://api.example.com/v1"])
            base = _baseline(td, old)
            new = _apk(td, "new.apk",
                       descriptors=(MAIN, UMENG, PANGLE),
                       perms=(INTERNET, FINE_LOC),
                       strings=["https://api.example.com/v1",
                                "https://ads.example.cn/x"])
            rc, out, _ = _run(["diff", str(base), str(new),
                               "--fail-on-change"])
            self.assertEqual(rc, 1)
            self.assertIn("穿山甲", out)
            self.assertIn(FINE_LOC, out)
            self.assertIn("ads.example.cn", out)
            # allow 放行新 SDK，权限/域名照样红
            rc, _, _ = _run(["diff", str(base), str(new),
                             "--fail-on-change",
                             "--allow", "pangle"])
            self.assertEqual(rc, 1)

    def test_two_snapshots_diff(self):
        with TemporaryDirectory() as td:
            a = _baseline(td, _apk(td, "a.apk"))
            b_path = Path(td) / "b.json"
            rc, _, _ = _run(["scan", str(_apk(
                td, "b.apk", descriptors=(MAIN,))),
                "--format", "json", "--permissions",
                "-o", str(b_path)])
            self.assertEqual(rc, 0)
            d = diff_apks(a, b_path, SDKS)
            self.assertEqual([m.sdk["id"] for m in d.removed],
                             ["umeng-analytics"])

    def test_bare_array_snapshot_only_compares_sdks(self):
        # 老 scan json 裸数组：没记权限/域名，那两块跳过
        # 并明说，不把新版权限全报成新增
        with TemporaryDirectory() as td:
            old = _apk(td, "old.apk")
            base = Path(td) / "old.json"
            rc, _, _ = _run(["scan", str(old), "--format", "json",
                             "-o", str(base)])
            self.assertEqual(rc, 0)
            self.assertIsInstance(
                json.loads(base.read_text(encoding="utf-8")), list)
            new = _apk(td, "new.apk", perms=(INTERNET, CAMERA),
                       strings=["https://ads.example.cn/x"])
            d = diff_apks(base, new, SDKS)
            self.assertEqual(d.added, [])
            self.assertEqual(d.permissions_added, [])
            self.assertEqual(d.domains_added, [])
            self.assertFalse(d.permissions_known)
            self.assertFalse(d.domains_known)
            md = diff_to_markdown(d)
            self.assertIn("域名 diff", md)
            self.assertIn("裸数组", md)
            payload = json.loads(diff_to_json(d))
            self.assertFalse(payload["domains_known"])

    def test_snapshot_confidence_is_as_recorded(self):
        # 快照记 medium，证据本身能凑 high 也以记录为准，
        # 不然规则一改旧基线凭空变置信度
        with TemporaryDirectory() as td:
            base = Path(td) / "base.json"
            base.write_text(json.dumps({"matches": [{
                "id": "jpush", "confidence": "medium",
                "evidence": ["package:cn.jpush.android"]}]}),
                encoding="utf-8")
            r = load_snapshot(base, SDKS)
            self.assertEqual(r.matches[0].confidence, "medium")
            self.assertIn("基线快照记录",
                          r.matches[0].confidence_label)

    def test_snapshot_version_change_reported(self):
        with TemporaryDirectory() as td:
            def snap(name, version):
                p = Path(td) / name
                p.write_text(json.dumps({"matches": [{
                    "id": "jpush", "confidence": "high",
                    "version": version,
                    "evidence": ["pod:JPush@x"]}]}),
                    encoding="utf-8")
                return p
            d = diff_apks(snap("a.json", "5.0.0"),
                          snap("b.json", "5.2.0"), SDKS)
            self.assertEqual(len(d.changed), 1)
            self.assertIn(r"5.0.0 -\> 5.2.0", diff_to_markdown(d))

    def test_removed_sdk_no_longer_in_dataset_still_named(self):
        with TemporaryDirectory() as td:
            base = Path(td) / "base.json"
            base.write_text(json.dumps({"matches": [{
                "id": "gone-sdk", "name_zh": "没了的SDK",
                "name_en": "Gone", "vendor": "某公司",
                "category": "ads", "confidence": "high",
                "evidence": ["package:com.gone"],
                "data_types": ["device_id"]}]}),
                encoding="utf-8")
            new = _apk(td, "new.apk", descriptors=(MAIN,))
            d = diff_apks(base, new, SDKS)
            self.assertEqual([m.sdk["id"] for m in d.removed],
                             ["gone-sdk"])
            self.assertIn("没了的SDK", diff_to_markdown(d))

    def test_snapshot_of_other_kind_permissions_not_compared(self):
        # ipa 的快照对 apk：权限命名空间不一样，不比
        with TemporaryDirectory() as td:
            base = Path(td) / "base.json"
            base.write_text(json.dumps({
                "matches": [], "source_kind": "iosbin",
                "permissions": ["NSCameraUsageDescription"],
                "permissions_known": True, "domains": [],
                "unknown_prefixes": []}), encoding="utf-8")
            new = _apk(td, "new.apk", descriptors=(MAIN,),
                       perms=(INTERNET, CAMERA))
            d = diff_apks(base, new, SDKS)
            self.assertEqual(d.permissions_added, [])
            self.assertFalse(d.permissions_known)

    def test_package_json_is_not_a_snapshot(self):
        with TemporaryDirectory() as td:
            pkg = Path(td) / "package.json"
            pkg.write_text(json.dumps(
                {"dependencies": {"jpush-react-native": "2.8.3"}}),
                encoding="utf-8")
            self.assertFalse(is_snapshot_path(pkg))
            base = Path(td) / "baseline.json"
            base.write_text("[]", encoding="utf-8")
            self.assertTrue(is_snapshot_path(base))
            # diff 两个 package.json 还是走 RN 清单那条路
            pkg2 = Path(td) / "sub" / "package.json"
            pkg2.parent.mkdir()
            pkg2.write_text(json.dumps({"dependencies": {}}),
                            encoding="utf-8")
            d = diff_apks(pkg, pkg2, SDKS)
            self.assertEqual([m.sdk["id"] for m in d.removed],
                             ["jpush"])


class TestSnapshotErrors(unittest.TestCase):
    def _bad(self, td, text):
        p = Path(td) / "baseline.json"
        p.write_text(text, encoding="utf-8")
        return p

    def test_malformed_snapshot_is_error_not_empty_baseline(self):
        with TemporaryDirectory() as td:
            new = _apk(td, "new.apk")
            for text in ("not json", "{}", '{"matches": {}}',
                         '[{"confidence": "high"}]',
                         '[{"id": "jpush", "confidence": "sure"}]',
                         '[{"id": "jpush", "confidence": "high"},'
                         ' {"id": "jpush", "confidence": "high"}]'):
                base = self._bad(td, text)
                rc, _, err = _run(["diff", str(base), str(new)])
                self.assertEqual(rc, 2, text)
                self.assertIn("error", err)

    def test_no_unknown_baseline_refused(self):
        # 藏了未知前缀还写基线，等于宣称当时没有
        with TemporaryDirectory() as td:
            apk = _apk(td, "app.apk")
            rc, _, err = _run(["scan", str(apk), "--format",
                               "json", "--permissions",
                               "--no-unknown"])
            self.assertEqual(rc, 2)
            self.assertIn("--no-unknown", err)


if __name__ == "__main__":
    unittest.main()
