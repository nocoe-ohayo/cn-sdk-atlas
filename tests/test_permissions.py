import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import (is_sensitive_permission, load_dataset,
                          permissions_to_markdown, scan_apk_detailed,
                          to_declaration, to_json, to_markdown)
from cn_sdk_atlas.cli import main
from tests.apkutil import build_axml, make_apk

INTERNET = "android.permission.INTERNET"
CAMERA = "android.permission.CAMERA"
FINE_LOC = "android.permission.ACCESS_FINE_LOCATION"


def _run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class TestPermissionsSection(unittest.TestCase):
    def _apk(self, td, perms=(INTERNET, CAMERA)):
        apk = Path(td) / "app.apk"
        make_apk(apk,
                 descriptors=["Lcn/jpush/android/api/JPushInterface;"],
                 manifest=build_axml(permissions=list(perms)))
        return apk

    def test_markdown_lists_sensitive_first(self):
        with TemporaryDirectory() as td:
            r = scan_apk_detailed(self._apk(td), load_dataset())
            md = to_markdown(r.matches, "app.apk",
                             permissions=r.permissions,
                             permissions_known=r.permissions_known)
            self.assertIn("权限清单（2 个，敏感 1 个）", md)
            self.assertLess(md.index(CAMERA), md.index(INTERNET))
            self.assertIn("⚠️敏感权限", md)
            # 合并后的声明分不清是谁申请的，这话得写明
            self.assertIn("分不清哪个是", md)

    def test_no_permissions_flag_no_section(self):
        # 老输出不变，不加 flag 不多一节
        md = to_markdown([], "app.apk")
        self.assertNotIn("权限清单", md)
        payload = json.loads(to_json([]))
        self.assertIsInstance(payload, list)

    def test_unknown_permissions_not_reported_as_none(self):
        md = permissions_to_markdown([], permissions_known=False)
        self.assertIn("没有可信的权限信息", md)
        self.assertIn("空着不等于没申请权限", md)
        self.assertNotIn("没声明任何权限", md)

    def test_known_empty_says_none_declared(self):
        md = permissions_to_markdown([], permissions_known=True)
        self.assertIn("没声明任何权限", md)

    def test_json_with_permissions_is_snapshot_shaped(self):
        with TemporaryDirectory() as td:
            r = scan_apk_detailed(
                self._apk(td, (INTERNET, FINE_LOC)), load_dataset())
            doc = json.loads(to_json(
                r.matches, r.warnings, r.unknown_prefixes,
                permissions=r.permissions,
                permissions_known=r.permissions_known,
                source_kind=r.kind))
            self.assertEqual(doc["permissions"],
                             sorted([INTERNET, FINE_LOC]))
            self.assertEqual(doc["sensitive_permissions"], [FINE_LOC])
            self.assertTrue(doc["permissions_known"])
            self.assertEqual(doc["source_kind"], "apk")
            self.assertEqual(doc["matches"][0]["id"], "jpush")

    def test_declaration_carries_permission_section(self):
        with TemporaryDirectory() as td:
            r = scan_apk_detailed(self._apk(td), load_dataset())
            md = to_declaration(r.matches, "app.apk",
                                permissions=r.permissions)
            self.assertIn("第三方 SDK 申报清单", md)
            self.assertIn(CAMERA, md)

    def test_sensitive_covers_ios_and_harmony_names(self):
        self.assertTrue(is_sensitive_permission(
            "NSUserTrackingUsageDescription"))
        self.assertTrue(is_sensitive_permission(
            "ohos.permission.LOCATION"))
        self.assertTrue(is_sensitive_permission(
            "ohos.permission.MICROPHONE"))
        self.assertFalse(is_sensitive_permission(INTERNET))
        self.assertFalse(is_sensitive_permission(
            "ohos.permission.INTERNET"))

    def test_long_permission_list_capped_in_markdown(self):
        perms = [f"com.example.PERM_{i}" for i in range(250)]
        md = permissions_to_markdown(perms)
        self.assertIn("等 250 个", md)
        # 字典序排的，PERM_99 在最后，截断后不该出现
        self.assertNotIn("PERM_99", md)
        self.assertEqual(md.count("- `com.example."), 200)


class TestPermissionGateCli(unittest.TestCase):
    def _apk(self, td, perms=(INTERNET, CAMERA)):
        apk = Path(td) / "app.apk"
        make_apk(apk,
                 descriptors=["Lcn/jpush/android/api/JPushInterface;"],
                 manifest=build_axml(permissions=list(perms)))
        return apk

    def test_scan_permissions_flag(self):
        with TemporaryDirectory() as td:
            rc, out, _ = _run(["scan", str(self._apk(td)),
                               "--permissions"])
            self.assertEqual(rc, 0)
            self.assertIn("权限清单", out)
            self.assertIn(CAMERA, out)

    def test_forbid_permission_trips_even_if_sdk_allowed(self):
        # 放行 SDK 不等于放行它带进来的权限
        with TemporaryDirectory() as td:
            apk = self._apk(td)
            rc, _, err = _run(["scan", str(apk), "--fail-on", "high",
                               "--allow", "jpush",
                               "--forbid-permission", CAMERA])
            self.assertEqual(rc, 1)
            self.assertIn(CAMERA, err)
            rc, _, _ = _run(["scan", str(apk),
                             "--forbid-permission",
                             "android.permission.RECORD_AUDIO"])
            self.assertEqual(rc, 0)

    def test_forbid_permission_comma_and_repeat(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td, (INTERNET,))
            rc, _, _ = _run(["scan", str(apk),
                             "--forbid-permission",
                             f"{CAMERA},android.permission.RECORD_AUDIO",
                             "--forbid-permission", INTERNET])
            self.assertEqual(rc, 1)

    def test_fail_on_sensitive_permission(self):
        with TemporaryDirectory() as td:
            self.assertEqual(_run(
                ["scan", str(self._apk(td)),
                 "--fail-on-sensitive-permission"])[0], 1)
            self.assertEqual(_run(
                ["scan", str(self._apk(td, (INTERNET,))),
                 "--fail-on-sensitive-permission"])[0], 0)

    def test_gate_on_lockfile_is_error_not_pass(self):
        # 清单里没有权限信息，门禁不能假装过了
        with TemporaryDirectory() as td:
            lock = Path(td) / "Podfile.lock"
            lock.write_text("PODS:\n  - Bugly (2.5.9)\n\n"
                            "DEPENDENCIES:\n  - Bugly\n",
                            encoding="utf-8")
            rc, _, err = _run(["scan", str(lock),
                               "--forbid-permission", CAMERA])
            self.assertEqual(rc, 2)
            self.assertIn("permission gate", err)
            # 只看清单不设门禁可以，但要明说看不见
            rc, out, _ = _run(["scan", str(lock), "--permissions"])
            self.assertEqual(rc, 0)
            self.assertIn("没有可信的权限信息", out)

    def test_permissions_flag_rejects_fixed_schema_formats(self):
        with TemporaryDirectory() as td:
            apk = self._apk(td)
            for fmt in ("csv", "tsv", "sarif"):
                rc, _, err = _run(["scan", str(apk), "--format", fmt,
                                   "--permissions"])
                self.assertEqual(rc, 2, fmt)
                self.assertIn("--permissions", err)

    def test_empty_forbid_permission_is_error(self):
        with TemporaryDirectory() as td:
            rc, _, _ = _run(["scan", str(self._apk(td)),
                             "--forbid-permission", ","])
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
