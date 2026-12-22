"""SBOM 导出：CycloneDX 1.5 / SPDX 2.3 两种 JSON。

重点盯三件事：结构字段别写错（下游工具按 spec 解析，字段名
错一个就整份拒收）、没检出时是合法空 SBOM 不是报错、版本
扫不出来就不许编（component 里不能有 version）。
"""

import io
import json
import re
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

import cn_sdk_atlas
from cn_sdk_atlas import load_dataset, scan_apk, to_cyclonedx, to_spdx
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.detector import Match
from tests.apkutil import build_axml, build_proto_manifest, make_aab, make_apk

UMENG = ["Lcom/umeng/analytics/MobclickAgent;"]


def _run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def _props(comp):
    return {p["name"]: p["value"] for p in comp["properties"]}


class TestCycloneDx(unittest.TestCase):
    def _doc(self, td, **kw):
        apk = Path(td) / "app.apk"
        make_apk(apk, **kw)
        rc, out, _ = _run_cli(["sbom", str(apk)])
        self.assertEqual(rc, 0)
        return json.loads(out)

    def test_structure_and_component_fields(self):
        with TemporaryDirectory() as td:
            doc = self._doc(td, descriptors=UMENG,
                            manifest=build_axml(meta_keys=["UMENG_APPKEY"]))
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.5")
        self.assertRegex(doc["serialNumber"],
                         r"^urn:uuid:[0-9a-f-]{36}$")
        self.assertEqual(doc["version"], 1)
        tools = doc["metadata"]["tools"]
        self.assertEqual(tools, [{"vendor": "nocoe",
                                  "name": "cn-sdk-atlas",
                                  "version": cn_sdk_atlas.__version__}])
        self.assertEqual(doc["metadata"]["component"]["name"], "app.apk")
        self.assertEqual(doc["metadata"]["component"]["type"], "application")

        comp = next(c for c in doc["components"]
                    if _props(c)["cn-sdk-atlas:id"] == "umeng-analytics")
        self.assertEqual(comp["type"], "library")
        self.assertEqual(comp["name"], "Umeng Analytics")
        self.assertIn("友盟", comp["supplier"]["name"])
        self.assertEqual(comp["purl"],
                         "pkg:generic/cn-sdk-atlas/umeng-analytics")
        self.assertEqual(comp["bom-ref"], comp["purl"])
        props = _props(comp)
        self.assertEqual(props["cn-sdk-atlas:name-zh"], "友盟统计")
        self.assertEqual(props["cn-sdk-atlas:confidence"], "high")
        self.assertIn("package:com.umeng.analytics",
                      props["cn-sdk-atlas:evidence"])
        # 版本扫不出来，不许编
        self.assertNotIn("version", comp)
        refs = comp["externalReferences"]
        self.assertTrue(refs[0]["url"].startswith("https://"))
        self.assertIn("scope: sdk", refs[0]["comment"])
        dep = doc["dependencies"][0]
        self.assertEqual(dep["ref"], "app")
        self.assertIn(comp["purl"], dep["dependsOn"])

    def test_empty_apk_is_valid_empty_sbom_not_error(self):
        with TemporaryDirectory() as td:
            doc = self._doc(td, descriptors=["Lcom/example/Main;"])
        self.assertEqual(doc["components"], [])
        self.assertEqual(doc["dependencies"],
                         [{"ref": "app", "dependsOn": []}])

    def test_low_candidate_labelled_low(self):
        # 只有共用 meta-key：候选进 SBOM，但必须标 low，
        # 不能跟实锤混成一个样
        with TemporaryDirectory() as td:
            doc = self._doc(td, manifest=build_axml(["JPUSH_APPKEY"]))
        confs = [_props(c)["cn-sdk-atlas:confidence"]
                 for c in doc["components"]]
        self.assertTrue(confs)
        self.assertEqual(set(confs), {"low"})

    def test_unknown_prefix_is_property_not_component(self):
        # 数据集里没有的前缀连是谁都不知道，造 component 是撒谎；
        # 只记 metadata properties
        descs = UMENG + ["Lcom/mystery/sdk/Alpha;",
                         "Lcom/mystery/sdk/Beta;",
                         "Lcom/mystery/sdk/Gamma;"]
        with TemporaryDirectory() as td:
            doc = self._doc(td, descriptors=descs)
        ids = [_props(c)["cn-sdk-atlas:id"] for c in doc["components"]]
        self.assertNotIn("mystery", " ".join(ids))
        meta = [p["value"] for p in doc["metadata"]["properties"]
                if p["name"] == "cn-sdk-atlas:unknown-prefix"]
        self.assertTrue(any("com.mystery.sdk" in v for v in meta), meta)


class TestSpdx(unittest.TestCase):
    def _doc(self, td, **kw):
        apk = Path(td) / "app.apk"
        make_apk(apk, **kw)
        rc, out, _ = _run_cli(["sbom", str(apk), "--format", "spdx"])
        self.assertEqual(rc, 0)
        return json.loads(out)

    def test_structure_and_package_fields(self):
        with TemporaryDirectory() as td:
            doc = self._doc(td, descriptors=UMENG,
                            manifest=build_axml(meta_keys=["UMENG_APPKEY"]))
        self.assertEqual(doc["spdxVersion"], "SPDX-2.3")
        self.assertEqual(doc["dataLicense"], "CC0-1.0")
        self.assertEqual(doc["SPDXID"], "SPDXRef-DOCUMENT")
        self.assertTrue(doc["documentNamespace"].startswith("https://"))
        self.assertEqual(doc["creationInfo"]["creators"],
                         ["Tool: cn-sdk-atlas-" + cn_sdk_atlas.__version__])
        self.assertRegex(doc["creationInfo"]["created"],
                         r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

        app = doc["packages"][0]
        self.assertEqual(app["name"], "app.apk")
        self.assertEqual(app["SPDXID"], "SPDXRef-Package-App")
        pkg = next(p for p in doc["packages"]
                   if p["SPDXID"] == "SPDXRef-Package-umeng-analytics")
        self.assertEqual(pkg["name"], "Umeng Analytics")
        self.assertTrue(pkg["supplier"].startswith("Organization: "))
        self.assertIn("友盟", pkg["supplier"])
        self.assertEqual(pkg["downloadLocation"], "NOASSERTION")
        self.assertFalse(pkg["filesAnalyzed"])
        self.assertNotIn("versionInfo", pkg)  # 版本不知道，不编
        ref = pkg["externalRefs"][0]
        self.assertEqual(ref["referenceCategory"], "PACKAGE-MANAGER")
        self.assertEqual(ref["referenceType"], "purl")
        self.assertEqual(ref["referenceLocator"],
                         "pkg:generic/cn-sdk-atlas/umeng-analytics")
        note = pkg["annotations"][0]["comment"]
        self.assertIn("confidence=high", note)
        self.assertIn("name_zh=友盟统计", note)

        rels = {(r["spdxElementId"], r["relatedSpdxElement"],
                 r["relationshipType"]) for r in doc["relationships"]}
        self.assertIn(("SPDXRef-DOCUMENT", "SPDXRef-Package-App",
                       "DESCRIBES"), rels)
        self.assertIn(("SPDXRef-Package-App",
                       "SPDXRef-Package-umeng-analytics",
                       "DEPENDS_ON"), rels)

    def test_empty_apk_is_valid_empty_sbom_not_error(self):
        with TemporaryDirectory() as td:
            doc = self._doc(td, descriptors=["Lcom/example/Main;"])
        self.assertEqual(len(doc["packages"]), 1)  # 只有 app 本身
        self.assertEqual(len(doc["relationships"]), 1)

    def test_warnings_and_unknown_go_in_comment(self):
        descs = UMENG + ["Lcom/mystery/sdk/Alpha;",
                         "Lcom/mystery/sdk/Beta;",
                         "Lcom/mystery/sdk/Gamma;"]
        with TemporaryDirectory() as td:
            doc = self._doc(td, descriptors=descs)
        self.assertIn("com.mystery.sdk", doc["comment"])
        self.assertIn("Fingerprint match only", doc["comment"])


class TestSbomCli(unittest.TestCase):
    def test_aab_both_formats(self):
        with TemporaryDirectory() as td:
            aab = Path(td) / "app.aab"
            make_aab(aab, modules={"base": {
                "descriptors": ["Lcn/jpush/android/api/JPushInterface;"],
                "manifest": build_proto_manifest(
                    meta_keys=["JPUSH_APPKEY"])}})
            rc, out, _ = _run_cli(["sbom", str(aab)])
            self.assertEqual(rc, 0)
            ids = [_props(c)["cn-sdk-atlas:id"]
                   for c in json.loads(out)["components"]]
            self.assertIn("jpush", ids)
            rc, out, _ = _run_cli(["sbom", str(aab), "--format", "spdx"])
            self.assertEqual(rc, 0)
            names = [p["name"] for p in json.loads(out)["packages"]]
            self.assertIn("JPush", names)

    def test_output_file(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=UMENG)
            dest = Path(td) / "sbom.json"
            rc, out, _ = _run_cli(["sbom", str(apk), "-o", str(dest)])
            self.assertEqual(rc, 0)
            self.assertIn("wrote", out)
            doc = json.loads(dest.read_text(encoding="utf-8"))
            self.assertEqual(doc["bomFormat"], "CycloneDX")
            self.assertTrue(doc["components"])

    def test_output_refuses_to_overwrite_apk(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=UMENG)
            before = apk.read_bytes()
            rc, _, _ = _run_cli(["sbom", str(apk), "-o", str(apk)])
            self.assertEqual(rc, 2)
            self.assertEqual(apk.read_bytes(), before)

    def test_missing_file_and_bad_format(self):
        rc, _, err = _run_cli(["sbom", "/nonexistent/app.apk"])
        self.assertEqual(rc, 2)
        self.assertIn("not found", err)
        with self.assertRaises(SystemExit) as cm:
            with redirect_stderr(io.StringIO()):
                main(["sbom", "app.apk", "--format", "yaml"])
        self.assertEqual(cm.exception.code, 2)


class TestSbomLibrary(unittest.TestCase):
    def test_exported_and_round_trips_scan_result(self):
        with TemporaryDirectory() as td:
            apk = Path(td) / "app.apk"
            make_apk(apk, descriptors=UMENG)
            matches = scan_apk(apk, load_dataset())
            cdx = json.loads(to_cyclonedx(matches, "app.apk"))
            spdx = json.loads(to_spdx(matches, "app.apk"))
        self.assertTrue(cdx["components"])
        self.assertGreater(len(spdx["packages"]), 1)

    def test_no_privacy_url_no_external_ref(self):
        # 隐私链接没核实的 3 条留空，SBOM 里也不能凭空长一个链接；
        # javascript: 这种绕过校验塞进来的更不能进
        sdk = {"id": "fake-sdk", "name_zh": "假 SDK", "name_en": "Fake",
               "vendor": "某公司", "category": "analytics",
               "data_types": [], "purpose": "测试",
               "privacy_url": "javascript:alert(1)",
               "privacy_url_scope": "none"}
        m = Match(sdk=sdk, evidence=["package:com.fake"])
        comp = json.loads(to_cyclonedx([m], "app.apk"))["components"][0]
        self.assertNotIn("externalReferences", comp)
        pkg = json.loads(to_spdx([m], "app.apk"))["packages"][1]
        self.assertNotIn("homepage", pkg)

    def test_lone_surrogate_does_not_break_encoding(self):
        sdk = {"id": "fake-sdk", "name_zh": "假", "name_en": "Fake",
               "vendor": "某\ud800公司", "category": "analytics",
               "data_types": [], "purpose": "",
               "privacy_url": "", "privacy_url_scope": "none"}
        m = Match(sdk=sdk, evidence=["package:com.fake"])
        for text in (to_cyclonedx([m], "app.apk"), to_spdx([m], "app.apk")):
            text.encode("utf-8")  # 炸了就是 bug
            json.loads(text)


if __name__ == "__main__":
    unittest.main()
