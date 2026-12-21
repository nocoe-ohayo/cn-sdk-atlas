"""搜索页 + 打包元数据的测试。

搜索页是静态的，怕的就两件事：生成数据和 data/sdks.json 漂移
（网页上搜到的和扫包用的不是一份），还有过滤逻辑悄悄坏掉。
打包那边怕版本号两个地方对不上、pyproject 字段写错等传 PyPI 才发现。
"""
import importlib.util
import json
import shutil
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

import cn_sdk_atlas

ROOT = Path(__file__).resolve().parent.parent
DATA = json.loads((ROOT / "data" / "sdks.json").read_text(encoding="utf-8"))


def load_build_search():
    spec = importlib.util.spec_from_file_location(
        "build_search", ROOT / "scripts" / "build_search.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestGeneratedData(unittest.TestCase):
    def test_generated_files_match_source(self):
        # 和 CI 的 --check 同一件事，但在这里红了能直接看到是哪份漂了
        mod = load_build_search()
        for path, want in mod.outputs(DATA).items():
            self.assertTrue(path.exists(), path)
            self.assertEqual(path.read_text(encoding="utf-8"), want, path)

    def test_check_mode_passes(self):
        out = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "build_search.py"),
             "--check"], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)

    def test_search_data_covers_every_sdk(self):
        payload = json.loads(
            (ROOT / "docs" / "search-data.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["count"], len(DATA["sdks"]))
        self.assertEqual([s["id"] for s in payload["sdks"]],
                         [s["id"] for s in DATA["sdks"]])
        for got, want in zip(payload["sdks"], DATA["sdks"]):
            for field in ("name_zh", "name_en", "vendor", "category",
                          "data_types", "purpose", "privacy_url",
                          "privacy_url_scope", "package_prefixes",
                          "so_files", "meta_data_keys"):
                self.assertEqual(got[field], want[field], (want["id"], field))
        # 筛选下拉靠这几个计数，数对不上页面就筛出空集
        self.assertEqual(sum(payload["categories"].values()), payload["count"])
        self.assertEqual(sum(payload["privacy_scopes"].values()),
                         payload["count"])
        self.assertEqual(set(payload["vendors"]),
                         {s["vendor"] for s in DATA["sdks"]})


class TestSearchPageWiring(unittest.TestCase):
    def test_page_loads_generated_data_and_logic(self):
        html = (ROOT / "docs" / "search.html").read_text(encoding="utf-8")
        self.assertIn("search-data.json", html)
        self.assertIn("search.js", html)
        # 渲染一律 textContent，和扫描页一个规矩，数据里塞标签也注入不了
        self.assertNotIn("innerHTML", html)
        # 隐私链接只认 https
        self.assertIn('startsWith("https://")', html)

    def test_scanner_page_links_to_search(self):
        html = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="search.html"', html)


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestFilterLogic(unittest.TestCase):
    def run_js(self, expr):
        script = (
            'const {filterSdks, sortSdks} = require(process.argv[1]);'
            'const d = require(process.argv[2]);'
            'const ids = f => filterSdks(d.sdks, f).map(s => s.id);'
            + expr)
        out = subprocess.run(
            ["node", "-e", script, str(ROOT / "docs" / "search.js"),
             str(ROOT / "docs" / "search-data.json")],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return json.loads(out.stdout)

    def test_no_filters_returns_everything(self):
        self.assertEqual(self.run_js("console.log(JSON.stringify(ids({}).length))"),
                         len(DATA["sdks"]))

    def test_keyword_hits_name_vendor_link_and_fingerprint(self):
        got = self.run_js("""console.log(JSON.stringify({
          byName: ids({q: "极光推送"}),
          byVendor: ids({q: "字节跳动"}),
          byPrivacyDomain: ids({q: "jiguang.cn"}),
          byPackage: ids({q: "cn.jpush"}),
          bySo: ids({q: "libbugly"}),
          byDataTypeZh: ids({q: "位置"}),
          multiToken: ids({q: "腾讯 推送"}),
          noHit: ids({q: "不存在的东西xyz"}),
        }))""")
        self.assertEqual(got["byName"], ["jpush"])
        self.assertEqual(got["byVendor"], ["pangle"])
        self.assertIn("jpush", got["byPrivacyDomain"])
        self.assertEqual(got["byPackage"], ["jpush"])
        self.assertEqual(got["bySo"], ["bugly"])
        self.assertTrue(got["byDataTypeZh"])
        self.assertEqual(got["multiToken"], ["tpns"])
        self.assertEqual(got["noHit"], [])

    def test_filters_combine(self):
        got = self.run_js("""console.log(JSON.stringify({
          push: ids({category: "push"}).length,
          none: ids({scope: "none"}),
          location: ids({dataType: "location"}),
          combo: ids({category: "map", dataType: "location"}),
          vendor: ids({vendor: "字节跳动"}),
        }))""")
        want_push = sum(1 for s in DATA["sdks"] if s["category"] == "push")
        self.assertEqual(got["push"], want_push)
        self.assertEqual(got["none"],
                         [s["id"] for s in DATA["sdks"]
                          if s["privacy_url_scope"] == "none"])
        self.assertEqual(got["location"],
                         [s["id"] for s in DATA["sdks"]
                          if "location" in s["data_types"]])
        self.assertTrue(got["combo"])
        self.assertTrue(all(
            next(s for s in DATA["sdks"] if s["id"] == i)["category"] == "map"
            for i in got["combo"]))
        self.assertEqual(got["vendor"], ["pangle"])

    def test_sort_keeps_everything(self):
        got = self.run_js(
            "console.log(JSON.stringify(sortSdks(d.sdks, 'vendor').length))")
        self.assertEqual(got, len(DATA["sdks"]))


class TestPackaging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project = tomllib.loads(
            (ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

    def test_version_matches_package(self):
        self.assertEqual(self.project["version"], cn_sdk_atlas.__version__)

    def test_pypi_metadata_present(self):
        p = self.project
        self.assertEqual(p["name"], "cn-sdk-atlas")
        self.assertEqual(p["license"], "MIT")
        self.assertIn("LICENSE", p["license-files"])
        self.assertTrue((ROOT / "LICENSE").exists())
        self.assertTrue(p["description"].strip())
        self.assertTrue(p["keywords"])
        self.assertTrue(any(c.startswith("Programming Language :: Python :: 3")
                            for c in p["classifiers"]))
        for key in ("Homepage", "Repository", "Issues"):
            self.assertTrue(p["urls"][key].startswith("https://"), key)
        self.assertEqual(p["scripts"]["cn-sdk-atlas"],
                         "cn_sdk_atlas.cli:main")

    def test_releasing_doc_is_honest_about_upload(self):
        # 还没传 PyPI 就别在文档里装传了；真传了记得连这条测试一起改
        text = (ROOT / "RELEASING.md").read_text(encoding="utf-8")
        self.assertIn("还没发", text)
        self.assertIn("twine check", text)
        self.assertIn("testpypi", text.lower())


if __name__ == "__main__":
    unittest.main()
