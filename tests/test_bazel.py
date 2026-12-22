"""Bazel Maven 依赖扫描：maven_install.json/MODULE/WORKSPACE。

坐标口径跟 Gradle 一样。excluded_artifacts 是明确
排除的、注释掉的不算，拼变量的解析不出来要警告。
"""

import tempfile
import unittest
from pathlib import Path

from cn_sdk_atlas import load_dataset, scan_bazel_detailed
from cn_sdk_atlas.ios import scan_any_detailed

SDKS = load_dataset()

MODULE = """
module(name = "myapp")
maven = use_extension("@rules_jvm_external//:extensions.bzl", "maven")
maven.install(
    artifacts = [
        "cn.jiguang.sdk:jpush:5.2.0",
        "com.umeng.umsdk:common:9.6.0",
        maven.artifact(group = "com.tencent.bugly",
                       artifact = "crashreport",
                       version = "4.1.0"),
        # "com.pangle.cn:ads-sdk-pro:6.0.0",
    ] + EXTRA_ARTIFACTS,
    excluded_artifacts = [
        "com.amap.api:location:6.4.0",
    ],
    repositories = ["https://maven.aliyun.com/repository/public"],
)
use_repo(maven, "maven")
"""

PINNED = """{
  "artifacts": {
    "cn.jiguang.sdk:jpush": {"version": "5.2.0", "shasums": {}},
    "com.google.code.gson:gson": {"version": "2.10.1"}
  },
  "version": "3"
}
"""

OLD_PINNED = """{
  "dependency_tree": {
    "dependencies": [
      {"coord": "cn.jiguang.sdk:jpush:5.2.0",
       "dependencies": [
         {"coord": "com.tencent.bugly:crashreport:4.1.0"}
       ]}
    ]
  }
}
"""


def write(tmp, rel, text):
    p = Path(tmp) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


class TestBazel(unittest.TestCase):
    def scan(self, name, text):
        with tempfile.TemporaryDirectory() as tmp:
            return scan_bazel_detailed(write(tmp, name, text),
                                       SDKS)

    def test_module_artifacts(self):
        r = self.scan("MODULE.bazel", MODULE)
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertEqual(by_id["jpush"].confidence, "high")
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertIn("bazel:cn.jiguang.sdk:jpush@5.2.0",
                      by_id["jpush"].evidence)
        self.assertEqual(by_id["bugly"].confidence, "high")
        # 友盟 common 共用基础库只给 medium
        self.assertEqual(by_id["umeng-analytics"].confidence,
                         "medium")
        # 注释掉的和 excluded 的不算
        self.assertNotIn("pangle", by_id)
        self.assertNotIn("amap-location", by_id)
        # 拼的列表解析不出来，警告了
        self.assertTrue(any("没解析出来" in w
                            for w in r.warnings))
        self.assertTrue(any("依赖池" in w for w in r.warnings))

    def test_workspace_name(self):
        r = self.scan("WORKSPACE", MODULE.replace(
            "maven.install(", "maven_install("))
        self.assertIn("jpush", {m.sdk["id"] for m in r.matches})

    def test_pinned_json(self):
        r = self.scan("maven_install.json", PINNED)
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertEqual(by_id["jpush"].version, "5.2.0")
        self.assertEqual(len(r.matches), 1)

    def test_old_pinned_json_tree(self):
        r = self.scan("maven_install.json", OLD_PINNED)
        ids = {m.sdk["id"] for m in r.matches}
        self.assertEqual(ids, {"jpush", "bugly"})

    def test_packaging_coord(self):
        text = MODULE.replace(
            '"cn.jiguang.sdk:jpush:5.2.0"',
            '"cn.jiguang.sdk:jpush:aar:5.2.0"')
        r = self.scan("MODULE.bazel", text)
        by_id = {m.sdk["id"]: m for m in r.matches}
        self.assertEqual(by_id["jpush"].version, "5.2.0")

    def test_not_bazel_rejected(self):
        with self.assertRaises(ValueError):
            self.scan("MODULE.bazel", 'module(name = "x")\n')
        with self.assertRaises(ValueError):
            self.scan("maven_install.json", '{"foo": 1}')
        with self.assertRaises(ValueError):
            self.scan("maven_install.json", "not json")

    def test_renamed_pinned_sniffed(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(tmp, "pinned.json", PINNED)
            r = scan_any_detailed(p, SDKS)
            self.assertIn("jpush",
                          {m.sdk["id"] for m in r.matches})

    def test_directory_merge_dedupes_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "MODULE.bazel", MODULE)
            write(tmp, "maven_install.json", PINNED)
            write(tmp, "bazel-out/MODULE.bazel",
                  MODULE.replace("cn.jiguang.sdk:jpush",
                                 "com.amap.api:location"))
            r = scan_any_detailed(tmp, SDKS)
            ids = {m.sdk["id"] for m in r.matches}
            self.assertIn("jpush", ids)
            self.assertNotIn("amap-location", ids)
            pool = [w for w in r.warnings if "依赖池" in w]
            self.assertEqual(len(pool), 1)


if __name__ == "__main__":
    unittest.main()
