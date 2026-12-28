"""H5/网页 SDK 脚本扫描：index.html 里的脚本地址。

证据只留 host+path，query 里的站点 id/key/token
绝不进报告；注释掉的脚本不算；本地文件名单独
medium；数据集新增百度统计（跟百度移动统计是
两个产品，别混）。
"""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from cn_sdk_atlas import load_dataset, scan_web
from cn_sdk_atlas.cli import main
from cn_sdk_atlas.ios import scan_any_detailed
from cn_sdk_atlas.websdk import scan_web_detailed

SDKS = load_dataset()


def _scan(text, name="index.html"):
    with TemporaryDirectory() as td:
        p = Path(td) / name
        p.write_text(text, encoding="utf-8")
        return scan_web_detailed(p, SDKS)


def _by_id(result):
    return {m.sdk["id"]: m for m in result.matches}


class WebSdkTest(unittest.TestCase):
    def test_baidu_tongji_no_site_id_in_evidence(self):
        r = _scan(
            '<script>hm.src="https://hm.baidu.com/hm.js?'
            '0123456789abcdef0123456789abcdef";</script>')
        m = _by_id(r)["baidu-tongji"]
        self.assertEqual(m.confidence, "high")
        self.assertEqual(m.evidence, ["web:hm.baidu.com/hm.js"])
        self.assertNotIn("0123456789abcdef",
                         " ".join(m.evidence))

    def test_cnzz_and_amap_key_stripped(self):
        r = _scan(
            '<script src="https://s11.cnzz.com/z_stat.php'
            '?id=1234567&web_id=1234567"></script>'
            '<script src="https://webapi.amap.com/maps'
            '?v=2.0&key=SECRETKEY"></script>')
        got = _by_id(r)
        self.assertIn("umeng-analytics", got)
        self.assertIn("amap", got)
        blob = " ".join(e for m in r.matches
                        for e in m.evidence)
        self.assertNotIn("SECRETKEY", blob)
        self.assertNotIn("1234567", blob)

    def test_percent_encoded_cnzz(self):
        # document.write(unescape(...)) 老写法，%3F 后面
        # 是 query，path 到 z_stat.php 为止
        r = _scan(
            "document.write(unescape(\"%3Cscript src='"
            "https://v1.cnzz.com/z_stat.php%3Fid%3D999'"
            "\"))")
        m = _by_id(r)["umeng-analytics"]
        self.assertEqual(
            m.evidence, ["web:v1.cnzz.com/z_stat.php"])

    def test_wechat_version_and_geetest_growingio(self):
        r = _scan(
            '<script src="https://res2.wx.qq.com/open/js/'
            'jweixin-1.6.0.js"></script>'
            '<script src="https://static.geetest.com/v4/'
            'gt4.js"></script>'
            "<script>n.src='https://assets.giocdn.com/2.1/"
            "gio.js'</script>")
        got = _by_id(r)
        self.assertEqual(got["wechat"].version, "1.6.0")
        self.assertIn("geetest", got)
        self.assertEqual(got["growingio"].version, "2.1")

    def test_sensors_cdn_version(self):
        r = _scan(
            '<script src="https://static.sensorsdata.cn/'
            'sdk/1.25.5/sensorsdata.min.js"></script>')
        m = _by_id(r)["sensors"]
        self.assertEqual(m.confidence, "high")
        self.assertEqual(m.version, "1.25.5")

    def test_commented_out_and_local_medium(self):
        r = _scan(
            '<!-- <script src="https://hm.baidu.com/hm.js">'
            "</script> -->"
            '<script src="./js/sensorsdata.min.js"></script>'
            "<script>sa.init({server_url:'https://x."
            "datasink.sensorsdata.cn/sa?token=SECRET'})"
            "</script>")
        got = _by_id(r)
        self.assertNotIn("baidu-tongji", got)
        # 本地文件名 + 数据接收地址，两样弱证据不凑 high
        self.assertEqual(got["sensors"].confidence, "medium")
        blob = " ".join(got["sensors"].evidence)
        self.assertNotIn("SECRET", blob)

    def test_npm_imports_line_anchored(self):
        r = _scan(
            "import sensors from 'sa-sdk-javascript';\n"
            "// import wx from 'weixin-js-sdk';\n"
            "const AMapLoader = require("
            "'@amap/amap-jsapi-loader');\n",
            name="main.ts")
        got = _by_id(r)
        self.assertIn("sensors", got)
        self.assertIn("amap", got)
        self.assertNotIn("wechat", got)  # 注释掉的不算

    def test_lookalike_host_not_matched(self):
        r = _scan(
            '<script src="https://hm.baidu.com.evil.example/'
            'hm.js"></script>'
            '<script src="https://evil-hm.baidu.com/hm.js">'
            "</script>")
        self.assertNotIn("baidu-tongji", _by_id(r))

    def test_directory_merge_skips_docs_examples(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            (root / "index.html").write_text(
                '<script src="https://hm.baidu.com/hm.js">'
                "</script>", encoding="utf-8")
            (root / "package.json").write_text(
                '{"dependencies":{"jpush-react-native":'
                '"2.8.3"}}', encoding="utf-8")
            (root / "docs").mkdir()
            (root / "docs" / "guide.html").write_text(
                '<script src="https://static.geetest.com/'
                'v4/gt4.js"></script>', encoding="utf-8")
            r = scan_any_detailed(root, SDKS)
        got = _by_id(r)
        self.assertIn("baidu-tongji", got)
        self.assertIn("jpush", got)
        self.assertNotIn("geetest", got)

    def test_cli_and_empty(self):
        with TemporaryDirectory() as td:
            p = Path(td) / "index.html"
            p.write_text("<html><body>hi</body></html>",
                         encoding="utf-8")
            self.assertEqual(main(["scan", str(p)]), 0)
            r = scan_web(p, SDKS)
            self.assertEqual(list(r), [])


class JsCommentTest(unittest.TestCase):
    """JS 注释里写掉的脚本/import 不算集成，以前只剥
    HTML 注释，这批全报 high。字符串/正则/模板串里
    的 // 是真地址，不能误剥。"""

    def test_js_line_and_block_comments_ignored(self):
        r = _scan(
            "<html><script>\n"
            "// removed: https://hm.baidu.com/hm.js?secret\n"
            "/* gone: https://s9.cnzz.com/z_stat.php?id=9 */\n"
            "var x = 1;\n</script></html>")
        self.assertEqual(r.matches, [])
        r = _scan("/*\nimport sa from 'sa-sdk-javascript'\n*/\n",
                  "main.ts")
        self.assertEqual(r.matches, [])

    def test_string_and_regex_urls_kept(self):
        r = _scan(
            "const r = /https?:\\/\\//;\n"
            "load('https://hm.baidu.com/hm.js?a=1')\n",
            "main.js")
        self.assertIn("baidu-tongji", _by_id(r))
        r = _scan(
            "const u = `https://hm.baidu.com/hm.js?x=${id}`;\n",
            "main.js")
        self.assertIn("baidu-tongji", _by_id(r))

    def test_unquoted_src_and_port(self):
        r = _scan(
            "<script src=https://hm.baidu.com:443/hm.js?x=1>"
            "</script>")
        m = _by_id(r)["baidu-tongji"]
        self.assertEqual(m.evidence, ["web:hm.baidu.com/hm.js"])

    def test_import_subpath_bare_require_dynamic(self):
        r = _scan(
            "import sa from "
            "'sa-sdk-javascript/dist/web/sensorsdata.es6.js'\n"
            "require('weixin-js-sdk')\n", "main.ts")
        self.assertEqual(set(_by_id(r)), {"sensors", "wechat"})
        r = _scan("const m = await import('sa-sdk-javascript')\n",
                  "main.ts")
        self.assertIn("sensors", _by_id(r))


if __name__ == "__main__":
    unittest.main()
