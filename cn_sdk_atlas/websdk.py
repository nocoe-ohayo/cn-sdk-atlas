"""H5/网页 SDK 扫描：index.html 和入口 JS 里的脚本地址。

混合 app 和 H5 页里那批 SDK 不走依赖清单，是一段
<script> 贴进 index.html 的：百度统计 hm.js、友盟
CNZZ 的 z_stat.php、神策 sensorsdata.min.js、
GrowingIO 的 gio.js、微信 jweixin、高德 JS API、
极验 gt.js。原生清单扫得再全，这批全瞎，申报时
一样要填。

    cn-sdk-atlas scan index.html
    cn-sdk-atlas scan src/main.ts     # npm import 也认
    cn-sdk-atlas scan my-hybrid-app/  # 目录里 html/js 合并扫

证据只留 host+path。query 一律不进证据——百度统计
的站点 id、高德的 key、神策 server_url 里的 token
全在 query 里，抄进报告就是泄漏。脚本地址是厂商
公开接入文档里写死的（见各家 Web 接入文档），
没把握的域名宁可不写。

丑话：页面里写了脚本地址不等于线上真加载了，注释
掉的已剔，但文档示例页、模板占位符分不出来，自己
对。本地下载的 sensorsdata.min.js 这种只有文件名，
只给 medium。神策 server_url 单独出现也只给
medium，它可能是示例配置。npm import 只认行首的
import/require，动态拼出来的地址看不见。
"""

import re
from pathlib import Path

from .detector import Match, MatchList, ScanResult, _Warnings

WEB_SUFFIXES = (".html", ".htm", ".js", ".mjs", ".ts",
                ".tsx", ".vue")
MAX_WEB_BYTES = 4 * 1024 * 1024
MAX_WEB_FILES_IN_DIR = 200

# (host 正则, path 判定, sdk id, 版本提取正则或 None)
# host/path 照各家公开 Web 接入文档：百度统计
# hm.baidu.com/hm.js、友盟 CNZZ *.cnzz.com/z_stat.php、
# 神策 static.sensorsdata.cn/.../sensorsdata.min.js、
# GrowingIO assets.giocdn.com/.../gio.js、微信
# res(.2).wx.qq.com/open/js/jweixin-x.y.z.js、高德
# webapi.amap.com/maps|loader.js、极验
# static.geetest.com/.../gt*.js
_RULES = [
    (r"hm\.baidu\.com", r"/(?:hm|h)\.js$",
     "baidu-tongji", None),
    (r"[a-z0-9-]+\.cnzz\.com", r"/z_stat\.(?:php|js)$",
     "umeng-analytics", None),
    (r"static\.sensorsdata\.cn",
     r"/sensorsdata(?:\.\w+)?\.min\.js$",
     "sensors", r"/(\d+\.\d+\.\d+)/sensorsdata"),
    (r"assets\.giocdn\.com",
     r"/(?:gio|gdp[-\w]*)\.js$",
     "growingio", r"/(\d+\.\d+(?:\.\d+)?)/gio\.js$"),
    (r"res2?\.wx\.qq\.com", r"/open/js/jweixin[-\d.]*\.js$",
     "wechat", r"jweixin-(\d+\.\d+\.\d+)\.js$"),
    (r"webapi\.amap\.com", r"/(?:maps|loader\.js)$",
     "amap", None),
    (r"static\.geetest\.com", r"/gt\d*(?:\.\d+\.\d+\.\d+)?\.js$",
     "geetest", r"gt\.(\d+\.\d+\.\d+)\.js$"),
]

# 神策数据接收地址：配置不是脚本，单独出现只给 medium
_CONFIG_RULES = [
    (r"[a-z0-9.-]*datasink\.sensorsdata\.cn", r"/sa$",
     "sensors"),
]

# 本地下载的脚本只有文件名：名字够独特才认，medium
_LOCAL_FILES = [
    (r"sensorsdata(?:\.\w+)?\.min\.js", "sensors"),
    (r"jweixin-\d+\.\d+\.\d+\.js", "wechat"),
]

# npm 包名 import（行首才认，注释掉的 import 不算）：
# sa-sdk-javascript 是神策官方 npm 包，weixin-js-sdk
# 是微信 JS-SDK 的 npm 版，@amap/amap-jsapi-loader
# 是高德官方 loader
_IMPORTS = {
    "sa-sdk-javascript": "sensors",
    "weixin-js-sdk": "wechat",
    "@amap/amap-jsapi-loader": "amap",
}

# host+path 提取：path 只收 URL 安全字符，到 ?/%/引号
# 就停——query 里的 id/key/token 永远进不了证据
_HOST_PATH = re.compile(
    r"(?<![\w.-])((?:[a-z0-9-]+\.)+[a-z]{2,})"
    r"(/[A-Za-z0-9._~/-]*)?")


def web_kind(path: str | Path) -> str | None:
    return "web" if Path(path).suffix.lower() in WEB_SUFFIXES \
        else None


def _sniff_web_kind(path: Path) -> str | None:
    """改过名的 html 靠内容认：有 <script 或 <!DOCTYPE。
    普通 js 改了名不猜，跟申报清单长太像。"""
    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return None
    if head.startswith(b"PK\x03\x04"):
        return None
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return None
    low = text.lower()
    if "<!doctype html" in low or "<script" in low:
        return "web"
    return None


def find_web_files(directory: str | Path) -> list[Path]:
    """目录里找 html/js 入口。node_modules 和文档/示例/
    测试目录跳过——示例页里贴的统计代码不是你 app
    接的。dist/www 这种构建产物不跳，混合 app 出货
    的就是那份 index.html。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"node_modules", ".git", "Pods", "DerivedData",
            "docs", "examples", "example", "test", "tests",
            "fixtures", "__tests__", "coverage"}
    stack = [(root, 0)]
    visited = 0
    while stack:
        cur, depth = stack.pop()
        visited += 1
        if visited > 5000:
            break
        try:
            entries = sorted(cur.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_dir() and not e.is_symlink():
                if e.name not in skip and depth < 6:
                    stack.append((e, depth + 1))
            elif e.is_file() and web_kind(e):
                found.append(e)
    return sorted(found)


def _strip_html_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", "", text, flags=re.S)


def scan_web_detailed(path: str | Path,
                      sdks: list[dict]) -> ScanResult:
    p = Path(path)
    if not web_kind(p) and not _sniff_web_kind(p):
        raise ValueError(
            f"{p.name}: not an .html/.js web entry "
            "(by name or content)")
    size = p.stat().st_size
    if size > MAX_WEB_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a web "
            f"entry file (cap {MAX_WEB_BYTES}); 打包后的 "
            "bundle 扫入口 html 就够了")
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        # H5 页有 GBK 的老页面，退一步按 GBK 读，
        # 脚本地址是 ASCII，不影响认
        try:
            text = p.read_bytes().decode("gbk")
        except UnicodeDecodeError:
            raise ValueError(
                f"{p.name}: not valid UTF-8/GBK text") \
                from None
    text = _strip_html_comments(text)
    by_id = {s["id"]: s for s in sdks}
    evidence: dict[str, list[str]] = {}
    versions: dict[str, set[str]] = {}

    def add(sdk_id, ev, version=None):
        if sdk_id not in by_id:
            return
        if ev not in evidence.setdefault(sdk_id, []):
            evidence[sdk_id].append(ev)
        if version:
            versions.setdefault(sdk_id, set()).add(version)

    for m in _HOST_PATH.finditer(text):
        host, path_part = m.group(1).lower(), m.group(2) or ""
        path_part = path_part.rstrip("/")
        for host_re, path_re, sdk_id, ver_re in _RULES:
            if re.fullmatch(host_re, host) and \
                    re.search(path_re, path_part):
                version = None
                if ver_re:
                    vm = re.search(ver_re, path_part)
                    version = vm.group(1) if vm else None
                add(sdk_id, f"web:{host}{path_part}", version)
        for host_re, path_re, sdk_id in _CONFIG_RULES:
            if re.fullmatch(host_re, host) and \
                    re.search(path_re, path_part):
                add(sdk_id, f"web-config:{host}{path_part}")
    # 本地脚本文件名（相对路径引用，没有 host）
    for name_re, sdk_id in _LOCAL_FILES:
        for m in re.finditer(
                r"(?<![\w.-])" + name_re + r"(?![\w.-])", text):
            # 前面带 host 的上面已经按 web: 认过了，
            # 这里只补本地引用，别重复报两条
            if any(m.group(0) in ev
                   for ev in evidence.get(sdk_id, [])):
                continue
            add(sdk_id, f"web-local:{m.group(0)}")
    # npm import：行首 import/require 才认
    for pkg, sdk_id in _IMPORTS.items():
        pat = re.compile(
            r"^\s*(?:import\b[^'\"]*from\s*|import\s*|"
            r"(?:const|let|var)\s+[^=]*=\s*require\(\s*)"
            r"['\"]" + re.escape(pkg) + r"['\"]", re.M)
        if pat.search(text):
            add(sdk_id, f"web-import:{pkg}")
    matches = []
    warnings = _Warnings()
    for sdk_id, evs in evidence.items():
        vers = versions.get(sdk_id, set())
        version = vers.pop() if len(vers) == 1 else None
        if len(vers) > 1:
            warnings.append(
                f"{sdk_id} 在页面里出现多个脚本版本"
                f"（{', '.join(sorted(vers))}），"
                "version 字段留空。")
        matches.append(Match(sdk=by_id[sdk_id], evidence=evs,
                             version=version))
    matches.sort(key=lambda m: (m.sdk["category"],
                                m.sdk["id"]))
    if not matches:
        warnings.append(
            f"{p.name}：没认出已知网页 SDK 脚本。动态拼"
            "地址、服务端注入、npm 包名没登记的都看不见，"
            "没扫到不等于没接。")
    return ScanResult(
        matches=matches, warnings=warnings.finish(),
        permissions_known=False, kind="web")


def scan_web(path: str | Path,
             sdks: list[dict]) -> MatchList:
    result = scan_web_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
