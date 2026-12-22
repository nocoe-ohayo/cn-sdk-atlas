"""跨端依赖清单扫描：Flutter 的 pubspec.lock / pubspec.yaml，
React Native / uni-app 那边的 package.json / package-lock.json /
yarn.lock / pnpm-lock.yaml。

为什么要这个：现在一半 app 是 Flutter / RN 写的，SDK 是以
pub 包 / npm 包的形式接进来的。原生那边 Podfile.lock 和
gradle.lockfile 都能扫了，跨端工程丢个目录进来却只能扫到
android/ ios/ 子目录里那两份，pubspec 里明明写着 jpush_flutter
反而看不见。申报的时候这批一样要填。

丑话照旧：清单证明解析到了这个版本，不证明它进了上架的包。
dev_dependencies / direct dev 只给 medium 并标出来，它不进
出货包，申报时剔掉。pubspec.yaml / package.json 里写的是
版本约束（^1.2.3 那种），不是确切版本，证据里照实写约束，
version 字段留空；要确切版本扫 lock 文件。本地 path 依赖、
git 依赖清单里只有路径/仓库地址，认不出来，扫目录时原生
本体那套合并也补不上这一块，别指望。

别名表手攒的，照各家公开接入文档和 pub.dev / npm 上的包名
写的。没把握的名字宁可不写——写错一个，别人工程里同名的
无辜包就被报成国产 SDK。umeng_common_sdk 是友盟的 common
件、本身带统计初始化，单独出现分不清接的是统计还是推送，
给弱证据，跟 iOS 的 UMCommon 一个待遇。tencent_kit 那种
一个包同时裹微信+QQ 的不映射，分不清。
"""

import json
import re
from pathlib import Path

from .detector import MatchList, ScanResult, _MatchCollector

CROSS_FILE_NAMES = ("pubspec.lock", "pubspec.yaml", "pubspec.yml",
                    "package.json", "package-lock.json",
                    "yarn.lock", "pnpm-lock.yaml")

# package-lock.json 动不动好几 MB，64MiB 是给大工程留的顶
MAX_CROSS_FILE_BYTES = 64 * 1024 * 1024
MAX_CROSS_FILES_IN_DIR = 40

# pub 包名 -> (sdk id, 弱证据?)
_PUB_ALIASES = {
    "jpush_flutter": ("jpush", False),
    "umeng_common_sdk": ("umeng-analytics", True),
    "fluwx": ("wechat", False),
    "tobias": ("alipay", False),
    "amap_flutter_map": ("amap", False),
    "amap_flutter_search": ("amap", False),
    "amap_flutter_location": ("amap-location", False),
    "flutter_baidu_mapapi_map": ("baidu-map", False),
    "flutter_baidu_mapapi_search": ("baidu-map", False),
    "flutter_bmflocation": ("baidu-location", False),
    "agora_rtc_engine": ("agora", False),
    "zego_express_engine": ("zego", False),
    "tencent_trtc_cloud": ("tencent-trtc", False),
    "im_flutter_sdk": ("tencent-im", False),
    "rongcloud_im_wrapper_plugin": ("rongcloud", False),
    "rongcloud_im_plugin": ("rongcloud", False),
    "sensors_analytics_flutter_plugin": ("sensors", False),
    "growingio_sdk_flutter_plugin": ("growingio", False),
    "flutter_bugly": ("bugly", False),
    "getuiflut": ("getui", False),
    "tpns_flutter_plugin": ("tpns", False),
    "huawei_push": ("huawei-hms", False),
    "huawei_analytics": ("huawei-hms", False),
    "qiniu_flutter_sdk": ("qiniu", False),
    "flutter_aliyun_oss": ("aliyun-oss", False),
    "weibo_kit": ("weibo-sdk", False),
    "gt3_flutter_plugin": ("geetest", False),
    "geetest_flutter_plugin": ("geetest", False),
    "shanyan_flutter": ("shanyan", False),
    "flutter_pangle_ads": ("pangle", False),
    "sharesdk_plugin": ("mob-sharesdk", False),
}

# npm 包名 -> (sdk id, 弱证据?)
_NPM_ALIASES = {
    "jpush-react-native": ("jpush", False),
    "janalytics-react-native": ("janalytics", False),
    "react-native-wechat-lib": ("wechat", False),
    "react-native-wechat": ("wechat", False),
    "@0x5e/react-native-alipay": ("alipay", False),
    "react-native-alipay": ("alipay", False),
    "react-native-amap3d": ("amap", False),
    "@uiw/react-native-amap": ("amap", False),
    "react-native-baidumap-sdk": ("baidu-map", False),
    "react-native-agora": ("agora", False),
    "zego-express-engine-reactnative": ("zego", False),
    "@rongcloud/react-native-imlib": ("rongcloud", False),
    "sensorsdata-analytics-react-native": ("sensors", False),
    "react-native-getui": ("getui", False),
    "@hmscore/react-native-hms-push": ("huawei-hms", False),
    "@hmscore/react-native-hms-analytics": ("huawei-hms", False),
    "react-native-weibo": ("weibo-sdk", False),
}

_EXACT_VER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def _exact(version):
    """^1.2.3 / ~1.2 / >=1.0 <2.0 是约束不是确切版本，
    version 字段留空，证据里照实写约束的样子。"""
    if version and _EXACT_VER.match(version.strip()):
        return version.strip()
    return None


class _CrossCollector:
    """跟 gradle 那边一个套路：攒进 _MatchCollector，
    dev 依赖和弱证据分开标。"""

    def __init__(self, sdks):
        self.inner = _MatchCollector(sdks)

    @property
    def warnings(self):
        return self.inner.warnings

    def add_pkg(self, name, version, source, dev=False, direct=False):
        aliases = _PUB_ALIASES if source == "pub" else _NPM_ALIASES
        hit = aliases.get(name)
        if not hit:
            return
        sdk_id, weak = hit
        label = name + (f"@{version}" if version else "")
        if dev:
            ev = f"{source}-dev:{label} (dev)"
        elif weak:
            ev = f"{source}-shared:{label}"
        else:
            ev = f"{source}:{label}"
            if direct:
                ev += " (direct)"
        self.inner.add(sdk_id, ev, _exact(version))

    def result(self) -> ScanResult:
        return self.inner.result()


def _read_cross_file(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_CROSS_FILE_BYTES:
        raise ValueError(
            f"{path.name} is {size} bytes, too big for a dependency "
            f"file (cap {MAX_CROSS_FILE_BYTES}); refusing to parse")
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{path.name}: not valid UTF-8 text, "
                         "doesn't look like a dependency file") from None


# ---- pubspec.lock：解析完的确切版本 ----
# packages: 底下 2 空格是包名，4 空格是它的字段。
# dependency: "direct main" / "direct dev" / transitive

def _parse_pubspec_lock(text, col, name):
    lines = text.splitlines()
    if not any(ln.rstrip() == "packages:" for ln in lines):
        raise ValueError(
            f"{name}: no packages section, doesn't look like pubspec.lock")
    pkg = None
    dep_kind = ""
    version = None

    def flush():
        if pkg:
            col.add_pkg(pkg, version, "pub",
                        dev=dep_kind == "direct dev",
                        direct=dep_kind.startswith("direct"))

    in_packages = False
    for ln in lines:
        if ln and not ln[0].isspace():
            if in_packages:
                flush()
                pkg = None
            in_packages = ln.rstrip() == "packages:"
            continue
        if not in_packages:
            continue
        m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*$", ln)
        if m:
            flush()
            pkg, dep_kind, version = m.group(1), "", None
            continue
        m = re.match(r'^    dependency:\s*"?([^"\n]+)"?\s*$', ln)
        if m and pkg:
            dep_kind = m.group(1).strip()
            continue
        m = re.match(r'^    version:\s*"?([^"\n]+)"?\s*$', ln)
        if m and pkg:
            version = m.group(1).strip()
    if in_packages:
        flush()


# ---- pubspec.yaml：声明，版本多半是约束 ----
# 只认 dependencies / dev_dependencies 两段的 2 空格键。
# 值是标量就是约束；嵌套的 git/path/sdk 依赖没版本，不编。

def _parse_pubspec_yaml(text, col, name):
    section = None
    seen = False
    for ln in text.splitlines():
        if ln and not ln[0].isspace():
            m = re.match(r"^([A-Za-z_]+):", ln)
            section = m.group(1) if m else None
            if section in ("dependencies", "dev_dependencies"):
                seen = True
            continue
        if section not in ("dependencies", "dev_dependencies"):
            continue
        m = re.match(r"^  ([A-Za-z0-9_.-]+):\s*(.*?)\s*$", ln)
        if not m:
            continue
        pkg, raw = m.group(1), m.group(2).strip("'\"")
        # 值为空 = 嵌套写法（git/path/sdk），版本不在这一行
        version = raw if raw and not raw.startswith("{") else None
        col.add_pkg(pkg, version, "pub",
                    dev=section == "dev_dependencies", direct=True)
    if not seen:
        raise ValueError(
            f"{name}: no dependencies section, "
            "doesn't look like pubspec.yaml")


# ---- package.json：声明，^ 约束居多 ----

def _load_json(text, name, what):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{name}: not valid JSON ({e}), "
                         f"doesn't look like {what}") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{name}: top level is not an object, "
                         f"doesn't look like {what}")
    return doc


def _parse_package_json(text, col, name):
    doc = _load_json(text, name, "package.json")
    seen = False
    for section, dev in (("dependencies", False),
                         ("optionalDependencies", False),
                         ("devDependencies", True)):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        seen = True
        for pkg, version in deps.items():
            col.add_pkg(pkg, version if isinstance(version, str)
                        else None, "npm", dev=dev, direct=True)
    if not seen:
        raise ValueError(
            f"{name}: no dependencies, doesn't look like package.json")


# ---- package-lock.json：解析完的确切版本 ----
# v2/v3 是 packages 字典，键是 node_modules/xxx 路径；
# v1 是 dependencies 树。dev: true 的是 dev 依赖。

def _parse_package_lock(text, col, name):
    doc = _load_json(text, name, "package-lock.json")
    packages = doc.get("packages")
    if isinstance(packages, dict):
        for path_key, info in packages.items():
            if not path_key or not isinstance(info, dict):
                continue  # "" 是根包自己
            pkg = path_key.rsplit("node_modules/", 1)[-1]
            if not pkg:
                continue
            col.add_pkg(pkg, info.get("version"), "npm",
                        dev=bool(info.get("dev")))
        return
    deps = doc.get("dependencies")
    if isinstance(deps, dict):
        def walk(tree):
            for pkg, info in tree.items():
                if not isinstance(info, dict):
                    continue
                col.add_pkg(pkg, info.get("version"), "npm",
                            dev=bool(info.get("dev")))
                sub = info.get("dependencies")
                if isinstance(sub, dict):
                    walk(sub)
        walk(deps)
        return
    raise ValueError(
        f"{name}: no packages/dependencies, "
        "doesn't look like package-lock.json")


# ---- yarn.lock：v1 和 berry 两种长相 ----
# v1:  "jpush-react-native@^2.8.0":\n  version "2.8.3"
# berry: jpush-react-native@npm:^2.8.0:\n  version: 2.8.3
# dev 不区分：yarn.lock 里分不出 dev/main，照实全报，
# 丑话写 README 里。

_YARN_HEAD = re.compile(r'^"?((?:@[^/@"]+/)?[^@"]+)@')


def _parse_yarn_lock(text, col, name):
    pkg = None
    parsed = 0
    for ln in text.splitlines():
        if ln and not ln[0].isspace() and ln.rstrip().endswith(":"):
            m = _YARN_HEAD.match(ln.strip())
            pkg = m.group(1) if m else None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?\s*$', ln)
        if m and pkg:
            parsed += 1
            col.add_pkg(pkg, m.group(1), "npm")
            pkg = None
    if not parsed:
        raise ValueError(
            f"{name}: no version entries, doesn't look like yarn.lock")


# ---- pnpm-lock.yaml ----
# packages: / snapshots: 底下键长这样：
#   /jpush-react-native@2.8.3:        (v6)
#   jpush-react-native@2.8.3:         (v9)
#   /@rongcloud/react-native-imlib@5.6.0(peer):
# dev 标记在 importers 里，这里分不出，全报，丑话同 yarn。

_PNPM_KEY = re.compile(
    r"^  '?/?((?:@[^/@\s']+/)?[^@\s(']+)@([^:(\s']+)"
    r"(?:\([^)]*\))?'?:\s*$")


def _parse_pnpm_lock(text, col, name):
    if "lockfileVersion" not in text:
        raise ValueError(
            f"{name}: no lockfileVersion, "
            "doesn't look like pnpm-lock.yaml")
    section = None
    for ln in text.splitlines():
        if ln and not ln[0].isspace():
            m = re.match(r"^([A-Za-z]+):", ln)
            section = m.group(1) if m else None
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = _PNPM_KEY.match(ln)
        if m:
            col.add_pkg(m.group(1), m.group(2), "npm")


_PARSERS = {
    "pubspec.lock": _parse_pubspec_lock,
    "pubspec.yaml": _parse_pubspec_yaml,
    "pubspec.yml": _parse_pubspec_yaml,
    "package.json": _parse_package_json,
    "package-lock.json": _parse_package_lock,
    "yarn.lock": _parse_yarn_lock,
    "pnpm-lock.yaml": _parse_pnpm_lock,
}


def cross_file_kind(path: str | Path) -> str | None:
    """靠文件名认清单种类，认不出返回 None。"""
    return Path(path).name if Path(path).name in _PARSERS else None


def _sniff_kind(path: Path) -> str | None:
    """改过名的清单靠内容认。package.json 和别的 JSON 长得
    太像，只认带 dependencies 又带 name/version 的；
    zip（apk）先看魔数别误认。"""
    try:
        with open(path, "rb") as f:
            head = f.read(262144)
    except OSError:
        return None
    if head.startswith(b"PK\x03\x04"):
        return None
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "# yarn lockfile" in text:
        return "yarn.lock"
    if re.search(r"^lockfileVersion:", text, re.M) \
            and re.search(r"^(importers|packages|snapshots):", text, re.M):
        return "pnpm-lock.yaml"
    if re.search(r"^packages:\s*$", text, re.M) \
            and re.search(r"^sdks:\s*$", text, re.M):
        return "pubspec.lock"
    if '"lockfileVersion"' in text and '"packages"' in text:
        return "package-lock.json"
    stripped = text.lstrip()
    if stripped.startswith("{") and '"dependencies"' in text \
            and "modelVersion" not in text \
            and ('"name"' in text or '"version"' in text):
        return "package.json"
    if re.search(r"^name:\s*\S+", text, re.M) \
            and re.search(r"^dependencies:\s*$", text, re.M) \
            and re.search(r"^(flutter|environment):", text, re.M):
        return "pubspec.yaml"
    return None


def find_cross_files(directory: str | Path) -> list[Path]:
    """目录里找跨端清单。node_modules 里每个包都有
    package.json，扫了全是噪音，跳过；.dart_tool/build
    是生成物，example 是示例工程，都跳过——示例里接的
    SDK 不是你 app 接的。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"node_modules", ".git", ".dart_tool", "build",
            "Pods", ".build", "DerivedData", "example", "examples"}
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
                if e.name not in skip and depth < 4:
                    stack.append((e, depth + 1))
            elif e.is_file() and e.name in _PARSERS:
                found.append(e)
    return sorted(found)


def scan_cross_file_detailed(path: str | Path,
                             sdks: list[dict]) -> ScanResult:
    """扫一份跨端依赖清单。种类靠文件名认，改过名靠内容认；
    都认不出、或内容根本不像清单，抛 ValueError，别静默报空。"""
    p = Path(path)
    kind = cross_file_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not a pubspec.lock / pubspec.yaml / "
            "package.json / package-lock.json / yarn.lock / "
            "pnpm-lock.yaml (by name or content)")
    col = _CrossCollector(sdks)
    _PARSERS[kind](_read_cross_file(p), col, p.name)
    return col.result()


def scan_cross_file(path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_cross_file_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
