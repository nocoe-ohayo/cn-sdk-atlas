"""Unity 工程扫描：Packages/manifest.json、packages-lock.json、
Packages/ 底下的 embedded 包，还有 EDM4U 的 *Dependencies.xml。

为什么要这个：游戏和不少工具 app 是 Unity 写的，国产 SDK
在 Unity 里有两条接入路。一条是 UPM 包，写在
Packages/manifest.json（声明）和 packages-lock.json（解析完的
确切版本、depth 区分直接/传递）里，本地 embedded 包躺在
Packages/<包名>/package.json。另一条更常见：C# 插件配一份
EDM4U（External Dependency Manager）的 *Dependencies.xml，
里面 androidPackage spec 写 Gradle 坐标、iosPod 写 pod 名，
打包时才去拉原生 SDK。以前丢个 Unity 工程目录进来，
manifest.json 不认、Dependencies.xml 不认，只能扫到
Assets/Plugins 里躺着的 aar/xcframework 本体，靠 EDM4U
拉的那批全瞎。

丑话照旧。UPM 包名没有核实过的精确别名表，跟鸿蒙那边
一个口径按名字认：包名正好是数据集的包名前缀、或带独立
品牌词段（com.tencent.bugly、cn.jiguang.jpush 这种）报
high，只是子串沾边（myjpushwrapper）只给 medium，第三方
封装包也会被报，申报前看一眼它到底是啥。umeng + push、
amap + location 这种组合词段会分到对应产品，分错了
证据里包名写着，自己对。EDM4U 那边是真坐标/真 pod 名，
照 Gradle 和 iOS 两张表认，硬度跟那两边一样。

git/file 依赖的原始字符串不进证据。git URL 里经常塞着
token，原样抄进申报表/SBOM 等于帮人泄密，只标 (git)/
(file)。Library/ 和 Temp/ 是 Unity 生成缓存，扫工程
目录时跳过，里面的 PackageCache 副本跟 manifest 重复报
只会添乱；Assets/Plugins 里的 aar/xcframework 本体照样
跟清单合并扫。
"""

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .detector import MatchList, ScanResult, _MatchCollector
from .harmony import _BRAND_TOKENS

MAX_UNITY_FILE_BYTES = 16 * 1024 * 1024
MAX_UNITY_IN_DIR = 40

_EXACT_VER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
# 证据里能原样写的版本：纯版本号样子才写，URL/路径不写
_SAFE_VER = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$")

# 组合词段先于单个品牌词：com.umeng.push 接的是推送不是
# 统计，com.amap.location 是定位不是地图，光看 umeng/amap
# 一个词会分错产品。词段都在才算，顺序不管。
_COMBOS = [
    ({"umeng", "push"}, "umeng-push"),
    ({"umeng", "message"}, "umeng-push"),
    ({"umeng", "share"}, "umeng-share"),
    ({"umeng", "socialize"}, "umeng-share"),
    ({"amap", "location"}, "amap-location"),
    ({"baidu", "location"}, "baidu-location"),
    ({"baidu", "map"}, "baidu-map"),
    ({"jiguang", "verify"}, "jiguang-verify"),
    ({"jiguang", "jverification"}, "jiguang-verify"),
    ({"jiguang", "analytics"}, "janalytics"),
    ({"tencent", "trtc"}, "tencent-trtc"),
    ({"tencent", "im"}, "tencent-im"),
    ({"netease", "nim"}, "netease-nim"),
]


def _lookup_upm(name: str, sdks):
    """UPM 包名 -> (sdk id, 词段命中?) 或 None。

    先对数据集包名前缀（com.tencent.bugly.xxx 这种厂商
    命名空间，最硬），再组合词段，再单个品牌词段，
    最后子串沾边给弱命中。"""
    low = name.lower()
    best = None
    for s in sdks:
        for prefix in s["package_prefixes"]:
            p = prefix.lower()
            if low == p or low.startswith(p + "."):
                if best is None or len(p) > best[0]:
                    best = (len(p), s["id"])
    if best:
        return best[1], True
    segments = [x for x in re.split(r"[^a-z0-9]+", low) if x]
    seg_set = set(segments)
    for combo, sdk_id in _COMBOS:
        if combo <= seg_set:
            return sdk_id, True
    for seg in segments:
        if seg in _BRAND_TOKENS:
            return _BRAND_TOKENS[seg], True
    squashed = "".join(segments)
    for token, sdk_id in _BRAND_TOKENS.items():
        if token in squashed:
            return sdk_id, False
    return None


class _UnityCollector:
    def __init__(self, sdks):
        self.sdks = sdks
        self.inner = _MatchCollector(sdks)
        self._dep_col = None

    @property
    def warnings(self):
        return self.inner.warnings

    def add_upm(self, name, raw_version, note=None):
        if not isinstance(name, str) or not name:
            return
        hit = _lookup_upm(name, self.sdks)
        if not hit:
            return
        sdk_id, segment = hit
        label = name
        exact = None
        if isinstance(raw_version, str) and raw_version:
            v = raw_version.strip()
            if _SAFE_VER.match(v):
                label += f"@{v}"
                if _EXACT_VER.match(v):
                    exact = v
            elif v.startswith(("file:", "link:")):
                label += " (file)"
            else:
                # git URL/ssh 地址，里面可能带 token，
                # 只标来源不抄原文
                label += " (git)"
        if note:
            label += f" ({note})"
        kind = "upm" if segment else "upm-name"
        self.inner.add(sdk_id, f"{kind}:{label}", exact)

    def add_android_coord(self, group, artifact, version):
        # EDM4U 的 androidPackage spec 就是 Gradle 坐标，
        # 照 gradle 那张表认，弱证据口径也一样
        from .gradle import _DepCollector
        if self._dep_col is None:
            self._dep_col = _DepCollector(self.sdks)
            self._dep_col.inner = self.inner
        self._dep_col.add_coord(group, artifact, version,
                                source="edm4u")

    def add_ios_pod(self, name, version):
        from .ios import _lookup
        hit = _lookup(name)
        if not hit:
            return
        sdk_id, weak = hit
        label = name
        exact = None
        if version:
            v = version.strip()
            label += f"@{v}"
            if _EXACT_VER.match(v):
                exact = v
        kind = "edm4u-pod-shared" if weak else "edm4u-pod"
        self.inner.add(sdk_id, f"{kind}:{label}", exact)

    def flush_warnings(self):
        if self._dep_col is not None:
            self._dep_col.flush_warnings()

    def result(self) -> ScanResult:
        self.flush_warnings()
        return self.inner.result()


def _read_unity_file(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_UNITY_FILE_BYTES:
        raise ValueError(
            f"{path.name} is {size} bytes, too big for a "
            f"dependency file (cap {MAX_UNITY_FILE_BYTES}); "
            "refusing to parse")
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(
            f"{path.name}: not valid UTF-8 text, doesn't "
            "look like a Unity dependency file") from None


def _load_json(text, name, what):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{name}: not valid JSON ({e}), "
                         f"doesn't look like {what}") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{name}: top level is not an "
                         f"object, doesn't look like {what}")
    return doc


def _parse_upm_manifest(text, col, name):
    doc = _load_json(text, name, "Unity Packages/manifest.json")
    deps = doc.get("dependencies")
    if not isinstance(deps, dict):
        raise ValueError(
            f"{name}: no dependencies object, doesn't look "
            "like Unity Packages/manifest.json")
    for pkg, version in deps.items():
        col.add_upm(pkg, version if isinstance(version, str)
                    else None)


def _parse_upm_lock(text, col, name):
    doc = _load_json(text, name, "Unity packages-lock.json")
    deps = doc.get("dependencies")
    if not isinstance(deps, dict):
        raise ValueError(
            f"{name}: no dependencies object, doesn't look "
            "like Unity packages-lock.json")
    for pkg, info in deps.items():
        if not isinstance(info, dict):
            raise ValueError(
                f"{name}: dependencies.{pkg} is not an "
                "object, doesn't look like Unity "
                "packages-lock.json")
        notes = []
        depth = info.get("depth")
        if isinstance(depth, int) and depth > 0:
            notes.append("transitive")
        source = info.get("source")
        if source in ("git", "local", "embedded"):
            notes.append(source)
        # builtin 是 Unity 自带模块，品牌词也命中不了，
        # 不用特判；version 是 git 地址时 add_upm 不抄原文
        col.add_upm(pkg, info.get("version"),
                    ", ".join(notes) or None)


def _parse_embedded_package(text, col, name):
    doc = _load_json(text, name, "Unity embedded package.json")
    pkg = doc.get("name")
    if not isinstance(pkg, str) or not pkg:
        raise ValueError(
            f"{name}: no package name, doesn't look like a "
            "Unity embedded package.json")
    col.add_upm(pkg, doc.get("version"), "embedded")
    deps = doc.get("dependencies")
    if isinstance(deps, dict):
        # embedded 包自己声明的 UPM 依赖，lock 里本该有
        # 解析结果，单扫这份时也别瞎
        for dep, version in deps.items():
            col.add_upm(dep, version if isinstance(version, str)
                        else None, "transitive")


def _parse_edm4u(text, col, name):
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        # EDM4U 文件不需要 DTD，有就是来路不正，别喂解析器
        raise ValueError(f"{name}: DOCTYPE/ENTITY not "
                         "allowed in EDM4U dependencies file")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"{name}: not valid XML ({e}), "
                         "doesn't look like an EDM4U "
                         "*Dependencies.xml") from None
    seen = False
    for el in root.iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag == "androidPackage":
            seen = True
            spec = (el.get("spec") or "").strip()
            parts = spec.split(":")
            if len(parts) >= 2 and parts[0] and parts[1]:
                version = parts[2] if len(parts) > 2 else None
                col.add_android_coord(parts[0], parts[1],
                                      version or None)
        elif tag == "iosPod":
            seen = True
            pod = (el.get("name") or "").strip()
            if pod:
                col.add_ios_pod(pod, el.get("version"))
    if not seen:
        raise ValueError(
            f"{name}: no androidPackage/iosPod entries, "
            "doesn't look like an EDM4U *Dependencies.xml")


_PARSERS = {
    "manifest.json": _parse_upm_manifest,
    "packages-lock.json": _parse_upm_lock,
    "embedded-package.json": _parse_embedded_package,
    "edm4u": _parse_edm4u,
}


def unity_file_kind(path: str | Path) -> str | None:
    """靠文件名/位置认。manifest.json 太通用，只认
    Packages/ 底下那份；package.json 同理，只认
    Packages/<包>/ 底下的 embedded 包，其余归 npm 那边。"""
    p = Path(path)
    if p.name == "packages-lock.json":
        return "packages-lock.json"
    if p.name == "manifest.json" and p.parent.name == "Packages":
        return "manifest.json"
    if p.name == "package.json" \
            and p.parent.parent.name == "Packages":
        return "embedded-package.json"
    if p.name.endswith("Dependencies.xml"):
        return "edm4u"
    return None


def _sniff_kind(path: Path) -> str | None:
    """改过名的靠内容认：UPM manifest 看 scopedRegistries/
    testables，lock 看 dependencies 里带 depth/source 的
    对象，EDM4U 看 androidPackage/iosPod 标签。普通
    package.json 没有这些，不会误认。"""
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
    if "<androidPackage" in text or "<iosPod" in text:
        return "edm4u"
    stripped = text.lstrip()
    if not stripped.startswith("{"):
        return None
    if '"dependencies"' not in text:
        return None
    if '"scopedRegistries"' in text or '"testables"' in text:
        return "manifest.json"
    if '"depth"' in text and '"source"' in text \
            and '"lockfileVersion"' not in text:
        return "packages-lock.json"
    return None


def _looks_edm4u(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(262144)
    except OSError:
        return False
    return b"<androidPackage" in head or b"<iosPod" in head


def find_unity_files(directory: str | Path) -> list[Path]:
    """工程目录里找 Unity 依赖文件：Packages/ 底下的
    manifest/lock/embedded 包，加上散在 Assets 各插件
    Editor 目录里的 EDM4U *Dependencies.xml。Library/
    Temp 是生成缓存，跳过。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"Library", "Temp", "node_modules", ".git", "Pods",
            ".build", "DerivedData", "obj"}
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
                if e.name not in skip and depth < 5:
                    stack.append((e, depth + 1))
            elif e.is_file():
                if cur.name == "Packages" and e.name in (
                        "manifest.json", "packages-lock.json"):
                    found.append(e)
                elif e.name == "package.json" \
                        and cur.parent.name == "Packages":
                    found.append(e)
                elif e.name.endswith("Dependencies.xml") \
                        and _looks_edm4u(e):
                    found.append(e)
    return sorted(set(found))


def scan_unity_detailed(path: str | Path,
                        sdks: list[dict]) -> ScanResult:
    p = Path(path)
    kind = unity_file_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not a Unity Packages/manifest.json / "
            "packages-lock.json / embedded package.json / "
            "EDM4U *Dependencies.xml (by name or content)")
    col = _UnityCollector(sdks)
    _PARSERS[kind](_read_unity_file(p), col, p.name)
    return col.result()


def scan_unity(path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_unity_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
