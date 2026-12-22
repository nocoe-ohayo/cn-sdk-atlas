"""鸿蒙（HarmonyOS）扫描：oh-package.json5 / oh-package-lock.json5
依赖清单，和打好的 .hap / .app / 本地 .har 本体。

为什么要这个：鸿蒙上架一样要填第三方 SDK 申报清单，
各家 SDK 这两年都在出鸿蒙版。工程里现成的是
oh-package.json5（声明）和 oh-package-lock.json5（解析完的
确切版本）；打好的包是 .hap（单个模块）/ .app（上架包，
里面套着几个 .hap），本地库是 .har。

丑话先说。ohpm 上的包名各家起得五花八门，我没有一份
核实过的精确别名表，所以清单这边是按品牌词认的：
包名里有独立的 jpush / umeng / bugly 这种词段才报 high，
只是子串沾边（myjpushwrapper 那种）只给 medium，
第三方封装包也会被报出来，申报前自己看一眼它到底是啥。
.hap 本体这边认两样：libs/<abi>/*.so 文件名对数据集的
so 指纹（验 ELF 头，假 .so 不算），和 ets/modules.abc
字符串里出现的包名前缀（cn.jpush 这种）。abc 里只有
字符串、没有类定义表可查，所以 abc 单独命中只给 medium，
跟 .so 凑双证据才 high。module.json 里的
requestPermissions 会读出来，diff 两个 hap 能比权限增减。
"""

import fnmatch
import io
import json
import re
import tarfile
import zipfile
from pathlib import Path

from .detector import (Match, MatchList, ScanResult, _MatchCollector,
                       _Warnings, _is_elf, _strings)

HARMONY_FILE_NAMES = ("oh-package.json5", "oh-package-lock.json5")
HARMONY_SUFFIXES = (".hap", ".app", ".har")

MAX_OH_PACKAGE_BYTES = 16 * 1024 * 1024
MAX_HARMONY_IN_DIR = 20
# abc 文件可能不小，流式读带上限，跟 dex 一个口径
MAX_ABC_BYTES = 64 * 1024 * 1024

# 品牌词 -> sdk id。只写词本身就足够特指的：
# push / map / pay 这种通用词不写，写了全是误报。
_BRAND_TOKENS = {
    "jpush": "jpush",
    "janalytics": "janalytics",
    "jiguang": "jpush",
    "umeng": "umeng-analytics",
    "getui": "getui",
    "pangle": "pangle",
    "bugly": "bugly",
    "wechat": "wechat",
    "fluwx": "wechat",
    "alipay": "alipay",
    "amap": "amap",
    "baidumap": "baidu-map",
    "rongcloud": "rongcloud",
    "agora": "agora",
    "zego": "zego",
    "sensors": "sensors",
    "talkingdata": "talkingdata",
    "growingio": "growingio",
    "hyphenate": "hyphenate",
    "easemob": "hyphenate",
    "qiniu": "qiniu",
    "geetest": "geetest",
    "shanyan": "shanyan",
    "iflytek": "iflytek",
    "unionpay": "unionpay",
    "weibo": "weibo-sdk",
    "tpns": "tpns",
    "mintegral": "mintegral",
    "sigmob": "sigmob",
    "shumei": "shumei",
    "netease": "netease-nim",
    "kuaishou": "kuaishou-ads",
}

_EXACT_VER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def _lookup_ohpm(name: str):
    """ohpm 包名 -> (sdk id, 词段命中?) 或 None。
    @scope/name 两段都看，词段是按非字母数字切开的整段。"""
    segments = [s for s in re.split(r"[^a-z0-9]+", name.lower())
                if s]
    for seg in segments:
        if seg in _BRAND_TOKENS:
            return _BRAND_TOKENS[seg], True
    squashed = "".join(segments)
    for token, sdk_id in _BRAND_TOKENS.items():
        if token in squashed:
            return sdk_id, False
    return None


# ---- JSON5 小解析：oh-package.json5 允许注释、单引号、
# 无引号键、尾逗号。手写一个够用的转换，别引依赖。 ----

def _json5_to_json(text: str) -> str:
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c in "\"'":
            # 字符串原样搬，单引号转双引号（内部双引号转义）
            j = i + 1
            buf = []
            while j < n and text[j] != c:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                else:
                    buf.append(text[j])
                    j += 1
            body = "".join(buf)
            if c == "'":
                body = body.replace('"', '\\"').replace("\\'", "'")
            out.append('"' + body + '"')
            i = j + 1
        elif c.isalpha() or c in "_$":
            j = i
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            word = text[i:j]
            # 后面跟冒号的是键，补引号；true/false/null 原样
            k = j
            while k < n and text[k] in " \t\r\n":
                k += 1
            if k < n and text[k] == ":" \
                    and word not in ("true", "false", "null"):
                out.append(f'"{word}"')
            else:
                out.append(word)
            i = j
        else:
            out.append(c)
            i += 1
    # 尾逗号 json 不认，去掉
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _load_json5(text: str, name: str, what: str) -> dict:
    try:
        doc = json.loads(_json5_to_json(text))
    except json.JSONDecodeError as e:
        raise ValueError(f"{name}: not valid JSON5 ({e}), "
                         f"doesn't look like {what}") from None
    if not isinstance(doc, dict):
        raise ValueError(f"{name}: top level is not an object, "
                         f"doesn't look like {what}")
    return doc


class _OhpmCollector:
    def __init__(self, sdks):
        self.inner = _MatchCollector(sdks)

    @property
    def warnings(self):
        return self.inner.warnings

    def add_pkg(self, name, version, dev=False):
        hit = _lookup_ohpm(name)
        if not hit:
            return
        sdk_id, segment = hit
        label = name + (f"@{version}" if version else "")
        if dev:
            ev = f"ohpm-dev:{label} (dev)"
        elif segment:
            ev = f"ohpm:{label}"
        else:
            ev = f"ohpm-name:{label}"
        exact = version if version and _EXACT_VER.match(
            version.strip()) else None
        self.inner.add(sdk_id, ev, exact)

    def result(self) -> ScanResult:
        return self.inner.result()


def _read_oh_package(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_OH_PACKAGE_BYTES:
        raise ValueError(
            f"{path.name} is {size} bytes, too big for a dependency "
            f"file (cap {MAX_OH_PACKAGE_BYTES}); refusing to parse")
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{path.name}: not valid UTF-8 text, "
                         "doesn't look like oh-package.json5") from None


def _parse_oh_package(text, col, name):
    doc = _load_json5(text, name, "oh-package.json5")
    seen = False
    for section, dev in (("dependencies", False),
                         ("devDependencies", True)):
        deps = doc.get(section)
        if not isinstance(deps, dict):
            continue
        seen = True
        for pkg, version in deps.items():
            # file:../xxx.har 是本地库，清单里只有路径，
            # 版本不编；包名本身还是线索，照报
            ver = version if isinstance(version, str) \
                and not version.startswith(("file:", "link:")) \
                else None
            col.add_pkg(pkg, ver, dev=dev)
    if not seen:
        raise ValueError(
            f"{name}: no dependencies, "
            "doesn't look like oh-package.json5")


def _parse_oh_package_lock(text, col, name):
    doc = _load_json5(text, name, "oh-package-lock.json5")
    packages = doc.get("packages")
    if not isinstance(packages, dict):
        raise ValueError(
            f"{name}: no packages, "
            "doesn't look like oh-package-lock.json5")
    for key in packages:
        # 键长这样：name@1.2.3 / @scope/name@1.2.3
        m = re.match(r"^((?:@[^/@]+/)?[^/@]+)@([^@/]+)$", key)
        if m:
            col.add_pkg(m.group(1), m.group(2))


_PARSERS = {
    "oh-package.json5": _parse_oh_package,
    "oh-package-lock.json5": _parse_oh_package_lock,
}


def harmony_file_kind(path: str | Path) -> str | None:
    """靠文件名/后缀认，认不出返回 None。"""
    p = Path(path)
    if p.name in _PARSERS:
        return p.name
    if p.suffix.lower() in HARMONY_SUFFIXES:
        return p.suffix.lower()[1:]
    return None


def _sniff_kind(path: Path) -> str | None:
    """改过名的靠内容认：json5 清单看 dependencies 键，
    hap/app 是 zip 且里面有 module.json，har 是 tgz/zip
    且里面有 oh-package.json5。普通 apk 的 zip 里没有
    module.json，不会误认。"""
    try:
        with open(path, "rb") as f:
            head = f.read(262144)
    except OSError:
        return None
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()
        except (zipfile.BadZipFile, OSError):
            return None
        if any(n == "module.json" or n.endswith("/module.json")
               for n in names):
            return "hap"
        if any(n.endswith(".hap") for n in names) \
                and any(n.endswith("pack.info") for n in names):
            return "app"
        if any(n.endswith("oh-package.json5") for n in names):
            return "har"
        return None
    if head.startswith(b"\x1f\x8b"):
        try:
            with tarfile.open(path, "r:gz") as tf:
                names = tf.getnames()
        except (tarfile.TarError, OSError):
            return None
        if any(n.endswith("oh-package.json5") for n in names):
            return "har"
        return None
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # package-lock.json 也有 packages+lockfileVersion，
    # ohpm 的锁文件靠 specifiers 区分
    if '"packages"' in text and '"specifiers"' in text:
        return "oh-package-lock.json5"
    if "dependencies" in text and ("modelVersion" in text
                                   or "oh-package" in text):
        return "oh-package.json5"
    return None


def find_harmony_files(directory: str | Path) -> list[Path]:
    """目录里找 oh-package 清单和本地 .har。oh_modules 是
    装好的依赖目录，里面每个包都有 oh-package.json5，
    扫了全是传递依赖噪音，跳过。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"oh_modules", "node_modules", ".git", "build",
            ".hvigor"}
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
            elif e.is_file() and (e.name in _PARSERS
                                  or e.suffix.lower() == ".har"):
                found.append(e)
    return sorted(found)


# ---- .hap / .app / .har 本体 ----

class _HarmonyState:
    def __init__(self, sdks):
        self.sdks = sdks
        # so 指纹里有 liblocSDK*.so 这种通配，留模式列表
        self.so_patterns = [(so.lower(), s["id"]) for s in sdks
                            for so in s.get("so_files", [])]
        self.evidence: dict[str, list[str]] = {}
        self.permissions: set[str] = set()
        self.permissions_known = False
        self.warnings = _Warnings()

    def add(self, sdk_id, evidence):
        evs = self.evidence.setdefault(sdk_id, [])
        if evidence not in evs:
            evs.append(evidence)


def _scan_module_json(blob: bytes, st: _HarmonyState, label: str):
    try:
        doc = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        st.warnings.append(
            f"{label} 的 module.json 解析不了，权限清单不可信。")
        return
    module = doc.get("module") if isinstance(doc, dict) else None
    if not isinstance(module, dict):
        return
    st.permissions_known = True
    for perm in module.get("requestPermissions") or []:
        if isinstance(perm, dict) and isinstance(
                perm.get("name"), str):
            st.permissions.add(perm["name"])


def _scan_abc(blob: bytes, st: _HarmonyState):
    strings = _strings(blob)
    if not strings:
        return
    for s in st.sdks:
        for prefix in s.get("package_prefixes", []):
            # abc 字符串里包名可能带路径分隔或后缀，
            # 边界对上才算：整串相等、或以 prefix. / prefix/ 开头
            hit = any(t == prefix or t.startswith(prefix + ".")
                      or t.startswith(prefix + "/")
                      for t in strings)
            if hit:
                st.add(s["id"], f"abc:{prefix}")


def _scan_so(name: str, head: bytes, size: int, st: _HarmonyState):
    base = name.rsplit("/", 1)[-1].lower()
    ids = [sdk_id for pattern, sdk_id in st.so_patterns
           if fnmatch.fnmatchcase(base, pattern)]
    if not ids:
        return
    # libs/<abi>/ 底下才算，resources 里塞的假 .so 不算；
    # abi 目录名跟 Android 那套一样（arm64-v8a 等）
    parts = name.split("/")
    abi = parts[-2] if len(parts) >= 2 else ""
    if not _is_elf(head, abi, size):
        st.warnings.append(
            f"{name} 名字像 SDK 的 .so 但 ELF 头不对，"
            "没当证据。")
        return
    for sdk_id in ids:
        st.add(sdk_id, f"so:{base}")


def _scan_hap_zip(zf: zipfile.ZipFile, st: _HarmonyState,
                  label: str, depth: int = 0):
    for info in zf.infolist():
        name = info.filename
        lower = name.lower()
        if lower.endswith(".hap") and depth < 2:
            # .app 里套着 .hap，钻进去扫
            try:
                inner = zf.read(info)
            except (zipfile.BadZipFile, RuntimeError, OSError):
                st.warnings.append(f"{name} 读不了已跳过。")
                continue
            try:
                with zipfile.ZipFile(io.BytesIO(inner)) as izf:
                    _scan_hap_zip(izf, st, name, depth + 1)
            except zipfile.BadZipFile:
                st.warnings.append(f"{name} 不是完好的 hap 已跳过。")
        elif lower == "module.json" \
                or lower.endswith("/module.json"):
            try:
                _scan_module_json(zf.read(info), st, label)
            except (zipfile.BadZipFile, RuntimeError, OSError):
                st.warnings.append(f"{name} 读不了，权限不可信。")
        elif lower.endswith(".abc"):
            if info.file_size > MAX_ABC_BYTES:
                st.warnings.append(
                    f"{name} 太大（{info.file_size} 字节）已跳过，"
                    "abc 里的 SDK 线索可能漏报。")
                continue
            try:
                _scan_abc(zf.read(info), st)
            except (zipfile.BadZipFile, RuntimeError, OSError):
                st.warnings.append(f"{name} 读不了已跳过。")
        elif lower.endswith(".so"):
            try:
                with zf.open(info) as f:
                    head = f.read(64)
            except (zipfile.BadZipFile, RuntimeError, OSError):
                continue
            _scan_so(name, head, info.file_size, st)
        elif lower.endswith("oh-package.json5"):
            # .har 里自带清单，依赖名也是线索
            try:
                text = zf.read(info).decode("utf-8")
                col = _OhpmCollector(st.sdks)
                _parse_oh_package(text, col, name)
                for sdk_id, evs in col.inner.evidence.items():
                    for ev in evs:
                        st.add(sdk_id, ev)
            except Exception:
                pass  # har 的清单坏了不连累本体扫描


def _scan_har_tar(path: Path, st: _HarmonyState):
    with tarfile.open(path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            lower = member.name.lower()
            if lower.endswith(".abc") \
                    and member.size <= MAX_ABC_BYTES:
                f = tf.extractfile(member)
                if f:
                    _scan_abc(f.read(), st)
            elif lower.endswith(".so"):
                f = tf.extractfile(member)
                if f:
                    _scan_so(member.name, f.read(64),
                             member.size, st)
            elif lower.endswith("oh-package.json5"):
                f = tf.extractfile(member)
                if not f:
                    continue
                try:
                    col = _OhpmCollector(st.sdks)
                    _parse_oh_package(
                        f.read().decode("utf-8"), col, member.name)
                    for sdk_id, evs in col.inner.evidence.items():
                        for ev in evs:
                            st.add(sdk_id, ev)
                except Exception:
                    pass


def scan_harmony_detailed(path: str | Path,
                          sdks: list[dict]) -> ScanResult:
    """扫鸿蒙的清单或本体。种类靠文件名/后缀认，改过名
    靠内容认；都认不出抛 ValueError，别静默报空。"""
    p = Path(path)
    kind = harmony_file_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not an oh-package.json5 / "
            "oh-package-lock.json5 / .hap / .app / .har "
            "(by name or content)")
    if kind in _PARSERS:
        col = _OhpmCollector(sdks)
        _PARSERS[kind](_read_oh_package(p), col, p.name)
        return col.result()
    st = _HarmonyState(sdks)
    try:
        if zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as zf:
                _scan_hap_zip(zf, st, p.name)
        elif kind == "har":
            _scan_har_tar(p, st)
        else:
            raise ValueError(
                f"{p.name}: not a readable zip, "
                "doesn't look like a .hap/.app")
    except zipfile.BadZipFile as e:
        raise ValueError(f"{p.name}: bad zip ({e})") from None
    by_id = {s["id"]: s for s in sdks}
    matches = [Match(sdk=by_id[sdk_id], evidence=evs)
               for sdk_id, evs in st.evidence.items()
               if sdk_id in by_id]
    matches.sort(key=lambda m: (m.sdk["category"], m.sdk["id"]))
    return ScanResult(matches=matches,
                      warnings=st.warnings.finish(),
                      permissions=sorted(st.permissions),
                      permissions_known=st.permissions_known,
                      kind="harmony")


def scan_harmony(path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_harmony_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
