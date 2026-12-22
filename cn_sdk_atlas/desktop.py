"""桌面工程依赖扫描：NuGet / vcpkg / Conan。

Windows/macOS 桌面 app（.NET、WinUI、Electron 壳底下
的原生层、C++ 工程）接国产 SDK 不走 Gradle/CocoaPods，
依赖写在 .csproj 的 PackageReference、packages.lock.json
（NuGet 锁文件）、老工程的 packages.config 里，C++ 那边
是 vcpkg.json 和 conanfile.txt/.py。以前丢进来只能报错。

    cn-sdk-atlas scan MyApp.csproj        # PackageReference
    cn-sdk-atlas scan packages.lock.json  # NuGet 锁文件，最硬
    cn-sdk-atlas scan vcpkg.json          # C++ vcpkg
    cn-sdk-atlas scan conanfile.txt       # conanfile.py 也行
    cn-sdk-atlas scan my-app/             # 目录里跟其它清单合并

丑话三句。第一，没有核实过的桌面精确别名表，跟 Unity/
鸿蒙一个口径按包名品牌词认：包名带独立品牌词段
（Tencent.Bugly、WeChatSDK 这种驼峰也拆）报 high，
只是子串沾边（mybuglywrapper）只给 medium，第三方
封装包也会被报，申报前看一眼它到底是啥。第二，
桌面包管理器里躺着不少服务端 API 客户端，极光/个推
那种在服务器上调推送接口的库，名字跟客户端 SDK
一样，但不进客户端、不收集设备数据，申报时分清是
哪种，工具分不出来。第三，测试工程（IsTestProject/
引用了测试 SDK）、packages.config 的
developmentDependency、vcpkg 的 host 依赖、Conan 的
build/tool/test_requires 都不进上架包，只给 medium。

Directory.Packages.props 是 .NET 的集中版本管理
（CPM），只有版本号没有引用，单独扫它不报 SDK——
版本目录里写了不等于工程真引用了；扫工程目录时
它给没写版本的 PackageReference 补版本。NuGet 版本
区间 [1.0,2.0) 和浮动版本 1.0.* 照实写进证据，
version 字段留空，不编确切值。Conan 引用里的
@user/channel 是谁的私有仓库，不进证据。
"""

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .bazel import _strip_starlark_comments
from .detector import MatchList, ScanResult, _MatchCollector
from .harmony import _BRAND_TOKENS
from .unity import _COMBOS

DESKTOP_NAMES = ("packages.lock.json", "packages.config",
                 "Directory.Packages.props", "vcpkg.json",
                 "conanfile.txt", "conanfile.py")
PROJECT_SUFFIXES = (".csproj", ".fsproj", ".vbproj")
MAX_DESKTOP_BYTES = 16 * 1024 * 1024
MAX_DESKTOP_IN_DIR = 40

_EXACT_VER = re.compile(
    r"^\d+(?:\.\d+){1,3}(?:[-+][0-9A-Za-z.-]+)?$")
# 证据里能原样写的版本/约束：区间、浮动、>= 这种照实
# 写没问题，URL/路径样子的一律不写
_SAFE_CONSTRAINT = re.compile(
    r"^[0-9A-Za-z.+\-*,\[\]()<>=~! ]{1,40}$")
_TEST_PACKAGES = {"microsoft.net.test.sdk", "xunit",
                  "nunit", "mstest.testframework",
                  "mstest.testadapter"}


def desktop_kind(path: str | Path) -> str | None:
    p = Path(path)
    if p.name in DESKTOP_NAMES:
        return p.name
    if p.suffix.lower() in PROJECT_SUFFIXES:
        return "csproj"
    return None


def _sniff_kind(path: Path) -> str | None:
    """改过名的靠内容认：csproj 是带 PackageReference 的
    Project XML，NuGet 锁文件是 dependencies 底下带
    type/resolved 的 JSON。vcpkg.json/conanfile 改了名
    不猜，长得跟普通 json/py 太像。"""
    try:
        with open(path, "rb") as f:
            head = f.read(262144)
    except OSError:
        return None
    if head.startswith(b"PK\x03\x04"):
        return None
    try:
        text = head.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    stripped = text.lstrip()
    if stripped.startswith("<") and "<Project" in text \
            and "PackageReference" in text:
        return "csproj"
    if stripped.startswith("{") and '"dependencies"' in text \
            and '"resolved"' in text \
            and ('"Direct"' in text or '"Transitive"' in text):
        return "packages.lock.json"
    return None


def find_desktop_files(directory: str | Path) -> list[Path]:
    """目录里找桌面依赖文件。csproj 常埋在 src/App/ 底下，
    往下找四层；bin/obj 是构建产物，里面的
    packages.lock.json 副本跳过。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"bin", "obj", ".git", "node_modules", "Pods",
            "Library", "Temp", ".vs", "packages"}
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
            elif e.is_file() and desktop_kind(e):
                found.append(e)
    return sorted(found)


def _segments(name: str) -> list[str]:
    """包名拆词段：非字母数字切开，驼峰再拆一刀。
    Tencent.Bugly -> [tencent, bugly]，
    WeChatSDK -> [we, chat, sdk]——wechat 拆碎了，
    所以下面还要拿拼回去的串对一遍品牌词。"""
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", name)
             if p]
    segs = []
    for part in parts:
        segs += [s.lower() for s in re.findall(
            r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+",
            part)]
    return segs


def _lookup_desktop(name: str, sdks):
    """桌面包名 -> (sdk id, 词段命中?) 或 None。
    口径跟 Unity 一样：包名前缀、组合词段、品牌词段，
    最后子串沾边给弱命中。驼峰拆碎的品牌词（WeChat
    -> we+chat）靠相邻词段拼回去补认。"""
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
    segs = _segments(name)
    seg_set = set(segs)
    # 相邻两段拼回去：we+chat=wechat、rong+cloud 之类
    joined = {a + b for a, b in zip(segs, segs[1:])}
    for combo, sdk_id in _COMBOS:
        if combo <= seg_set or combo <= seg_set | joined:
            return sdk_id, True
    for seg in segs:
        if seg in _BRAND_TOKENS:
            return _BRAND_TOKENS[seg], True
    for token in joined:
        if token in _BRAND_TOKENS:
            return _BRAND_TOKENS[token], True
    squashed = "".join(segs)
    for token, sdk_id in _BRAND_TOKENS.items():
        if token in squashed:
            return sdk_id, False
    return None


class _DesktopCollector:
    def __init__(self, sdks):
        self.sdks = sdks
        self.inner = _MatchCollector(sdks)
        self.dynamic = 0
        self.unresolved = 0
        self.no_version = 0

    @property
    def warnings(self):
        return self.inner.warnings

    def add(self, source, name, raw_version=None,
            weak_context=None, note=None):
        """source: nuget/vcpkg/conan。weak_context 是
        test/host/build 这种不进上架包的上下文，给了
        就只 medium，证据里标出来。"""
        if not isinstance(name, str) or not name.strip():
            return
        name = name.strip()
        hit = _lookup_desktop(name, self.sdks)
        if not hit:
            return
        sdk_id, segment = hit
        label = name
        exact = None
        if isinstance(raw_version, str) and raw_version.strip():
            v = raw_version.strip()
            if _SAFE_CONSTRAINT.match(v):
                label += f"@{v}"
                if _EXACT_VER.match(v):
                    exact = v
                else:
                    self.dynamic += 1
            # 长得像 URL/路径的版本串不进证据
        elif raw_version is None and source == "nuget":
            # vcpkg/conan 没写版本是常态（baseline/锁文件
            # 钉版），只有 NuGet 没版本值得提醒去找 props
            self.no_version += 1
        if note:
            label += f" ({note})"
        if weak_context:
            kind = f"{source}-{weak_context}"
        elif segment:
            kind = source
        else:
            kind = f"{source}-name"
        self.inner.add(sdk_id, f"{kind}:{label}", exact)

    def flush_warnings(self):
        if self.dynamic:
            self.warnings.append(
                f"{self.dynamic} 个桌面依赖用了版本区间/"
                "浮动版本/下限约束，清单里没有确切版本"
                "号，version 字段留空；要确切版本扫 "
                "packages.lock.json。")
        if self.no_version:
            self.warnings.append(
                f"{self.no_version} 个桌面依赖没写版本"
                "（.NET 集中版本管理时版本在 "
                "Directory.Packages.props 里），扫整个"
                "工程目录能把版本带上。")
        if self.unresolved:
            self.warnings.append(
                f"{self.unresolved} 处桌面依赖引用没解析"
                "出来（变量/表达式拼的），结果可能不"
                "完整。")

    def result(self) -> ScanResult:
        self.flush_warnings()
        result = self.inner.result()
        result.warnings.append(
            "桌面清单按包名品牌词认（没有核实过的精确"
            "别名表）：第三方封装包、服务端 API 客户端"
            "（极光/个推那种在服务器上调接口的库，不进"
            "客户端、不收集设备数据）也会命中，申报前"
            "看一眼它到底是啥。")
        return result


def _read_desktop_file(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_DESKTOP_BYTES:
        raise ValueError(
            f"{path.name} is {size} bytes, too big for a "
            f"desktop dependency file (cap "
            f"{MAX_DESKTOP_BYTES}); refusing to parse")
    try:
        return path.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError(
            f"{path.name}: not valid UTF-8 text, doesn't "
            "look like a desktop dependency file") from None


def _xml_root(text: str, name: str):
    try:
        return ET.fromstring(text)
    except ET.ParseError:
        raise ValueError(
            f"{name}: not valid XML, doesn't look like a "
            ".NET project/packages file") from None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(elem, wanted: str) -> str | None:
    for child in elem:
        if _local(child.tag) == wanted and child.text:
            return child.text.strip()
    return None


def parse_cpm_versions(text: str, name: str) -> dict:
    """Directory.Packages.props -> {包名小写: 版本}。
    只供补版本，本身不算集成证据。"""
    root = _xml_root(text, name)
    versions = {}
    for elem in root.iter():
        if _local(elem.tag) == "PackageVersion":
            pkg = elem.get("Include") or elem.get("Update")
            ver = elem.get("Version") or \
                _child_text(elem, "Version")
            if pkg and ver:
                versions[pkg.lower()] = ver
    return versions


def _find_cpm_versions(start: Path) -> dict:
    """单扫一个 csproj 时往上找 Directory.Packages.props，
    MSBuild 本来就是这么找的，最多往上八层。"""
    cur = start.parent
    for _ in range(8):
        props = cur / "Directory.Packages.props"
        if props.is_file():
            try:
                return parse_cpm_versions(
                    _read_desktop_file(props), props.name)
            except ValueError:
                return {}
        if cur.parent == cur:
            break
        cur = cur.parent
    return {}


def _parse_csproj(text, col, name, cpm_versions):
    root = _xml_root(text, name)
    refs = []
    is_test = False
    for elem in root.iter():
        tag = _local(elem.tag)
        if tag == "IsTestProject" and elem.text and \
                elem.text.strip().lower() == "true":
            is_test = True
        elif tag == "PackageReference":
            pkg = elem.get("Include") or elem.get("Update")
            if not pkg:
                continue
            ver = elem.get("VersionOverride") or \
                elem.get("Version") or \
                _child_text(elem, "Version")
            refs.append((pkg, ver))
            if pkg.lower() in _TEST_PACKAGES:
                is_test = True
    if not refs and _local(root.tag) != "Project":
        raise ValueError(
            f"{name}: no <Project> root, doesn't look "
            "like a .NET project file")
    for pkg, ver in refs:
        if ver is None and cpm_versions:
            ver = cpm_versions.get(pkg.lower())
        col.add("nuget", pkg, ver,
                weak_context="test" if is_test else None,
                note="test project" if is_test else None)


def _parse_packages_lock(text, col, name):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        raise ValueError(
            f"{name}: not valid JSON, doesn't look like "
            "packages.lock.json") from None
    deps = doc.get("dependencies") if isinstance(doc, dict) \
        else None
    if not isinstance(deps, dict):
        raise ValueError(
            f"{name}: no dependencies object, doesn't look "
            "like a NuGet packages.lock.json")
    for tfm, pkgs in deps.items():
        if not isinstance(pkgs, dict):
            continue
        for pkg, info in pkgs.items():
            if not isinstance(info, dict):
                continue
            kind = info.get("type")
            if kind == "Project":
                continue  # 工程引用，不是 NuGet 包
            resolved = info.get("resolved")
            col.add("nuget", pkg,
                    resolved if isinstance(resolved, str)
                    else None,
                    note="transitive"
                    if kind == "Transitive" else None)


def _parse_packages_config(text, col, name):
    root = _xml_root(text, name)
    found = 0
    for elem in root.iter():
        if _local(elem.tag) != "package":
            continue
        pkg = elem.get("id")
        if not pkg:
            continue
        found += 1
        dev = (elem.get("developmentDependency") or "") \
            .lower() == "true"
        col.add("nuget", pkg, elem.get("version"),
                weak_context="test" if dev else None,
                note="developmentDependency" if dev else None)
    if not found:
        raise ValueError(
            f"{name}: no <package> entries, doesn't look "
            "like packages.config")


def _parse_vcpkg(text, col, name):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        raise ValueError(
            f"{name}: not valid JSON, doesn't look like "
            "vcpkg.json") from None
    if not isinstance(doc, dict) or \
            "dependencies" not in doc:
        raise ValueError(
            f"{name}: no dependencies, doesn't look like "
            "a vcpkg manifest")
    overrides = {}
    for item in doc.get("overrides") or []:
        if isinstance(item, dict) and item.get("name"):
            overrides[item["name"].lower()] = \
                item.get("version")
    deps = doc.get("dependencies") or []
    if not isinstance(deps, list):
        raise ValueError(
            f"{name}: dependencies is not a list, doesn't "
            "look like a vcpkg manifest")
    for item in deps:
        if isinstance(item, str):
            col.add("vcpkg", item,
                    overrides.get(item.lower()))
        elif isinstance(item, dict) and item.get("name"):
            pkg = item["name"]
            ver = overrides.get(pkg.lower())
            if ver is None and item.get("version>="):
                ver = ">=" + str(item["version>="])
            host = item.get("host") is True
            col.add("vcpkg", pkg, ver,
                    weak_context="host" if host else None,
                    note="host" if host else None)


_CONAN_REF = re.compile(
    r"^([A-Za-z0-9_.\-+]+)/([^@\s]+)(?:@\S+)?$")


def _add_conan_ref(col, ref, weak_context=None):
    m = _CONAN_REF.match(ref.strip())
    if not m:
        col.unresolved += 1
        return
    # @user/channel 不进证据，私有仓库名别抄进申报表
    col.add("conan", m.group(1), m.group(2),
            weak_context=weak_context,
            note=weak_context)


def _parse_conanfile_txt(text, col, name):
    section = None
    found = 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        # 只认 requires 那几节，[options] 里的
        # pkg:option=value 长得再像也不是依赖
        if section == "requires":
            found += 1
            _add_conan_ref(col, line)
        elif section in ("build_requires", "tool_requires",
                         "test_requires"):
            found += 1
            _add_conan_ref(col, line, weak_context="build")
    if not found:
        raise ValueError(
            f"{name}: no [requires] entries, doesn't look "
            "like conanfile.txt")


def _parse_conanfile_py(text, col, name):
    cleaned = _strip_starlark_comments(text)
    found = 0
    # requires = "a/1.0" / ("a/1.0", "b/2.0") / ["a/1.0"]
    # build_requires/tool_requires/test_requires 同理
    for m in re.finditer(
            r"\b(build_requires|tool_requires|test_requires"
            r"|requires)\s*=\s*(\([^)]*\)|\[[^\]]*\]"
            r"|[\"'][^\"']*[\"'])", cleaned, re.S):
        weak = "build" if m.group(1) != "requires" else None
        for ref in re.findall(r"[\"']([^\"']+)[\"']",
                              m.group(2)):
            found += 1
            _add_conan_ref(col, ref, weak_context=weak)
    # self.requires("a/1.0") 这种调用式
    for m in re.finditer(
            r"\.(build_requires|tool_requires|test_requires"
            r"|requires)\s*\(\s*([\"'][^\"']*[\"']|[^)]*)\)",
            cleaned):
        weak = "build" if m.group(1) != "requires" else None
        arg = m.group(2).strip()
        quoted = re.fullmatch(r"[\"']([^\"']+)[\"']", arg)
        if quoted:
            found += 1
            _add_conan_ref(col, quoted.group(1),
                           weak_context=weak)
        elif arg:
            # 变量/f-string 拼的，静态解析不出来
            col.unresolved += 1
    if not found and not col.unresolved:
        raise ValueError(
            f"{name}: no requires found, doesn't look like "
            "conanfile.py")


def scan_desktop_detailed(path: str | Path,
                          sdks: list[dict],
                          cpm_versions: dict | None = None
                          ) -> ScanResult:
    p = Path(path)
    kind = desktop_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not a .csproj/.fsproj/.vbproj, "
            "packages.lock.json, packages.config, "
            "Directory.Packages.props, vcpkg.json or "
            "conanfile.txt/.py (by name or content)")
    text = _read_desktop_file(p)
    col = _DesktopCollector(sdks)
    if kind == "Directory.Packages.props":
        # 只有版本号没有引用，写了不等于真引用了，
        # 报出来就是误报。扫工程目录时它给 csproj 补版
        versions = parse_cpm_versions(text, p.name)
        result = col.result()
        result.warnings.append(
            f"Directory.Packages.props 只是版本目录"
            f"（登记了 {len(versions)} 个包的版本），"
            "没被工程引用的不算集成，这里不报 SDK；"
            "扫工程目录或具体的 .csproj 才能对上引用。")
        return result
    if kind == "csproj":
        if cpm_versions is None:
            cpm_versions = _find_cpm_versions(p)
        _parse_csproj(text, col, p.name, cpm_versions)
    elif kind == "packages.lock.json":
        _parse_packages_lock(text, col, p.name)
    elif kind == "packages.config":
        _parse_packages_config(text, col, p.name)
    elif kind == "vcpkg.json":
        _parse_vcpkg(text, col, p.name)
    elif kind == "conanfile.txt":
        _parse_conanfile_txt(text, col, p.name)
    else:
        _parse_conanfile_py(text, col, p.name)
    return col.result()


def scan_desktop(path: str | Path,
                 sdks: list[dict]) -> MatchList:
    result = scan_desktop_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
