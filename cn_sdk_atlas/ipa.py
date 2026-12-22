"""iOS 本体扫描：.ipa / .app / .xcframework / .framework。

上一轮扫 aar/jar 时把 Android 那边「清单里只有文件名」的
窟窿堵了，iOS 这边还剩一个一样的：手动拖进工程的
.xcframework 不在任何锁文件里，清单扫不到；打好的 .ipa
更是没人扫，申报前只能自己解压看 Frameworks 目录。
这一轮把本体打开：

* embedded framework 的名字照 ios.py 那张别名表认
  （pod 名那套，不新编一张 framework 名表——没把握的
  名字写进去，别人同名的自有库就被报成国产 SDK）。
  但光有目录名不算，要验里面那个可执行文件是不是真
  Mach-O（thin/fat 都认，静态库认 ar 头）：空目录改个
  名叫 Bugly.framework 只能给 medium，跟假 .so 一个
  口径。目录改过名时看 Info.plist 的 CFBundleExecutable /
  CFBundleName，bundle id 是数据集包名前缀的
  （com.tencent.bugly 那种）也算实锤。
* framework 的 Info.plist 里 CFBundleShortVersionString
  是真版本就带上，SBOM 里能写。没有就不编。
* PrivacyInfo.xcprivacy（苹果要求 SDK 带的隐私清单）
  里的 NSPrivacyTrackingDomains 收进 domains，diff 时
  新版多声明了哪个追踪域名能看出来。
* 主 app 的 Info.plist 里那堆 NS*UsageDescription 就是
  iOS 版的权限声明（定位、相机、ATT 的
  NSUserTrackingUsageDescription……），diff 两个 ipa 时
  按权限口径比，新版偷偷多要了个定位能抓出来。

丑话：静态链接进主二进制的 SDK 这里看不见——没有
framework 目录，名字只剩二进制里的符号字符串，拿那个
当指纹误报太多，不做。所以 ipa 扫出来没有，不等于
没接，锁文件和工程还得对。没匹配上的 embedded
framework 会列出来警告，那可能是你的自有代码、开源库，
也可能是数据集没收录的 SDK，申报前自己认一遍。
"""

import plistlib
import re
import zipfile
from pathlib import Path

from .detector import MAX_ENTRIES, MatchList, ScanResult, _Warnings
from .gradle import _exact_version
from .ios import _Collector, _lookup, _norm

MAX_IOS_BUNDLES_IN_DIR = 40
# Info.plist / PrivacyInfo.xcprivacy 正常几 KB，4MiB 是顶
MAX_PLIST_BYTES = 4 * 1024 * 1024
MAX_BUNDLE_FILES = 100_000

_SUFFIX_KINDS = {".ipa": "ipa", ".xcframework": "xcframework",
                 ".framework": "framework", ".app": "app",
                 ".a": "static-lib", ".dylib": "dylib"}

# Info.plist 里要用户点头的用途串，iOS 版 uses-permission。
# 只认这张表里的键，plist 里随便一个 NS 开头的键不算。
USAGE_KEYS = {
    "NSCameraUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSPhotoLibraryAddUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSLocationAlwaysUsageDescription",
    "NSLocationUsageDescription",
    "NSContactsUsageDescription",
    "NSCalendarsUsageDescription",
    "NSRemindersUsageDescription",
    "NSMotionUsageDescription",
    "NSHealthShareUsageDescription",
    "NSHealthUpdateUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
    "NSBluetoothPeripheralUsageDescription",
    "NSSpeechRecognitionUsageDescription",
    "NSFaceIDUsageDescription",
    "NSUserTrackingUsageDescription",
    "NSLocalNetworkUsageDescription",
    "NSAppleMusicUsageDescription",
    "NSHomeKitUsageDescription",
    "NSSiriUsageDescription",
    "NSFocusStatusUsageDescription",
    "NSNearbyInteractionUsageDescription",
}

_MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",   # 32 位 BE/LE
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",   # 64 位 BE/LE
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",   # fat
    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",   # fat64
}
_VERSION_LIKE = re.compile(r"^\d+(\.\d+){0,3}([-.+][0-9A-Za-z.-]+)?$")
_FRAMEWORK_SEG = re.compile(r"([^/]+)\.framework(?=/)")
_APP_PLIST = re.compile(
    r"(?:^|/)(?:Payload/[^/]+\.app|[^/]+\.app|[^/]+\.appex)"
    r"/Info\.plist$")


def ios_binary_kind(path: str | Path) -> str | None:
    """靠扩展名认 ipa/xcframework/framework/app/.a/.dylib。"""
    return _SUFFIX_KINDS.get(Path(path).suffix.lower())


def _is_macho(head: bytes, size: int) -> bool:
    if len(head) < 4 or head[:4] not in _MACHO_MAGICS:
        return False
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
        # fat 头后面是 slice 数，0 个或几百个都是伪造/损坏。
        # 注意 CAFEBABE 也是 Java class 的魔数，但这里读的
        # 是 framework 的可执行文件，class 文件塞进来 slice
        # 数那几字节是版本号，基本落不进 1..32
        if len(head) < 8 or size < 8:
            return False
        endian = "big" if head[:4] in (b"\xca\xfe\xba\xbe",
                                        b"\xca\xfe\xba\xbf") \
            else "little"
        return 1 <= int.from_bytes(head[4:8], endian) <= 32
    return size >= 28  # mach_header_64 就 32 字节，太小是假的


def _is_archive_lib(head: bytes, size: int) -> bool:
    return head[:8] == b"!<arch>\n" and size > 8


def _parse_plist(blob: bytes | None, label: str,
                 warnings: _Warnings) -> dict | None:
    if blob is None:
        return None
    try:
        doc = plistlib.loads(blob)
    except Exception as e:
        warnings.append(
            f"{label} 解析不了（{e}），里面的版本/权限信息"
            "可能漏报。unparseable plist")
        return None
    return doc if isinstance(doc, dict) else None


class _Entry:
    """一个待扫条目：相对路径 + 读头/读全的办法。
    ipa 是 zip 条目，.app/.framework 是磁盘文件，统一成
    这个形状之后后面的分组逻辑只写一份。"""

    def __init__(self, rel: str, size: int, head_fn, blob_fn):
        self.rel = rel
        self.size = size
        self._head_fn = head_fn
        self._blob_fn = blob_fn

    def head(self) -> bytes:
        try:
            return self._head_fn() or b""
        except Exception:
            return b""

    def blob(self, cap: int, warnings: _Warnings) -> bytes | None:
        if self.size > cap:
            warnings.append(
                f"{self.rel} 有 {self.size} 字节，超过上限 {cap}，"
                "已跳过。skipped oversized plist")
            return None
        try:
            data = self._blob_fn()
        except Exception as e:
            warnings.append(f"{self.rel} 读取失败已跳过：{e}")
            return None
        if data is not None and len(data) > cap:
            warnings.append(
                f"{self.rel} 解压后超过上限 {cap}，已跳过。"
                "skipped oversized plist")
            return None
        return data


def _read_head(path: Path) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(64)


def _zip_entries(path: Path, warnings: _Warnings) -> list[_Entry]:
    entries: list[_Entry] = []
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            warnings.append(
                f"条目数 {len(infos)} 超过上限 {MAX_ENTRIES}，"
                "无关条目不扫、相关条目照扫。"
                "too many entries, relevant entries still scanned")
        seen: dict[str, int] = {}
        for info in infos:
            name = info.filename
            if name.endswith("/"):
                continue
            seen[name] = seen.get(name, 0) + 1
            if seen[name] == 2:
                warnings.append(
                    f"重复条目 {name}，两份都扫并合并证据"
                    "（只扫一份能藏 SDK）。"
                    "duplicate entry, scanned both copies")
            # zipfile 读条目要靠 ZipInfo，文件句柄得现开现读，
            # 不能把 zf 留着跨函数用，所以这里直接把要用的
            # 头和 plist 全文读出来（plist 有上限，头就 64B）
            head = b""
            blob = None
            base = name.rsplit("/", 1)[-1]
            want_blob = base in ("Info.plist", "PrivacyInfo.xcprivacy")
            # 只读相关条目的头：ipa 里几千个资源文件挨个解压
            # 读 64 字节纯属浪费，framework 可执行文件和
            # Frameworks 直属的 .a/.dylib 才需要验魔数
            want_head = want_blob or bool(
                re.search(r"\.framework/[^/.]+$", name)
                or re.search(r"(?:^|/)Frameworks/[^/]+\.(?:a|dylib)$",
                             name)
                or re.search(r"\.xcframework/[^/]+/[^/]+\.(?:a|dylib)$",
                             name))
            if want_head:
                try:
                    with zf.open(info) as fh:
                        head = fh.read(64)
                        if want_blob:
                            blob = head + fh.read(MAX_PLIST_BYTES + 1)
                except Exception as e:
                    warnings.append(f"{name} 读取失败已跳过：{e}")
            entries.append(_Entry(name, info.file_size,
                                  lambda h=head: h,
                                  lambda b=blob: b))
    return entries


def _dir_entries(root: Path, prefix: str,
                 warnings: _Warnings) -> list[_Entry]:
    entries: list[_Entry] = []
    stack = [root]
    visited = 0
    while stack:
        cur = stack.pop()
        try:
            children = sorted(cur.iterdir())
        except OSError:
            continue
        for child in children:
            visited += 1
            if visited > MAX_BUNDLE_FILES:
                warnings.append(
                    f"bundle 里文件超过 {MAX_BUNDLE_FILES} 个，"
                    "超出的未扫描，结果可能不完整。"
                    "too many files in bundle")
                return entries
            if child.is_dir() and not child.is_symlink():
                stack.append(child)
            elif child.is_file():
                rel = prefix + child.relative_to(root).as_posix()
                entries.append(_Entry(
                    rel, child.stat().st_size,
                    lambda c=child: _read_head(c),
                    lambda c=child: c.read_bytes()))
    return entries


def _sniff_kind(path: Path) -> str | None:
    """改过名的 ipa / 厂商 zip / bundle 目录靠内容认。
    apk 别误认：有 dex 的 zip 不是 ipa，交回 APK 那条路。"""
    p = Path(path)
    if p.is_dir():
        plist = _parse_plist(
            (p / "Info.plist").read_bytes()
            if (p / "Info.plist").is_file() else None,
            "Info.plist", _Warnings())
        if plist:
            if isinstance(plist.get("AvailableLibraries"), list):
                return "xcframework"
            pkg = plist.get("CFBundlePackageType")
            if pkg == "FMWK":
                return "framework"
            if pkg == "APPL":
                return "app"
        return None
    try:
        with zipfile.ZipFile(p) as zf:
            names = zf.namelist()
    except Exception:
        return None
    if any(re.fullmatch(r"classes\d*\.dex", n) for n in names):
        return None
    if any(re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)
           for n in names):
        return "ipa"
    # 厂商官网下载的 SDK zip：xcframework 就在根上或一层深。
    # 埋在 assets 深处的同名目录不算，那是 apk 的地盘
    if any(len(n.split("/")) <= 3 and ".xcframework/" in n
           for n in names):
        return "ipa"
    return None


def find_ios_binaries(directory: str | Path) -> list[Path]:
    """工程目录里找手动拖的 .xcframework/.framework（还有
    躺在那儿的 .app）。Pods/.build/DerivedData 里的是
    CocoaPods/SPM 生成物，锁文件那边已经报过了，跳过
    不然同一份 SDK 报两遍。bundle 本身不往里钻。"""
    root = Path(directory)
    if ios_binary_kind(root) in ("xcframework", "framework", "app"):
        return [root]
    found: list[Path] = []
    skip = {"Pods", ".build", "DerivedData", "node_modules",
            ".git", "build"}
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
                if ios_binary_kind(e) in ("xcframework",
                                          "framework", "app"):
                    found.append(e)
                elif e.name not in skip and depth < 4:
                    stack.append((e, depth + 1))
    return sorted(found)


def _lib_stem(name: str) -> str:
    """libBugly.a / libswiftCore.dylib -> Bugly / swiftCore。"""
    stem = re.sub(r"\.(a|dylib)$", "", name, flags=re.I)
    return stem[3:] if stem.lower().startswith("lib") else stem


class _Bundle:
    """一个 embedded framework / 静态库 / dylib 的证据原料。"""

    def __init__(self, name: str, kind: str):
        self.name = name          # 目录/文件名推出来的名字
        self.kind = kind          # framework / static-lib / dylib
        self.binary_valid = False
        self.binary_seen = False
        self.plist: dict | None = None
        self.privacy_manifest = False
        self.exec_name: str | None = None


def _collect(entries: list[_Entry], warnings: _Warnings):
    """条目 -> (bundles, app plists, 追踪域名, 隐私清单数)。

    framework 按路径里 .framework 段分组，嵌套的
    （framework 里套 framework）各自成组；.a/.dylib 只认
    Frameworks/ 直属和 xcframework slice 直属的，埋在
    资源目录里的不算——那跟 assets 里藏载荷一个性质。"""
    bundles: dict[str, _Bundle] = {}
    by_rel: dict[str, list[_Entry]] = {}
    for e in entries:
        by_rel.setdefault(e.rel, []).append(e)

    def bundle_for(root: str, name: str, kind: str) -> _Bundle:
        if root not in bundles:
            bundles[root] = _Bundle(name, kind)
        return bundles[root]

    app_plists: list[dict] = []
    domains: set[str] = set()
    privacy_count = 0
    for e in entries:
        rel = e.rel
        base = rel.rsplit("/", 1)[-1]
        if base == "PrivacyInfo.xcprivacy":
            privacy_count += 1
            doc = _parse_plist(e.blob(MAX_PLIST_BYTES, warnings),
                               rel, warnings)
            if doc:
                for d in doc.get("NSPrivacyTrackingDomains") or []:
                    if isinstance(d, str) and d.strip():
                        domains.add(d.strip().lower())
            # 记到它所在的 framework 头上（如果有）
            m = list(_FRAMEWORK_SEG.finditer(rel))
            if m:
                root = rel[:m[-1].end()]
                bundle_for(root, m[-1].group(1),
                           "framework").privacy_manifest = True
            continue
        if _APP_PLIST.search(rel) and ".framework/" not in rel:
            doc = _parse_plist(e.blob(MAX_PLIST_BYTES, warnings),
                               rel, warnings)
            if doc:
                app_plists.append(doc)
            continue
        m = list(_FRAMEWORK_SEG.finditer(rel))
        if m:
            root = rel[:m[-1].end()]
            b = bundle_for(root, m[-1].group(1), "framework")
            inner = rel[len(root) + 1:]
            if inner == "Info.plist":
                b.plist = _parse_plist(
                    e.blob(MAX_PLIST_BYTES, warnings), rel, warnings)
            elif "/" not in inner:
                # framework 根上的无扩展名文件就是可执行文件
                # （或 Versions 布局之外的那份），名字对不上
                # 目录名时靠 Info.plist 的 CFBundleExecutable
                # 在匹配阶段再对一次，这里先把有效性记下来
                if "." not in inner:
                    b.binary_seen = True
                    b.exec_name = inner
                    if _is_macho(e.head(), e.size) or \
                            _is_archive_lib(e.head(), e.size):
                        b.binary_valid = True
            continue
        if re.search(r"(?:^|/)Frameworks/[^/]+\.(?:a|dylib)$", rel) \
                or re.search(r"\.xcframework/[^/]+/[^/]+\.(?:a|dylib)$",
                             rel) \
                or re.fullmatch(r"(?:[^/]+/)?[^/]+\.(?:a|dylib)",
                                rel):
            kind = "static-lib" if rel.lower().endswith(".a") \
                else "dylib"
            b = bundle_for(rel, base, kind)
            b.binary_seen = True
            if _is_macho(e.head(), e.size) or \
                    _is_archive_lib(e.head(), e.size):
                b.binary_valid = True
    return list(bundles.values()), app_plists, domains, privacy_count


def _match_bundle(b: _Bundle, sdks, col: _Collector,
                  warnings: _Warnings) -> bool:
    """一个 bundle 对别名表/包名前缀，命中返回 True。"""
    plist = b.plist or {}
    candidates = []
    if b.kind == "framework":
        candidates.append(b.name)
        if b.exec_name:
            candidates.append(_lib_stem(b.exec_name))
        for key in ("CFBundleExecutable", "CFBundleName"):
            v = plist.get(key)
            if isinstance(v, str) and v.strip():
                candidates.append(_lib_stem(v.strip()))
        ident = plist.get("CFBundleIdentifier")
        if isinstance(ident, str) and \
                ident.lower().startswith("org.cocoapods."):
            # CocoaPods 生成的 framework，bundle id 尾巴就是
            # pod 名，目录改过名也认得回来
            candidates.append(ident.rsplit(".", 1)[-1])
    else:
        candidates.append(_lib_stem(b.name))

    hit = None
    hit_name = None
    for cand in candidates:
        hit = _lookup(cand)
        if hit:
            hit_name = cand
            break
    ident = plist.get("CFBundleIdentifier")
    if not hit and isinstance(ident, str) and ident:
        # bundle id 本身就是厂商命名空间（com.tencent.bugly
        # 那种），跟数据集包名前缀对上就是实锤，不用另攒表
        for sdk in sdks:
            for prefix in sdk.get("package_prefixes", []):
                if ident == prefix or ident.startswith(prefix + "."):
                    hit = (sdk["id"], False)
                    hit_name = ident
                    break
            if hit:
                break
    if not hit:
        return False

    version = plist.get("CFBundleShortVersionString")
    version = version.strip() if isinstance(version, str) else None
    if version and not _VERSION_LIKE.match(version):
        version = None
    version = _exact_version(version)
    label = hit_name if b.kind == "framework" else b.name
    if hit_name and isinstance(ident, str) and hit_name == ident:
        ev = f"bundle-id:{ident}"
        if not b.binary_valid:
            ev = f"framework-name:{b.name} (bundle id {ident})"
    elif not b.binary_valid:
        # 名字对上了但里面没有真二进制：空目录改名、资源
        # 占位都长这样，只能 medium，别实锤
        ev = f"{b.kind}-name:{label}"
        warnings.append(
            f"{b.name} 名字像已知 SDK，但里面没找到合法的 "
            "Mach-O/静态库二进制，只按名字给 medium，"
            "申报前请人工确认。no valid binary in bundle")
        version = None
    elif hit[1]:
        ev = f"{b.kind}-shared:{label}"
    else:
        ev = f"{b.kind}:{label}"
    if version and b.binary_valid:
        ev += f"@{version}"
    if b.privacy_manifest:
        ev += " (PrivacyInfo.xcprivacy)"
    col.add(hit, ev, version if b.binary_valid else None)
    return True


def scan_ios_binary_detailed(path: str | Path,
                             sdks: list[dict]) -> ScanResult:
    """扫一个 .ipa/.app/.xcframework/.framework/.a/.dylib
    （改过名靠内容认）。认不出抛 ValueError，不静默报空。"""
    p = Path(path)
    kind = ios_binary_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not an .ipa/.app/.xcframework/.framework "
            "(by name or content)")
    warnings = _Warnings()
    if kind in ("static-lib", "dylib"):
        entries = [_Entry(p.name, p.stat().st_size,
                          lambda: _read_head(p),
                          lambda: p.read_bytes())]
    elif p.is_dir():
        prefix = p.name + "/"
        entries = _dir_entries(p, prefix, warnings)
        if kind == "app":
            # 套上 Payload/ 让 app plist 的口径跟 ipa 一致
            for e in entries:
                e.rel = "Payload/" + e.rel
    else:
        entries = _zip_entries(p, warnings)
        if kind == "ipa" and not any(
                _FRAMEWORK_SEG.search(e.rel) or
                _APP_PLIST.search(e.rel) for e in entries):
            raise ValueError(
                f"{p.name}: zip 里没有 Payload/*.app 也没有 "
                ".framework，不像 ipa/厂商 SDK 包")
    bundles, app_plists, domains, privacy_count = _collect(
        entries, warnings)

    col = _Collector(sdks)
    unmatched = []
    for b in bundles:
        if b.kind != "framework" and \
                _lib_stem(b.name).lower().startswith("swift"):
            continue  # libswift* 是系统运行时，不是第三方 SDK
        if not _match_bundle(b, sdks, col, warnings):
            unmatched.append(b.name)
    result = col.result()
    result.kind = "iosbin"
    result.domains = sorted(domains)
    result.warnings = warnings.finish() + result.warnings

    # 用途串 = iOS 版权限。主 app（和 appex/Watch app）的
    # Info.plist 解析到了才敢说清单完整；xcframework/
    # framework 本体没有这信息，permissions_known=False，
    # diff 时不会把「看不见」报成「删了」
    usage: set[str] = set()
    skad = 0
    for doc in app_plists:
        usage |= {k for k in doc if k in USAGE_KEYS}
        items = doc.get("SKAdNetworkItems")
        if isinstance(items, list):
            skad += len(items)
        ats = doc.get("NSAppTransportSecurity")
        if isinstance(ats, dict) and \
                ats.get("NSAllowsArbitraryLoads") is True:
            result.warnings.append(
                "Info.plist 里 NSAllowsArbitraryLoads=true："
                "明文 HTTP 全放行，申报/审核时留意。"
                "arbitrary loads allowed")
    result.permissions = sorted(usage)
    result.permissions_known = bool(app_plists)
    if skad:
        result.warnings.append(
            f"Info.plist 里有 {skad} 个 SKAdNetworkItems"
            "（广告归因标识）：接了广告 SDK 的旁证，但对不上"
            "具体哪家，不单独报 SDK。")
    if unmatched:
        shown = "、".join(sorted(set(unmatched))[:20])
        extra = f" 等 {len(set(unmatched))} 个" \
            if len(set(unmatched)) > 20 else ""
        result.warnings.append(
            f"这些 embedded 库没匹配上数据集：{shown}{extra}"
            "（可能是自有代码/开源库/未收录的 SDK，申报前"
            "自己认一遍）。unmatched embedded frameworks")
    if kind in ("ipa", "app") and not app_plists:
        result.warnings.append(
            "没找到主 app 的 Info.plist（或解析不了）：用途串"
            "清单不完整，权限 diff 别当结论。"
            "no app Info.plist found")
    if not bundles and kind in ("xcframework", "framework"):
        result.warnings.append(
            "bundle 里没找到 framework/静态库：空壳或者布局"
            "不认识，结果可能不完整。empty bundle")
    if not bundles and kind in ("ipa", "app"):
        result.warnings.append(
            "包里没有 embedded framework：SDK 若静态链接进"
            "主二进制，这里扫不到，申报前请结合工程依赖核对。"
            "no embedded frameworks; statically linked SDKs "
            "are invisible here")
    return result


def scan_ios_binary(path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_ios_binary_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
