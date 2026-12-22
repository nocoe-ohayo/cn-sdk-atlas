"""Xcode 工程 project.pbxproj 扫描。

iOS 依赖不全在锁文件里。用 Xcode 界面加的 SPM 依赖，
声明就写在 .xcodeproj/project.pbxproj 的
XCRemoteSwiftPackageReference 里，Package.resolved
埋在 xcworkspace 深处、没生成、或者工程根本没开过，
锁文件那条路就瞎了。手动拖进工程的 .framework/
.xcframework/.a 也只在 pbxproj 里留个文件引用，
本体不在手边时至少名字看得见。

    cn-sdk-atlas scan MyApp.xcodeproj/project.pbxproj
    cn-sdk-atlas scan MyApp.xcodeproj/
    cn-sdk-atlas scan my-app/   # 目录里 pbxproj 跟锁文件合并

丑话三句。第一，pbxproj 是声明不是解析结果：SPM 写
的是版本约束，确切版本看 Package.resolved；framework
只有个名字引用，没见真二进制，只给 medium，本体在
手边扫目录时会自动合并本体证据。第二，引用留在工程
里不等于链进了上架 target——只在 test target 里、
或者 build phase 里根本没挂的引用，证据里标出来，
申报前自己对。第三，repositoryURL 只取 owner/repo
进证据，整串不抄，私有仓库 URL 里带 token 的事
见过太多了。Pods/ 底下 CocoaPods 生成的工程跳过，
那是 Podfile.lock 的影子，扫了重复报。
"""

import re
from pathlib import Path

from .detector import MatchList, ScanResult
from .ios import _Collector, _lookup, _lookup_repo
from .ipa import _lib_stem

PBXPROJ_NAME = "project.pbxproj"
MAX_PBXPROJ_BYTES = 32 * 1024 * 1024
MAX_PBXPROJ_IN_DIR = 20


def pbxproj_kind(path: str | Path) -> str | None:
    return PBXPROJ_NAME if Path(path).name == PBXPROJ_NAME \
        else None


def _sniff_kind(path: Path) -> str | None:
    """改过名的 pbxproj 靠内容认：OpenStep plist 头 +
    objects 段。普通 plist（Info.plist 那种 XML）不抢。"""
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
    if "archiveVersion" in text and "objects" in text \
            and "PBX" in text:
        return PBXPROJ_NAME
    return None


def find_pbxproj_files(directory: str | Path) -> list[Path]:
    """目录里找 *.xcodeproj/project.pbxproj。工程通常在
    根目录或一两层子目录里，往下找四层。Pods/DerivedData/
    .build 里的是生成物，跳过。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"Pods", ".build", "DerivedData", "node_modules",
            ".git"}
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
            elif e.is_file() and e.name == PBXPROJ_NAME \
                    and cur.name.endswith(".xcodeproj"):
                found.append(e)
    return sorted(found)


# ---- OpenStep plist 小解析器 ----
# pbxproj 是老式 plist 文本：{ key = value; } / ( a, b ) /
# 裸字符串 / "带引号字符串"，外加 /* 注释 */。正则猜
# 嵌套结构迟早翻车，老老实实写个递归下降，几十行。

class _PbxError(ValueError):
    pass


def _tokenize(text: str):
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise _PbxError("unterminated comment")
            i = j + 2
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
        elif c in "{}()=;,":
            yield c
            i += 1
        elif c == '"':
            j = i + 1
            buf = []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    esc = text[j + 1]
                    buf.append({"n": "\n", "t": "\t",
                                "r": "\r"}.get(esc, esc))
                    j += 2
                else:
                    buf.append(text[j])
                    j += 1
            if j >= n:
                raise _PbxError("unterminated string")
            yield "".join(buf)
            i = j + 1
        else:
            j = i
            while j < n and not text[j].isspace() \
                    and text[j] not in '{}()=;,"' \
                    and not text.startswith("/*", j) \
                    and not text.startswith("//", j):
                j += 1
            yield text[i:j]
            i = j


def _parse_pbxproj(text: str) -> dict:
    tokens = list(_tokenize(text))
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take(expect=None):
        nonlocal pos
        tok = peek()
        if tok is None or (expect and tok != expect):
            raise _PbxError(f"expected {expect!r}, got {tok!r}")
        pos += 1
        return tok

    def value(depth=0):
        if depth > 100:
            raise _PbxError("nesting too deep")
        tok = peek()
        if tok == "{":
            take("{")
            out = {}
            while peek() != "}":
                if peek() is None:
                    raise _PbxError("unterminated dict")
                key = take()
                take("=")
                out[key] = value(depth + 1)
                take(";")
            take("}")
            return out
        if tok == "(":
            take("(")
            out = []
            while peek() != ")":
                if peek() is None:
                    raise _PbxError("unterminated list")
                out.append(value(depth + 1))
                if peek() == ",":
                    take(",")
            take(")")
            return out
        if tok is None or tok in ("}", ")", "=", ";", ","):
            raise _PbxError(f"unexpected {tok!r}")
        return take()

    doc = value()
    if not isinstance(doc, dict) \
            or not isinstance(doc.get("objects"), dict):
        raise _PbxError("no objects dict")
    return doc


def _owner_repo(url: str) -> str | None:
    """repositoryURL -> owner/repo。userinfo/query/fragment
    全剥掉，token 不许进证据。"""
    u = re.sub(r"^[A-Za-z][\w+.-]*://", "", url.strip())
    u = u.split("?", 1)[0].split("#", 1)[0]
    if "@" in u.split("/", 1)[0]:
        u = u.split("@", 1)[1]          # user:token@host/...
    u = re.sub(r"\.git/?$", "", u.rstrip("/"))
    parts = [x for x in u.split("/") if x]
    # scp 形 git@github.com:owner/repo 上面 @ 剥完剩
    # github.com:owner/repo，冒号换斜杠再分
    if len(parts) == 2 and ":" in parts[0]:
        parts = parts[0].split(":") + parts[1:]
    if len(parts) < 3:                  # host/owner/repo
        return None
    return "/".join(parts[-2:])


def _requirement(req) -> tuple[str, str | None]:
    """requirement dict -> (证据里的约束串, 确切版本)。"""
    if not isinstance(req, dict):
        return "", None
    kind = req.get("kind", "")
    if kind == "exactVersion" and req.get("version"):
        return f"@{req['version']}", req["version"]
    if kind in ("upToNextMajorVersion",
                "upToNextMinorVersion") \
            and req.get("minimumVersion"):
        return f"@{kind}:{req['minimumVersion']}", None
    if kind == "versionRange" and req.get("minimumVersion") \
            and req.get("maximumVersion"):
        return (f"@>={req['minimumVersion']},"
                f"<{req['maximumVersion']}"), None
    if kind == "branch" and req.get("branch"):
        return f"@branch:{req['branch']}", None
    if kind == "revision" and req.get("revision"):
        return f"@rev:{str(req['revision'])[:12]}", None
    return "", None


def _is_test_target(obj: dict) -> bool:
    ptype = str(obj.get("productType", ""))
    name = str(obj.get("name", ""))
    return "unit-test" in ptype or "ui-testing" in ptype \
        or name.endswith(("Tests", "Test", "UITests"))


def scan_pbxproj_detailed(path: str | Path,
                          sdks: list[dict]) -> ScanResult:
    p = Path(path)
    if p.is_dir() and p.name.endswith(".xcodeproj"):
        p = p / PBXPROJ_NAME
    if pbxproj_kind(p) is None and _sniff_kind(p) is None:
        raise ValueError(
            f"{p.name}: not a project.pbxproj "
            "(by name or content)")
    size = p.stat().st_size
    if size > MAX_PBXPROJ_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a "
            f"pbxproj (cap {MAX_PBXPROJ_BYTES}); "
            "refusing to parse")
    try:
        text = p.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(
            f"{p.name}: not valid UTF-8 text, doesn't look "
            "like a project.pbxproj") from None
    try:
        objects = _parse_pbxproj(text)["objects"]
    except _PbxError as e:
        raise ValueError(
            f"{p.name}: cannot parse pbxproj ({e}), "
            "doesn't look like a project.pbxproj") from None

    col = _Collector(sdks)
    by_isa: dict[str, dict[str, dict]] = {}
    for oid, obj in objects.items():
        if isinstance(obj, dict) and isinstance(
                obj.get("isa"), str):
            by_isa.setdefault(obj["isa"], {})[oid] = obj

    # target -> 它挂的 build phase / SPM product，
    # 分清 test target 独占的依赖
    phase_targets: dict[str, list[dict]] = {}
    product_targets: dict[str, list[dict]] = {}
    for target in by_isa.get("PBXNativeTarget", {}).values():
        for phase_id in target.get("buildPhases") or []:
            if isinstance(phase_id, str):
                phase_targets.setdefault(phase_id,
                                         []).append(target)
        for prod_id in target.get(
                "packageProductDependencies") or []:
            if isinstance(prod_id, str):
                product_targets.setdefault(prod_id,
                                           []).append(target)

    def test_only(targets) -> bool:
        return bool(targets) and all(
            _is_test_target(t) for t in targets)

    # ---- SPM package 引用 ----
    packages = {}
    for isa in ("XCRemoteSwiftPackageReference",
                "XCLocalSwiftPackageReference"):
        packages.update(by_isa.get(isa, {}))
    # product 依赖先认：productName 是最准的名字，
    # package 引用给约束。认过的 package 不再单独报，
    # 免得同一依赖两条证据刷屏
    claimed_packages = set()
    for prod_id, prod in by_isa.get(
            "XCSwiftPackageProductDependency", {}).items():
        product = prod.get("productName")
        if not isinstance(product, str) or not product:
            continue
        hit = _lookup(product)
        pkg = packages.get(prod.get("package") or "")
        constraint, version = "", None
        label = product
        if isinstance(pkg, dict):
            claimed_packages.add(prod.get("package"))
            constraint, version = _requirement(
                pkg.get("requirement"))
            url = pkg.get("repositoryURL")
            if isinstance(url, str):
                label = _owner_repo(url) or product
                if not hit:
                    hit = _lookup_repo(label)
            elif isinstance(pkg.get("relativePath"), str):
                constraint += " (path)"
        if not hit:
            continue
        if hit[1]:
            kind = "pbxproj-spm-shared"
        elif test_only(product_targets.get(prod_id)):
            kind = "pbxproj-spm-test"
            constraint += " (test target)"
        else:
            kind = "pbxproj-spm"
        col.add(hit, f"{kind}:{label}{constraint}", version)
    # 没被 product 引用的 package 引用（加了包还没挂
    # product，或者老工程只有引用）：靠仓库名认
    for pkg_id, pkg in packages.items():
        if pkg_id in claimed_packages:
            continue
        constraint, version = _requirement(
            pkg.get("requirement"))
        url = pkg.get("repositoryURL")
        rel = pkg.get("relativePath")
        if isinstance(url, str):
            label = _owner_repo(url)
            if not label:
                continue
            hit = _lookup_repo(label)
        elif isinstance(rel, str):
            label = rel.rstrip("/").rsplit("/", 1)[-1]
            hit = _lookup(label)
            constraint += " (path)"
            if not hit:
                col.warnings.append(
                    f"{p.name}：本地 SPM 包 {label} 名字对不上"
                    "数据集，认不出来——里面可能就是手动拖的 "
                    "SDK，自己核对。")
        else:
            continue
        if hit:
            kind = "pbxproj-spm-shared" if hit[1] \
                else "pbxproj-spm"
            col.add(hit, f"{kind}:{label}{constraint}",
                    version)

    # ---- framework / xcframework / .a 文件引用 ----
    # build file -> file ref，phase -> build files，
    # 推出这个引用到底挂没挂进某个 target
    buildfile_ref = {}
    weak_refs = set()
    for bf_id, bf in by_isa.get("PBXBuildFile", {}).items():
        ref = bf.get("fileRef")
        if isinstance(ref, str):
            buildfile_ref[bf_id] = ref
            settings = bf.get("settings")
            attrs = settings.get("ATTRIBUTES") \
                if isinstance(settings, dict) else None
            if isinstance(attrs, list) and "Weak" in attrs:
                weak_refs.add(ref)
    ref_targets: dict[str, list[dict]] = {}
    for isa in ("PBXFrameworksBuildPhase",
                "PBXCopyFilesBuildPhase"):
        for phase_id, phase in by_isa.get(isa, {}).items():
            for bf_id in phase.get("files") or []:
                ref = buildfile_ref.get(bf_id)
                if ref:
                    ref_targets.setdefault(ref, []).extend(
                        phase_targets.get(phase_id, []))
    for ref_id, ref in by_isa.get(
            "PBXFileReference", {}).items():
        raw = ref.get("path") or ref.get("name")
        if not isinstance(raw, str):
            continue
        base = raw.rstrip("/").rsplit("/", 1)[-1]
        m = re.fullmatch(r"(.+)\.(framework|xcframework|a|dylib)",
                         base, re.I)
        if not m:
            continue
        if ref.get("sourceTree") == "SDKROOT" \
                or "/System/Library/" in raw \
                or raw.startswith("System/Library/"):
            continue    # 系统 framework，不是第三方 SDK
        stem = _lib_stem(m.group(1)) \
            if m.group(2).lower() in ("a", "dylib") \
            else m.group(1)
        hit = _lookup(stem)
        if not hit:
            continue
        kind = "framework-shared" if hit[1] \
            else "framework-name"
        notes = []
        targets = ref_targets.get(ref_id)
        if not targets:
            notes.append("project reference only, "
                         "not in a build phase")
        elif test_only(targets):
            notes.append("test target")
        if ref_id in weak_refs:
            notes.append("weak-linked")
        ev = f"{kind}:{base}"
        if notes:
            ev += f" ({'; '.join(notes)})"
        col.add(hit, ev, None)
    return col.result()


def scan_pbxproj(path: str | Path,
                 sdks: list[dict]) -> MatchList:
    result = scan_pbxproj_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
