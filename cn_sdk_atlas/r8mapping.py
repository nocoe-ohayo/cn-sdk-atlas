"""R8/ProGuard 的 mapping.txt / seeds.txt 扫描。

混淆过的包是这工具的瞎区：只有包名前缀指纹的那批 SDK，
dex 类名一搅就整片漏报。README 里丑话说了很久，没招。

其实招在构建产物里躺着。release 构建的
build/outputs/mapping/<flavor>/mapping.txt 里写着
原始类名 -> 混淆名，混淆前叫什么一清二楚。拿它对包名
前缀，瞎区直接亮了。seeds.txt 是被 keep 住的入口类
清单，原始名也在，顺手一起认。

    cn-sdk-atlas scan build/outputs/mapping/release/mapping.txt
    cn-sdk-atlas scan seeds.txt
    cn-sdk-atlas scan my-app/   # 目录里 mapping 也合并扫

丑话三句。第一，mapping 里只有被改名的类。-keep 保住
原名的不在里面（它没被改，mapping 没必要记），所以
没扫到不等于没接，扫到的才是实锤。第二，mapping 必须
跟要申报的那个包同一次构建。拿上个版本的、别的 flavor
的 mapping 对账，对出来的是假账，工具分不出来，自己对。
第三，usage.txt 不扫。那是被 shrink 删掉的类清单，
里面的 SDK 恰恰是没进包的，扫它等于把结论反过来，
直接报错说清。
"""

import re
from pathlib import Path

from .detector import (MatchList, ScanResult, _Warnings,
                       _build_matches, _unknown_prefixes)

MAPPING_NAMES = ("mapping.txt", "seeds.txt", "usage.txt")
MAX_MAPPING_BYTES = 128 * 1024 * 1024
MAX_MAPPING_FILES_IN_DIR = 20
# 类行数封顶：真 mapping 几十万行到头了，几百万行的是
# 拿错文件了，别把内存吃光
MAX_CLASS_LINES = 2_000_000

# mapping 类行：顶格，原始名 -> 混淆名:
# 成员行是缩进的，不认——成员的类就是它上面那行类行，
# 重复数没意义，字段类型里还混着别的类名，认了是误报
_CLASS_LINE = re.compile(
    r"^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)"
    r"\s+->\s+[^:\s]+:\s*$")
# seeds 行：类名本身，或者 类名: 成员签名
_SEED_LINE = re.compile(
    r"^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+)"
    r"(?::|\s|$)")


def mapping_kind(path: str | Path) -> str | None:
    """靠文件名认。usage.txt 也认出来，认出来是为了
    明确拒绝它，不是为了扫它。"""
    name = Path(path).name
    return name if name in MAPPING_NAMES else None


def _sniff_kind(path: Path) -> str | None:
    """改过名的 mapping 靠内容认：头 64KB 里有几行
    长得像类映射行。seeds 改了名认不出——它就是一串
    类名，跟申报清单长一个样，猜了会误认。"""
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
    hits = sum(1 for ln in text.splitlines()
               if _CLASS_LINE.match(ln))
    return "mapping.txt" if hits >= 5 else None


def find_mapping_files(directory: str | Path) -> list[Path]:
    """目录里找 mapping/seeds。它们在
    build/outputs/mapping/<flavor>/ 底下，比清单埋得深，
    所以往下找六层，build/ 不能跳——跳了就找不着了。
    usage.txt 不收，理由见模块头。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"Pods", ".build", "DerivedData",
            "node_modules", ".git"}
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
            elif e.is_file() and e.name in (
                    "mapping.txt", "seeds.txt"):
                found.append(e)
    return sorted(found)


def _read_classes(p: Path, kind: str):
    """流式读，攒原始类名（斜杠形，跟 dex 描述符一个
    口径，后面 _build_matches/_unknown_prefixes 直接用）。
    返回 (descriptors, 跳过的怪行数)。"""
    size = p.stat().st_size
    if size > MAX_MAPPING_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a "
            f"mapping file (cap {MAX_MAPPING_BYTES}); "
            "refusing to parse")
    pattern = _CLASS_LINE if kind == "mapping.txt" \
        else _SEED_LINE
    descriptors: set[str] = set()
    skipped = 0
    try:
        with open(p, encoding="utf-8") as f:
            for line in f:
                if not line.strip() or line.startswith("#"):
                    continue
                if line[0].isspace():
                    continue  # 成员行，类在上面那行
                m = pattern.match(line.rstrip("\n"))
                if m:
                    descriptors.add(
                        m.group(1).replace(".", "/"))
                    if len(descriptors) > MAX_CLASS_LINES:
                        raise ValueError(
                            f"{p.name}: over "
                            f"{MAX_CLASS_LINES} classes, "
                            "doesn't look like a mapping file")
                else:
                    skipped += 1
    except UnicodeDecodeError:
        raise ValueError(
            f"{p.name}: not valid UTF-8 text, doesn't "
            f"look like {kind}") from None
    return descriptors, skipped


def scan_mapping_detailed(path: str | Path,
                          sdks: list[dict]) -> ScanResult:
    p = Path(path)
    kind = mapping_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not a mapping.txt / seeds.txt "
            "(by name or content)")
    if kind == "usage.txt":
        raise ValueError(
            "usage.txt lists classes R8/ProGuard REMOVED "
            "by shrinking — SDKs in it did not ship. "
            "Scan mapping.txt from the same build "
            "instead. usage.txt 是被删掉的类，里面的 "
            "SDK 没进包，别拿它申报，扫同一次构建的 "
            "mapping.txt")
    descriptors, skipped = _read_classes(p, kind)
    if not descriptors:
        raise ValueError(
            f"{p.name}: no class lines found, doesn't "
            f"look like {kind}")
    warnings = _Warnings()
    if skipped:
        warnings.append(
            f"{p.name}：{skipped} 行顶格内容认不出来"
            "已跳过，文件可能不是标准 mapping/seeds，"
            "结果可能不完整。unparsed lines skipped")
    matches = _build_matches(sdks, sorted(descriptors),
                             [], set(), [], set())
    # 证据标清来源：类名是 mapping/seeds 里写的原始名，
    # 不是 dex 里定义的，别冒充包名实锤的出处
    tag = "mapping" if kind == "mapping.txt" else "seeds"
    for m in matches:
        m.evidence = [
            f"{tag}:{e[len('package:'):]}"
            if e.startswith("package:") else e
            for e in m.evidence]
    matches.sort(key=lambda m: (m.sdk["category"],
                                m.sdk["id"]))
    return ScanResult(
        matches=matches, warnings=warnings.finish(),
        unknown_prefixes=_unknown_prefixes(
            sorted(descriptors), sdks),
        permissions_known=False, kind="mapping")


def scan_mapping(path: str | Path,
                 sdks: list[dict]) -> MatchList:
    result = scan_mapping_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)


# ---- ProGuard/R8 keep 规则：*.pro ----
#
# mapping 是构建后才有的。打包前工程里现成躺着另一份
# 原始类名清单：proguard-rules.pro / consumer-rules.pro。
# 厂商接入文档第一步往往就是「把这几行 keep 规则贴
# 进去」，规则里写着 SDK 的包名。还没打包、mapping
# 还没生成时，扫它能先知道大概接了谁。
#
# 丑话比 mapping 多一句：keep 规则是人手贴的。SDK
# 删了规则没删、模板工程自带的、照文档预先贴了还没
# 接的，都会报。所以单独一条 keep 只给 medium，跟
# 依赖清单/manifest 双证据才 high。-dontwarn 那种
# 只是压警告的更弱，单独 medium、不帮别人凑 high。
# com.umeng.** 这种太宽的规则分不清统计/推送/分享
# 哪个产品，命中的几个都只给 low 候选，不替人猜。
# 成员块 { ... } 里面的字段/方法类型不认，那是引用
# 不是集成，认了误报一片。

MAX_KEEP_BYTES = 8 * 1024 * 1024
MAX_KEEP_FILES_IN_DIR = 40

_KEEP_STRONG = {
    "-keep", "-keepclassmembers", "-keepclasseswithmembers",
    "-keepclasseswithmembernames", "-keepnames",
    "-keepclassmembernames",
}
_KEEP_WEAK = {"-dontwarn", "-dontnote", "-if"}
# class spec 里的修饰词和类型词，跳过它们找类名模式
_SPEC_WORDS = {
    "public", "private", "protected", "static", "final",
    "abstract", "class", "interface", "enum", "@interface",
    # -keep,allowshrinking / -keepclasseswithmembers,
    # includedescriptorclasses 的标志词，不是类名
    "allowshrinking", "allowoptimization", "allowobfuscation",
    "includedescriptorclasses",
}
_PATTERN = re.compile(
    r"^[A-Za-z_$*][\w$*]*(?:\.[A-Za-z_$*][\w$*]*)*$")


def keep_kind(path: str | Path) -> str | None:
    """靠文件名认：*.pro 和 proguard*.txt。"""
    name = Path(path).name.lower()
    if name.endswith(".pro"):
        return "keep"
    if "proguard" in name and name.endswith(".txt"):
        return "keep"
    return None


def _sniff_keep_kind(path: Path) -> str | None:
    """改过名的规则文件靠内容认：有 -keep/-dontwarn
    开头的行。普通 txt 别误认。"""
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
    hits = sum(1 for ln in text.splitlines()
               if ln.strip().split(None, 1)
               and ln.strip().split(None, 1)[0]
               in _KEEP_STRONG | _KEEP_WEAK)
    return "keep" if hits >= 2 else None


def find_keep_files(directory: str | Path) -> list[Path]:
    """目录里找 *.pro。build/ 里的是合并产物和旧构建
    剩下的，跳过——源码这份在 app/ 和各模块根目录。
    单独把 build 里的文件丢给 scan 还是能扫。"""
    root = Path(directory)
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
                if e.name not in skip and depth < 6:
                    stack.append((e, depth + 1))
            elif e.is_file() and keep_kind(e):
                found.append(e)
    return sorted(found)


def _keep_statements(text: str):
    """规则文本 -> [(选项, 类名模式)]。处理注释、续行、
    成员块。extends/implements 后面的类型也算一条，
    继承了 SDK 的类就是接了。"""
    # 去注释：类名模式里没有 #，整行和行尾的都切掉
    lines = []
    for ln in text.splitlines():
        ln = ln.split("#", 1)[0].rstrip()
        if ln.endswith("\\"):
            # 续行直接拼，类名被拆在两行也能接上；
            # 需要空格的地方作者自己会留
            lines.append(ln[:-1])
        else:
            lines.append(ln + "\n")
    text = "".join(lines)
    out = []
    # 按顶层语句切：成员块 { ... } 整块跳过，块前面的
    # class spec 才是证据
    i, n = 0, len(text)
    while i < n:
        m = re.compile(r"-(keep\w*|dontwarn|dontnote|if)\b") \
            .search(text, i)
        if not m:
            break
        option = "-" + m.group(1)
        if option not in _KEEP_STRONG | _KEEP_WEAK:
            i = m.end()
            continue
        # 语句到成员块 {、下一条选项或文件尾为止。
        # class spec 可以跨行（-keep class 换行写类名、
        # implements 换行），只认一行会整条漏掉。
        stop = re.search(
            r"\{|\s-(?:keep\w*|dontwarn|dontnote|if)\b"
            r"|(?m:^[ \t]*-\w)", text[m.end():])
        end = m.end() + stop.start() if stop else n
        spec = text[m.end():end]
        # 跳过成员块（花括号配平）
        if end < n and text[end] == "{":
            depth = 0
            while end < n:
                if text[end] == "{":
                    depth += 1
                elif text[end] == "}":
                    depth -= 1
                    if depth == 0:
                        end += 1
                        break
                end += 1
        i = end
        tokens = [t.strip(",") for t in spec.split()]
        patterns = []
        # 状态：先找类名模式，找到后只认 extends/
        # implements 后面的类型，其余 token（成员签名
        # 之类）不收，引用不是集成
        state = "class"
        for tok in tokens:
            if tok in ("extends", "implements"):
                state = "super"
                continue
            if tok in _SPEC_WORDS or tok.startswith("@"):
                continue
            if tok.startswith("!"):
                if tok[1:] in _SPEC_WORDS:
                    continue  # !public 是修饰词否定，不是类名
                if state == "class":
                    state = "done"
                continue  # 否定模式不是集成证据
            if not _PATTERN.match(tok):
                continue
            if state == "class":
                patterns.append(tok)
                state = "done"
            elif state == "super":
                # implements 后面可以跟一串接口，逗号分隔，
                # 都收，别只认第一个
                patterns.append(tok)
        for pat in patterns:
            out.append((option, pat))
    return out


def _literal_prefix(pattern: str) -> str:
    """模式的实义前缀：第一个带通配的段之前。
    com.umeng.analytics.** -> com.umeng.analytics；
    com.umeng.** -> com.umeng；**.R$* -> 空。"""
    parts = []
    for seg in pattern.split("."):
        if "*" in seg or "?" in seg:
            break
        parts.append(seg)
    return ".".join(parts)


def scan_keep_rules_detailed(path: str | Path,
                             sdks: list[dict]) -> ScanResult:
    from .detector import Match
    p = Path(path)
    if not keep_kind(p) and not _sniff_keep_kind(p):
        raise ValueError(
            f"{p.name}: not a ProGuard/R8 rules file "
            "(*.pro / proguard*.txt, by name or content)")
    size = p.stat().st_size
    if size > MAX_KEEP_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a "
            f"keep-rules file (cap {MAX_KEEP_BYTES})")
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise ValueError(
            f"{p.name}: not valid UTF-8 text, doesn't "
            "look like keep rules") from None
    statements = _keep_statements(text)
    if not statements:
        raise ValueError(
            f"{p.name}: no -keep/-dontwarn rules found, "
            "doesn't look like a ProGuard/R8 rules file")
    evidence: dict[str, list[str]] = {}
    broad = 0
    for option, pattern in statements:
        literal = _literal_prefix(pattern)
        if not literal or "." not in literal:
            continue  # **.R$*、* 这种全通配，谁都不指向
        exact = [s for s in sdks
                 for pre in s["package_prefixes"]
                 if literal == pre
                 or literal.startswith(pre + ".")
                 or literal.startswith(pre + "$")]
        if exact:
            kind = "keep" if option in _KEEP_STRONG \
                else "keep-warn"
            for s in exact:
                ev = f"{kind}:{pattern}"
                if ev not in evidence.setdefault(s["id"], []):
                    evidence[s["id"]].append(ev)
            continue
        # 规则比产品前缀还宽（com.umeng.**）：底下几个
        # 产品分不清。只有一个就报它，多个全给 low 候选
        under = [s for s in sdks
                 for pre in s["package_prefixes"]
                 if pre.startswith(literal + ".")]
        # 同一 SDK 多条前缀命中只算一个
        under = list({s["id"]: s for s in under}.values())
        if len(under) == 1:
            # -dontwarn cn.jpush.** 这种宽一层但只指向
            # 一家的，以前直接丢；跟精确模式一个口径
            # 给 keep-warn，别时有时无
            kind = "keep" if option in _KEEP_STRONG \
                else "keep-warn"
            ev = f"{kind}:{pattern}"
            if ev not in evidence.setdefault(under[0]["id"], []):
                evidence[under[0]["id"]].append(ev)
        elif len(under) > 1:
            broad += 1
            for s in under:
                ev = f"keep-shared:{pattern}"
                if ev not in evidence.setdefault(s["id"], []):
                    evidence[s["id"]].append(ev)
    by_id = {s["id"]: s for s in sdks}
    matches = [Match(sdk=by_id[sid], evidence=evs)
               for sid, evs in evidence.items()
               if sid in by_id]
    matches.sort(key=lambda m: (m.sdk["category"],
                                m.sdk["id"]))
    warnings = _Warnings()
    if broad:
        warnings.append(
            f"{p.name}：{broad} 条 keep 规则太宽"
            "（com.umeng.** 这种），底下几个产品分不清，"
            "只给 low 候选，确认接的是哪个再申报。")
    if not matches:
        warnings.append(
            f"{p.name}：keep 规则里没认出已知 SDK。规则"
            "是人手贴的，没写规则不等于没接，写了也可能"
            "是删 SDK 后剩下的，结合依赖清单看。")
    return ScanResult(
        matches=matches, warnings=warnings.finish(),
        permissions_known=False, kind="keep")


def scan_keep_rules(path: str | Path,
                    sdks: list[dict]) -> MatchList:
    result = scan_keep_rules_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
