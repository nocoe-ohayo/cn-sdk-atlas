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
