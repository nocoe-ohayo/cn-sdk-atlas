"""Bazel 工程 Maven 依赖扫描。

用 Bazel 构建 Android 的工程，依赖不在 Gradle 里，
在 MODULE.bazel / WORKSPACE 的 maven_install 声明里，
解析完的钉版结果在 maven_install.json。以前丢进来
只能报错。这三份认坐标的口径跟 Gradle 一样：手攒的
精确坐标表 + groupId 是包名前缀那条规则，复用
gradle.py 的，不另攒一份。

    cn-sdk-atlas scan maven_install.json   # 钉版结果，最硬
    cn-sdk-atlas scan MODULE.bazel
    cn-sdk-atlas scan WORKSPACE.bazel     # WORKSPACE 也行
    cn-sdk-atlas scan my-app/             # 目录里跟其它清单合并

丑话三句。第一，maven_install 是整个仓库共用的一份
依赖池，testonly 目标用的、别的平台用的都在里面，
分不清哪个进了上架包，申报前自己对；maven_install.json
里还有传递依赖，跟 gradle.lockfile 一个性质。第二，
BUILD 文件里的 @maven//:cn_jiguang_sdk_jpush 这种
label 不认——下划线拼的坐标拆不回去，猜错就是误报。
http_archive 直接拉的 aar 也不认，URL 不进证据。
第三，artifacts 列表里拼变量、拼别的列表的，静态
解析不出来，会警告计数，不装看全了。
excluded_artifacts 里的是明确排除的，不算。
"""

import json
import re
from pathlib import Path

from .detector import MatchList, ScanResult
from .gradle import _DepCollector

BAZEL_NAMES = ("maven_install.json", "MODULE.bazel",
               "WORKSPACE.bazel", "WORKSPACE")
MAX_BAZEL_BYTES = 32 * 1024 * 1024
MAX_BAZEL_FILES_IN_DIR = 20

_COORD_STR = re.compile(
    r"^([\w.-]+):([\w.-]+)(?::([\w.+-]+))?(?::([\w.+-]+))?"
    r"(?::([\w.+-]+))?$")


def bazel_kind(path: str | Path) -> str | None:
    name = Path(path).name
    return name if name in BAZEL_NAMES else None


def _sniff_kind(path: Path) -> str | None:
    """改过名的 maven_install.json 靠内容认：JSON 里有
    artifacts/dependency_tree。MODULE/WORKSPACE 改了名
    不猜，Starlark 长得都差不多。"""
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
    if text.lstrip().startswith("{") and (
            '"artifacts"' in text
            or '"dependency_tree"' in text):
        return "maven_install.json"
    return None


def find_bazel_files(directory: str | Path) -> list[Path]:
    """目录里找 Bazel 依赖文件。MODULE/WORKSPACE 在根
    目录，maven_install.json 可能在 third_party 底下，
    往下找三层。bazel-out 是构建产物，跳过。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"Pods", ".build", "DerivedData", "node_modules",
            ".git", "bazel-out", "bazel-bin", "bazel-testlogs"}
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
                if e.name not in skip and depth < 3:
                    stack.append((e, depth + 1))
            elif e.is_file() and e.name in BAZEL_NAMES:
                found.append(e)
    return sorted(found)


def _add_coord_str(col: _DepCollector, coord: str) -> bool:
    """'g:a:v' / 'g:a:jar:v' / 'g:a' -> collector。
    长得不像坐标返回 False。"""
    m = _COORD_STR.match(coord.strip())
    if not m:
        return False
    group, artifact = m.group(1), m.group(2)
    rest = [g for g in m.groups()[2:] if g]
    version = None
    if rest:
        if rest[0] in ("jar", "aar", "pom") and len(rest) > 1:
            version = rest[1]
        else:
            version = rest[0]
    col.add_coord(group, artifact, version, source="bazel")
    return True


def _parse_maven_install_json(text: str, col: _DepCollector,
                              name: str):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        raise ValueError(
            f"{name}: not valid JSON, doesn't look like "
            "maven_install.json") from None
    if not isinstance(doc, dict):
        raise ValueError(
            f"{name}: doesn't look like maven_install.json")
    artifacts = doc.get("artifacts")
    if isinstance(artifacts, dict):
        # 新格式：{"g:a": {"version": "1.0", ...}}
        for coord, info in artifacts.items():
            version = info.get("version") \
                if isinstance(info, dict) else None
            parts = coord.split(":")
            if len(parts) >= 2:
                col.add_coord(parts[0], parts[1],
                              version if isinstance(
                                  version, str) else None,
                              source="bazel")
        return
    tree = doc.get("dependency_tree")
    if isinstance(tree, dict) and isinstance(
            tree.get("dependencies"), list):
        # 老格式：dependency_tree.dependencies[].coord = g:a:v
        seen = set()
        stack = list(tree["dependencies"])
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            coord = node.get("coord")
            if isinstance(coord, str) and coord not in seen:
                seen.add(coord)
                _add_coord_str(col, coord)
            deps = node.get("dependencies")
            if isinstance(deps, list):
                stack.extend(deps)
        return
    raise ValueError(
        f"{name}: no artifacts/dependency_tree, doesn't "
        "look like maven_install.json")


def _strip_starlark_comments(text: str) -> str:
    """剥 # 注释，字符串里的 # 不动（URL 里有）。"""
    out = []
    for line in text.splitlines():
        buf, quote = [], None
        i = 0
        while i < len(line):
            c = line[i]
            if quote:
                buf.append(c)
                if c == "\\" and i + 1 < len(line):
                    buf.append(line[i + 1])
                    i += 2
                    continue
                if c == quote:
                    quote = None
            elif c in "\"'":
                quote = c
                buf.append(c)
            elif c == "#":
                break
            else:
                buf.append(c)
            i += 1
        out.append("".join(buf))
    return "\n".join(out)


def _balanced_span(text: str, start: int, open_c: str,
                   close_c: str):
    """-> (括号内文本, 闭括号下标) 或 None。"""
    depth, quote, i = 0, None, start
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return text[start + 1:i], i
        i += 1
    return None


def _balanced(text: str, start: int, open_c: str,
              close_c: str) -> str | None:
    span = _balanced_span(text, start, open_c, close_c)
    return span[0] if span else None


def _parse_starlark(text: str, col: _DepCollector, name: str):
    cleaned = _strip_starlark_comments(text)
    found = 0
    # artifacts = [ "g:a:v", maven.artifact(...), VAR ]
    # excluded_artifacts 的 \b 挡在外面，不会误认
    for m in re.finditer(r"\bartifacts\s*=\s*\[", cleaned):
        span = _balanced_span(cleaned, m.end() - 1, "[", "]")
        if span is None:
            continue
        body, close_idx = span
        # ] + EXTRA_ARTIFACTS 这种列表外拼接也算没解析
        tail = cleaned[close_idx + 1:close_idx + 200]
        concat = re.match(
            r"\s*\+\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)",
            tail)
        if concat:
            col.unresolved += 1
        # maven.artifact(group=..., artifact=..., version=...)
        for call in re.finditer(r"maven\.artifact\s*\(", body):
            inner = _balanced(body, call.end() - 1, "(", ")")
            if inner is None:
                continue
            kw = dict(re.findall(
                r"\b(group|artifact|version)\s*=\s*"
                r"[\"']([^\"']*)[\"']", inner))
            if kw.get("group") and kw.get("artifact"):
                col.add_coord(kw["group"], kw["artifact"],
                              kw.get("version"),
                              source="bazel")
                found += 1
        body = re.sub(r"maven\.artifact\s*\((?:[^()]|\([^()]*\))*\)",
                      "", body)
        for s in re.findall(r"[\"']([^\"']+)[\"']", body):
            if _add_coord_str(col, s):
                found += 1
        # 列表里拼的变量/别的列表，静态解析不出来
        rest = re.sub(r"[\"'][^\"']*[\"']", "", body)
        col.unresolved += len(re.findall(
            r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?\b", rest))
    if not found and "maven_install" not in cleaned \
            and "maven.install" not in cleaned:
        raise ValueError(
            f"{name}: no maven_install/maven.install "
            "artifacts, doesn't look like a Bazel "
            "dependency declaration")


def scan_bazel_detailed(path: str | Path,
                        sdks: list[dict]) -> ScanResult:
    p = Path(path)
    kind = bazel_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not a maven_install.json / "
            "MODULE.bazel / WORKSPACE(.bazel) "
            "(by name or content)")
    size = p.stat().st_size
    if size > MAX_BAZEL_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a "
            f"Bazel dependency file (cap {MAX_BAZEL_BYTES}); "
            "refusing to parse")
    try:
        text = p.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(
            f"{p.name}: not valid UTF-8 text, doesn't look "
            "like a Bazel dependency file") from None
    col = _DepCollector(sdks)
    if kind == "maven_install.json":
        _parse_maven_install_json(text, col, p.name)
    else:
        _parse_starlark(text, col, p.name)
    col.flush_warnings()
    result = col.inner.result()
    result.warnings.append(
        "maven_install 是整个 Bazel 仓库共用的依赖池："
        "testonly 目标、别的平台用的都在里面，"
        "maven_install.json 里还有传递依赖，分不清哪个"
        "进了上架包，申报前自己对。")
    return result


def scan_bazel(path: str | Path,
               sdks: list[dict]) -> MatchList:
    result = scan_bazel_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
