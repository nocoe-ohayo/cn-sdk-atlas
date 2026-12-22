"""源码 AndroidManifest.xml 扫描。

以前 Android 这边要么扫打好的 apk，要么扫依赖清单。
工程源码里现成躺着的 src/main/AndroidManifest.xml 反而
扫不了，丢进去会掉到 apk 扫描报个怪错。其实不少 SDK
的集成痕迹就写在它里面：service/receiver/provider 的
类名是 SDK 的包名，meta-data 里是 JPUSH_APPKEY 这种
key，权限也明明白白列着。打包前、只拿到源码、CI 里
还没构建，都能先对一遍。

    cn-sdk-atlas scan app/src/main/AndroidManifest.xml
    cn-sdk-atlas scan my-app/   # 目录里各模块/flavor 的
                                # manifest 跟清单合并扫

丑话三句。第一，这是源码 manifest，不是构建时合并完
的那份。依赖库 aar 里带进来的组件和权限不在里面，
没扫到不等于没接；反过来组件声明留着、依赖早删了的
残留条目也会报，所以组件类名单独出现只给 medium，
跟 meta-key 双证据才 high。第二，tools:node="remove"
的条目是明确要删掉的，不算证据；<queries> 里查别人
app 的包名也不是集成，不认。instrumentation 是测试
入口，不算。第三，flavor 的 manifest 是叠加关系，
扫目录把几份并起来看，某个 flavor 删掉的组件在
main 里还留着就会照样报，哪个 flavor 出货自己对。
"""

import re
from collections import Counter
from pathlib import Path

from .detector import (MatchList, ScanResult, _Warnings,
                       _build_matches, _is_android_ns,
                       _placement_ok, _resolve_class, _xml_attr)

MANIFEST_NAME = "AndroidManifest.xml"
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_MANIFESTS_IN_DIR = 20

_COMPONENT_TAGS = {"activity", "activity-alias", "service",
                   "receiver", "provider", "application"}
_PERMISSION_TAGS = {"uses-permission",
                    "uses-permission-sdk-23"}


def manifest_kind(path: str | Path) -> str | None:
    return MANIFEST_NAME if Path(path).name == MANIFEST_NAME \
        else None


def _sniff_kind(path: Path) -> str | None:
    """改过名的源码 manifest 靠内容认：根元素是 manifest
    且带 android 命名空间。pom.xml 根元素是 project，
    不会抢。二进制 AXML 不认，那是包里的，扫 apk 本体。"""
    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return None
    if head.startswith(b"PK\x03\x04") or \
            head[:4] == b"\x03\x00\x08\x00":
        return None
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return None
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"<\?.*?\?>", "", text, flags=re.S)
    if re.search(r"<manifest\b[^>]*"
                 r"schemas\.android\.com/apk/res/android",
                 text):
        return MANIFEST_NAME
    return None


def find_manifest_files(directory: str | Path) -> list[Path]:
    """目录里找源码 manifest。app/src/main/ 埋得不深，
    往下找六层够模块套模块了。build/ 里的是合并产物
    （可能是旧构建剩下的，跟 mapping 一个毛病），跳过；
    androidTest/test 的 manifest 是测试的，不进上架包，
    也跳过。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"Pods", ".build", "DerivedData", "node_modules",
            ".git", "build", "androidTest", "test"}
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
            elif e.is_file() and e.name == MANIFEST_NAME:
                found.append(e)
    return sorted(found)


def _parse_source_manifest(text: str):
    """源码 manifest -> (meta, components, disabled, perms,
    removed)。components 是解析完相对名的类名集合，
    disabled 是其中 android:enabled="false" 的那批，
    removed 是 tools:node="remove" 删掉的条目名（组件
    类名/meta-key/权限混一起，只用来提醒）。

    跟 detector._parse_plain_manifest 一个口径（注释剥掉、
    命名空间认 URI 不认字面前缀、挂错父元素不算），多认
    tools:node 和 enabled——源码里这两个是真会出现的，
    apk 里合并完早就没了。"""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"<!\[CDATA\[.*?\]\]>", "", text, flags=re.S)
    text = re.sub(r"<\?.*?\?>", "", text, flags=re.S)
    text = re.sub(r"<!DOCTYPE(?:[^>\[]|\[.*?\])*>", "",
                  text, flags=re.S)
    meta, comps, disabled, perms, removed = \
        set(), set(), set(), set(), set()
    pkg = ""
    saw_root = False
    stack = []
    stack_tags: Counter = Counter()
    for m in re.finditer(
            r"<(/?)([A-Za-z_][\w:.-]*)"
            r"((?:[^>\"'<]|\"[^\"]*\"|'[^']*')*?)(/?)>",
            text):
        closing, tag, attrs, self_closing = m.groups()
        if closing:
            if stack_tags.get(tag):
                while stack and stack[-1][0] != tag:
                    stack_tags[stack.pop()[0]] -= 1
                stack_tags[stack.pop()[0]] -= 1
            continue
        parent_tag, parent_ok, parent_ns, parent_prefixes = \
            stack[-1] if stack else (None, True, "", {})
        default_ns = _xml_attr(attrs, "xmlns")
        if default_ns is None:
            default_ns = parent_ns
        prefixes = dict(parent_prefixes)
        for pm in re.finditer(
                r"(?<![\w:.-])xmlns:([A-Za-z_][\w.-]*)\s*=\s*"
                r"(?:\"([^\"]*)\"|'([^']*)')", attrs):
            prefixes[pm.group(1)] = pm.group(2) \
                if pm.group(2) is not None else pm.group(3)
        android_prefixes = [pfx for pfx, uri in prefixes.items()
                            if _is_android_ns(uri)]
        tools_prefixes = [
            pfx for pfx, uri in prefixes.items()
            if uri.rstrip("/").endswith("schemas.android.com/tools")]
        ns_ok = ":" not in tag and (not default_ns
                                    or _is_android_ns(default_ns))
        ok = ns_ok and _placement_ok(tag, parent_tag, parent_ok,
                                     not stack)
        if not stack and tag == "manifest" and ns_ok:
            saw_root = True

        def ns_attr(local, pfxs, fallback,
                    attrs=attrs, prefixes=prefixes):
            names = [f"{pfx}:{local}" for pfx in pfxs]
            if fallback not in prefixes and not pfxs:
                # 没声明前缀的手写 manifest，以前认字面写法，
                # 现在也别突然不认；声明了但绑错 URI 的不走
                names.append(f"{fallback}:{local}")
            for attr in names:
                val = _xml_attr(attrs, attr)
                if val:
                    return val
            return None

        if ok:
            node = ns_attr("node", tools_prefixes, "tools")
            is_remove = (node or "").strip() == "remove"
            if tag == "manifest":
                pkg = _xml_attr(attrs, "package") or pkg
            elif tag == "meta-data":
                name = ns_attr("name", android_prefixes,
                               "android")
                if name:
                    (removed if is_remove else meta).add(name)
            elif tag in _PERMISSION_TAGS:
                name = ns_attr("name", android_prefixes,
                               "android")
                if name:
                    (removed if is_remove else perms).add(name)
            elif tag in _COMPONENT_TAGS:
                enabled = ns_attr("enabled", android_prefixes,
                                  "android")
                for local in ("name", "targetActivity"):
                    name = ns_attr(local, android_prefixes,
                                   "android")
                    if not name:
                        continue
                    if is_remove:
                        removed.add(name)
                    else:
                        comps.add(name)
                        if (enabled or "").strip().lower() \
                                == "false":
                            disabled.add(name)
            # instrumentation 不收：测试入口，不进上架包。
            # queries/package 不收：查别人 app 在不在，
            # 不是把人家 SDK 接进来了。
        if not self_closing:
            stack.append((tag, ok, default_ns, prefixes))
            stack_tags[tag] += 1
    if not saw_root:
        return None
    resolve = lambda names: {_resolve_class(c, pkg)
                             for c in names}  # noqa: E731
    return meta, resolve(comps), resolve(disabled), perms, \
        removed


def scan_manifest_detailed(path: str | Path,
                           sdks: list[dict]) -> ScanResult:
    p = Path(path)
    if manifest_kind(p) is None and _sniff_kind(p) is None:
        raise ValueError(
            f"{p.name}: not an AndroidManifest.xml "
            "(by name or content)")
    size = p.stat().st_size
    if size > MAX_MANIFEST_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a source "
            f"manifest (cap {MAX_MANIFEST_BYTES}); "
            "refusing to parse")
    raw = p.read_bytes()
    if raw[:4] == b"\x03\x00\x08\x00":
        raise ValueError(
            f"{p.name} is binary AXML (from inside a built "
            "package) — scan the .apk/.aab itself instead. "
            "这是包里的二进制 manifest，扫 apk 本体")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(
            f"{p.name}: not valid UTF-8 text, doesn't look "
            "like a source AndroidManifest.xml") from None
    parsed = _parse_source_manifest(text)
    if parsed is None:
        raise ValueError(
            f"{p.name}: no <manifest> root element, doesn't "
            "look like an AndroidManifest.xml")
    meta, comps, disabled, perms, removed = parsed
    warnings = _Warnings()
    warnings.append(
        "这是源码 AndroidManifest.xml，不是构建合并后的"
        "那份：依赖库 aar 带进来的组件/权限不在里面，"
        "没扫到不等于没接；组件声明也可能是依赖删了"
        "之后留下的残留，单独出现只给 medium。")
    if removed:
        warnings.append(
            f"{len(removed)} 个条目带 tools:node=\"remove\""
            "已按删除处理、不计证据；扫目录合并多份 "
            "manifest 时，别的 flavor/main 里还留着的"
            "同名条目照样会报，自己对出货的是哪份。")
    matches = _build_matches(sdks, [], [], meta, comps, set())
    # 证据标清来源：类名是源码里声明的，没见过 dex，
    # 别冒充 manifest-class 那种包内实锤
    for m in matches:
        renamed = []
        for e in m.evidence:
            if e.startswith("manifest-class:"):
                prefix = e[len("manifest-class:"):]
                e = f"manifest-src-class:{prefix}"
                under = [c for c in comps
                         if c == prefix
                         or c.startswith(prefix + ".")]
                if under and all(c in disabled for c in under):
                    e += " (android:enabled=false)"
            renamed.append(e)
        m.evidence = renamed
    matches.sort(key=lambda m: (m.sdk["category"],
                                m.sdk["id"]))
    return ScanResult(
        matches=matches, warnings=warnings.finish(),
        unknown_prefixes=[], unknown_known=False,
        permissions=sorted(perms), permissions_known=True,
        kind="manifest")


def scan_manifest(path: str | Path,
                  sdks: list[dict]) -> MatchList:
    result = scan_manifest_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
