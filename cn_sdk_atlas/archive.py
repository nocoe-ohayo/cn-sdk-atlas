"""本地 .aar / .jar 扫描：依赖清单认不出的那批，打开本体看。

上一轮扫 Gradle/Maven 清单时丑话说得很清楚：本地 aar/jar
（implementation files('libs/xxx.aar')、flatDir、手动拖进
工程的）清单里只有文件名，认不出来。厂商官网下载的 SDK
包、聚合广告那种「下载 aar 丢进 libs」的接法全是这条路，
申报时最容易漏的就是它们。这一轮把本体打开扫：

* .class 条目路径就是包名。jar 里真躺着 cn/jpush/android/
  底下的类文件，跟 dex class_defs 一个硬度，给 package
  high。但得验 class 文件魔数（CAFEBABE + 版本号），
  空文件改个名塞进 jar 不算——跟假 .so 一个道理。
* aar 的 AndroidManifest.xml 是明文 XML，meta-data 和
  组件类名照 APK 的口径读；jni/<abi>/*.so 验 ELF 头。
* classes.jar 和 libs/*.jar 是 aar 的标准布局，钻进去扫；
  jar 里套 jar、嵌 aar（fat jar）也钻。再深就不钻了，警告。
* META-INF/maven/**/pom.properties 是 Maven 打包时留的
  坐标，照 Gradle 那张坐标表认 SDK、带确切版本。类名被
  混淆/relocate 过的 jar，坐标可能是唯一线索。
* MANIFEST.MF 的 Implementation-Version 只在全包只检出
  一个 SDK 时才当它的版本。aar 里塞了两个 SDK 时这个
  版本是谁的说不清，宁可留空，不编。

扫工程目录时 libs/ 底下的 aar/jar 会跟依赖清单合并扫，
files('libs/xxx.aar') 声明的那个文件本体就在那儿。
build/ 里的是构建产物，跳过，不然同一份 SDK 报两遍。
"""

import io
import re
import zipfile
from pathlib import Path

from .detector import (
    GENERIC_SO, MAX_ENTRIES, MAX_MANIFEST_BYTES, Match, MatchList,
    ScanResult, _Warnings, _build_matches, _glob_match, _is_elf,
    _manifest_info, _read_capped, _unknown_prefixes,
)
from .gradle import _exact_version, _lookup_coord, _prefix_index

MAX_ARCHIVES_IN_DIR = 40
# 嵌套 jar（classes.jar/libs/*.jar）读进内存的单条上限，
# 总量走 detector 的 256MiB 预算。真 SDK 的 classes.jar
# 很少超 32MiB，zip bomb 别把 CI 炸了。
MAX_NESTED_JAR_BYTES = 64 * 1024 * 1024
MAX_CLASS_ENTRIES = 200_000

_CLASS_MAGIC = b"\xca\xfe\xba\xbe"
# class 文件大版本：45 是 Java 1.1，65 是 Java 21，
# 放宽到 75 够未来几年用；0 和几百的都是伪造/损坏
_CLASS_MAJOR_RANGE = range(45, 76)
_MULTI_RELEASE = re.compile(r"^META-INF/versions/\d+/(.+)$")
_POM_PROPS = re.compile(r"^META-INF/maven/[^/]+/[^/]+/pom\.properties$")
_SO_ENTRY = re.compile(r"^(?:jni|libs)/([^/]+)/([^/]+\.so)$", re.I)
_PAYLOAD = re.compile(r"^(?:assets|res)/.*\.(?:jar|dex|so|apk|aar)$", re.I)


def archive_kind(path: str | Path) -> str | None:
    """靠扩展名认 aar/jar，认不出返回 None。"""
    suffix = Path(path).suffix.lower()
    return suffix[1:] if suffix in (".aar", ".jar") else None


def _sniff_kind(path: Path) -> str | None:
    """改过名的 aar/jar 靠内容认。APK/AAB 别误认：有 dex
    或 BundleConfig.pb 的是包不是库，交回 APK 那条路。"""
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except Exception:
        return None
    if "BundleConfig.pb" in names or any(
            re.fullmatch(r"classes\d*\.dex", n) for n in names):
        return None
    if "classes.jar" in names:
        return "aar"
    if any(n.endswith(".class") for n in names):
        return "jar"
    return None


def find_archives(directory: str | Path) -> list[Path]:
    """工程目录里找本地 aar/jar（app/libs/ 那种）。往下找
    几层，build/.gradle 里的是构建产物和缓存，跳过——
    缓存里躺着的远程依赖 aar 扫了会跟清单重复报。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"build", ".gradle", "node_modules", ".git", "Pods",
            ".build", "DerivedData", "target"}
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
            elif e.is_file() and archive_kind(e):
                found.append(e)
    return sorted(found)


class _ArchiveState:
    def __init__(self, sdks):
        self.sdks = sdks
        self.warnings = _Warnings()
        self.descriptors: list[str] = []
        self.descriptor_set: set[str] = set()
        self.meta_keys: set[str] = set()
        self.components: set[str] = set()
        self.so_files: set[str] = set()
        self.permissions: set[str] = set()
        self.manifest_seen = False
        self.permissions_known = True
        self.budget = [0]
        self.fake_classes = 0
        self.class_entries = 0
        self.payloads: list[str] = []
        # pom.properties 坐标命中：sdk id -> [(evidence, version)]
        self.coord_hits: dict[str, list[tuple[str, str | None]]] = {}
        self.manifest_versions: set[str] = set()
        self.so_patterns = [so for sdk in sdks
                            for so in sdk.get("so_files", [])
                            if so not in GENERIC_SO]
        self.prefixes = _prefix_index(sdks)


def _valid_class_head(head: bytes) -> bool:
    if len(head) < 8 or head[:4] != _CLASS_MAGIC:
        return False
    major = int.from_bytes(head[6:8], "big")
    return major in _CLASS_MAJOR_RANGE


def _parse_manifest_mf(text: str) -> str | None:
    """MANIFEST.MF 的 Implementation-Version / Bundle-Version。
    续行以单个空格开头，先拼回去再找。只认主节（第一个
    空行之前）：后面是 per-entry 分节，里面写的版本是
    那个条目/别的库的，拿来安给整个包是张冠李戴。"""
    lines: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            break
        if line.startswith(" ") and lines:
            lines[-1] += line[1:]
        else:
            lines.append(line)
    for key in ("Implementation-Version", "Bundle-Version"):
        for line in lines:
            name, sep, value = line.partition(":")
            if sep and name.strip().lower() == key.lower():
                value = value.strip()
                if value:
                    return value
    return None


def _parse_pom_properties(text: str) -> tuple[str, str, str | None] | None:
    props = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        # Java properties 的分隔符可以是 =、: 或空白，
        # Maven 生成的是 =，手工/relocate 过的冒号也见过
        m = re.match(r"([^=:\s]+)\s*(?:[=:]|\s)\s*(.*)$", line)
        if m:
            props[m.group(1)] = m.group(2).strip()
    group, artifact = props.get("groupId"), props.get("artifactId")
    if not group or not artifact:
        return None
    return group, artifact, props.get("version") or None


def _collect_zip(zf: zipfile.ZipFile, st: _ArchiveState, depth: int,
                 container_aar: bool = False):
    """从一个 aar/jar（或嵌套 jar/aar）里收集证据进 st。
    container_aar 表示这一层本身是嵌在 jar 里的 aar，
    它的 AndroidManifest.xml 照样是真证据。"""
    warnings = st.warnings
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        warnings.append(
            f"条目数 {len(infos)} 超过上限 {MAX_ENTRIES}，"
            "无关条目不扫、相关条目照扫。"
            "too many entries, relevant entries still scanned")
    seen_counts: dict[str, int] = {}
    dup_warned: set[str] = set()
    for info in infos:
        name = info.filename
        if name.endswith("/"):
            continue
        if seen_counts.get(name) and name not in dup_warned:
            warnings.append(
                f"重复条目 {name}，两份都扫并合并证据"
                "（只扫一份能藏 SDK）。"
                "duplicate entry, scanned both copies")
            dup_warned.add(name)
        seen_counts[name] = seen_counts.get(name, 0) + 1
        base = name.rsplit("/", 1)[-1]

        if _PAYLOAD.match(name):
            st.payloads.append(name)
            continue
        if name.endswith(".class"):
            st.class_entries += 1
            if st.class_entries > MAX_CLASS_ENTRIES:
                continue
            m = _MULTI_RELEASE.match(name)
            rel = m.group(1) if m else name
            if rel in ("module-info.class",):
                continue
            try:
                with zf.open(info) as fh:
                    head = fh.read(8)
            except Exception as e:
                warnings.append(f"{name} 读取失败已跳过：{e}")
                continue
            if not _valid_class_head(head):
                st.fake_classes += 1
                continue
            descriptor = rel[:-len(".class")]
            # 类名段里有点/连字符/空段的不是真类路径，
            # 跟 dex 描述符一个口径，别给伪造开门
            if not descriptor or any(
                    not seg or "." in seg or "-" in seg
                    for seg in descriptor.split("/")):
                st.fake_classes += 1
                continue
            if descriptor not in st.descriptor_set:
                st.descriptor_set.add(descriptor)
                st.descriptors.append(descriptor)
        elif name == "classes.jar" or name.endswith(
                (".jar", ".aar")):
            # aar 的 classes.jar / libs/*.jar，jar 套 jar、
            # jar 里嵌 aar（fat jar 打包本地库的常见形状）
            # 也钻。assets 里的上面已经按载荷警告了，不钻。
            if depth >= 2:
                warnings.append(
                    f"{name} 嵌套太深未扫描，里面的 SDK 可能漏报。"
                    "nested jar too deep, not scanned")
                continue
            blob = _read_capped(zf, info, MAX_NESTED_JAR_BYTES,
                                st.budget, warnings)
            if blob is None:
                continue
            try:
                with zipfile.ZipFile(io.BytesIO(blob)) as inner:
                    _collect_zip(inner, st, depth + 1,
                                 name.endswith(".aar"))
            except Exception as e:
                warnings.append(f"{name} 不是合法 jar/zip，"
                                f"已跳过：{e}")
        elif name == "AndroidManifest.xml" and (
                depth == 0 or container_aar):
            st.manifest_seen = True
            blob = _read_capped(zf, info, MAX_MANIFEST_BYTES,
                                st.budget, warnings)
            if blob is not None:
                if not blob:
                    warnings.append(
                        "AndroidManifest.xml 为空，meta-key/组件类名"
                        "无法检测，结果可能不完整。empty manifest")
                mk, comps, perms, perms_known = _manifest_info(
                    blob, warnings)
                st.meta_keys |= mk
                st.components |= comps
                st.permissions |= perms
                if not perms_known:
                    st.permissions_known = False
        elif (m := _SO_ENTRY.match(name)):
            abi = m.group(1)
            if base in GENERIC_SO or not any(
                    _glob_match(pat, base) for pat in st.so_patterns):
                continue
            try:
                with zf.open(info) as fh:
                    head = fh.read(64)
            except Exception as e:
                warnings.append(f"{name} 读取失败已跳过：{e}")
                continue
            if _is_elf(head, abi, info.file_size):
                st.so_files.add(base)
            else:
                warnings.append(
                    f"{name} 不是合法 ELF（空文件或伪造），不计为证据。")
        elif name == "META-INF/MANIFEST.MF":
            blob = _read_capped(zf, info, 1024 * 1024,
                                st.budget, warnings)
            if blob is not None:
                version = _parse_manifest_mf(
                    blob.decode("utf-8", "replace"))
                if version:
                    st.manifest_versions.add(version)
        elif _POM_PROPS.match(name):
            blob = _read_capped(zf, info, 64 * 1024,
                                st.budget, warnings)
            if blob is None:
                continue
            parsed = _parse_pom_properties(
                blob.decode("utf-8", "replace"))
            if parsed is None:
                continue
            group, artifact, version = parsed
            label = f"{group}:{artifact}" + \
                (f"@{version}" if version else "")
            for sdk_id, weak in _lookup_coord(group, artifact,
                                              st.prefixes):
                kind = "maven-shared" if weak else "maven"
                st.coord_hits.setdefault(sdk_id, []).append(
                    (f"{kind}:{label} (pom.properties)",
                     _exact_version(version)))


def scan_archive_detailed(path: str | Path,
                          sdks: list[dict]) -> ScanResult:
    """扫一个本地 .aar / .jar（改过名靠内容认）。

    不是 zip、或内容根本不像 aar/jar 时抛错，别静默报空——
    拿着空清单去申报最坑。"""
    p = Path(path)
    kind = archive_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not an .aar/.jar (by name or content)")
    st = _ArchiveState(sdks)
    with zipfile.ZipFile(p) as zf:
        _collect_zip(zf, st, depth=0)
    warnings = st.warnings

    if st.payloads:
        shown = ", ".join(st.payloads[:5])
        if len(st.payloads) > 5:
            shown += f" 等 {len(st.payloads)} 个"
        warnings.append(
            f"assets/res 里有未扫描的代码载荷（{shown}）："
            "可能是动态加载的插件 jar/dex/.so，里面的 SDK "
            "扫不到，申报前请人工确认。"
            "unscanned code payloads in assets/res")
    if st.fake_classes:
        warnings.append(
            f"{st.fake_classes} 个 .class 条目不是合法 class 文件"
            "（魔数/版本号不对或路径不像类名），已忽略，"
            "不计为包名证据。fake .class entries ignored")
    if st.class_entries > MAX_CLASS_ENTRIES:
        warnings.append(
            f".class 条目超过上限 {MAX_CLASS_ENTRIES}，超出的"
            "未扫描，结果可能不完整。too many class entries")
    if not st.descriptors and not st.coord_hits:
        warnings.append(
            "没扫到任何合法 .class：包名指纹无法检测，结果可能"
            "不完整（只有资源的 aar、类名被 relocate/混淆的 "
            "jar 都会这样）。no class entries found")
    if kind == "aar" and not st.manifest_seen:
        warnings.append(
            "aar 里没有 AndroidManifest.xml：meta-key/组件类名"
            "无法检测，结果可能不完整。no manifest in aar")

    matches = _build_matches(sdks, st.descriptors, [],
                             st.meta_keys, st.components,
                             st.so_files)
    by_id = {m.sdk["id"]: m for m in matches}
    sdk_by_id = {s["id"]: s for s in sdks}
    versions: dict[str, set[str]] = {}
    for sdk_id, hits in st.coord_hits.items():
        if sdk_id not in sdk_by_id:
            continue  # 自定义数据集删了这条，静默跳过
        match = by_id.get(sdk_id)
        if match is None:
            match = Match(sdk=sdk_by_id[sdk_id], evidence=[])
            matches.append(match)
            by_id[sdk_id] = match
        for evidence, version in hits:
            if evidence not in match.evidence:
                match.evidence.append(evidence)
            if version:
                versions.setdefault(sdk_id, set()).add(version)
    for sdk_id, vers in versions.items():
        if len(vers) == 1:
            by_id[sdk_id].version = next(iter(vers))
        else:
            warnings.append(
                f"{sdk_id} 在 pom.properties 里出现多个版本"
                f"（{', '.join(sorted(vers))}），version 字段留空。")
    # MANIFEST.MF 的版本只在只确认了一个 SDK、且它还没版本
    # 时才敢安上去（共用 meta-key 的 low 候选不算数）。
    # 两个 SDK 共用一个 aar 时版本是谁的说不清，留空。
    confirmed = [m for m in matches if m.confidence != "low"]
    if len(confirmed) == 1 and confirmed[0].version is None \
            and len(st.manifest_versions) == 1:
        version = _exact_version(next(iter(st.manifest_versions)))
        if version:
            confirmed[0].version = version

    # 类名大面积变短 = 混淆/relocate 过，只有包名指纹的
    # SDK 整片漏报，跟 dex 那边一个口径提醒
    if len(st.descriptors) >= 20:
        short = sum(1 for d in st.descriptors
                    if re.fullmatch(r"[a-z]{1,2}(\$.*)?",
                                    d.rsplit("/", 1)[-1]))
        if short / len(st.descriptors) > 0.5:
            warnings.append(
                "类名大面积混淆（短类名占比过半）：只有包名指纹的 "
                "SDK 可能整片漏报，申报前请结合项目依赖核对。"
                "obfuscated classes: package-only SDKs may be missed")

    matches.sort(key=lambda m: (m.sdk["category"], m.sdk["id"]))
    return ScanResult(
        matches=matches, warnings=warnings.finish(),
        unknown_prefixes=_unknown_prefixes(st.descriptors, sdks),
        permissions=sorted(st.permissions),
        permissions_known=st.permissions_known and st.manifest_seen,
        kind="archive")


def scan_archive(path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_archive_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)


def merge_results(base: ScanResult, extra: ScanResult) -> ScanResult:
    """把一份扫描结果并进另一份（目录扫：清单 + 本地 aar/jar）。

    同一 SDK 两边都出现就合并证据；版本不一致留空并警告，
    跟清单合并一个口径。kind 保留 base 的——目录里清单和
    本地库混着时，diff 的权限口径按清单走（没有完整权限
    信息），不装作有。"""
    by_id = {m.sdk["id"]: m for m in base.matches}
    warnings = _Warnings()
    # 同一句警告两份来源都报（比如 Bazel 依赖池那句）
    # 只留一份，刷屏没意义
    for w in list(base.warnings) + list(extra.warnings):
        if w not in warnings:
            warnings.append(w)
    for m in extra.matches:
        existing = by_id.get(m.sdk["id"])
        if existing is None:
            base.matches.append(m)
            by_id[m.sdk["id"]] = m
            continue
        for evidence in m.evidence:
            if evidence not in existing.evidence:
                existing.evidence.append(evidence)
        if m.version and existing.version \
                and m.version != existing.version:
            warnings.append(
                f"{m.sdk['id']} 在不同来源里版本不一致"
                f"（{existing.version} / {m.version}），"
                "哪个进了上架包请人工确认，version 字段留空。")
            existing.version = None
        elif m.version and not existing.version:
            existing.version = m.version
    base.matches.sort(key=lambda m: (m.sdk["category"], m.sdk["id"]))
    unknown = {c["prefix"]: c for c in base.unknown_prefixes}
    for c in extra.unknown_prefixes:
        if c["prefix"] in unknown:
            ent = unknown[c["prefix"]]
            ent["class_count"] += c["class_count"]
            ent["sample_classes"] = sorted(
                set(ent["sample_classes"]) | set(c["sample_classes"]))[:3]
        else:
            unknown[c["prefix"]] = dict(c)
    base.unknown_prefixes = sorted(
        unknown.values(),
        key=lambda c: (-c["class_count"], c["prefix"]))[:20]
    base.permissions = sorted(set(base.permissions)
                              | set(extra.permissions))
    base.domains = sorted(set(base.domains) | set(extra.domains))
    base.permissions_known = base.permissions_known \
        and extra.permissions_known
    base.warnings = warnings.finish()
    return base
