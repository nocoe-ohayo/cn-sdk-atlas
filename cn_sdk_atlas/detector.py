"""APK SDK detection.

APK 本质是个 zip。不反编译，只看三处指纹：

1. classes*.dex 的 type_ids 类型表——只认类型表里的类描述符
   （Lcom/umeng/... 这种）。以前是全 dex 扫可打印字符串，
   结果真实 dex 里 string_data_item 的 uleb128 长度前缀只要落在
   可打印区间（描述符长 32–126 时），就会和描述符连成一串，
   startswith("L") 失败，标志性类名整片漏报；反过来字符串常量里
   随口写个类名又会被当真。解析 header 的 string_ids/type_ids
   两个问题一起没了。
2. lib/<abi>/ 下的 .so 文件名——要验 ELF 头，0 字节空文件、
   assets 里塞的假 .so 都不算。
3. AndroidManifest.xml 字符串池里的 meta-data key 和组件类名
   （activity/service/receiver/provider 的类名混淆后通常保留，
   是 dex 被混淆时少有的包名证据）。二进制 AXML 解析字符串池，
   明文 XML（apktool 解出来的）抽属性值。

解压全程流式带上限：zip bomb 的 dex 解压后可以几个 G，
无上限读进内存 CI 直接 OOM。超限的条目跳过并给 warning，
不装作扫过了。

结果带 evidence + confidence，让人自己判断，申报前人工核对。
"""

import fnmatch
import json
import re
import struct
import zipfile
from urllib.parse import quote
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

_ASCII_STR = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_DOTTED = re.compile(r"[a-zA-Z_$][\w$]*(\.[a-zA-Z_$][\w$]*)+")
_DESCRIPTOR = re.compile(r"L[^\s;]+;")

# 解压上限。正常 multidex 单个 dex 很少超 32MiB，64MiB 已经很宽；
# 总量 256MiB 是给 CI 留的命，超了跳过并警告。
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_ENTRIES = 100_000
MAX_TYPE_IDS = 1_000_000
MAX_POOL_STRINGS = 300_000

# 通用库谁都可能带，拿它当指纹必误报（融云曾挂 libsqlite.so，
# 带 sqlite 的 App 全被报成融云）。数据集里就算误加，匹配时也跳过；
# glob 形式（libsqlite*.so）命中通用库同样跳过，看命中文件名不看模式。
GENERIC_SO = {
    "libsqlite.so", "libc++_shared.so", "libssl.so", "libcrypto.so",
    "libz.so", "libpng.so", "libjpeg.so", "libcurl.so", "libmmkv.so",
    # libnativeloader 是 Chromium 系通用加载器、liblbs 名字太泛，
    # 都曾挂在具体 SDK 名下，命中了也不能说明装了那个 SDK。
    "libnativeloader.so", "liblbs.so",
}

# 名字太泛的 meta-key：个推的 PUSH_APPID 这种，谁家推送都可能叫这名。
# 单独命中一个不算数（降 low 候选），几个一起出现才像真集成了。
GENERIC_META_KEYS = {"PUSH_APPID", "PUSH_APPKEY", "PUSH_APPSECRET"}

# 未知前缀发现时排除的平台/通用开源库前缀：这些谁都可能带，
# 报出来只会淹没真正的国产 SDK 候选。清单是启发式，漏排的
# 通用库会以候选形式出现，靠人工确认过滤（见 _unknown_prefixes）。
GENERIC_PREFIXES = (
    "java.", "javax.", "kotlin.", "kotlinx.", "android.", "androidx.",
    "dalvik.", "sun.", "jdk.", "com.sun.", "com.android.", "com.google.",
    "org.json", "org.w3c.", "org.xml", "org.jetbrains", "org.intellij",
    "okhttp3", "okio", "retrofit2", "com.squareup", "io.reactivex",
    "org.reactivestreams", "com.bumptech.glide", "org.greenrobot",
    "io.netty", "org.bouncycastle", "com.fasterxml", "io.grpc",
    "org.slf4j", "org.apache.commons", "org.apache.http", "io.ktor",
    "org.koin", "com.airbnb.lottie",
)

# 一键 issue 反馈指向的仓库（和 README 里的仓库一致）
ISSUE_REPO = "nocoe-ohayo/cn-sdk-atlas"

# lib/<abi>/ 只认这几个 abi 目录，assets/lib/... 之类塞的假 .so 不算。
_ABI_MACHINE = {  # abi -> ELF e_machine
    "arm64-v8a": 183, "armeabi-v7a": 40, "armeabi": 40,
    "x86": 3, "x86_64": 62, "mips": 8, "mips64": 8,
}


def _strings(blob: bytes) -> set[str]:
    out = {m.group().decode("ascii", "ignore") for m in _ASCII_STR.finditer(blob)}
    for m in _UTF16_STR.finditer(blob):
        try:
            out.add(m.group().decode("utf-16-le"))
        except UnicodeDecodeError:
            pass
    return out


@dataclass
class Match:
    sdk: dict
    evidence: list[str] = field(default_factory=list)

    @property
    def _kinds(self) -> set[str]:
        return {e.split(":", 1)[0] for e in self.evidence}

    @property
    def confidence(self) -> str:
        # 包名/组件类名命中基本就是真装了；.so+meta-key 双证据也够硬；
        # 只有一种弱证据是 medium；纯共用 meta-key 分不清兄弟 SDK
        # 的是候选不是结论，给 low。
        kinds = self._kinds
        if "meta-shared" in kinds and kinds <= {"meta", "meta-shared"}:
            return "low"
        if kinds & {"package", "manifest-class"}:
            return "high"
        if len(kinds - {"meta-shared"}) >= 2:
            return "high"
        return "medium"

    @property
    def confidence_label(self) -> str:
        """置信度 + 证据来源，申报表里用。

        以前 high 一律写「包名命中」，但 .so+meta-key 凑出来的 high
        根本没见过包名，标签撒谎比置信度本身更误导人。
        """
        kinds = self._kinds
        conf = self.confidence
        if conf == "low":
            return "low（共用 meta-key 候选）"
        if conf == "high":
            if "package" in kinds:
                return "high（包名命中）"
            if "manifest-class" in kinds:
                return "high（Manifest 组件类名命中）"
            return "high（.so+meta-key 双证据）"
        if kinds == {"so"}:
            return "medium（仅 .so 命中，请人工确认）"
        if kinds == {"meta"}:
            return "medium（仅 meta-key 命中，请人工确认）"
        return "medium（仅 .so/meta-key 命中，请人工确认）"


@dataclass
class ScanResult:
    matches: list[Match]
    warnings: list[str] = field(default_factory=list)
    # 数据集里没有、但 dex 里成片出现的包前缀候选（可能是没收录的
    # SDK，也可能是自有代码/开源库），见 _unknown_prefixes。
    unknown_prefixes: list[dict] = field(default_factory=list)


class MatchList(list):
    """scan_apk 的返回值：list[Match]，另带 .warnings。

    老调用方 `for m in scan_apk(...)` 不受影响；想看警告
    （zip bomb 跳过、疑似混淆之类）读 .warnings 或用
    scan_apk_detailed。
    """

    def __init__(self, matches, warnings, unknown_prefixes=None):
        super().__init__(matches)
        self.warnings = warnings
        self.unknown_prefixes = unknown_prefixes or []


_REQUIRED_FIELDS = {
    "id": str, "name_zh": str, "name_en": str, "vendor": str,
    "category": str, "package_prefixes": list, "so_files": list,
    "meta_data_keys": list, "data_types": list, "purpose": str,
    "privacy_url": str, "privacy_url_scope": str,
}


def load_dataset(path: str | Path | None = None) -> list[dict]:
    if path is None:
        # 仓库里跑的时候 data/ 在上一级；装成包之后走 package data 兜底
        here = Path(__file__).resolve().parent
        for cand in (here.parent / "data" / "sdks.json", here / "data" / "sdks.json"):
            if cand.exists():
                path = cand
                break
        else:
            raise FileNotFoundError("sdks.json not found; pass --data")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    # --data 指错文件/手改坏了时给句人话，别甩 KeyError traceback
    if not isinstance(data, dict) or not isinstance(data.get("sdks"), list):
        raise ValueError(f"{path}: expected JSON object with a 'sdks' list")
    for i, sdk in enumerate(data["sdks"]):
        if not isinstance(sdk, dict):
            raise ValueError(f"{path}: sdks[{i}] is not an object")
        for fname, ftype in _REQUIRED_FIELDS.items():
            if not isinstance(sdk.get(fname), ftype):
                raise ValueError(
                    f"{path}: sdks[{i}] ({sdk.get('id', '?')}) "
                    f"field '{fname}' missing or not {ftype.__name__}")
        if sdk["privacy_url_scope"] not in ("sdk", "portal", "none"):
            raise ValueError(
                f"{path}: {sdk['id']} privacy_url_scope must be sdk/portal/none")
    return data["sdks"]


def _read_capped(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int,
                 budget: list[int], warnings: list[str]) -> bytes | None:
    """流式读一个条目，超 cap 或超总预算就放弃（不把 zip bomb 解进内存）。

    中央目录里的 file_size 可以撒谎，所以边读边数，数超了立刻停。
    单条目 CRC 坏/加密只跳过这一条，不连累整份扫描。
    """
    if info.file_size > cap:
        warnings.append(
            f"{info.filename} 解压后 {info.file_size} 字节，超过上限 {cap}，已跳过"
            f"（zip bomb 或异常条目）。skipped oversized entry {info.filename}")
        return None
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info) as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > cap or budget[0] + total > MAX_TOTAL_BYTES:
                    warnings.append(
                        f"{info.filename} 解压超过上限，已跳过（zip bomb 或异常条目）。"
                        f"skipped oversized entry {info.filename}")
                    return None
                chunks.append(chunk)
    except Exception as e:  # CRC 坏、加密条目、压缩方法不支持……
        warnings.append(f"{info.filename} 读取失败已跳过：{e}")
        return None
    budget[0] += total
    return b"".join(chunks)


def _dex_descriptors(blob: bytes) -> list[str] | None:
    """解析 dex header 的 string_ids/type_ids，只回类型表里的类描述符。

    不是合法 dex（假 classes.dex、截断、偏移越界）回 None，
    调用方当没这个 dex——字符串常量伪造的类名不再算证据。
    """
    if len(blob) < 112 or not blob.startswith(b"dex\n"):
        return None
    # magic 是 dex\n035\0 这种，版本号三位数字
    if not blob[4:7].isdigit() or blob[7] != 0:
        return None
    endian = struct.unpack_from("<I", blob, 40)[0]
    if endian == 0x12345678:
        fmt = "<"
    elif endian == 0x78563412:
        fmt = ">"
    else:
        return None
    header_size = struct.unpack_from(fmt + "I", blob, 36)[0]
    if header_size < 112:
        return None
    string_ids_size, string_ids_off = struct.unpack_from(fmt + "II", blob, 56)
    type_ids_size, type_ids_off = struct.unpack_from(fmt + "II", blob, 64)
    if type_ids_size > MAX_TYPE_IDS or string_ids_size > MAX_TYPE_IDS * 4:
        return None
    if string_ids_off + string_ids_size * 4 > len(blob):
        return None
    if type_ids_off + type_ids_size * 4 > len(blob):
        return None

    def dex_string(idx: int) -> str | None:
        if idx >= string_ids_size:
            return None
        off = struct.unpack_from(fmt + "I", blob, string_ids_off + idx * 4)[0]
        if off >= len(blob):
            return None
        # string_data_item: uleb128 utf16 长度 + MUTF-8 字节 + \0
        pos = off
        for _ in range(5):  # uleb128 最多 5 字节，跳过它
            if pos >= len(blob):
                return None
            b = blob[pos]
            pos += 1
            if not b & 0x80:
                break
        else:
            return None
        end = blob.find(b"\x00", pos, min(len(blob), pos + 8192))
        if end < 0:
            return None
        return blob[pos:end].decode("utf-8", "replace")

    out: list[str] = []
    for i in range(type_ids_size):
        desc_idx = struct.unpack_from(fmt + "I", blob, type_ids_off + i * 4)[0]
        s = dex_string(desc_idx)
        if s and _DESCRIPTOR.fullmatch(s):
            out.append(s[1:-1])  # 去掉 L 和 ;
    return out


def _axml_strings(blob: bytes) -> set[str] | None:
    """二进制 AndroidManifest.xml 的字符串池。不是 AXML 回 None。

    以前靠正则扫 utf-16 字符串，长度前缀落在可打印区间时会把
    前一个字符粘到字符串头上，长类名整串对不上。字符串池
    本来就有偏移表，照着读就行。
    """
    if len(blob) < 8 or blob[:4] != b"\x03\x00\x08\x00":
        return None
    pos = 8
    while pos + 8 <= len(blob):
        ctype, header_size, size = struct.unpack_from("<HHI", blob, pos)
        if size < 8 or pos + size > len(blob):
            return None
        if ctype == 0x0001:  # RES_STRING_POOL_TYPE
            if header_size < 28 or pos + header_size > len(blob):
                return None
            count, _styles, flags, strings_start = struct.unpack_from(
                "<IIII", blob, pos + 8)
            if count > MAX_POOL_STRINGS:
                return None
            utf8 = bool(flags & 0x100)
            offsets_at = pos + header_size
            if offsets_at + count * 4 > pos + size:
                return None
            out: set[str] = set()
            for i in range(count):
                rel = struct.unpack_from("<I", blob, offsets_at + i * 4)[0]
                p = pos + strings_start + rel
                if p >= pos + size:
                    continue
                try:
                    if utf8:
                        # 两个长度（utf16 长、utf8 长），各 1–2 字节
                        for _ in range(2):
                            b = blob[p]
                            p += 1 + (1 if b & 0x80 else 0)
                        # 上面跳过长度后还得知道字节长，重读一遍
                        p = pos + strings_start + rel
                        b = blob[p]; p += 1 + (1 if b & 0x80 else 0)
                        b = blob[p]
                        if b & 0x80:
                            blen = ((b & 0x7F) << 8) | blob[p + 1]
                            p += 2
                        else:
                            blen = b
                            p += 1
                        if blen > 8192 or p + blen > pos + size:
                            continue
                        out.add(blob[p:p + blen].decode("utf-8", "replace"))
                    else:
                        ln = struct.unpack_from("<H", blob, p)[0]
                        p += 2
                        if ln & 0x8000:
                            ln = ((ln & 0x7FFF) << 16) | struct.unpack_from(
                                "<H", blob, p)[0]
                            p += 2
                        if ln > 8192 or p + ln * 2 > pos + size:
                            continue
                        out.add(blob[p:p + ln * 2].decode("utf-16-le", "replace"))
                except (IndexError, struct.error):
                    continue
            return out
        pos += size
    return None


def _manifest_strings(blob: bytes) -> set[str]:
    axml = _axml_strings(blob)
    if axml is not None:
        return axml
    text = blob[:4096].decode("utf-8", "ignore")
    if "<" in text and "manifest" in text:
        # apktool 解出来的明文 XML：抽属性值（组件类名、meta-data
        # name 都在属性里），别把整份文本当字符串池乱扫
        full = blob.decode("utf-8", "replace")
        return set(re.findall(r'="([^"]{1,512})"', full))
    return _strings(blob)


def _is_elf(blob: bytes, abi: str) -> bool:
    """验 ELF 头：魔数、class、e_machine 和目录 abi 对得上。

    0 字节空 .so、随便写几个字节的假 .so 以前都算证据，
    空 libBugly.so + 一个 meta-key 就能凑 high。
    """
    if len(blob) < 20 or blob[:4] != b"\x7fELF":
        return False
    if blob[4] not in (1, 2) or blob[5] not in (1, 2):
        return False
    fmt = "<" if blob[5] == 1 else ">"
    machine = struct.unpack_from(fmt + "H", blob, 18)[0]
    return machine == _ABI_MACHINE.get(abi, machine)


def _unknown_prefixes(descriptors: list[str], sdks: list[dict]) -> list[dict]:
    """发现数据集未收录的包前缀候选。

    dex 类型表里成片出现（>=3 个类）、不属于已知 SDK 前缀、也不是
    平台/通用开源库（GENERIC_PREFIXES）、包名段不像混淆短名的，
    按前三段包名分组报为候选。启发式而已：App 自有代码和没排掉
    的开源库也会混进来，所以只叫「候选」，要人工确认它到底是
    哪个 SDK（或不是 SDK）再反馈/申报。按类数降序，最多 20 个。
    """
    known = [p for sdk in sdks for p in sdk.get("package_prefixes", [])]
    groups: dict[str, set[str]] = {}
    for d in descriptors:
        parts = d.split("/")
        if len(parts) < 3:
            continue  # 包名至少两段（com.vendor.Class）
        pkg = parts[:-1]
        group = ".".join(pkg[:3])
        segs = group.split(".")
        # 混淆包名段是 a/b/c1 这种短名；首段 cn/com 本来就短，不算
        if any(re.fullmatch(r"[a-z]{1,2}\d*", seg) for seg in segs[1:]):
            continue
        if any(group == g or group.startswith(g + ".") if not g.endswith(".")
               else group.startswith(g) for g in GENERIC_PREFIXES):
            continue
        if any(group == k or group.startswith(k + ".") for k in known):
            continue
        # 两段组（如 com.tencent）是已知 SDK 的父包，类直接挂在
        # 父包下说明不了是新 SDK，跳过；三段未知组才报。
        if len(segs) < 3 and any(k.startswith(group + ".") for k in known):
            continue
        groups.setdefault(group, set()).add(d.replace("/", "."))
    out = [{"prefix": g, "class_count": len(classes),
            "sample_classes": sorted(classes)[:3]}
           for g, classes in groups.items() if len(classes) >= 3]
    out.sort(key=lambda c: (-c["class_count"], c["prefix"]))
    return out[:20]


def unknown_issue_body(candidates: list[dict]) -> str:
    """未知前缀反馈 issue 的正文模板（预填候选，人工补 SDK 信息）。"""
    lines = [
        "扫描 APK 时发现以下包前缀不在 cn-sdk-atlas 数据集里，",
        "疑似未收录的第三方 SDK（也可能是自有代码/开源库，请先确认）：",
        "",
        "| 包前缀 | 类数 | 样例类 |",
        "|---|---|---|",
    ]
    for c in candidates:
        lines.append("| {} | {} | {} |".format(
            _esc(c["prefix"]), c["class_count"],
            _esc(", ".join(c.get("sample_classes", [])))))
    lines += [
        "",
        "请补充（知道多少填多少，不要贴 APK 文件或个人信息）：",
        "- SDK 名称 / 厂商：",
        "- 官方集成文档链接（证明包名前缀出处）：",
        "- 官方隐私政策链接：",
        "- .so 文件名 / Manifest meta-data key（如有）：",
        "- 收集的个人信息类型 / 使用目的：",
    ]
    return "\n".join(lines)


def unknown_issue_url(candidates: list[dict]) -> str:
    """一键打开预填好的 GitHub issue（标题+正文 URL 编码）。"""
    if not candidates:
        return ""
    title = "[dataset] 未知 SDK 包前缀候选：{}".format(candidates[0]["prefix"])
    if len(candidates) > 1:
        title += " 等 {} 个".format(len(candidates))
    return ("https://github.com/{}/issues/new?title={}&body={}".format(
        ISSUE_REPO, quote(title, safe=""),
        quote(unknown_issue_body(candidates), safe="")))


def scan_apk_detailed(apk_path: str | Path, sdks: list[dict]) -> ScanResult:
    warnings: list[str] = []
    descriptors: list[str] = []
    manifest_strings: set[str] = set()
    so_files: set[str] = set()
    budget = [0]

    with zipfile.ZipFile(apk_path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            warnings.append(f"条目数 {len(infos)} 超过上限 {MAX_ENTRIES}，只扫前面的。")
            infos = infos[:MAX_ENTRIES]
        seen: set[str] = set()
        for info in infos:
            name = info.filename
            if name in seen:
                continue  # 重复条目只认第一份，和安装器行为对齐
            seen.add(name)
            parts = name.split("/")
            base = parts[-1]
            if (len(parts) == 3 and parts[0] == "lib" and parts[1] in _ABI_MACHINE
                    and base.lower().endswith(".so")):
                # 只读头 64 字节验 ELF，不把整个 .so 解出来
                try:
                    with zf.open(info) as fh:
                        head = fh.read(64)
                except Exception as e:
                    warnings.append(f"{name} 读取失败已跳过：{e}")
                    continue
                if _is_elf(head, parts[1]):
                    so_files.add(base)
                else:
                    warnings.append(f"{name} 不是合法 ELF（空文件或伪造），不计为证据。")
            elif len(parts) == 1 and re.fullmatch(r"classes\d*\.dex", base):
                blob = _read_capped(zf, info, MAX_DEX_BYTES, budget, warnings)
                if blob is None:
                    continue
                descs = _dex_descriptors(blob)
                if descs is None:
                    warnings.append(
                        f"{name} 不是合法 dex（假文件/截断/加固壳），已忽略，"
                        f"其中 SDK 可能漏报。")
                else:
                    descriptors.extend(descs)
            elif name == "AndroidManifest.xml":
                blob = _read_capped(zf, info, MAX_MANIFEST_BYTES, budget, warnings)
                if blob is not None:
                    manifest_strings |= _manifest_strings(blob)

    # Manifest 组件类名（点分全限定名）。混淆后组件名通常保留，
    # dex 包名全灭时这是最后的包名证据。裸包名不算，必须带类名段。
    dotted = [s for s in manifest_strings if _DOTTED.fullmatch(s)]

    def package_hit(prefix: str) -> bool:
        slash = prefix.replace(".", "/")
        for d in descriptors:
            if d == slash or d.startswith(slash + "/") or d.startswith(slash + "$"):
                return True
        return False

    def manifest_hit(prefix: str) -> bool:
        for s in dotted:
            if s.startswith(prefix + "."):
                rest = s[len(prefix) + 1:].split(".")
                # 类名段大写开头（api.JPushInterface、message.XxxReceiver
                # 都算）；全小写多半是包名/域名之类的字符串，不算组件
                if any(seg[:1].isupper() for seg in rest):
                    return True
        return False

    matches: list[Match] = []
    for sdk in sdks:
        evidence: list[str] = []
        for prefix in sdk.get("package_prefixes", []):
            if package_hit(prefix):
                evidence.append(f"package:{prefix}")
            elif manifest_hit(prefix):
                evidence.append(f"manifest-class:{prefix}")
        for so in sdk.get("so_files", []):
            # so_files 支持 glob：高德这种把版本号写进文件名的
            # （libAMapSDK_MAP_v7_9_0.so）写成 libAMapSDK_MAP_v*.so。
            # 通用库黑名单看命中的实际文件名，glob 绕不过去。
            for hit in sorted(fnmatch.filter(so_files, so)):
                if hit in GENERIC_SO or so in GENERIC_SO:
                    continue
                evidence.append(f"so:{hit}")
        for key in sdk.get("meta_data_keys", []):
            if key in manifest_strings:
                evidence.append(f"meta:{key}")
        if evidence:
            matches.append(Match(sdk=sdk, evidence=evidence))

    # ---- 共用 meta-key 消歧 ----
    # 同厂商 SDK 常共用一个 key（UMENG_APPKEY 统计/推送都用、
    # JPUSH_APPKEY 极光三兄弟共用、百度/高德地图定位共用）。
    # 规则：
    #  * 独有 key 命中（JPUSH_CHANNEL 只有极光推送有）= 本人实锤，
    #    兄弟只靠共用 key 的直接滤掉；
    #  * 包名/组件类名实锤的兄弟同理滤掉只靠共用 key 的；
    #  * 兄弟只有 .so 实锤时，共用 key 那条降 low 候选不进申报表
    #    （百度地图靠 .so 命中，百度定位只命中共用 key 以前是
    #    medium 直接进正式清单，多报位置/Wi-Fi 数据类型）；
    #  * 全家都只有共用 key 时整组标 low 候选，让人核对；
    #  * 名字太泛的 key（PUSH_APPID）单独命中降 low。
    key_owners = Counter(k for s in sdks for k in s.get("meta_data_keys", []))

    def hit_keys(m: Match) -> set[str]:
        return {e[5:] for e in m.evidence if e.startswith("meta:")}

    def meta_only(m: Match) -> bool:
        return bool(m.evidence) and all(e.startswith("meta:") for e in m.evidence)

    def has_unique_key(m: Match) -> bool:
        return any(key_owners[k] == 1 and k not in GENERIC_META_KEYS
                   for k in hit_keys(m))

    strong_keys: set[str] = set()   # 包名/组件/独有 key 实锤者的全部 key
    so_keys: set[str] = set()       # 只有 .so 实锤者的 key
    for m in matches:
        kinds = m._kinds
        if kinds & {"package", "manifest-class"} or has_unique_key(m):
            strong_keys |= set(m.sdk.get("meta_data_keys", []))
        elif "so" in kinds:
            so_keys |= set(m.sdk.get("meta_data_keys", []))

    kept: list[Match] = []
    for m in matches:
        if meta_only(m) and not has_unique_key(m):
            keys = hit_keys(m)
            if keys and keys <= strong_keys:
                continue  # 兄弟已实锤，这条只是共用 key 的影子
            if keys and keys <= (strong_keys | so_keys):
                m.evidence.append(
                    f"meta-shared:{','.join(sorted(keys))} "
                    f"(sibling confirmed by .so only, verify manually)")
            elif keys and keys <= GENERIC_META_KEYS and len(keys) < 2:
                m.evidence.append(
                    f"meta-shared:{','.join(sorted(keys))} "
                    f"(generic key name, verify manually)")
        kept.append(m)
    matches = kept

    # 全家都只有共用 key 证据时整组标候选
    ambiguous = [m for m in matches if meta_only(m) and not has_unique_key(m)
                 and not any(e.startswith("meta-shared:") for e in m.evidence)]
    for m in ambiguous:
        others = sorted({o.sdk["id"] for o in ambiguous if o is not m
                         and hit_keys(m) & hit_keys(o)})
        if others:
            m.evidence.append(
                f"meta-shared:{','.join(sorted(hit_keys(m)))} "
                f"(ambiguous, also matches {', '.join(others)})")

    # ---- 混淆警告 ----
    # 一批 SDK 只有包名指纹，R8 混淆后整片漏报且以前一声不吭，
    # 用户拿着「未检测到」去申报。类名大面积变短就是混淆的信号。
    # 数字现算，别写死（数据集扩了写死就撒谎）。
    pkg_only = sum(1 for s in sdks if s.get("package_prefixes")
                   and not s.get("so_files") and not s.get("meta_data_keys"))
    if len(descriptors) >= 20:
        short = sum(1 for d in descriptors
                    if re.fullmatch(r"[a-z]{1,2}(\$.*)?", d.rsplit("/", 1)[-1]))
        if short / len(descriptors) > 0.5:
            warnings.append(
                "dex 类名大面积混淆（短类名占比过半）：只有包名指纹的 SDK"
                f"（数据集里 {pkg_only}/{len(sdks)} 个）可能整片漏报，申报前请结合项目依赖核对。"
                "obfuscated dex: package-only SDKs may be missed")
    if not any(e.startswith("package:") for m in matches for e in m.evidence) \
            and descriptors:
        warnings.append(
            "未见任何包名命中：若 APK 已混淆/加固，只有包名指纹的 SDK"
            f"（{pkg_only}/{len(sdks)} 个）无法检测，结果可能不完整。")

    matches.sort(key=lambda m: (m.sdk["category"], m.sdk["id"]))
    return ScanResult(matches=matches, warnings=warnings,
                      unknown_prefixes=_unknown_prefixes(descriptors, sdks))


def scan_apk(apk_path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_apk_detailed(apk_path, sdks)
    return MatchList(result.matches, result.warnings, result.unknown_prefixes)


_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def _esc(text: str) -> str:
    # 表格注入：字段/文件名里塞换行能伪造整行申报记录，塞 | 能劈表，
    # ANSI 转义能让终端变色/伪造 CI 日志。全部压成空格再转义竖线。
    return _CTRL.sub(" ", str(text)).replace("|", "\\|")


def _warnings_of(matches, warnings) -> list[str]:
    if warnings is not None:
        return list(warnings)
    return list(getattr(matches, "warnings", []) or [])


def _unknown_of(matches, unknown) -> list[dict]:
    if unknown is not None:
        return list(unknown)
    return list(getattr(matches, "unknown_prefixes", []) or [])


def _unknown_section(candidates: list[dict]) -> list[str]:
    """未知前缀候选一节：Markdown/申报表共用，JS 版逐行一致。"""
    if not candidates:
        return []
    lines = ["", "### 未知包前缀候选（数据集未收录，勿直接申报）", "",
             "以下包前缀在 dex 里成片出现但不在数据集里，可能是未收录的"
             "第三方 SDK，也可能是自有代码/开源库，请人工确认：", "",
             "| 包前缀 | 类数 | 样例类 |", "|---|---|---|"]
    for c in candidates:
        lines.append("| {} | {} | {} |".format(
            _esc(c["prefix"]), c["class_count"],
            _esc(", ".join(c.get("sample_classes", [])))))
    lines += ["",
              "确认是第三方 SDK 后，点这里一键反馈（已预填候选信息）："
              + unknown_issue_url(candidates), ""]
    return lines


def to_markdown(matches: list[Match], apk_name: str = "",
                warnings: list[str] | None = None,
                unknown: list[dict] | None = None) -> str:
    lines: list[str] = []
    title = f"SDK scan: {_esc(apk_name)}" if apk_name else "SDK scan"
    lines.append(f"## {title}")
    lines.append("")
    if not matches:
        lines.append("No known Chinese SDKs detected. / 未检测到已知国产 SDK。")
        lines.append("")
        lines.append(
            "> 注意：一批 SDK 只有包名指纹，APK 若已混淆/加固会整片"
            "漏报，「未检测到」不等于没集成，申报前请结合项目依赖核对。")
    else:
        lines.append(f"Detected {len(matches)} SDK(s). / 共检测到 {len(matches)} 个 SDK。")
        lines.append("")
        lines.append("| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |")
        lines.append("|---|---|---|---|---|---|")
        for m in matches:
            s = m.sdk
            name = f"{s['name_zh']} ({s['name_en']})"
            lines.append(
                "| {} | {} | {} | {} | {} | {} |".format(
                    _esc(name),
                    _esc(s["vendor"]),
                    _esc(s["category"]),
                    m.confidence,
                    _esc(", ".join(m.evidence)),
                    _esc(", ".join(s.get("data_types", []))),
                )
            )
        lines.append("")
        if any(m.confidence == "low" for m in matches):
            lines.append(
                "> Low-confidence rows share a meta-data key with sibling SDKs "
                "and cannot be told apart from the manifest alone — candidates, "
                "not confirmed installs. 低置信行是共用 meta-key 的候选，"
                "仅凭 Manifest 无法区分装的是哪个，别直接抄进申报清单。"
            )
        lines.append(
            "> Fingerprint match only — verify before filing store privacy declarations. "
            "指纹匹配仅供参考，申报前请人工核对。"
        )
        if any(m.sdk["category"] == "hardening" for m in matches):
            lines.append(
                "> ⚠️ Hardening detected: dex may be encrypted, package-name-only "
                "SDKs can be missed. Scan the pre-hardening APK for declarations. "
                "检测到加固：dex 可能已加密，只靠包名识别的 SDK 会漏报，"
                "合规申报请扫加固前的包。"
            )
    for w in _warnings_of(matches, warnings):
        lines.append(f"> ⚠️ {_esc(w)}")
    lines.extend(_unknown_section(_unknown_of(matches, unknown)))
    lines.append("")
    return "\n".join(lines)


def to_json(matches: list[Match], warnings: list[str] | None = None,
            unknown: list[dict] | None = None) -> str:
    payload = [
        {
            "id": m.sdk["id"],
            "name_zh": m.sdk["name_zh"],
            "name_en": m.sdk["name_en"],
            "vendor": m.sdk["vendor"],
            "category": m.sdk["category"],
            "confidence": m.confidence,
            "confidence_label": m.confidence_label,
            "evidence": m.evidence,
            "data_types": m.sdk.get("data_types", []),
            "purpose": m.sdk.get("purpose", ""),
            "privacy_url": m.sdk.get("privacy_url", ""),
            "privacy_url_scope": m.sdk.get("privacy_url_scope", "none"),
        }
        for m in matches
    ]
    warns = _warnings_of(matches, warnings)
    cands = _unknown_of(matches, unknown)
    if warns or cands:
        # 有警告/未知候选时包一层，别让调用方把不完整结果当完整清单；
        # 都没有保持原来的裸数组，老脚本不用改。
        out = {"matches": payload, "warnings": warns}
        if cands:
            out["unknown_prefixes"] = cands
            out["unknown_issue_url"] = unknown_issue_url(cands)
        return json.dumps(out, ensure_ascii=False, indent=2)
    return json.dumps(payload, ensure_ascii=False, indent=2)


# 申报表里「收集个人信息类型」那一栏要写中文，data_types 是英文代号，翻一下。
# 没收录的代号原样输出，宁可露怯也别瞎翻。
DATA_TYPE_ZH = {
    "device_id": "设备标识信息",
    "ad_id": "广告标识信息",
    "location": "位置信息",
    "app_list": "应用列表信息",
    "app_usage": "应用使用信息",
    "network": "网络信息",
    "push_token": "推送标识信息",
    "social_account": "社交账号信息",
    "payment": "支付信息",
    "crash_log": "崩溃日志",
    "device_model": "设备型号",
    "browsing": "浏览信息",
    "wifi_info": "Wi-Fi 信息",
    "cell_info": "基站信息",
    "chat_content": "聊天内容",
    "audio": "语音信息",
    "video": "视频信息",
    "files": "文件信息",
    "behavior": "行为信息",
    "phone_number": "手机号码",
    "account": "账号信息",
}

# 兼容旧引用；申报表实际用 Match.confidence_label（带证据来源）
CONFIDENCE_ZH = {
    "high": "high（包名命中）",
    "medium": "medium（仅 .so/meta-key 命中，请人工确认）",
    "low": "low（共用 meta-key 候选）",
}


def _privacy_cell(sdk: dict) -> str:
    """申报表隐私政策链接栏。

    scope=sdk 的是明确覆盖该 SDK 的开发者平台政策页，可以直接填；
    scope=portal 的只是厂商通用隐私门户/公司级政策（privacy.qq.com
    这种根路径），冒充 SDK 专属页贴进申报有被打回的风险，必须标注；
    没链接的标待补充。老数据集没 scope 字段时按 portal 保守处理。
    """
    url = sdk.get("privacy_url") or ""
    if not url:
        return "待补充（请填官方隐私政策链接）"
    if sdk.get("privacy_url_scope", "portal") == "sdk":
        return url
    return f"{url}（厂商隐私门户，非 SDK 专属页，请核对）"


def to_declaration(matches: list[Match], apk_name: str = "",
                   warnings: list[str] | None = None,
                   unknown: list[dict] | None = None) -> str:
    """生成工信部/应用商店隐私申报用的第三方 SDK 清单（Markdown 表格）。

    申报表通用五栏：SDK 名称 / 提供方 / 使用目的 / 收集个人信息类型 /
    隐私政策链接，外加一栏检测置信度（带证据来源：包名命中和
    .so+meta-key 凑的 high 长得不一样）。低置信候选单独一节，
    别混进正式清单。所有字段过 _esc，换行/竖线伪造不了申报行。
    """
    lines: list[str] = []
    title = f"第三方 SDK 申报清单：{_esc(apk_name)}" if apk_name else "第三方 SDK 申报清单"
    lines.append(f"## {title}")
    lines.append("")
    confirmed = [m for m in matches if m.confidence != "low"]
    candidates = [m for m in matches if m.confidence == "low"]
    if not confirmed:
        lines.append("未检测到可确认的第三方 SDK。")
        lines.append("")
        lines.append("> 注意：一批 SDK 只有包名指纹，APK 若已混淆/加固会整片"
                     "漏报，「未检测到」不等于没集成，申报前请结合项目依赖核对。")
        lines.append("")
    else:
        lines.append("| SDK 名称 | 提供方 | 使用目的 | 收集个人信息类型 | 隐私政策链接 | 检测置信度 |")
        lines.append("|---|---|---|---|---|---|")
        for m in confirmed:
            s = m.sdk
            types = "、".join(DATA_TYPE_ZH.get(t, t) for t in s.get("data_types", []))
            lines.append("| {} | {} | {} | {} | {} | {} |".format(
                _esc(s["name_zh"]), _esc(s["vendor"]),
                _esc(s.get("purpose") or "待补充"), _esc(types),
                _esc(_privacy_cell(s)), _esc(m.confidence_label)))
        lines.append("")
    if candidates:
        lines.append("### 待人工确认（低置信候选，勿直接申报）")
        lines.append("")
        lines.append("以下 SDK 仅命中共用 meta-data key，无法区分实际集成的是哪一个，"
                     "请结合项目依赖人工确认后再决定是否申报：")
        lines.append("")
        for m in candidates:
            lines.append(f"- {_esc(m.sdk['name_zh'])}（{_esc(m.sdk['vendor'])}）"
                         f"— 置信度 {_esc(m.confidence_label)}")
        lines.append("")
    if any(m.sdk["category"] == "hardening" for m in matches):
        lines.append("> ⚠️ 检测到加固：dex 可能已加密，只靠包名识别的 SDK 会漏报，"
                     "合规申报请扫加固前的包。")
    if any(m.confidence == "medium" for m in confirmed):
        lines.append("> medium 行仅凭 .so/meta-key 命中，未见包名证据，"
                     "申报前请结合项目依赖确认确实集成了该 SDK。")
    if any(m.sdk.get("privacy_url") and m.sdk.get("privacy_url_scope", "portal") != "sdk"
           for m in confirmed):
        lines.append("> 标注「厂商隐私门户」的链接不是 SDK 专属隐私政策页，"
                     "申报前请换成该 SDK 官方政策页链接。")
    for w in _warnings_of(matches, warnings):
        lines.append(f"> ⚠️ {_esc(w)}")
    lines.extend(_unknown_section(_unknown_of(matches, unknown)))
    lines.append("> 本清单由指纹匹配自动生成，申报前请逐项人工核对 SDK 名称、"
                 "使用目的与隐私政策链接，并按实际集成版本调整。")
    lines.append("")
    return "\n".join(lines)
