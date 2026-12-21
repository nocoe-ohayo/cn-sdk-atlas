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
3. AndroidManifest.xml 里 meta-data 的 android:name 和组件类名
   （activity/service/receiver/provider 的 android:name，混淆后
   通常保留，是 dex 被混淆时少有的包名证据）。注意只认元素上
   的属性：字符串池里随便躺个点分字符串（meta-data 的 value、
   权限名、反射类名常量）不算装了 SDK，以前那样能凑 high。

APK 和 AAB 都扫，靠内容认不靠扩展名：zip 里有 BundleConfig.pb
就是 AAB，按模块扫 <module>/dex、<module>/manifest、
<module>/lib（base + 动态功能模块都算，功能模块里的 SDK
一样要申报）；没有就是 APK，扫根目录那套。AAB 的 manifest
不是二进制 AXML，是 aapt2 的 protobuf XmlNode，下面手写了个
wire 解析器读它，不引 protobuf 依赖。assets/、root/、
BUNDLE-METADATA/ 里塞的 dex/.so 两边都不算证据——Android
不会从那些地方加载代码。

解压全程流式带上限：zip bomb 的 dex 解压后可以几个 G，
无上限读进内存 CI 直接 OOM。超限的条目跳过并给 warning，
不装作扫过了。

结果带 evidence + confidence，让人自己判断，申报前人工核对。
"""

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
# 描述符可以是数组型（[Lcom/foo/Bar;，只引用了数组也算引用了这个类）。
# 段里不许有点/连字符/空段：Lcom.umeng.Foo; 这种点分写法 dex 里根本
# 不存在，认了就是给伪造描述符开门。
_DESCRIPTOR = re.compile(r"\[*L([^\x00-\x20\x7f.;\[\]/-]+(?:/[^\x00-\x20\x7f.;\[\]/-]+)*);")
_MAX_DESCRIPTOR = 2048  # 真类名再长也到不了这，超了是拿别名膨胀内存的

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

# 名字太泛的 meta-key：个推的 PUSH_APPID 这种，谁家推送/自有配置
# 都可能叫这名。三个一起出现也不算实锤（自有推送配置同样会凑齐
# APPID+APPKEY+APPSECRET），只靠它们一律 low 候选，包名/.so 说了算。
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
        if kinds == {"so", "meta"}:
            # 通用 key 名（PUSH_APPID 谁家自有推送都可能叫）不构成
            # 第二证据，不能帮 .so 凑 high
            keys = {e[5:] for e in self.evidence if e.startswith("meta:")}
            if keys and keys <= GENERIC_META_KEYS:
                return "medium"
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


def default_dataset_path() -> Path | None:
    # 仓库里跑的时候 data/ 在上一级；装成包之后走 package data 兜底
    here = Path(__file__).resolve().parent
    for cand in (here.parent / "data" / "sdks.json", here / "data" / "sdks.json"):
        if cand.exists():
            return cand
    return None


def load_dataset(path: str | Path | None = None) -> list[dict]:
    if path is None:
        path = default_dataset_path()
        if path is None:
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
        # 列表字段只验了是 list，元素塞个 int 进去以前要等扫到一半
        # 才 AttributeError 炸掉；空前缀/尾巴带点的前缀更阴，
        # 不报错、静默漏报。指纹格式在这一次验清。
        for fname in ("package_prefixes", "so_files", "meta_data_keys",
                      "data_types"):
            vals = sdk[fname]
            if not all(isinstance(v, str) and v for v in vals):
                raise ValueError(
                    f"{path}: {sdk['id']} {fname} must be non-empty strings")
            if len(set(vals)) != len(vals):
                raise ValueError(f"{path}: {sdk['id']} {fname} has duplicates")
        for prefix in sdk["package_prefixes"]:
            if not re.fullmatch(r"[^\s./;\[\]-]+(\.[^\s./;\[\]-]+)*", prefix) \
                    or ".." in prefix or prefix.endswith("."):
                raise ValueError(
                    f"{path}: {sdk['id']} bad package_prefix {prefix!r}")
        for so in sdk["so_files"]:
            if "/" in so or not so.endswith(".so"):
                raise ValueError(f"{path}: {sdk['id']} bad so_file {so!r}")
        for key in sdk["meta_data_keys"]:
            if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in key):
                raise ValueError(f"{path}: {sdk['id']} bad meta key {key!r}")
        url = sdk["privacy_url"]
        if url and not url.startswith("https://"):
            # javascript:/data: 塞进申报表链接栏就是注入，数据集 PR 也得防
            raise ValueError(f"{path}: {sdk['id']} privacy_url must be https")
    ids = [sdk["id"] for sdk in data["sdks"]]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{path}: duplicate sdk id")
    return data["sdks"]


def _read_capped(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int,
                 budget: list[int], warnings: list[str]) -> bytes | None:
    """流式读一个条目，超 cap 或超总预算就放弃（不把 zip bomb 解进内存）。

    中央目录里的 file_size 可以撒谎，所以边读边数，数超了立刻停。
    单条目 CRC 坏/加密只跳过这一条，不连累整份扫描。
    """
    if budget[0] >= MAX_TOTAL_BYTES:
        warnings.append(
            f"{info.filename} 已跳过：解压总量已达上限 {MAX_TOTAL_BYTES}。"
            f"skipped oversized entry {info.filename}")
        return None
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
                    # 解压的活已经干了就得记账：不记的话一百个模块
                    # 各塞一个刚超 cap 的 dex，能把 64MiB 解一百遍，
                    # 总量上限形同虚设
                    budget[0] += total
                    warnings.append(
                        f"{info.filename} 解压超过上限，已跳过（zip bomb 或异常条目）。"
                        f"skipped oversized entry {info.filename}")
                    return None
                chunks.append(chunk)
    except Exception as e:  # CRC 坏、加密条目、压缩方法不支持……
        budget[0] += total  # CRC 是读到尾才发现的，活干了记账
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
    if header_size != 112:
        return None
    # header 里写的 file_size 和实际对不上 = 截断/拼接的假 dex。
    # 以前只验 type 表在界内，尾巴砍掉一半照样出 high。
    if struct.unpack_from(fmt + "I", blob, 32)[0] != len(blob):
        return None
    string_ids_size, string_ids_off = struct.unpack_from(fmt + "II", blob, 56)
    type_ids_size, type_ids_off = struct.unpack_from(fmt + "II", blob, 64)
    if type_ids_size > MAX_TYPE_IDS or string_ids_size > MAX_TYPE_IDS * 4:
        return None
    if string_ids_size and string_ids_off < header_size:
        return None
    if type_ids_size and type_ids_off < header_size:
        return None
    if string_ids_off + string_ids_size * 4 > len(blob):
        return None
    if type_ids_off + type_ids_size * 4 > len(blob):
        return None

    cache: dict[int, str | None] = {}

    def dex_string(idx: int) -> str | None:
        # 一百万个 type_id 全指向同一条长描述符是现成的内存炸弹：
        # 不缓存的话每条都重新解码一份。实测 20 万别名 = 12 亿字符。
        if idx in cache:
            return cache[idx]
        cache[idx] = None  # 先占位，下面各 return 点不用逐个写缓存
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
        cache[idx] = blob[pos:end].decode("utf-8", "replace")
        return cache[idx]

    out: list[str] = []
    seen: set[str] = set()
    for i in range(type_ids_size):
        desc_idx = struct.unpack_from(fmt + "I", blob, type_ids_off + i * 4)[0]
        s = dex_string(desc_idx)
        if not s or len(s) > _MAX_DESCRIPTOR:
            continue
        m = _DESCRIPTOR.fullmatch(s)
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            out.append(m.group(1))
    return out


def _axml_pool(blob, pos, size, header_size):
    """读一个字符串池 chunk，回 list（坏掉的槽位是 None，保下标）。

    以前靠正则扫 utf-16 字符串，长度前缀落在可打印区间时会把
    前一个字符粘到字符串头上。池子本来有偏移表，照着读就行。
    池头本身烂了回 None，单条字符串烂了只空那个槽。
    """
    if header_size < 28 or size < header_size:
        return None
    count, _styles, flags, strings_start = struct.unpack_from(
        "<IIII", blob, pos + 8)
    if count > MAX_POOL_STRINGS:
        return None
    utf8 = bool(flags & 0x100)
    offsets_at = pos + header_size
    if offsets_at + count * 4 > pos + size:
        return None
    if strings_start > size:
        return None
    out: list = [None] * count
    cache: dict[int, str | None] = {}
    for i in range(count):
        rel = struct.unpack_from("<I", blob, offsets_at + i * 4)[0]
        if rel in cache:
            # 偏移表全指向同一条 8000 字字符串：不缓存就是
            # 30 万份拷贝，96KB 的 manifest 解出 160MB
            out[i] = cache[rel]
            continue
        p = pos + strings_start + rel
        if p >= pos + size:
            cache[rel] = None
            continue
        try:
            if utf8:
                # 两个长度（utf16 长、utf8 长），各 1-2 字节，跳过第一个
                b = blob[p]; p += 1 + (1 if b & 0x80 else 0)
                b = blob[p]
                if b & 0x80:
                    blen = ((b & 0x7F) << 8) | blob[p + 1]
                    p += 2
                else:
                    blen = b
                    p += 1
                if blen > 8192 or p + blen > pos + size:
                    cache[rel] = None
                    continue
                out[i] = cache[rel] = blob[p:p + blen].decode(
                    "utf-8", "replace")
            else:
                ln = struct.unpack_from("<H", blob, p)[0]
                p += 2
                if ln & 0x8000:
                    ln = ((ln & 0x7FFF) << 16) | struct.unpack_from(
                        "<H", blob, p)[0]
                    p += 2
                if ln > 8192 or p + ln * 2 > pos + size:
                    cache[rel] = None
                    continue
                # 孤代理 decode 不报错、原样留在 str 里，后面写
                # JSON/申报表文件时 utf-8 编码直接炸。换成 �，
                # 和 JS TextDecoder 一个口径。
                out[i] = cache[rel] = re.sub(
                    "[\ud800-\udfff]", "\ufffd",
                    blob[p:p + ln * 2].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            cache[rel] = None
            continue
    return out


# 组件标签：android:name 是类名。application 也算（加固的 StubApp
# 就挂这），instrumentation 同理。
_COMPONENT_TAGS = {"activity", "activity-alias", "service", "receiver",
                   "provider", "application", "instrumentation"}


def _is_android_ns(ns):
    return ns.rstrip("/").endswith("/apk/res/android")


def _resolve_class(name, pkg):
    # Manifest 里组件名可以写相对的（.PushService / PushService）
    if name.startswith("."):
        return pkg + name if pkg else name
    if "." not in name and pkg:
        return pkg + "." + name
    return name


# meta-data 能挂的父元素。组件只能挂 application 底下，
# application/instrumentation 只能挂 manifest 底下。挂错地方的
# service/meta-data 系统根本不注册，以前一律认，queries 里塞个
# service 就能凑 manifest-class high。
_META_PARENTS = {"application", "activity", "activity-alias", "service",
                 "receiver", "provider", "instrumentation"}


def _placement_ok(tag, parent_tag, parent_ok, is_root):
    """元素位置合不合法（父元素本身也得在合法位置上）。"""
    if is_root:
        return tag == "manifest"
    if not parent_ok:
        return False
    if tag in ("application", "instrumentation"):
        return parent_tag == "manifest"
    if tag in _COMPONENT_TAGS:
        return parent_tag == "application"
    if tag == "meta-data":
        return parent_tag in _META_PARENTS
    return True  # uses-sdk/queries/intent-filter 之类，位置不挑


def _parse_axml(blob):
    """二进制 Manifest -> (meta_keys, components, pool, broken, saw_el)。

    只认元素属性：meta-data 的 android:name 是 key，组件的
    android:name 是类名。池子里躺着的其它字符串一概不算。
    属性命名空间要分清：name/targetActivity 必须是 android 命名
    空间的（无命名空间的 name、app:name 系统都不认，以前无 ns
    的放行是个洞），package 反过来必须是无命名空间的。元素本身
    带异命名空间（foo:service）或挂错父元素（queries 里的
    service）也不算，系统不会注册它。
    畸形 chunk 跳过接着扫（broken=True），别一烂全烂。
    """
    if len(blob) < 8 or blob[:4] != b"\x03\x00\x08\x00":
        return None
    pool = None
    meta, comps, pkg = set(), set(), ""
    saw_el = broken = False
    stack: list[tuple] = []  # (tag, placement_ok)
    pos = 8
    while pos + 8 <= len(blob):
        ctype, hdr, size = struct.unpack_from("<HHI", blob, pos)
        if size < 8 or hdr < 8 or hdr > size or pos + size > len(blob):
            broken = True
            break
        try:
            if ctype == 0x0001 and pool is None:  # 字符串池
                pool = _axml_pool(blob, pos, size, hdr)
                if pool is None:
                    broken = True
            elif ctype == 0x0103 and pool is not None:  # end element
                name_idx = struct.unpack_from("<I", blob, pos + 20)[0] \
                    if size >= 24 else None
                tag = pool[name_idx] if name_idx is not None \
                    and name_idx < len(pool) else None
                if stack and stack[-1][0] == tag:
                    stack.pop()
                elif tag in [t for t, _ in stack]:
                    broken = True  # 嵌套对不上，弹到匹配处接着扫
                    while stack and stack[-1][0] != tag:
                        stack.pop()
                    stack.pop()
                else:
                    broken = True
            elif ctype == 0x0102 and pool is not None:  # start element
                saw_el = True
                if size < 36:
                    broken = True
                    stack.append((None, False))
                else:
                    el_ns_idx, name_idx = struct.unpack_from(
                        "<II", blob, pos + 16)
                    tag = pool[name_idx] if name_idx < len(pool) else None
                    el_ns = pool[el_ns_idx] if el_ns_idx < len(pool) else None
                    # 元素命名空间：无 ns 或 android ns 才认，
                    # foo:service 这种系统当不认识的标签忽略
                    ns_ok = el_ns_idx == 0xFFFFFFFF or not el_ns \
                        or _is_android_ns(el_ns)
                    parent_tag, parent_ok = stack[-1] if stack else (None, True)
                    ok = ns_ok and tag is not None and _placement_ok(
                        tag, parent_tag, parent_ok, not stack)
                    if not stack and tag != "manifest":
                        broken = True  # 根元素不是 manifest
                    astart, asize, acount = struct.unpack_from(
                        "<HHH", blob, pos + 24)
                    attrs = {}  # (ns_kind, name) -> value
                    for a in range(acount):
                        ap = pos + 16 + astart + a * max(asize, 20)
                        if ap + 20 > pos + size:
                            broken = True
                            break
                        ans, aname, araw = struct.unpack_from("<III", blob, ap)
                        atype = blob[ap + 15]
                        adata = struct.unpack_from("<I", blob, ap + 16)[0]
                        if aname >= len(pool) or not pool[aname]:
                            continue
                        if ans == 0xFFFFFFFF:
                            kind = "none"
                        else:
                            ns = pool[ans] if ans < len(pool) else None
                            if not ns:
                                kind = "none"
                            elif _is_android_ns(ns):
                                kind = "android"
                            else:
                                continue  # app:name 之类不算
                        if araw != 0xFFFFFFFF and araw < len(pool):
                            val = pool[araw]
                        elif atype == 3 and adata < len(pool):
                            val = pool[adata]
                        else:
                            continue
                        if val and (kind, pool[aname]) not in attrs:
                            attrs[(kind, pool[aname])] = val
                    if ok:
                        if tag == "manifest":
                            pkg = attrs.get(("none", "package"), pkg)
                        elif tag == "meta-data" \
                                and attrs.get(("android", "name")):
                            meta.add(attrs[("android", "name")])
                        elif tag in _COMPONENT_TAGS:
                            if attrs.get(("android", "name")):
                                comps.add(attrs[("android", "name")])
                            if attrs.get(("android", "targetActivity")):
                                comps.add(attrs[("android", "targetActivity")])
                    stack.append((tag, ok))
        except (IndexError, struct.error):
            broken = True  # 这个 chunk 烂了，下一个接着来
        pos += size
    if pool is None:
        return None
    comps = {_resolve_class(c, pkg) for c in comps}
    return meta, comps, {s for s in pool if s}, broken or not saw_el, saw_el


# AAB 的 manifest 是 protobuf（aapt2 Resources.proto 的 XmlNode），
# 字段号照官方 schema：XmlNode.element=1；XmlElement 的
# namespace_uri=2、name=3、attribute=4、child=5；XmlAttribute 的
# namespace_uri=1、name=2、value=3（source/resource_id/compiled_item
# 是 4/5/6，跳过）。手写 wire 解析，零依赖的老规矩。
MAX_PROTO_DEPTH = 64      # manifest 正常嵌套不到 10 层，64 已经很宽
MAX_PROTO_ELEMENTS = 100_000


def _proto_fields(blob, start, end):
    """迭代一段 protobuf 消息的 (field, wire, value)。

    varint 回 int，length-delimited 回 memoryview 切片（不拷贝：
    嵌套 64 层每层拷一份 16MiB 是现成的放大器），32/64 位回
    原始字节。结构烂了（截断、wire type 非法、field 0、varint
    超长）抛 ValueError，调用方整份放弃走 fallback——proto 没有
    AXML 那种 chunk 边界可以跳过烂的接着扫。
    """
    pos = start
    while pos < end:
        key, pos = _proto_varint(blob, pos, end)
        field, wire = key >> 3, key & 7
        if field == 0:
            raise ValueError("proto field 0")
        if wire == 0:
            value, pos = _proto_varint(blob, pos, end)
            yield field, wire, value
        elif wire == 2:
            size, pos = _proto_varint(blob, pos, end)
            if size > end - pos:
                raise ValueError("proto length overrun")
            yield field, wire, blob[pos:pos + size]
            pos += size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if size > end - pos:
                raise ValueError("proto fixed overrun")
            yield field, wire, blob[pos:pos + size]
            pos += size
        else:  # 3/4 是已废弃的 group，6/7 不存在
            raise ValueError(f"proto wire type {wire}")


def _proto_varint(blob, pos, end):
    result = shift = 0
    for _ in range(10):  # 64 位 varint 最多 10 字节
        if pos >= end:
            raise ValueError("proto varint truncated")
        b = blob[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
    raise ValueError("proto varint too long")


def _proto_str(raw):
    # proto3 的 string 必须是合法 UTF-8，烂了就是整份不可信
    return bytes(raw).decode("utf-8")


def _parse_proto_manifest(blob):
    """protobuf XmlNode manifest -> (meta_keys, components) 或 None。

    认法和 AXML 一致：只认元素属性，meta-data 的 android:name
    是 key、组件的 android:name 是类名；别的命名空间下的同名
    属性（app:name）不算，meta-data 的 value、文本节点里写个
    key 也不算。根元素不是 manifest 就不是 manifest，回 None
    让调用方走 fallback，别把任意 proto 当清单读。
    """
    try:
        blob = memoryview(blob)
        root = None
        for field, wire, value in _proto_fields(blob, 0, len(blob)):
            if field == 1 and wire == 2:
                root = value  # oneof element，后出现的覆盖先前的
        if root is None:
            return None
        meta, comps, pkg = set(), set(), ""
        # 显式栈迭代，嵌套再深也不爆 Python 递归
        stack = [(root, 0, None, True)]
        elements = 0
        while stack:
            raw, depth, parent_tag, parent_ok = stack.pop()
            if depth > MAX_PROTO_DEPTH:
                return None
            elements += 1
            if elements > MAX_PROTO_ELEMENTS:
                return None
            tag = ""
            el_ns = ""
            attrs = {}
            children = []
            for field, wire, value in _proto_fields(raw, 0, len(raw)):
                if wire != 2:
                    continue
                if field == 2:
                    el_ns = _proto_str(value)
                elif field == 3:
                    tag = _proto_str(value)
                elif field == 4:
                    ns = name = val = ""
                    for af, aw, av in _proto_fields(value, 0, len(value)):
                        if aw != 2:
                            continue
                        if af == 1:
                            ns = _proto_str(av)
                        elif af == 2:
                            name = _proto_str(av)
                        elif af == 3:
                            val = _proto_str(av)
                    # 分清命名空间：package 是无 ns 的，
                    # name/targetActivity 必须是 android ns 的，
                    # app:name 和无 ns 的 name 系统都不认
                    if name and val:
                        if not ns:
                            attrs.setdefault(("none", name), val)
                        elif _is_android_ns(ns):
                            attrs.setdefault(("android", name), val)
                elif field == 5:
                    children.append(value)
            if depth == 0 and tag != "manifest":
                return None
            ns_ok = not el_ns or _is_android_ns(el_ns)
            ok = ns_ok and _placement_ok(tag, parent_tag, parent_ok,
                                         depth == 0)
            if ok:
                if tag == "manifest":
                    pkg = attrs.get(("none", "package"), pkg)
                elif tag == "meta-data" and attrs.get(("android", "name")):
                    meta.add(attrs[("android", "name")])
                elif tag in _COMPONENT_TAGS:
                    if attrs.get(("android", "name")):
                        comps.add(attrs[("android", "name")])
                    if attrs.get(("android", "targetActivity")):
                        comps.add(attrs[("android", "targetActivity")])
            for child in reversed(children):
                # XmlNode 里 element=1 才是元素，text=2 是文本节点不算
                for field, wire, value in _proto_fields(
                        child, 0, len(child)):
                    if field == 1 and wire == 2:
                        stack.append((value, depth + 1, tag, ok))
    except (ValueError, UnicodeDecodeError):
        return None
    return meta, {_resolve_class(c, pkg) for c in comps}



def _xml_attr(attrs: str, name: str):
    """从标签属性串里抽一个属性值，属性名必须精确匹配。

    以前 (?:android:)?name 的正则能被 app:name、username=
    这种后缀蒙混，注释里的 meta-data 也照单全收。
    """
    m = re.search(r"(?<![\w:.-])" + re.escape(name) +
                  r"\s*=\s*(?:\"([^\"]{1,512})\"|'([^']{1,512})')", attrs)
    if not m:
        return None
    val = m.group(1) if m.group(1) is not None else m.group(2)
    # XML 实体是真解析器会解的：UMENG&#95;APPKEY 就是 UMENG_APPKEY，
    # 不解就是漏报；&amp; 最后解，免得 &amp;#95; 被二次展开
    def _ent(mo):
        body = mo.group(1)
        if body.startswith("#x"):
            return chr(int(body[2:], 16)) if int(body[2:], 16) < 0x110000 \
                else mo.group(0)
        if body.startswith("#"):
            return chr(int(body[1:])) if int(body[1:]) < 0x110000 \
                else mo.group(0)
        return {"lt": "<", "gt": ">", "quot": '"', "apos": "'"}.get(
            body, mo.group(0))
    val = re.sub(r"&(#x[0-9a-fA-F]+|#\d+|lt|gt|quot|apos);", _ent, val)
    return val.replace("&amp;", "&")


def _parse_plain_manifest(text: str):
    """apktool 明文 XML -> (meta_keys, components)。

    不引 XML 解析器（内部实体展开是另一口锅），手写 token 扫描：
    先剥注释/CDATA/处理指令/DOCTYPE（里面的标签不算数），再按
    引号感知的标签正则走栈，命名空间和父元素位置的口径和
    AXML/proto 版一致。属性值里带 > 或假标签也骗不过去。
    """
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"<!\[CDATA\[.*?\]\]>", "", text, flags=re.S)
    text = re.sub(r"<\?.*?\?>", "", text, flags=re.S)
    text = re.sub(r"<!DOCTYPE(?:[^>\[]|\[.*?\])*>", "", text, flags=re.S)
    meta, comps, pkg = set(), set(), ""
    stack = []  # (tag, placement_ok, default_ns, android_prefix_ns)
    for m in re.finditer(
            r"<(/?)([A-Za-z_][\w:.-]*)((?:[^>\"']|\"[^\"]*\"|'[^']*')*?)(/?)>",
            text):
        closing, tag, attrs, self_closing = m.groups()
        if closing:
            names = [t for t, _, _, _ in stack]
            if tag in names:
                while stack and stack[-1][0] != tag:
                    stack.pop()
                stack.pop()
            continue
        parent_tag, parent_ok, parent_ns, parent_android = \
            stack[-1] if stack else (None, True, "", None)
        default_ns = _xml_attr(attrs, "xmlns")
        if default_ns is None:
            default_ns = parent_ns
        android_ns = _xml_attr(attrs, "xmlns:android")
        if android_ns is None:
            android_ns = parent_android
        # 带前缀的标签（foo:service）、默认命名空间是异类的，
        # 或 android 前缀被绑到别的 URI 上（xmlns:android="urn:evil"
        # 时 android:name 就不是系统认的那个属性），都不算
        ns_ok = ":" not in tag and (not default_ns
                                    or _is_android_ns(default_ns)) \
            and (android_ns is None or _is_android_ns(android_ns))
        ok = ns_ok and _placement_ok(tag, parent_tag, parent_ok,
                                     not stack)
        if ok:
            if tag == "manifest":
                pkg = _xml_attr(attrs, "package") or pkg
            elif tag == "meta-data":
                name = _xml_attr(attrs, "android:name")
                if name:
                    meta.add(name)
            elif tag in _COMPONENT_TAGS:
                for attr in ("android:name", "android:targetActivity"):
                    name = _xml_attr(attrs, attr)
                    if name:
                        comps.add(name)
        if not self_closing:
            stack.append((tag, ok, default_ns, android_ns))
    return meta, {_resolve_class(c, pkg) for c in comps}


def _manifest_info(blob, warnings):
    """Manifest -> (meta_keys, component 类名集)。

    解析不了就退回字符串扫描找 meta-key（medium 证据），但组件
    类名不认了——任意点分字符串凑 high 就是这么来的。退回时
    给 warning，别静默。
    """
    if not blob:
        return set(), set()
    parsed = _parse_axml(blob)
    if parsed is not None:
        meta, comps, pool, broken, saw_el = parsed
        if broken:
            warnings.append(
                "AndroidManifest.xml 结构畸形/不完整（无元素或 chunk 损坏），"
                "meta-key/组件证据可能漏报。malformed manifest")
            if not saw_el and not meta and not comps:
                # 只剩池子（元素全被截掉）key 还能捞；元素在但
                # 位置/命名空间不合法时不许退回池子，不然塞个
                # 假 service 再附个烂 chunk 就把 key 捞回来了
                return pool, set()
        return meta, comps
    if blob[:4] == b"\x03\x00\x08\x00":
        warnings.append(
            "AndroidManifest.xml 是畸形 AXML，解析失败，退回字符串扫描，"
            "meta-key 可能漏报、组件类名不计证据。malformed manifest")
        return _strings(blob), set()
    # AAB 的 manifest（和 aapt2 --proto-format 的中间产物）是
    # protobuf XmlNode。明文 XML 以 < 开头，先分开再试 proto，
    # 免得 proto 里某个属性值带 < 和 manifest 字样被当明文抽。
    if not blob.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):
        proto = _parse_proto_manifest(blob)
        if proto is not None:
            return proto
    text = blob.decode("utf-8", "replace")
    if text.lstrip("\ufeff \t\r\n").startswith("<") and "manifest" in text:
        return _parse_plain_manifest(text)
    warnings.append(
        "AndroidManifest.xml 无法解析（AXML/明文 XML/protobuf 都不是或已损坏），"
        "退回字符串扫描，meta-key 可能漏报、组件类名不计证据。"
        "unparseable manifest")
    return _strings(blob), set()


# abi -> (ELF class, e_machine)：arm64/x86_64/mips64 是 64 位，
# 其余 32 位。光对 e_machine 不够，64 位头塞进 armeabi 目录
# 以前也算数（mips/mips64 的 e_machine 还一样，全靠 class 分）。
_ABI_ELF = {
    "arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "armeabi": (1, 40),
    "x86": (1, 3), "x86_64": (2, 62), "mips": (1, 8), "mips64": (2, 8),
}


def _is_elf(head: bytes, abi: str, file_size: int | None = None) -> bool:
    """验 ELF 头：魔数、class/e_machine 对 abi、ET_DYN、程序头表在文件内。

    以前 20 字节的假头（ET_REL 的 .o 改名都行）就算 .so 证据，
    配个 meta-key 直接凑 high。真 .so 是 ET_DYN 且必有程序头表，
    这两条卡住，伪造成本就不是写几个字节了。head 只读了头
    64 字节，程序头表是否落在文件内拿 file_size 验。
    """
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return False
    ei_class, ei_data, ei_version = head[4], head[5], head[6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return False
    if _ABI_ELF.get(abi, (ei_class, None))[0] != ei_class:
        return False
    ehsize = 64 if ei_class == 2 else 52
    if len(head) < ehsize:
        return False
    fmt = "<" if ei_data == 1 else ">"
    e_type, machine = struct.unpack_from(fmt + "HH", head, 16)
    if e_type != 3:  # ET_DYN，.o 是 ET_REL=1
        return False
    if machine != _ABI_ELF.get(abi, (ei_class, machine))[1]:
        return False
    if ei_class == 2:
        phoff = struct.unpack_from(fmt + "Q", head, 32)[0]
        phentsize, phnum = struct.unpack_from(fmt + "HH", head, 54)
        real_ehsize = struct.unpack_from(fmt + "H", head, 52)[0]
    else:
        phoff = struct.unpack_from(fmt + "I", head, 28)[0]
        phentsize, phnum = struct.unpack_from(fmt + "HH", head, 42)
        real_ehsize = struct.unpack_from(fmt + "H", head, 40)[0]
    if real_ehsize != ehsize or phoff == 0 or phnum == 0:
        return False
    if phentsize != (56 if ei_class == 2 else 32):
        return False
    if file_size is not None and phnum < 0xFFFF \
            and phoff + phnum * phentsize > file_size:
        return False
    return True

def _unknown_prefixes(descriptors: list[str], sdks: list[dict]) -> list[dict]:
    """发现数据集未收录的包前缀候选。

    dex 里成片出现（>=3 个类）、非已知 SDK、非平台/通用库、包名段
    不像混淆短名的，按前三段分组。启发式而已，自有代码也会混进来，
    只叫「候选」。按类数降序，最多 20 个。

    坑：分组只有三段，已知前缀常有四段（com.amap.api.maps），
    组 com.amap.api 是它的父包。以前只排「组在已知前缀下面」，
    高德/穿山甲（com.bytedance.sdk）/支付宝（com.alipay.android）/
    腾讯云（com.tencent.qcloud）全被报成未知。父包也算已知家族，
    两个方向都排。代价：同父包下真出了新 SDK 会被吞，认了——
    把已知 SDK 报成未知更误导。
    """
    known = {p for sdk in sdks for p in sdk.get("package_prefixes", [])}
    # 已知前缀的全部祖先：组落在里面 = 已知家族的父包/本身
    known_anc = set()
    for k in known:
        segs = k.split(".")
        for i in range(1, len(segs) + 1):
            known_anc.add(".".join(segs[:i]))
    generic = {g.rstrip(".") for g in GENERIC_PREFIXES}

    def keep(group):
        segs = group.split(".")
        # 混淆包名段是 a/b/c1 这种短名；首段 cn/com 本来就短，不算
        if any(re.fullmatch(r"[a-z]{1,2}\d*", s) for s in segs[1:]):
            return False
        # 组或组的任一祖先命中已知/通用 = 不报（祖先命中即组在它下面）
        for i in range(1, len(segs) + 1):
            anc = ".".join(segs[:i])
            if anc in generic:
                return False
            if anc in known:
                return False
        return group not in known_anc

    # 先按组过滤再计数：以前每个类都拿 ~130 条前缀逐个 startswith，
    # 6 万个类的 dex 光这步就一秒多。组判定缓存一下，类只管数数。
    verdict: dict[str, bool] = {}
    groups: dict[str, list] = {}  # group -> [类数, 样例(留最小3个)]
    for d in descriptors:
        parts = d.split("/")
        if len(parts) < 3:
            continue  # 包名至少两段（com.vendor.Class）
        group = ".".join(parts[:3]) if len(parts) > 3 else ".".join(parts[:-1])
        ok = verdict.get(group)
        if ok is None:
            ok = verdict[group] = keep(group)
        if not ok:
            continue
        ent = groups.get(group)
        if ent is None:
            ent = groups[group] = [0, []]
        ent[0] += 1
        dotted = d.replace("/", ".")
        samples = ent[1]
        if len(samples) < 3:
            samples.append(dotted)
            samples.sort()
        elif dotted < samples[-1]:
            samples[-1] = dotted
            samples.sort()
    out = [{"prefix": g, "class_count": n, "sample_classes": samples}
           for g, (n, samples) in groups.items() if n >= 3]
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


def _classify_entry(name: str, is_aab: bool):
    """zip 条目 -> (kind, abi, module)，kind 是 dex/manifest/so/None。

    APK 认根目录那套；AAB 认每个模块目录下的 dex/、manifest/、
    lib/<abi>/（base 和动态功能模块一视同仁）。两种格式里
    assets/、root/、BUNDLE-METADATA/ 下的同名文件都不算——
    Android 不会从那儿加载 dex/.so，塞进去的只能是假证据。
    dex 编号只认 classes.dex 和 classes2.dex 起：classes0/1/01
    系统根本不加载，以前塞个 classes1.dex 就能凑 package high。
    """
    parts = name.split("/")
    base = parts[-1]
    if is_aab:
        module = parts[0]
        # 模块名是 split 名，字符集就字母数字下划线连字符；
        # ../dex/classes.dex 这种路径穿越式条目不算模块
        if module in ("BUNDLE-METADATA", "META-INF") or len(parts) < 3 \
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", module):
            return None, None, None
        if (len(parts) == 3 and parts[1] == "dex"
                and re.fullmatch(r"classes(?:[2-9]|[1-9]\d+)?\.dex", base)):
            return "dex", None, module
        if (len(parts) == 3 and parts[1] == "manifest"
                and base == "AndroidManifest.xml"):
            return "manifest", None, module
        if (len(parts) == 4 and parts[1] == "lib"
                and parts[2] in _ABI_MACHINE
                and base.lower().endswith(".so")):
            return "so", parts[2], module
        return None, None, None
    if (len(parts) == 3 and parts[0] == "lib" and parts[1] in _ABI_MACHINE
            and base.lower().endswith(".so")):
        return "so", parts[1], None
    if len(parts) == 1 and re.fullmatch(r"classes(?:[2-9]|[1-9]\d+)?\.dex", base):
        return "dex", None, None
    if name == "AndroidManifest.xml":
        return "manifest", None, None
    return None, None, None


def _glob_match(pattern: str, name: str) -> bool:
    """so_files 的 glob：只有 * 和 ? 是通配，其余字面。

    以前用 fnmatch：Windows 上大小写不敏感（libbugly.so 能命中
    libBugly.so）、[BX] 是字符类，JS 版两样都不是，同一包两边
    结果不一样。口径统一成大小写敏感、[] 字面。
    """
    rx = re.escape(pattern).replace(r"\*", r"[\s\S]*") \
        .replace(r"\?", r"[\s\S]")
    return re.fullmatch(rx, name) is not None


def scan_apk_detailed(apk_path: str | Path, sdks: list[dict]) -> ScanResult:
    """扫一个 APK 或 AAB（靠内容认：有 BundleConfig.pb 就是 AAB）。"""
    warnings: list[str] = []
    descriptors: list[str] = []
    descriptor_set: set[str] = set()
    meta_keys: set[str] = set()
    components: set[str] = set()
    so_files: set[str] = set()
    budget = [0]
    dex_seen = manifest_seen = False
    names = []

    modules: set[str] = set()
    with zipfile.ZipFile(apk_path) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            warnings.append(f"条目数 {len(infos)} 超过上限 {MAX_ENTRIES}，只扫前面的。")
            infos = infos[:MAX_ENTRIES]
        names = [info.filename for info in infos]
        # AAB 靠 BundleConfig.pb 认，不靠扩展名：改名成 .apk 的
        # bundle 一样扫得动；反过来 APK 里塞个 base/dex 冒充
        # bundle 证据，没 BundleConfig.pb 就不认模块路径。
        # 但光有 BundleConfig.pb 也不够：往 APK 根目录塞一个空的
        # BundleConfig.pb，以前整个包就被当 AAB、根目录 dex 全
        # 不扫，SDK 整片漏报——这是现成的藏匿手法。根目录有 APK
        # 结构（manifest/dex/lib）就按 APK 扫并警告，真 AAB 根
        # 目录不会有这些。
        root_apk = any(_classify_entry(n, False)[0] for n in names)
        is_aab = "BundleConfig.pb" in names and not root_apk
        if "BundleConfig.pb" in names and root_apk:
            warnings.append(
                "有 BundleConfig.pb 但根目录也有 APK 结构"
                "（AndroidManifest.xml/classes*.dex/lib），按 APK 扫描，"
                "模块路径下的文件未扫描；真 AAB 根目录不会有这些，"
                "请确认文件没被动过手脚。"
                "BundleConfig.pb present but root looks like an APK, "
                "scanned as APK")
        seen: set[str] = set()
        for info in infos:
            name = info.filename
            kind, abi, module = _classify_entry(name, is_aab)
            if name in seen:
                # 重复条目只认第一份；dex/manifest 重复多半是塞假货，
                # 别静默吞了
                if kind in ("dex", "manifest", "so"):
                    warnings.append(f"重复条目 {name}，只扫第一份。")
                continue
            seen.add(name)
            if kind is None:
                continue
            if module:
                modules.add(module)
            base = name.rsplit("/", 1)[-1]
            if kind == "so":
                # 只读头 64 字节验 ELF，不把整个 .so 解出来
                try:
                    with zf.open(info) as fh:
                        head = fh.read(64)
                except Exception as e:
                    warnings.append(f"{name} 读取失败已跳过：{e}")
                    continue
                if _is_elf(head, abi, info.file_size):
                    so_files.add(base)
                else:
                    warnings.append(f"{name} 不是合法 ELF（空文件或伪造），不计为证据。")
            elif kind == "dex":
                dex_seen = True
                blob = _read_capped(zf, info, MAX_DEX_BYTES, budget, warnings)
                if blob is None:
                    continue
                descs = _dex_descriptors(blob)
                if descs is None:
                    warnings.append(
                        f"{name} 不是合法 dex（假文件/截断/加固壳），已忽略，"
                        f"其中 SDK 可能漏报。")
                else:
                    # 边扫边去重：一百个模块各放一份同样的类表，
                    # 全攒到最后再去重是白占内存
                    for d in descs:
                        if d not in descriptor_set:
                            descriptor_set.add(d)
                            descriptors.append(d)
            elif kind == "manifest":
                manifest_seen = True
                blob = _read_capped(zf, info, MAX_MANIFEST_BYTES, budget, warnings)
                if blob is not None:
                    if not blob:
                        warnings.append(
                            f"{name} 为空，meta-key/组件类名"
                            "无法检测，结果可能不完整。empty manifest")
                    mk, comps = _manifest_info(blob, warnings)
                    meta_keys |= mk
                    components |= comps

    # 没 dex / 没 manifest 以前全是静默「未检测到」，拿着空清单
    # 去申报最坑。缺啥喊啥。
    if is_aab and modules - {"base"}:
        # 功能模块里的 SDK 一样要申报，扫是扫了，提醒一句它在里面
        warnings.append(
            "AAB 含 {} 个模块（{}），动态功能模块里的 SDK 已一并扫描，"
            "申报时别漏。aab modules scanned: {}".format(
                len(modules), ", ".join(sorted(modules)),
                ", ".join(sorted(modules))))
    if not is_aab and any(n.startswith("base/dex/")
                          or n.startswith("base/manifest/") for n in names):
        warnings.append(
            "有 base/dex、base/manifest 结构但没有 BundleConfig.pb，"
            "不像完整的 AAB，模块路径下的 dex/manifest 未扫描；"
            "请确认文件没损坏，或用 bundletool 生成 universal APK 再扫。"
            "looks like an AAB but BundleConfig.pb is missing")
    if not dex_seen:
        warnings.append(
            "未找到 classes*.dex：包名指纹无法检测，结果可能不完整"
            "（无 dex 的 split 包/加固壳都会这样）。no dex found")
    if not manifest_seen:
        warnings.append(
            "未找到 AndroidManifest.xml：meta-key/组件类名无法检测，"
            "结果可能不完整。no manifest found")


    # 包名命中按前两段分桶：以前 ~90 条前缀 × 全部类逐个扫，
    # 大 dex 直接秒级。桶里通常没几个类。
    by2: dict[str, list[str]] = {}
    for d in descriptors:
        by2.setdefault("/".join(d.split("/", 2)[:2]), []).append(d)

    def package_hit(prefix: str) -> bool:
        slash = prefix.replace(".", "/")
        # 桶不存在 = 没有这个前两段的类，直接没命中；只有一段的
        # 前缀（数据集里没有，自定义才有）才回退全表
        bucket = by2.get("/".join(slash.split("/")[:2]), ()) \
            if "/" in slash else descriptors
        return any(d == slash or d.startswith(slash + "/")
                   or d.startswith(slash + "$") for d in bucket)

    # 组件类名建祖先集查前缀。application 类名恰好等于前缀
    # （com.stub.StubApp 这种）也算实锤，所以全名一并收。
    comp_anc = set()
    for c in components:
        segs = c.replace("$", ".").split(".")
        for i in range(1, len(segs) + 1):
            comp_anc.add(".".join(segs[:i]))

    def manifest_hit(prefix: str) -> bool:
        return prefix in comp_anc

    matches: list[Match] = []
    for sdk in sdks:
        evidence: list[str] = []
        for prefix in sdk.get("package_prefixes", []):
            if not prefix:
                continue  # 空前缀能被相对组件名凑出祖先 ""，别认
            if package_hit(prefix):
                evidence.append(f"package:{prefix}")
            elif manifest_hit(prefix):
                evidence.append(f"manifest-class:{prefix}")
        for so in sdk.get("so_files", []):
            # so_files 支持 glob：高德这种把版本号写进文件名的
            # （libAMapSDK_MAP_v7_9_0.so）写成 libAMapSDK_MAP_v*.so。
            # 通用库黑名单看命中的实际文件名，glob 绕不过去。
            for hit in sorted(f for f in so_files if _glob_match(so, f)):
                if hit in GENERIC_SO or so in GENERIC_SO:
                    continue
                evidence.append(f"so:{hit}")
        for key in sdk.get("meta_data_keys", []):
            if key in meta_keys:
                evidence.append(f"meta:{key}")
        evidence = list(dict.fromkeys(evidence))
        if evidence:
            matches.append(Match(sdk=sdk, evidence=evidence))

    # ---- 共用 meta-key 消歧 ----
    # 同厂商 SDK 常共用一个 key（UMENG_APPKEY 统计/推送都用、
    # JPUSH_APPKEY 极光三兄弟共用、百度/高德地图定位共用）。
    # 规则：
    #  * 独有 key/包名实锤了一个兄弟，只靠共用 key 的另一个降 low
    #    候选——以前直接滤掉，真实共存（统计+推送都装、推送 dex
    #    被混淆只剩 key）会被误杀。降级不删除，申报表隔离展示；
    #  * 兄弟只有 .so 实锤时，共用 key 那条降 low 候选不进申报表
    #    （百度地图靠 .so 命中，百度定位只命中共用 key 以前是
    #    medium 直接进正式清单，多报位置/Wi-Fi 数据类型）；
    #  * 全家都只有共用 key 时整组标 low 候选，让人核对；
    #  * 名字太泛的 key（PUSH_APPID，个推那套）只靠它命中一律 low，
    #    凑齐三个也不行。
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

    for m in matches:
        if meta_only(m) and not has_unique_key(m):
            keys = hit_keys(m)
            if not keys:
                continue
            if keys <= GENERIC_META_KEYS:
                note = "generic key name, verify manually"
            elif keys <= strong_keys:
                note = ("sibling confirmed, shared key only - "
                        "may or may not be installed, verify manually")
            elif keys <= (strong_keys | so_keys):
                note = "sibling confirmed by .so only, verify manually"
            else:
                continue  # 全家只有共用 key，下面整组标
            m.evidence.append(
                f"meta-shared:{','.join(sorted(keys))} ({note})")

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
    """扫 APK 或 AAB 都行，靠内容认格式，不看扩展名。"""
    result = scan_apk_detailed(apk_path, sdks)
    return MatchList(result.matches, result.warnings, result.unknown_prefixes)


# 同一个入口，名字给拿着 .aab 的人顺手用
scan_aab = scan_apk
scan_aab_detailed = scan_apk_detailed


# U+2028/U+2029/U+0085 在不少渲染器里是换行，能伪造申报行；
# U+202E 和 bidi 隔离符能把文字方向搅反（Trojan Source 那套）。
_CTRL = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029\u202a-\u202e"
                   r"\u2066-\u2069\ufeff]")


def _esc(text: str) -> str:
    # 注入面一锅端：换行伪造申报行、| 劈表、ANSI 伪造 CI 日志，
    # 还有 Markdown 链接——[点我](https://evil) 塞进厂商名/文件名/
    # 隐私链接栏，渲染出来就是个真链接，<img onerror> 同理。
    # 反斜杠先转义，免得 \[ 这种把后面的转义顶掉。
    s = _CTRL.sub(" ", str(text)).replace("\\", "\\\\")
    for ch in "|[]<>`":
        s = s.replace(ch, "\\" + ch)
    return s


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
    if not url or not url.startswith("https://"):
        # 数据集校验挡一层，这里再挡一层：绕过 load_dataset
        # 直接传 dict 进来时 javascript: 也进不了申报表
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
