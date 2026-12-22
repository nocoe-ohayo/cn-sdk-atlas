"""构造最小但结构真实的 dex / ELF / AXML，供测试用。

以前测试拿裸字符串冒充 dex（b"Lcom/umeng/...;"），正好把
「真实 dex 长度前缀粘连导致漏报」这个 bug 掩盖了。以后都用
这里的构造器，结构和真文件一致。
"""

import struct
import zipfile
from pathlib import Path


def _uleb128(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def build_dex(descriptors, extra_strings=(), referenced=()):
    """descriptors 是 Lcom/foo/Bar; 形式，进 type_ids 且进
    class_defs（这个 dex 真定义了这些类）；referenced 只进
    type_ids 不进 class_defs（引用了外部类、类本身不在包里，
    比如 compileOnly / mediation adapter 引用了没装的广告 SDK）；
    extra_strings 只进字符串池不进类型表（模拟字符串常量）。"""
    types = list(descriptors) + list(referenced)
    strings = types + list(extra_strings)
    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(strings)
    class_defs_off = type_ids_off + 4 * len(types)
    data_off = class_defs_off + 32 * len(descriptors)
    string_data = bytearray()
    offsets = []
    for s in strings:
        offsets.append(data_off + len(string_data))
        raw = s.encode("utf-8")
        string_data += _uleb128(len(s)) + raw + b"\x00"
    file_size = data_off + len(string_data)
    header = bytearray(header_size)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 32, file_size)
    struct.pack_into("<I", header, 36, header_size)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<II", header, 56, len(strings), string_ids_off)
    struct.pack_into("<II", header, 64, len(types), type_ids_off)
    struct.pack_into("<II", header, 96, len(descriptors), class_defs_off)
    body = bytearray()
    for off in offsets:
        body += struct.pack("<I", off)
    for i in range(len(types)):
        body += struct.pack("<I", i)
    for i in range(len(descriptors)):
        # class_def_item 32 字节，头一个 u32 是 class_idx
        body += struct.pack("<I", i) + b"\x00" * 28
    return bytes(header) + bytes(body) + bytes(string_data)


def build_elf(machine=183):
    """最小但结构像真 .so 的 ELF：ET_DYN + 一条程序头。

    以前只有 64 字节头、没有程序头表，正好把「20 字节假头也算
    .so 证据」这个洞掩盖了。class 跟着 machine 走（arm/x86/mips
    32 位），和真文件一致。
    """
    ei_class = 2 if machine in (183, 62) else 1
    ehsize = 64 if ei_class == 2 else 52
    phentsize = 56 if ei_class == 2 else 32
    head = bytearray(ehsize + phentsize)
    head[0:4] = b"\x7fELF"
    head[4] = ei_class
    head[5] = 1  # little endian
    head[6] = 1
    struct.pack_into("<H", head, 16, 3)       # ET_DYN
    struct.pack_into("<H", head, 18, machine)
    if ei_class == 2:
        struct.pack_into("<Q", head, 32, ehsize)   # e_phoff
        struct.pack_into("<H", head, 52, ehsize)
        struct.pack_into("<H", head, 54, phentsize)
        struct.pack_into("<H", head, 56, 1)        # e_phnum
        struct.pack_into("<I", head, ehsize, 1)    # PT_LOAD
    else:
        struct.pack_into("<I", head, 28, ehsize)
        struct.pack_into("<H", head, 40, ehsize)
        struct.pack_into("<H", head, 42, phentsize)
        struct.pack_into("<H", head, 44, 1)
        struct.pack_into("<I", head, ehsize, 1)
    return bytes(head)


def build_axml(strings=(), utf8=False, meta_keys=(), components=(),
               extra=(), permissions=(), package="com.example.myapp",
               meta_android=True, comp_android=True,
               element_ns=None, in_queries=False):
    """带元素 chunk 的最小二进制 AndroidManifest.xml。

    strings 是老用法，自动分：末段 CamelCase 的点分名当组件类名，
    其余当 meta-data key。新测试用 meta_keys=/components=/extra=
    明说，extra 只进字符串池不挂元素（模拟任意字符串常量）。
    meta_android/comp_android=False 造无命名空间的 name 属性，
    element_ns 给组件/meta 元素挂异命名空间，in_queries 把它们
    塞进 queries 底下——都是系统不认、扫描器以前认的假证据。
    """
    meta = list(meta_keys)
    comps = list(components)
    for s in strings:
        last = s.rsplit(".", 1)[-1]
        if "." in s and last[:1].isupper() and any(c.islower() for c in last):
            comps.append(s)
        else:
            meta.append(s)
    ns = "http://schemas.android.com/apk/res/android"
    pool = []
    for s in ["manifest", "application", "service", "meta-data", "queries",
              "uses-permission",
              "name", "package", "value", ns, package] + meta + comps \
            + list(permissions) + list(extra) \
            + ([element_ns] if element_ns else []):
        if s not in pool:
            pool.append(s)
    idx = {s: i for i, s in enumerate(pool)}

    offsets, data = [], bytearray()
    for s in pool:
        offsets.append(len(data))
        if utf8:
            raw = s.encode("utf-8")
            assert len(s) < 128 and len(raw) < 128  # 测试串都短，够用
            data += bytes([len(s), len(raw)]) + raw + b"\x00"
        else:
            data += struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\x00\x00"
    header_size = 28
    strings_start = header_size + 4 * len(pool)
    size = strings_start + len(data)
    pool_chunk = struct.pack("<HHI", 0x0001, header_size, size)
    pool_chunk += struct.pack("<IIIII", len(pool), 0,
                              0x100 if utf8 else 0, strings_start, 0)
    pool_chunk += b"".join(struct.pack("<I", o) for o in offsets)
    pool_chunk += bytes(data)

    def attr(name, val, android=True):
        # ns, name, rawValue, typedValue(size,res0,type=string,data)
        return struct.pack("<IIIHBBI", idx[ns] if android else 0xFFFFFFFF,
                           idx[name], idx[val], 8, 0, 3, idx[val])

    def start(tag, attrs, el_ns=None):
        body = struct.pack("<II", 0, 0xFFFFFFFF)          # line, comment
        body += struct.pack("<IIHHHHHH",
                            idx[el_ns] if el_ns else 0xFFFFFFFF, idx[tag],
                            20, 20, len(attrs), 0, 0, 0)  # attrExt
        body += b"".join(attrs)
        return struct.pack("<HHI", 0x0102, 16, 8 + len(body)) + body

    def end(tag):
        body = struct.pack("<IIII", 0, 0xFFFFFFFF, 0xFFFFFFFF, idx[tag])
        return struct.pack("<HHI", 0x0103, 16, 8 + len(body)) + body

    chunks = [pool_chunk,
              start("manifest", [attr("package", package, android=False)])]
    for perm in permissions:
        chunks += [start("uses-permission", [attr("name", perm)]),
                   end("uses-permission")]
    if in_queries:
        chunks += [start("queries", [])]
    else:
        chunks += [start("application", [])]
    for c in comps:
        chunks += [start("service", [attr("name", c, android=comp_android)],
                         el_ns=element_ns), end("service")]
    for k in meta:
        chunks += [start("meta-data", [attr("name", k, android=meta_android)],
                         el_ns=element_ns), end("meta-data")]
    chunks += [end("queries" if in_queries else "application"),
               end("manifest")]
    body = b"".join(chunks)
    return b"\x03\x00\x08\x00" + struct.pack("<I", 8 + len(body)) + body

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _pb_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_len(field: int, payload: bytes) -> bytes:
    return _pb_varint(field << 3 | 2) + _pb_varint(len(payload)) + payload


def _pb_str(field: int, s: str) -> bytes:
    return _pb_len(field, s.encode("utf-8"))


def _pb_attr(name, value, ns=ANDROID_NS, resource_id=0x01010003):
    # XmlAttribute: namespace_uri=1 name=2 value=3 source=4
    # resource_id=5 compiled_item=6。后三个真文件里都有，
    # 构造器带上，免得解析器只在干净样本上能跑。
    out = b""
    if ns:
        out += _pb_str(1, ns)
    out += _pb_str(2, name) + _pb_str(3, value)
    out += _pb_len(4, _pb_varint(1 << 3) + _pb_varint(7))  # source 行号
    out += _pb_varint(5 << 3) + _pb_varint(resource_id)
    # compiled_item: Item{str=2: String{value=1}}
    out += _pb_len(6, _pb_len(2, _pb_str(1, value)))
    return out


def _pb_element(tag, attrs=(), children=(), ns_decls=()):
    # XmlElement: namespace_declaration=1 namespace_uri=2 name=3
    # attribute=4 child=5；child 是 XmlNode（element=1 / text=2）
    out = b""
    for prefix, uri in ns_decls:
        out += _pb_len(1, _pb_str(1, prefix) + _pb_str(2, uri))
    out += _pb_str(3, tag)
    for a in attrs:
        out += _pb_len(4, a)
    for c in children:
        out += _pb_len(5, c)
    return out


def _pb_node(element: bytes) -> bytes:
    # XmlNode: element=1, source=3
    return _pb_len(1, element) + _pb_len(
        3, _pb_varint(1 << 3) + _pb_varint(1))


def build_proto_manifest(meta_keys=(), components=(), package="com.example.myapp",
                         meta_values=None, extra_children=(), app_attrs=(),
                         permissions=()):
    """AAB 里的 protobuf AndroidManifest.xml（aapt2 XmlNode）。

    meta_values 给 meta-data 塞 value（value 里写个 key 名不算证据，
    测解析器别乱认）。extra_children 是现成的 XmlNode 字节，
    塞文本节点/异命名空间属性之类的假证据用。
    """
    meta_values = meta_values or {}
    app_children = []
    for c in components:
        app_children.append(_pb_node(_pb_element(
            "service", [_pb_attr("name", c)])))
    for k in meta_keys:
        app_children.append(_pb_node(_pb_element("meta-data", [
            _pb_attr("name", k),
            _pb_attr("value", meta_values.get(k, "some-app-key-value")),
        ])))
    app_children += list(extra_children)
    app = _pb_element("application", list(app_attrs), app_children)
    perm_nodes = [_pb_node(_pb_element(
        "uses-permission", [_pb_attr("name", perm)]))
        for perm in permissions]
    root = _pb_element(
        "manifest",
        [_pb_attr("package", package, ns="")],
        perm_nodes + [_pb_node(app)],
        ns_decls=[("android", ANDROID_NS)])
    return _pb_node(root)


def make_aab(path: Path, modules=None, extra=None):
    """按官方布局构造 AAB：BundleConfig.pb + 每模块 dex/manifest/lib。

    modules: {模块名: dict(descriptors=, manifest=bytes, sos=,
    dex_blobs={文件名: bytes})}，默认只有 base 空模块。
    """
    if modules is None:
        modules = {"base": {}}
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        # BundleConfig.pb 内容解析器不看，给个非空占位像真文件
        zf.writestr("BundleConfig.pb", b"\x0a\x04test")
        for mod, spec in modules.items():
            dex_blobs = spec.get("dex_blobs")
            if dex_blobs is None and spec.get("descriptors") is not None:
                dex_blobs = {"classes.dex": build_dex(spec["descriptors"])}
            for fname, blob in (dex_blobs or {}).items():
                zf.writestr(f"{mod}/dex/{fname}", blob)
            if spec.get("manifest") is not None:
                zf.writestr(f"{mod}/manifest/AndroidManifest.xml",
                            spec["manifest"])
            for so in spec.get("sos", ()):
                if isinstance(so, tuple):  # (路径, 内容) 自定义假证据
                    zf.writestr(so[0], so[1])
                else:
                    zf.writestr(f"{mod}/lib/arm64-v8a/{so}", build_elf())
        for name, blob in (extra or {}).items():
            zf.writestr(name, blob)


def make_apk(path: Path, descriptors=(), extra_strings=(),
             manifest: bytes = b"", sos=(), extra=None, dex_blob=None):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex",
                    dex_blob if dex_blob is not None
                    else build_dex(descriptors, extra_strings))
        zf.writestr("AndroidManifest.xml", manifest)
        for so in sos:
            if isinstance(so, tuple):  # (路径, 内容) 自定义假证据
                zf.writestr(so[0], so[1])
            else:
                zf.writestr(f"lib/arm64-v8a/{so}", build_elf())
        for name, blob in (extra or {}).items():
            zf.writestr(name, blob)
