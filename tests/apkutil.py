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


def build_dex(descriptors, extra_strings=()):
    """descriptors 是 Lcom/foo/Bar; 形式，进 type_ids；
    extra_strings 只进字符串池不进类型表（模拟字符串常量）。"""
    strings = list(descriptors) + list(extra_strings)
    header_size = 112
    string_ids_off = header_size
    type_ids_off = string_ids_off + 4 * len(strings)
    data_off = type_ids_off + 4 * len(descriptors)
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
    struct.pack_into("<II", header, 64, len(descriptors), type_ids_off)
    body = bytearray()
    for off in offsets:
        body += struct.pack("<I", off)
    for i in range(len(descriptors)):
        body += struct.pack("<I", i)
    return bytes(header) + bytes(body) + bytes(string_data)


def build_elf(machine=183):
    """最小 ELF64 头，e_machine 默认 arm64。"""
    head = bytearray(64)
    head[0:4] = b"\x7fELF"
    head[4] = 2  # 64-bit
    head[5] = 1  # little endian
    head[6] = 1
    struct.pack_into("<H", head, 16, 3)       # ET_DYN
    struct.pack_into("<H", head, 18, machine)
    return bytes(head)


def build_axml(strings=(), utf8=False, meta_keys=(), components=(),
               extra=(), package="com.example.myapp"):
    """带元素 chunk 的最小二进制 AndroidManifest.xml。

    strings 是老用法，自动分：末段 CamelCase 的点分名当组件类名，
    其余当 meta-data key。新测试用 meta_keys=/components=/extra=
    明说，extra 只进字符串池不挂元素（模拟任意字符串常量）。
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
    for s in ["manifest", "application", "service", "meta-data",
              "name", "package", "value", ns, package] + meta + comps + list(extra):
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

    def start(tag, attrs):
        body = struct.pack("<II", 0, 0xFFFFFFFF)          # line, comment
        body += struct.pack("<IIHHHHHH", 0xFFFFFFFF, idx[tag],
                            20, 20, len(attrs), 0, 0, 0)  # attrExt
        body += b"".join(attrs)
        return struct.pack("<HHI", 0x0102, 16, 8 + len(body)) + body

    def end(tag):
        body = struct.pack("<IIII", 0, 0xFFFFFFFF, 0xFFFFFFFF, idx[tag])
        return struct.pack("<HHI", 0x0103, 16, 8 + len(body)) + body

    chunks = [pool_chunk,
              start("manifest", [attr("package", package, android=False)]),
              start("application", [])]
    for c in comps:
        chunks += [start("service", [attr("name", c)]), end("service")]
    for k in meta:
        chunks += [start("meta-data", [attr("name", k)]), end("meta-data")]
    chunks += [end("application"), end("manifest")]
    body = b"".join(chunks)
    return b"\x03\x00\x08\x00" + struct.pack("<I", 8 + len(body)) + body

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
