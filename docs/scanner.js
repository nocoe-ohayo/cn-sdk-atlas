// cn-sdk-atlas 浏览器版扫描器：和 Python 版同一套规则，零上传。
// APK/AAB 只在本地内存里解析（zip 中央目录 + dex class_defs/
// type_ids + manifest + .so ELF 头），不发任何网络请求
// （数据集 sdks.json 除外）。AAB 靠 BundleConfig.pb 和模块
// 结构认，按模块扫 dex/manifest/lib（含 root/ 里会被搬到
// APK 根目录的 dex/.so），manifest 是 protobuf XmlNode，
// 下面手写 wire 解析。xapk/apks 套娃钻内层。Node 里也能
// require，测试靠这个保证两边行为一致。
"use strict";

const MAX_DEX = 64 * 1024 * 1024;
const MAX_MANIFEST = 16 * 1024 * 1024;
const MAX_TOTAL = 256 * 1024 * 1024;
const MAX_ENTRIES = 100000;
const MAX_WARNINGS = 50;  // 警告封顶，2 万个假 .so 能刷 2 万条
const MAX_NESTED_APKS = 64;
const MAX_NESTED_BYTES = 256 * 1024 * 1024;
const GENERIC_SO = new Set([
  "libsqlite.so", "libc++_shared.so", "libssl.so", "libcrypto.so",
  "libz.so", "libpng.so", "libjpeg.so", "libcurl.so", "libmmkv.so",
  "libnativeloader.so", "liblbs.so",
]);
const GENERIC_META = new Set(["PUSH_APPID", "PUSH_APPKEY", "PUSH_APPSECRET"]);
// 未知前缀发现排除的平台/通用开源库前缀，和 Python 版 GENERIC_PREFIXES 一致
const GENERIC_PREFIXES = [
  "java.", "javax.", "kotlin.", "kotlinx.", "android.", "androidx.",
  "dalvik.", "sun.", "jdk.", "com.sun.", "com.android.", "com.google.",
  "org.json", "org.w3c.", "org.xml", "org.jetbrains", "org.intellij",
  "okhttp3", "okio", "retrofit2", "com.squareup", "io.reactivex",
  "org.reactivestreams", "com.bumptech.glide", "org.greenrobot",
  "io.netty", "org.bouncycastle", "com.fasterxml", "io.grpc",
  "org.slf4j", "org.apache.commons", "org.apache.http", "io.ktor",
  "org.koin", "com.airbnb.lottie",
];
const ISSUE_REPO = "nocoe-ohayo/cn-sdk-atlas";
const ABI_MACHINE = {
  "arm64-v8a": 183, "armeabi-v7a": 40, "armeabi": 40,
  "x86": 3, "x86_64": 62, "mips": 8, "mips64": 8,
};

function globMatch(pattern, name) {
  // 只有 * ? 是通配、大小写敏感、[] 字面，和 Python 版 _glob_match
  // 一致。以前翻成正则，数据集里塞个 lib*a*a*a*...*.so 就能
  // 回溯挂死（12 个 * 就够）；双指针贪心没指数回溯。
  let p = 0, n = 0, star = -1, mark = 0;
  while (n < name.length) {
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === name[n])) {
      p++; n++;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p; mark = n; p++;
    } else if (star >= 0) {
      p = star + 1; mark++; n = mark;
    } else return false;
  }
  while (p < pattern.length && pattern[p] === "*") p++;
  return p === pattern.length;
}

// 警告封顶：超过上限的计数，结尾汇总一句，和 Python 版 _Warnings 一致
function cappedWarnings() {
  const w = [];
  let suppressed = 0;
  w.push = (...items) => {
    for (const it of items) {
      if (w.length < MAX_WARNINGS) Array.prototype.push.call(w, it);
      else suppressed++;
    }
    return w.length;
  };
  w.finish = () => {
    if (suppressed) {
      Array.prototype.push.call(w,
        "另有 " + suppressed + " 条警告被省略"
        + "（警告太多，这包本身就不正常）。"
        + suppressed + " more warnings suppressed");
      suppressed = 0;
    }
    return w;
  };
  return w;
}

function cmpStr(a, b) {
  // 别用 localeCompare：它忽略连字符的排序和 Python 的码点序对不上，
  // 同一包两边申报表行序会不一样
  return a < b ? -1 : a > b ? 1 : 0;
}

function parseZip(buf) {
  const u8 = new Uint8Array(buf);
  const dv = new DataView(buf);
  const dec = new TextDecoder();
  // EOCD 候选从后往前逐个验，验不过往前找：zip 注释里塞个假
  // EOCD 签名以前直接中招，中央目录读成垃圾还静默返回空表。
  // 验三件事：注释长对得上尾巴、中央目录正好结束在 EOCD 前、
  // 目录条目签名逐个对。ZIP64 的真值在 locator 指向的记录里，
  // 条目溢出字段在 0x0001 extra 里，以前全读成 0xFFFFFFFF
  // 然后被当超大条目跳过，静默漏报。
  for (let i = u8.length - 22; i >= Math.max(0, u8.length - 22 - 65536); i--) {
    if (dv.getUint32(i, true) !== 0x06054b50) continue;
    if (i + 22 + dv.getUint16(i + 20, true) !== u8.length) continue;
    let count = dv.getUint16(i + 10, true);
    let cdSize = dv.getUint32(i + 12, true);
    let cdOff = dv.getUint32(i + 16, true);
    let cdEnd = i;
    if (count === 0xffff || cdSize === 0xffffffff || cdOff === 0xffffffff) {
      const loc = i - 20;  // ZIP64 locator 就在 EOCD 前面
      if (loc < 0 || dv.getUint32(loc, true) !== 0x07064b50) continue;
      const rec = Number(dv.getBigUint64(loc + 8, true));
      if (rec + 56 > u8.length || dv.getUint32(rec, true) !== 0x06064b50)
        continue;
      count = Number(dv.getBigUint64(rec + 32, true));
      cdSize = Number(dv.getBigUint64(rec + 40, true));
      cdOff = Number(dv.getBigUint64(rec + 48, true));
      cdEnd = rec;
    }
    if (!Number.isSafeInteger(count) || count < 0) continue;
    const shift = cdEnd - (cdOff + cdSize);  // 自解压 stub 的整体平移
    if (shift < 0) continue;
    let pos = cdOff + shift;
    if (pos > u8.length) continue;
    const entries = [], warnings = [];
    let ok = true;
    for (let n = 0; n < count; n++) {
      if (pos + 46 > u8.length || dv.getUint32(pos, true) !== 0x02014b50) {
        ok = false; break;
      }
      const flags = dv.getUint16(pos + 8, true);
      const method = dv.getUint16(pos + 10, true);
      const crc = dv.getUint32(pos + 16, true);
      let compSize = dv.getUint32(pos + 20, true);
      let size = dv.getUint32(pos + 24, true);
      const nameLen = dv.getUint16(pos + 28, true);
      const extraLen = dv.getUint16(pos + 30, true);
      const commentLen = dv.getUint16(pos + 32, true);
      let localOff = dv.getUint32(pos + 42, true);
      if (pos + 46 + nameLen + extraLen + commentLen > u8.length) {
        ok = false; break;
      }
      // zip64 extra 只给溢出的字段留 8 字节，顺序 size/comp/off
      let ep = pos + 46 + nameLen;
      const eEnd = ep + extraLen;
      while (ep + 4 <= eEnd) {
        const tag = dv.getUint16(ep, true), len = dv.getUint16(ep + 2, true);
        if (ep + 4 + len > eEnd) break;
        if (tag === 0x0001) {
          let q = ep + 4;
          const take = () => {
            const v = Number(dv.getBigUint64(q, true)); q += 8; return v;
          };
          if (size === 0xffffffff && q + 8 <= ep + 4 + len) size = take();
          if (compSize === 0xffffffff && q + 8 <= ep + 4 + len)
            compSize = take();
          if (localOff === 0xffffffff && q + 8 <= ep + 4 + len)
            localOff = take();
        }
        ep += 4 + len;
      }
      const name = dec.decode(u8.subarray(pos + 46, pos + 46 + nameLen));
      entries.push({ name, method, compSize, size, crc, flags,
                     localOff: localOff + shift });
      pos += 46 + nameLen + extraLen + commentLen;
    }
    if (!ok) continue;  // 假 EOCD，试更早的候选
    if (count > MAX_ENTRIES)
      // 以前只扫前 10 万条：塞 10 万个垃圾文件在前面，真
      // dex/manifest 被挤出去整包漏报。相关条目照扫。
      warnings.push("条目数 " + count + " 超过上限 " + MAX_ENTRIES
        + "，无关条目不扫、相关条目照扫。"
        + "too many entries, relevant entries still scanned");
    entries.warnings = warnings;
    return entries;
  }
  throw new Error("不是 zip/APK 文件（找不到中央目录）");
}

function oversizedErr(bytesRead) {
  const e = new Error("解压超过上限");
  e.oversized = true;
  e.bytesRead = bytesRead || 0;  // 解压的活干了要记账，见 scanApk 的 budget
  return e;
}

// 流式解压，边解边数，超 cap 立刻掐。以前 arrayBuffer() 全解出来
// 再验大小，中央目录 size 撒谎的 zip bomb 先把内存撑爆才轮到检查。
// headOnly 是给 .so 的：只要头 64 字节验 ELF，解够就停。
async function inflateCapped(comp, cap, headOnly) {
  const limit = headOnly ? 64 : cap;
  const chunks = [];
  let total = 0;
  const eat = (chunk) => {  // 回 true 表示够了/超了，调用方停
    chunks.push(chunk);
    total += chunk.length;
    return total > limit || (headOnly && total >= 64);
  };
  const finish = () => {
    const out = new Uint8Array(Math.min(total, limit));
    let at = 0;
    for (const c of chunks) {
      const take = Math.min(c.length, out.length - at);
      out.set(c.subarray(0, take), at);
      at += take;
      if (at >= out.length) break;
    }
    return out;
  };
  if (typeof DecompressionStream !== "undefined") {
    const stream = new Blob([comp]).stream()
      .pipeThrough(new DecompressionStream("deflate-raw"));
    const reader = stream.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (eat(value)) {
        await reader.cancel().catch(() => {});
        if (headOnly) return finish();
        throw oversizedErr(total);
      }
    }
    return finish();
  }
  // Node 测试环境，同样流式读，别 inflateRawSync 一把梭
  const zlib = require("zlib");
  const inf = zlib.createInflateRaw();
  inf.end(comp);
  let stopped = false;
  for await (const chunk of inf) {
    if (eat(chunk)) { stopped = true; inf.destroy(); break; }
  }
  if (stopped && !headOnly) throw oversizedErr(total);
  return finish();
}

let _crcTable = null;
function crc32(u8) {
  if (!_crcTable) {
    _crcTable = new Int32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      _crcTable[n] = c;
    }
  }
  let crc = -1;
  for (let i = 0; i < u8.length; i++)
    crc = (crc >>> 8) ^ _crcTable[(crc ^ u8[i]) & 0xff];
  return (crc ^ -1) >>> 0;
}

async function entryData(buf, entry, cap, headOnly) {
  const u8 = new Uint8Array(buf);
  const dv = new DataView(buf);
  const p = entry.localOff;
  if (p + 30 > u8.length || dv.getUint32(p, true) !== 0x04034b50)
    throw new Error("本地头损坏: " + entry.name);
  const nameLen = dv.getUint16(p + 26, true);
  const extraLen = dv.getUint16(p + 28, true);
  // 本地头文件名和中央目录对不上 = 拼接的假条目。Python zipfile
  // 会拒，JS 以前照读不误，同一包两边结果不一样。
  const localName = new TextDecoder()
    .decode(u8.subarray(p + 30, p + 30 + nameLen));
  if (localName !== entry.name)
    throw new Error("本地头文件名与中央目录不一致: " + entry.name);
  if (entry.flags & 1)
    throw new Error("加密条目无法读取: " + entry.name);
  const start = p + 30 + nameLen + extraLen;
  if (!Number.isSafeInteger(entry.compSize) || entry.compSize < 0
      || start + entry.compSize > u8.length)
    throw new Error("条目越界: " + entry.name);
  const comp = u8.subarray(start, start + entry.compSize);
  let data;
  if (entry.method === 0) {
    if (headOnly) return comp.slice(0, 64);
    if (comp.length > cap) throw oversizedErr();
    data = comp.slice();
  } else if (entry.method === 8) {
    data = await inflateCapped(comp, cap, headOnly);
  } else {
    throw new Error("不支持的压缩方法: " + entry.name);
  }
  // 中央目录的 size 和实际解出来的对不上 = 撒谎/损坏，别拿去当证据
  if (!headOnly && data.length !== entry.size) {
    const e = new Error("条目大小对不上: " + entry.name);
    e.bytesRead = data.length;
    throw e;
  }
  // CRC 不验的话，改过字节的 dex 在 JS 版照样出证据、Python 版
  // 直接跳过。.so 只读头 64 字节，两边都不验 CRC（口径一致）。
  if (!headOnly && crc32(data) !== entry.crc) {
    const e = new Error("CRC-32 对不上: " + entry.name);
    e.bytesRead = data.length;
    throw e;
  }
  return data;
}

function dexDescriptors(u8) {
  if (u8.length < 112) return null;
  if (!(u8[0] === 0x64 && u8[1] === 0x65 && u8[2] === 0x78 && u8[3] === 0x0a)) return null;
  if (u8[7] !== 0) return null;
  if (![u8[4], u8[5], u8[6]].every((b) => b >= 0x30 && b <= 0x39))
    return null;
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const endian = dv.getUint32(40, true);
  const le = endian === 0x12345678;
  if (!le && endian !== 0x78563412) return null;
  if (dv.getUint32(36, le) !== 112) return null;
  // header 的 file_size 和实际对不上 = 截断/拼接的假 dex
  if (dv.getUint32(32, le) !== u8.length) return null;
  const strSize = dv.getUint32(56, le), strOff = dv.getUint32(60, le);
  const typeSize = dv.getUint32(64, le), typeOff = dv.getUint32(68, le);
  const defSize = dv.getUint32(96, le), defOff = dv.getUint32(100, le);
  if (typeSize > 1000000 || strSize > 4000000 || defSize > 1000000)
    return null;
  if ((strSize && strOff < 112) || (typeSize && typeOff < 112)
      || (defSize && defOff < 112)) return null;
  if (strOff + strSize * 4 > u8.length || typeOff + typeSize * 4 > u8.length
      || defOff + defSize * 32 > u8.length) return null;
  const dec = new TextDecoder();
  const cache = new Map();
  const dexString = (idx) => {
    // 一百万个 type_id 全指向同一条长描述符，不缓存就是内存炸弹
    if (cache.has(idx)) return cache.get(idx);
    cache.set(idx, null);
    if (idx >= strSize) return null;
    let pos = dv.getUint32(strOff + idx * 4, le);
    if (pos >= u8.length) return null;
    for (let i = 0; i < 5; i++) {  // 跳 uleb128 长度前缀
      if (pos >= u8.length) return null;
      const b = u8[pos++];
      if (!(b & 0x80)) break;
      if (i === 4) return null;
    }
    let end = pos;
    while (end < u8.length && end < pos + 8192 && u8[end] !== 0) end++;
    if (end >= u8.length || u8[end] !== 0) return null;
    const str = dec.decode(u8.subarray(pos, end));
    cache.set(idx, str);
    return str;
  };
  // defined 是 class_defs 里真定义了的类，referenced 是
  // type_ids 里出现但没定义的（引用了外部类）。以前只看
  // type_ids，compileOnly/adapter 引用了没装的 SDK 也报
  // high；分开之后引用只给 medium，和 Python 版一致。
  const byType = new Array(typeSize).fill(null);
  const arrayTypes = new Set();
  const referenced = [], seen = new Set();
  // 数组型描述符（[Lcom/foo/Bar;）也算引用；段里有点/连字符/
  // 空段的不是真描述符，和 Python 版 _DESCRIPTOR 一致
  const descRe = /^\[*L([^\x00-\x20\x7f.;\[\]/-]+(?:\/[^\x00-\x20\x7f.;\[\]/-]+)*);$/;
  for (let i = 0; i < typeSize; i++) {
    const s = dexString(dv.getUint32(typeOff + i * 4, le));
    if (!s || s.length > 2048) continue;
    const m = descRe.exec(s);
    if (m) {
      byType[i] = m[1];
      if (s.startsWith("[")) arrayTypes.add(i);
      if (!seen.has(m[1])) { seen.add(m[1]); referenced.push(m[1]); }
    }
  }
  const defined = [], defSeen = new Set();
  for (let i = 0; i < defSize; i++) {
    const classIdx = dv.getUint32(defOff + i * 32, le);
    if (classIdx >= typeSize || arrayTypes.has(classIdx))
      return null;  // 指向不存在的类型或数组型，假 dex
    const d = byType[classIdx];
    if (d && !defSeen.has(d)) { defSeen.add(d); defined.push(d); }
  }
  return { defined, referenced };
}

// 二进制 Manifest 解析：只认元素属性（meta-data 的 android:name、
// 组件的 android:name），字符串池里躺着的任意点分字符串不算证据。
// 畸形 chunk 跳过接着扫，以前偏移表越界 DataView 直接抛，整单陪葬。
const COMPONENT_TAGS = new Set(["activity", "activity-alias", "service",
  "receiver", "provider", "application", "instrumentation"]);

function isAndroidNs(ns) {
  return ns.replace(/\/+$/, "").endsWith("/apk/res/android");
}

function resolveClass(name, pkg) {
  if (name.startsWith(".")) return pkg ? pkg + name : name;
  if (!name.includes(".") && pkg) return pkg + "." + name;
  return name;
}

// meta-data 能挂的父元素；组件只能挂 application，application/
// instrumentation 只能挂 manifest。挂错地方系统不注册，不算证据。
const META_PARENTS = new Set(["application", "activity", "activity-alias",
  "service", "receiver", "provider", "instrumentation"]);

function placementOk(tag, parentTag, parentOk, isRoot) {
  if (isRoot) return tag === "manifest";
  if (!parentOk) return false;
  if (tag === "application" || tag === "instrumentation")
    return parentTag === "manifest";
  if (COMPONENT_TAGS.has(tag)) return parentTag === "application";
  if (tag === "meta-data") return META_PARENTS.has(parentTag);
  return true;
}

function axmlPool(u8, dv, pos, size, headerSize) {
  if (headerSize < 28 || size < headerSize) return null;
  const count = dv.getUint32(pos + 8, true);
  const flags = dv.getUint32(pos + 16, true);
  const stringsStart = dv.getUint32(pos + 20, true);
  if (count > 300000 || stringsStart > size) return null;
  if (pos + headerSize + count * 4 > pos + size) return null;
  const utf8 = !!(flags & 0x100);
  const out = new Array(count).fill(null);
  const dec = new TextDecoder();
  const cache = new Map();
  for (let i = 0; i < count; i++) {
    const rel = dv.getUint32(pos + headerSize + i * 4, true);
    // 偏移表全指向同一条长字符串，不缓存就是几十万份拷贝
    if (cache.has(rel)) { out[i] = cache.get(rel); continue; }
    cache.set(rel, null);
    let p = pos + stringsStart + rel;
    if (p >= pos + size) continue;
    try {
      if (utf8) {
        let b = u8[p]; p += 1 + (b & 0x80 ? 1 : 0);
        b = u8[p];
        let blen;
        if (b & 0x80) { blen = ((b & 0x7f) << 8) | u8[p + 1]; p += 2; }
        else { blen = b; p += 1; }
        if (blen > 8192 || p + blen > pos + size) continue;
        out[i] = dec.decode(u8.subarray(p, p + blen));
        cache.set(rel, out[i]);
      } else {
        let ln = dv.getUint16(p, true); p += 2;
        if (ln & 0x8000) {
          ln = ((ln & 0x7fff) << 16) | dv.getUint16(p, true); p += 2;
        }
        if (ln > 8192 || p + ln * 2 > pos + size) continue;
        out[i] = new TextDecoder("utf-16le")
          .decode(u8.subarray(p, p + ln * 2));
        cache.set(rel, out[i]);
      }
    } catch (e) { /* 单条坏字符串空槽 */ }
  }
  return out;
}

function parseAxml(u8) {
  if (u8.length < 8 || u8[0] !== 0x03 || u8[1] !== 0x00
      || u8[2] !== 0x08 || u8[3] !== 0x00) return null;
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  let pool = null, pkg = "", sawEl = false, broken = false;
  const meta = new Set(), comps = new Set(), stack = [];
  const stackTags = new Map();  // 免得错位 end element 全栈扫
  const bump = (t, d) => stackTags.set(t, (stackTags.get(t) || 0) + d);
  let pos = 8;
  while (pos + 8 <= u8.length) {
    const type = dv.getUint16(pos, true);
    const headerSize = dv.getUint16(pos + 2, true);
    const size = dv.getUint32(pos + 4, true);
    if (size < 8 || headerSize < 8 || headerSize > size
        || pos + size > u8.length) { broken = true; break; }
    try {
      if (type === 0x0001 && pool === null) {
        pool = axmlPool(u8, dv, pos, size, headerSize);
        if (pool === null) broken = true;
      } else if (type === 0x0103 && pool !== null) {  // end element
        const nameIdx = size >= 24 ? dv.getUint32(pos + 20, true) : -1;
        const tag = nameIdx >= 0 && nameIdx < pool.length
          ? pool[nameIdx] : null;
        if (stack.length && stack[stack.length - 1][0] === tag) {
          bump(stack.pop()[0], -1);
        } else if (tag !== null && stackTags.get(tag)) {
          broken = true;
          while (stack.length && stack[stack.length - 1][0] !== tag)
            bump(stack.pop()[0], -1);
          bump(stack.pop()[0], -1);
        } else broken = true;
      } else if (type === 0x0102 && pool !== null) {  // start element
        sawEl = true;
        if (size < 36) {
          broken = true;
          stack.push([null, false]);
          bump(null, 1);
        } else {
          const elNsIdx = dv.getUint32(pos + 16, true);
          const nameIdx = dv.getUint32(pos + 20, true);
          const tag = nameIdx < pool.length ? pool[nameIdx] : null;
          const elNs = elNsIdx < pool.length ? pool[elNsIdx] : null;
          // 元素带异命名空间（foo:service）系统不认
          const nsOk = elNsIdx === 0xffffffff || !elNs
            || isAndroidNs(elNs);
          const [parentTag, parentOk] = stack.length
            ? stack[stack.length - 1] : [null, true];
          const ok = nsOk && tag !== null
            && placementOk(tag, parentTag, parentOk, !stack.length);
          if (!stack.length && tag !== "manifest") broken = true;
          const astart = dv.getUint16(pos + 24, true);
          const asize = dv.getUint16(pos + 26, true);
          const acount = dv.getUint16(pos + 28, true);
          const attrs = {};  // "android:name" / "none:package" -> value
          for (let a = 0; a < acount; a++) {
            const ap = pos + 16 + astart + a * Math.max(asize, 20);
            if (ap + 20 > pos + size) { broken = true; break; }
            const ans = dv.getUint32(ap, true);
            const aname = dv.getUint32(ap + 4, true);
            const araw = dv.getUint32(ap + 8, true);
            const atype = u8[ap + 15];
            const adata = dv.getUint32(ap + 16, true);
            if (aname >= pool.length || !pool[aname]) continue;
            // name/targetActivity 必须是 android ns，package 必须
            // 无 ns；app:name 和无 ns 的 name 系统都不认
            let kind;
            if (ans === 0xffffffff) kind = "none";
            else {
              const ns = ans < pool.length ? pool[ans] : null;
              if (!ns) kind = "none";
              else if (isAndroidNs(ns)) kind = "android";
              else continue;
            }
            let val = null;
            if (araw !== 0xffffffff && araw < pool.length) val = pool[araw];
            else if (atype === 3 && adata < pool.length) val = pool[adata];
            const key = kind + ":" + pool[aname];
            if (val && !(key in attrs)) attrs[key] = val;
          }
          if (ok) {
            if (tag === "manifest") pkg = attrs["none:package"] || pkg;
            else if (tag === "meta-data" && attrs["android:name"])
              meta.add(attrs["android:name"]);
            else if (COMPONENT_TAGS.has(tag)) {
              if (attrs["android:name"]) comps.add(attrs["android:name"]);
              if (attrs["android:targetActivity"])
                comps.add(attrs["android:targetActivity"]);
            }
          }
          stack.push([tag, ok]);
          bump(tag, 1);
        }
      }
    } catch (e) { broken = true; }  // 这个 chunk 烂了，下一个接着来
    pos += size;
  }
  if (pool === null) return null;
  return { meta,
           comps: new Set([...comps].map((c) => resolveClass(c, pkg))),
           pool: new Set(pool.filter(Boolean)),
           broken: broken || !sawEl, sawEl };
}
// 老导出名留着，免得外面引用断了
function axmlStrings(u8) {
  const r = parseAxml(u8);
  return r ? r.pool : null;
}

// AAB 的 manifest 是 protobuf（aapt2 Resources.proto 的 XmlNode），
// 字段号和 Python 版一致：XmlNode.element=1；XmlElement 的
// name=3、attribute=4、child=5；XmlAttribute 的 namespace_uri=1、
// name=2、value=3。手写 wire 解析，结构烂了抛错整份放弃。
function protoFields(u8) {
  const out = [];
  let pos = 0;
  const varint = () => {
    let result = 0, shift = 0;
    for (let i = 0; i < 10; i++) {
      if (pos >= u8.length) throw new Error("proto varint truncated");
      const b = u8[pos++];
      result += (b & 0x7f) * 2 ** shift;
      if (!(b & 0x80)) return result;
      shift += 7;
    }
    throw new Error("proto varint too long");
  };
  while (pos < u8.length) {
    const key = varint();
    const field = Math.floor(key / 8), wire = key % 8;
    if (field === 0) throw new Error("proto field 0");
    if (wire === 0) {
      out.push([field, wire, varint()]);
    } else if (wire === 2 || wire === 1 || wire === 5) {
      const size = wire === 2 ? varint() : wire === 1 ? 8 : 4;
      if (size > u8.length - pos) throw new Error("proto length overrun");
      out.push([field, wire, u8.subarray(pos, pos + size)]);
      pos += size;
    } else {
      throw new Error("proto wire type " + wire);
    }
  }
  return out;
}

function parseProtoManifest(u8) {
  // 认法和 AXML 一致：只认元素属性，别的命名空间同名属性、
  // meta-data 的 value、文本节点都不算。根元素不是 manifest
  // 就回 null 让调用方走 fallback。
  try {
    const dec = new TextDecoder("utf-8", { fatal: true });
    let root = null;
    for (const [field, wire, value] of protoFields(u8))
      if (field === 1 && wire === 2) root = value;
    if (root === null) return null;
    const meta = new Set(), comps = new Set();
    let pkg = "", elements = 0;
    const stack = [[root, 0, null, true]];
    while (stack.length) {
      const [raw, depth, parentTag, parentOk] = stack.pop();
      if (depth > 64) return null;
      if (++elements > 100000) return null;
      let tag = "", elNs = "";
      const attrs = {}, children = [];
      for (const [field, wire, value] of protoFields(raw)) {
        if (wire !== 2) continue;
        if (field === 2) {
          elNs = dec.decode(value);
        } else if (field === 3) {
          tag = dec.decode(value);
        } else if (field === 4) {
          let ns = "", name = "", val = "";
          for (const [af, aw, av] of protoFields(value)) {
            if (aw !== 2) continue;
            if (af === 1) ns = dec.decode(av);
            else if (af === 2) name = dec.decode(av);
            else if (af === 3) val = dec.decode(av);
          }
          // package 无 ns，name/targetActivity 必须 android ns
          if (name && val) {
            const key = !ns ? "none:" + name
              : isAndroidNs(ns) ? "android:" + name : null;
            if (key && !(key in attrs)) attrs[key] = val;
          }
        } else if (field === 5) {
          children.push(value);
          // 一个元素挂几百万子节点，元素计数还没轮到查
          if (children.length > 100000) return null;
        }
      }
      if (depth === 0 && tag !== "manifest") return null;
      const ok = (!elNs || isAndroidNs(elNs))
        && placementOk(tag, parentTag, parentOk, depth === 0);
      if (ok) {
        if (tag === "manifest") pkg = attrs["none:package"] || pkg;
        else if (tag === "meta-data" && attrs["android:name"])
          meta.add(attrs["android:name"]);
        else if (COMPONENT_TAGS.has(tag)) {
          if (attrs["android:name"]) comps.add(attrs["android:name"]);
          if (attrs["android:targetActivity"])
            comps.add(attrs["android:targetActivity"]);
        }
      }
      for (let i = children.length - 1; i >= 0; i--)
        for (const [field, wire, value] of protoFields(children[i]))
          if (field === 1 && wire === 2)
            stack.push([value, depth + 1, tag, ok]);
    }
    return { meta,
             comps: new Set([...comps].map((c) => resolveClass(c, pkg))) };
  } catch (e) {
    return null;
  }
}

function rawStrings(u8) {
  const out = new Set();
  const latin = new TextDecoder("latin1").decode(u8);
  for (const m of latin.matchAll(/[\x20-\x7e]{4,}/g)) out.add(m[0]);
  for (const m of latin.matchAll(/(?:[\x20-\x7e]\x00){4,}/g))
    out.add(m[0].replace(/\x00/g, ""));
  return out;
}

function xmlAttr(attrs, name) {
  // 属性名精确匹配：app:name、username= 这种后缀蒙混不算
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = new RegExp("(?<![\\w:.-])" + esc
    + "\\s*=\\s*(?:\"([^\"]{1,512})\"|'([^']{1,512})')").exec(attrs);
  if (!m) return null;
  const val = m[1] !== undefined ? m[1] : m[2];
  // XML 实体真解析器会解，不解漏报；&amp; 最后解防二次展开
  return val.replace(/&(#x[0-9a-fA-F]+|#\d+|lt|gt|quot|apos);/g,
      (whole, body) => {
        if (body.startsWith("#x")) {
          const n = parseInt(body.slice(2), 16);
          return n < 0x110000 ? String.fromCodePoint(n) : whole;
        }
        if (body.startsWith("#")) {
          const n = parseInt(body.slice(1), 10);
          return n < 0x110000 ? String.fromCodePoint(n) : whole;
        }
        return { lt: "<", gt: ">", quot: '"', apos: "'" }[body] || whole;
      })
    .replace(/&amp;/g, "&");
}

function parsePlainManifest(text) {
  // apktool 明文 XML：先剥注释/CDATA/处理指令/DOCTYPE（里面的
  // 标签不算数），再引号感知地走栈，ns 和父元素口径同 AXML 版。
  // android 命名空间不一定绑在 android 前缀上：
  // xmlns:and=".../apk/res/android" + and:name 是合法写法，
  // 只认字面 android:name 会漏报；android 前缀绑错 URI 时
  // android:name 不算。和 Python 版一致。
  text = text.replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "")
    .replace(/<\?[\s\S]*?\?>/g, "")
    .replace(/<!DOCTYPE(?:[^>\[]|\[[\s\S]*?\])*>/g, "");
  const meta = new Set(), comps = new Set(), stack = [];
  const stackTags = new Map();
  const bump = (t, d) => stackTags.set(t, (stackTags.get(t) || 0) + d);
  let pkg = "";
  // 属性串里不许有裸 <：以前 [^>"'] 把 "<a <a <a..." 整串吞进
  // 属性里回溯，5 万个就挂死
  const tagRe = /<(\/?)([A-Za-z_][\w:.-]*)((?:[^>"'<]|"[^"]*"|'[^']*')*?)(\/?)>/g;
  for (const m of text.matchAll(tagRe)) {
    const [, closing, tag, attrs, selfClosing] = m;
    if (closing) {
      if (stackTags.get(tag)) {
        while (stack.length && stack[stack.length - 1][0] !== tag)
          bump(stack.pop()[0], -1);
        bump(stack.pop()[0], -1);
      }
      continue;
    }
    const [parentTag, parentOk, parentNs, parentPrefixes] = stack.length
      ? stack[stack.length - 1] : [null, true, "", {}];
    const declared = xmlAttr(attrs, "xmlns");
    const defaultNs = declared === null ? parentNs : declared;
    const prefixes = { ...parentPrefixes };
    for (const pm of attrs.matchAll(
        /(?<![\w:.-])xmlns:([A-Za-z_][\w.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g))
      prefixes[pm[1]] = pm[2] !== undefined ? pm[2] : pm[3];
    const androidPrefixes = Object.keys(prefixes)
      .filter((pfx) => isAndroidNs(prefixes[pfx]));
    const nsOk = !tag.includes(":")
      && (!defaultNs || isAndroidNs(defaultNs));
    const ok = nsOk && placementOk(tag, parentTag, parentOk, !stack.length);
    const androidAttr = (local) => {
      const names = androidPrefixes.map((pfx) => pfx + ":" + local);
      if (!("android" in prefixes) && !androidPrefixes.length)
        names.push("android:" + local);  // 没声明前缀的手写 manifest
      for (const attr of names) {
        const val = xmlAttr(attrs, attr);
        if (val) return val;
      }
      return null;
    };
    if (ok) {
      if (tag === "manifest") pkg = xmlAttr(attrs, "package") || pkg;
      else if (tag === "meta-data") {
        const name = androidAttr("name");
        if (name) meta.add(name);
      } else if (COMPONENT_TAGS.has(tag)) {
        for (const local of ["name", "targetActivity"]) {
          const name = androidAttr(local);
          if (name) comps.add(name);
        }
      }
    }
    if (!selfClosing) {
      stack.push([tag, ok, defaultNs, prefixes]);
      bump(tag, 1);
    }
  }
  return { meta,
           comps: new Set([...comps].map((c) => resolveClass(c, pkg))) };
}

function manifestInfo(u8, warnings) {
  if (!u8.length) return { meta: new Set(), comps: new Set() };
  const parsed = parseAxml(u8);
  if (parsed) {
    if (parsed.broken) {
      warnings.push("AndroidManifest.xml 结构畸形/不完整（无元素或 chunk 损坏），"
        + "meta-key/组件证据可能漏报。malformed manifest");
      // 只剩池子（元素全截掉）才捞 key；元素在但位置/ns 不合法
      // 时退回池子等于把假证据捞回来
      if (!parsed.sawEl && !parsed.meta.size && !parsed.comps.size)
        return { meta: parsed.pool, comps: new Set() };
    }
    return { meta: parsed.meta, comps: parsed.comps };
  }
  if (u8[0] === 0x03 && u8[1] === 0x00 && u8[2] === 0x08 && u8[3] === 0x00) {
    warnings.push("AndroidManifest.xml 是畸形 AXML，解析失败，退回字符串扫描，"
      + "meta-key 可能漏报、组件类名不计证据。malformed manifest");
    return { meta: rawStrings(u8), comps: new Set() };
  }
  // AAB 的 manifest 是 protobuf XmlNode。明文 XML 以 < 开头，
  // 先分开再试 proto，和 Python 版一个顺序。
  let head = 0;
  while (head < u8.length
         && [0xef, 0xbb, 0xbf, 0x20, 0x09, 0x0d, 0x0a].includes(u8[head]))
    head++;
  if (u8[head] !== 0x3c) {  // 不是 <
    const proto = parseProtoManifest(u8);
    if (proto) return proto;
  }
  const text = new TextDecoder().decode(u8);
  if (text.replace(/^[\ufeff \t\r\n]+/, "").startsWith("<")
      && text.includes("manifest"))
    return parsePlainManifest(text);
  warnings.push("AndroidManifest.xml 无法解析（AXML/明文 XML/protobuf 都不是或已损坏），"
    + "退回字符串扫描，meta-key 可能漏报、组件类名不计证据。"
    + "unparseable manifest");
  return { meta: rawStrings(u8), comps: new Set() };
}

const ABI_ELF = {
  "arm64-v8a": [2, 183], "armeabi-v7a": [1, 40], "armeabi": [1, 40],
  "x86": [1, 3], "x86_64": [2, 62], "mips": [1, 8], "mips64": [2, 8],
};

function isElf(u8, abi, fileSize) {
  // ET_DYN + 程序头表在文件内 + class 对 abi。20 字节假头
  // （ET_REL 的 .o 改名）以前也算 .so 证据，和 Python 版一致。
  if (u8.length < 20) return false;
  if (!(u8[0] === 0x7f && u8[1] === 0x45 && u8[2] === 0x4c && u8[3] === 0x46)) return false;
  const eiClass = u8[4], eiData = u8[5];
  if (![1, 2].includes(eiClass) || ![1, 2].includes(eiData) || u8[6] !== 1)
    return false;
  const [wantClass, wantMachine] = ABI_ELF[abi] || [eiClass, null];
  if (eiClass !== wantClass) return false;
  const ehsize = eiClass === 2 ? 64 : 52;
  if (u8.length < ehsize) return false;
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const le = eiData === 1;
  if (dv.getUint16(16, le) !== 3) return false;  // ET_DYN
  const machine = dv.getUint16(18, le);
  if (wantMachine !== null && machine !== wantMachine) return false;
  let phoff, phentsize, phnum, realEhsize;
  if (eiClass === 2) {
    phoff = Number(dv.getBigUint64(32, le));
    realEhsize = dv.getUint16(52, le);
    phentsize = dv.getUint16(54, le);
    phnum = dv.getUint16(56, le);
  } else {
    phoff = dv.getUint32(28, le);
    realEhsize = dv.getUint16(40, le);
    phentsize = dv.getUint16(42, le);
    phnum = dv.getUint16(44, le);
  }
  if (realEhsize !== ehsize || !phoff || !phnum) return false;
  if (phentsize !== (eiClass === 2 ? 56 : 32)) return false;
  if (fileSize !== undefined && phnum < 0xffff
      && phoff + phnum * phentsize > fileSize) return false;
  return true;
}

function confidenceOf(evidence) {
  const kinds = new Set(evidence.map((e) => e.split(":")[0]));
  if (kinds.has("meta-shared") && [...kinds].every((k) => k === "meta" || k === "meta-shared"))
    return "low";
  if (kinds.has("package") || kinds.has("manifest-class")) return "high";
  // 通用 key 名不构成第二证据，不能帮 .so/引用凑 high，
  // 跟 Python 版一个口径：计数时不算它
  const metaKeys = evidence.filter((e) => e.startsWith("meta:"))
    .map((e) => e.slice(5).split(" (")[0]);
  const genericMeta = metaKeys.length
    && metaKeys.every((k) => GENERIC_META.has(k));
  if ([...kinds].filter((k) => k !== "meta-shared"
      && !(genericMeta && k === "meta")).length >= 2) return "high";
  return "medium";
}

function confidenceLabel(evidence) {
  const kinds = new Set(evidence.map((e) => e.split(":")[0]));
  const conf = confidenceOf(evidence);
  if (conf === "low") return "low（共用 meta-key 候选）";
  if (conf === "high") {
    if (kinds.has("package")) return "high（包名命中）";
    if (kinds.has("manifest-class")) return "high（Manifest 组件类名命中）";
    if (kinds.has("package-ref") || kinds.has("manifest-class-ref"))
      return "high（引用/组件类名 + .so/meta-key 双证据）";
    return "high（.so+meta-key 双证据）";
  }
  if (kinds.size === 1 && kinds.has("so")) return "medium（仅 .so 命中，请人工确认）";
  if (kinds.size === 1 && kinds.has("meta")) return "medium（仅 meta-key 命中，请人工确认）";
  if (kinds.size === 1 && kinds.has("package-ref"))
    return "medium（仅 dex 类型引用、未见类定义，请人工确认）";
  if (kinds.size === 1 && kinds.has("manifest-class-ref"))
    return "medium（Manifest 组件类名命中、dex 里没这个类，请人工确认）";
  return "medium（仅 .so/meta-key 命中，请人工确认）";
}

// 未知包前缀候选：规则和 Python 版 _unknown_prefixes 一致。
// dex 里成片出现（>=3 类）、非已知 SDK、非平台/通用库、包名段
// 不像混淆短名的，按前三段分组；自有代码也会混进来，只是候选。
function unknownPrefixes(descriptors, sdks) {
  const known = new Set(sdks.flatMap((s) => s.package_prefixes || []));
  const knownAnc = new Set();
  for (const k of known) {
    const segs = k.split(".");
    for (let i = 1; i <= segs.length; i++)
      knownAnc.add(segs.slice(0, i).join("."));
  }
  const generic = new Set(GENERIC_PREFIXES.map((g) => g.replace(/\.$/, "")));
  const keep = (group) => {
    const segs = group.split(".");
    if (segs.slice(1).some((seg) => /^[a-z]{1,2}\d*$/.test(seg)))
      return false;
    for (let i = 1; i <= segs.length; i++) {
      const anc = segs.slice(0, i).join(".");
      if (generic.has(anc) || known.has(anc)) return false;
    }
    // 组是已知前缀的父包（com.amap.api 之于 com.amap.api.maps）
    // 也算已知家族，不然高德/穿山甲/支付宝/腾讯云全报未知
    return !knownAnc.has(group);
  };
  // 组判定缓存：以前每个类逐个比 ~130 条前缀，大 dex 秒级
  const verdict = new Map(), groups = new Map();
  for (const d of descriptors) {
    const parts = d.split("/");
    if (parts.length < 3) continue;
    const group = parts.length > 3
      ? parts.slice(0, 3).join(".") : parts.slice(0, -1).join(".");
    let ok = verdict.get(group);
    if (ok === undefined) { ok = keep(group); verdict.set(group, ok); }
    if (!ok) continue;
    let ent = groups.get(group);
    if (!ent) { ent = { n: 0, samples: [] }; groups.set(group, ent); }
    ent.n++;
    const dotted = d.replace(/\//g, ".");
    if (ent.samples.length < 3) {
      ent.samples.push(dotted); ent.samples.sort();
    } else if (dotted < ent.samples[2]) {
      ent.samples[2] = dotted; ent.samples.sort();
    }
  }
  return [...groups.entries()]
    .filter(([, e]) => e.n >= 3)
    .map(([prefix, e]) => ({ prefix, class_count: e.n,
                             sample_classes: e.samples }))
    .sort((a, b) => b.class_count - a.class_count
      || cmpStr(a.prefix, b.prefix))
    .slice(0, 20);
}

function unknownIssueBody(candidates) {
  const lines = [
    "扫描 APK 时发现以下包前缀不在 cn-sdk-atlas 数据集里，",
    "疑似未收录的第三方 SDK（也可能是自有代码/开源库，请先确认）：",
    "",
    "| 包前缀 | 类数 | 样例类 |",
    "|---|---|---|",
  ];
  for (const c of candidates)
    lines.push("| " + escCell(c.prefix) + " | " + c.class_count + " | "
      + escCell((c.sample_classes || []).join(", ")) + " |");
  lines.push("",
    "请补充（知道多少填多少，不要贴 APK 文件或个人信息）：",
    "- SDK 名称 / 厂商：",
    "- 官方集成文档链接（证明包名前缀出处）：",
    "- 官方隐私政策链接：",
    "- .so 文件名 / Manifest meta-data key（如有）：",
    "- 收集的个人信息类型 / 使用目的：");
  return lines.join("\n");
}

function unknownIssueUrl(candidates) {
  if (!candidates || !candidates.length) return "";
  let title = "[dataset] 未知 SDK 包前缀候选：" + candidates[0].prefix;
  if (candidates.length > 1) title += " 等 " + candidates.length + " 个";
  return "https://github.com/" + ISSUE_REPO + "/issues/new?title="
    + encodeURIComponent(title)
    + "&body=" + encodeURIComponent(unknownIssueBody(candidates));
}

// zip 条目分类，和 Python 版 _classify_entry 一致：APK 认根目录，
// AAB 认每模块的 dex/manifest/lib，外加 root/ 下会被搬到生成
// APK 根目录的 classes*.dex 和 lib/<abi>/*.so（官方格式写明
// root/ 原样 relocated，以前一律不认是漏报）。assets/
// BUNDLE-METADATA 下的同名文件不算证据。
const DEX_NAME = /^classes(?:([2-9]|[1-9]\d+))?\.dex$/;
const RESERVED_MODULES = new Set(["BUNDLE-METADATA", "META-INF",
  "assets", "res", "lib", "dex", "manifest", "root"]);

function classifyEntry(name, isAab) {
  const parts = name.split("/");
  const base = parts[parts.length - 1];
  if (isAab) {
    const module = parts[0];
    if (RESERVED_MODULES.has(module) || parts.length < 3
        || !/^[A-Za-z0-9_][A-Za-z0-9_-]*$/.test(module)) return {};
    if (parts.length === 3 && (parts[1] === "dex" || parts[1] === "root")
        && DEX_NAME.test(base))
      return { kind: "dex", module };
    if (parts.length === 3 && parts[1] === "manifest"
        && base === "AndroidManifest.xml")
      return { kind: "manifest", module };
    if (parts.length === 4 && parts[1] === "lib"
        && parts[2] in ABI_MACHINE && base.toLowerCase().endsWith(".so"))
      return { kind: "so", abi: parts[2], module };
    if (parts.length === 5 && parts[1] === "root" && parts[2] === "lib"
        && parts[3] in ABI_MACHINE && base.toLowerCase().endsWith(".so"))
      return { kind: "so", abi: parts[3], module };
    return {};
  }
  if (parts.length === 3 && parts[0] === "lib" && parts[1] in ABI_MACHINE
      && base.toLowerCase().endsWith(".so"))
    return { kind: "so", abi: parts[1] };
  if (parts.length === 1 && DEX_NAME.test(base))
    return { kind: "dex" };
  if (name === "AndroidManifest.xml") return { kind: "manifest" };
  return {};
}

function classifyBoth(name, scanRoot, scanModules) {
  if (scanModules) {
    const r = classifyEntry(name, true);
    if (r.kind) return r;
  }
  if (scanRoot) return classifyEntry(name, false);
  return {};
}

// assets/res 里藏的代码载荷：不算证据，但动态加载的插件
// dex/apk/.so 就藏这儿，静默放过等于漏报，只警告
function isPayload(name) {
  if (!/\.(dex|apk|jar|so)$/i.test(name)) return false;
  const parts = name.split("/");
  if (parts[0] === "assets" || parts[0] === "res") return true;
  return parts.length > 2 && parts[0] !== "BUNDLE-METADATA"
    && (parts[1] === "assets" || parts[1] === "res");
}

async function collectEvidence(buf, sdks, st, depth) {
  const warnings = st.warnings;
  const entries = parseZip(buf);
  warnings.push(...(entries.warnings || []));
  const names = entries.map((e) => e.name);
  const rootLayout = names.some((n) => classifyEntry(n, false).kind);
  const moduleLayout = names.some((n) => classifyEntry(n, true).kind);
  const hasBundle = names.includes("BundleConfig.pb");

  // xapk/apks/apkm 套娃：外层没 dex/manifest 结构、里面一堆
  // split .apk，钻进去扫。真 APK 里塞的 .apk 是载荷，不走这条。
  const nested = entries.filter((e) =>
    /^(?:splits\/|standalones\/)?[^/]+\.apk$/i.test(e.name));
  if (nested.length && !rootLayout && !moduleLayout) {
    if (depth) {
      warnings.push("内层还有嵌套 .apk，套娃太深未继续扫描，"
        + "里面的 SDK 可能漏报。nested apk too deep, not scanned");
      return;
    }
    warnings.push("外层没有 dex/manifest、里面有 " + nested.length
      + " 个 .apk，按 split 容器（xapk/apks/apkm）扫描内层。"
      + "split container, scanning nested apks");
    for (const entry of nested.slice(0, MAX_NESTED_APKS)) {
      const cap = Math.min(MAX_NESTED_BYTES, MAX_TOTAL - st.nestedBudget);
      if (entry.size > MAX_NESTED_BYTES || cap <= 0) {
        warnings.push(entry.name
          + " 解压后过大，已跳过（zip bomb 或异常条目）");
        continue;
      }
      let data;
      try {
        data = await entryData(buf, entry, cap, false);
      } catch (e) {
        st.nestedBudget += e.bytesRead || 0;
        warnings.push(e.oversized
          ? entry.name + " 解压后过大，已跳过（zip bomb 或异常条目）"
          : entry.name + " 读取失败已跳过：" + e.message);
        continue;
      }
      st.nestedBudget += data.length;
      try {
        await collectEvidence(
          data.buffer.slice(data.byteOffset,
                            data.byteOffset + data.byteLength),
          sdks, st, depth + 1);
      } catch (e) {
        warnings.push(entry.name + " 不是合法 apk/zip，已跳过：" + e.message);
      }
    }
    if (nested.length > MAX_NESTED_APKS)
      warnings.push("内层 .apk 超过 " + MAX_NESTED_APKS + " 个，只扫了前面 "
        + MAX_NESTED_APKS + " 个，其余未扫描。");
    return;
  }

  // 两套结构都在就两套都扫：只挑一套，另一套正好藏 SDK。
  // 没 BundleConfig.pb 但只有模块结构也按 AAB 扫。
  const scanRoot = rootLayout || !moduleLayout;
  const scanModules = moduleLayout && (hasBundle || !rootLayout);
  if (hasBundle && rootLayout && moduleLayout)
    warnings.push("有 BundleConfig.pb、根目录 APK 结构和模块结构同时存在，"
      + "两套都扫并合并证据（只扫一套，另一套正好藏 SDK）；"
      + "真 AAB 根目录不会有 APK 结构、真 APK 不该有模块结构，"
      + "请确认文件没被动过手脚。"
      + "BundleConfig.pb with both APK and module layout, scanned both");
  else if (hasBundle && rootLayout)
    warnings.push("有 BundleConfig.pb 但根目录也有 APK 结构"
      + "（AndroidManifest.xml/classes*.dex/lib），按 APK 扫描；"
      + "真 AAB 根目录不会有这些，请确认文件没被动过手脚。"
      + "BundleConfig.pb present but root looks like an APK, "
      + "scanned as APK");
  else if (moduleLayout && !hasBundle && !rootLayout)
    warnings.push("有模块结构（<module>/dex 等）但没有 BundleConfig.pb，"
      + "按 AAB 扫描（删掉它不该让整包瞎掉）；请确认文件完整。"
      + "BundleConfig.pb missing, scanned as AAB anyway");
  else if (moduleLayout && !hasBundle && rootLayout)
    warnings.push("有模块结构（<module>/dex 等）但没有 BundleConfig.pb、"
      + "根目录又是 APK 结构，按 APK 扫描，模块路径未扫描；"
      + "请确认文件没损坏，或用 bundletool 生成 universal APK 再扫。"
      + "looks like an AAB but BundleConfig.pb is missing");

  const payloads = names.filter(isPayload);
  if (rootLayout && depth === 0)
    for (const e of nested)
      if (!e.name.includes("/")) payloads.push(e.name);
  if (payloads.length) {
    let shown = payloads.slice(0, 5).join(", ");
    if (payloads.length > 5) shown += " 等 " + payloads.length + " 个";
    warnings.push("assets/res 里有未扫描的代码载荷（" + shown + "）："
      + "可能是动态加载的插件 dex/apk/.so，里面的 SDK 扫不到，"
      + "申报前请人工确认。unscanned code payloads in assets/res");
  }

  // dex 编号从 classes.dex 开始连续，缺号后面的 ART 不加载
  const dexIndices = new Map();
  for (const name of names) {
    const { kind, module } = classifyBoth(name, scanRoot, scanModules);
    if (kind !== "dex") continue;
    const m = DEX_NAME.exec(name.split("/").pop());
    const scope = module || "";
    if (!dexIndices.has(scope)) dexIndices.set(scope, new Set());
    dexIndices.get(scope).add(m[1] ? parseInt(m[1], 10) : 1);
  }
  const dexAllowed = new Map();
  for (const [scope, indices] of dexIndices) {
    let n = 1;
    while (indices.has(n)) n++;
    const allowed = new Set();
    for (let i = 1; i < n; i++) allowed.add(i);
    dexAllowed.set(scope, allowed);
    const gap = [...indices].filter((i) => !allowed.has(i))
      .sort((a, b) => a - b);
    if (gap.length) {
      let shown = gap.slice(0, 5)
        .map((i) => i === 1 ? "classes.dex" : "classes" + i + ".dex")
        .join(", ");
      if (gap.length > 5) shown += " 等 " + gap.length + " 个";
      warnings.push((scope ? scope + "/" : "") + "dex 编号不连续（缺 "
        + (n === 1 ? "classes.dex" : "classes" + n + ".dex") + "）："
        + shown + " 前面缺号，ART 按编号顺序加载、缺号就停，"
        + "这些 dex 不会加载，未扫描。dex sequence gap, skipped");
    }
  }

  // .so 只验数据集认得的文件名，无关 .so 不解压不刷警告
  const soPatterns = sdks.flatMap((s) => s.so_files || [])
    .filter((so) => !GENERIC_SO.has(so));
  const seenCounts = new Map(), dupWarned = new Set();
  for (const entry of entries) {
    const { kind, abi, module } =
      classifyBoth(entry.name, scanRoot, scanModules);
    if (!kind) continue;
    if (seenCounts.get(entry.name) && !dupWarned.has(entry.name)) {
      // 重复条目两份都扫：不同解析器认第一份还是最后一份
      // 不一致，只扫一份能藏 SDK
      warnings.push("重复条目 " + entry.name + "，两份都扫并合并证据"
        + "（只扫一份能藏 SDK）。duplicate entry, scanned both copies");
      dupWarned.add(entry.name);
    }
    seenCounts.set(entry.name, (seenCounts.get(entry.name) || 0) + 1);
    if (module) st.modules.add(module);
    const base = entry.name.split("/").pop();
    const isSo = kind === "so", isDex = kind === "dex";
    if (isDex) {
      const m = DEX_NAME.exec(base);
      const index = m[1] ? parseInt(m[1], 10) : 1;
      if (!(dexAllowed.get(module || "") || new Set()).has(index))
        continue;  // 缺号后面的 dex，上面警告过了
      st.dexSeen = true;
    }
    if (kind === "manifest") st.manifestSeen = true;
    if (isSo && (GENERIC_SO.has(base)
        || !soPatterns.some((pat) => globMatch(pat, base))))
      continue;
    // .so 只读头 64 字节，不受大小上限管；dex/manifest 流式
    // 解压带 cap，中央目录 size 撒谎也撑不爆
    const cap = isDex ? MAX_DEX : MAX_MANIFEST;
    const effCap = Math.min(cap, MAX_TOTAL - st.budget);
    if (!isSo && (entry.size > cap || effCap <= 0)) {
      warnings.push(entry.name
        + " 解压后过大，已跳过（zip bomb 或异常条目）");
      continue;
    }
    let data;
    try {
      data = await entryData(buf, entry, effCap, isSo);
    } catch (e) {
      st.budget += e.bytesRead || 0;  // 解压的活干了记账
      warnings.push(e.oversized
        ? entry.name + " 解压后过大，已跳过（zip bomb 或异常条目）"
        : entry.name + " 读取失败已跳过：" + e.message);
      continue;
    }
    if (isSo) {
      if (isElf(data, abi, entry.size)) st.soFiles.add(base);
      else warnings.push(entry.name
        + " 不是合法 ELF（空文件或伪造），不计为证据。");
    } else if (isDex) {
      st.budget += data.length;
      const parsed = dexDescriptors(data);
      if (parsed === null)
        warnings.push(entry.name
          + " 不是合法 dex（假文件/截断/加固壳），已忽略，"
          + "其中 SDK 可能漏报。");
      else {
        for (const d of parsed.defined)
          if (!st.definedSet.has(d)) {
            st.definedSet.add(d);
            st.defined.push(d);
          }
        for (const d of parsed.referenced)
          if (!st.referencedSet.has(d)) {
            st.referencedSet.add(d);
            st.referenced.push(d);
          }
      }
    } else {
      st.budget += data.length;
      if (!data.length)
        warnings.push(entry.name + " 为空，meta-key/组件类名"
          + "无法检测，结果可能不完整。empty manifest");
      const info = manifestInfo(data, warnings);
      for (const k of info.meta) st.metaKeys.add(k);
      for (const c of info.comps) st.components.add(c);
    }
  }
}

async function scanApk(buf, sdks) {
  const st = {
    warnings: cappedWarnings(),
    defined: [], definedSet: new Set(),
    referenced: [], referencedSet: new Set(),
    metaKeys: new Set(), components: new Set(), soFiles: new Set(),
    modules: new Set(), budget: 0, nestedBudget: 0,
    dexSeen: false, manifestSeen: false,
  };
  await collectEvidence(buf, sdks, st, 0);
  const warnings = st.warnings;
  const descriptors = st.defined, referenced = st.referenced;
  const metaKeys = st.metaKeys, components = st.components;
  const soFiles = st.soFiles, modules = st.modules;

  // 没 dex / 没 manifest 以前静默「未检测到」，缺啥喊啥
  const featureModules = [...modules].filter((m) => m !== "base");
  if (featureModules.length) {
    const mods = [...modules].sort();
    let shown = mods.slice(0, 10).join(", ");
    if (mods.length > 10) shown += " 等 " + mods.length + " 个";
    warnings.push("AAB 含 " + modules.size + " 个模块（" + shown
      + "），动态功能模块里的 SDK 已一并扫描，申报时别漏。"
      + "aab modules scanned: " + shown);
  }
  if (!st.dexSeen)
    warnings.push("未找到 classes*.dex：包名指纹无法检测，结果可能不完整"
      + "（无 dex 的 split 包/加固壳都会这样）。no dex found");
  if (!st.manifestSeen)
    warnings.push("未找到 AndroidManifest.xml：meta-key/组件类名无法检测，"
      + "结果可能不完整。no manifest found");

  // 包名按前两段分桶查，定义和引用各一份桶
  const bucketize = (descs) => {
    const by2 = new Map();
    for (const d of descs) {
      const key = d.split("/", 2).join("/");
      if (!by2.has(key)) by2.set(key, []);
      by2.get(key).push(d);
    }
    return by2;
  };
  const definedBy2 = bucketize(descriptors);
  const referencedBy2 = bucketize(referenced);
  const packageHit = (prefix, by2, all) => {
    const slash = prefix.replace(/\./g, "/");
    const bucket = slash.includes("/")
      ? (by2.get(slash.split("/").slice(0, 2).join("/")) || [])
      : all;
    return bucket.some((d) => d === slash || d.startsWith(slash + "/")
      || d.startsWith(slash + "$"));
  };
  const compAnc = new Set();
  for (const c of components) {
    const segs = c.replace(/\$/g, ".").split(".");
    for (let i = 1; i <= segs.length; i++)
      compAnc.add(segs.slice(0, i).join("."));
  }

  let matches = [];
  const soList = [...soFiles].sort();
  for (const sdk of sdks) {
    const evidence = [];
    for (const prefix of sdk.package_prefixes || []) {
      if (!prefix) continue;
      if (packageHit(prefix, definedBy2, descriptors))
        evidence.push("package:" + prefix);
      else if (compAnc.has(prefix)) {
        // Manifest 声明了组件、dex 里却没这个包的类：手写假
        // service 能凑 high，也可能是 split/加固，降 medium
        if ((descriptors.length || referenced.length)
            && !packageHit(prefix, referencedBy2, referenced))
          evidence.push("manifest-class-ref:" + prefix);
        else
          evidence.push("manifest-class:" + prefix);
      }
      else if (packageHit(prefix, referencedBy2, referenced))
        // 只被引用、类不在包里，只给 medium
        evidence.push("package-ref:" + prefix);
    }
    for (const so of sdk.so_files || []) {
      for (const hit of soList) {
        if (globMatch(so, hit) && !GENERIC_SO.has(hit) && !GENERIC_SO.has(so))
          evidence.push("so:" + hit);
      }
    }
    for (const key of sdk.meta_data_keys || []) {
      if (metaKeys.has(key)) evidence.push("meta:" + key);
    }
    const deduped = [...new Set(evidence)];
    if (deduped.length) matches.push({ sdk, evidence: deduped });
  }

  // 共用 meta-key 消歧，规则和 Python 版一致：降 low 候选不删除，
  // 真实共存（兄弟 dex 被混淆只剩共用 key）不能误杀
  const keyOwners = {};
  for (const s of sdks)
    for (const k of s.meta_data_keys || []) keyOwners[k] = (keyOwners[k] || 0) + 1;
  const hitKeys = (m) => new Set(m.evidence
    .filter((e) => e.startsWith("meta:")).map((e) => e.slice(5)));
  const metaOnly = (m) => m.evidence.every((e) => e.startsWith("meta:"));
  const hasUnique = (m) => [...hitKeys(m)]
    .some((k) => keyOwners[k] === 1 && !GENERIC_META.has(k));
  const strongKeys = new Set(), soKeys = new Set();
  for (const m of matches) {
    const kinds = new Set(m.evidence.map((e) => e.split(":")[0]));
    if (kinds.has("package") || kinds.has("manifest-class") || hasUnique(m))
      (m.sdk.meta_data_keys || []).forEach((k) => strongKeys.add(k));
    else if (kinds.has("so"))
      (m.sdk.meta_data_keys || []).forEach((k) => soKeys.add(k));
  }
  for (const m of matches) {
    if (!metaOnly(m) || hasUnique(m)) continue;
    const keys = hitKeys(m);
    if (!keys.size) continue;
    let note = null;
    if ([...keys].every((k) => GENERIC_META.has(k)))
      note = "generic key name, verify manually";
    else if ([...keys].every((k) => strongKeys.has(k)))
      note = "sibling confirmed, shared key only - "
        + "may or may not be installed, verify manually";
    else if ([...keys].every((k) => strongKeys.has(k) || soKeys.has(k)))
      note = "sibling confirmed by .so only, verify manually";
    if (note)
      m.evidence.push("meta-shared:" + [...keys].sort().join(",")
        + " (" + note + ")");
  }
  const ambiguous = matches.filter((m) => metaOnly(m) && !hasUnique(m)
    && !m.evidence.some((e) => e.startsWith("meta-shared:")));
  for (const m of ambiguous) {
    const others = ambiguous.filter((o) => o !== m
      && [...hitKeys(m)].some((k) => hitKeys(o).has(k)))
      .map((o) => o.sdk.id).sort();
    if (others.length)
      m.evidence.push("meta-shared:" + [...hitKeys(m)].sort().join(",")
        + " (ambiguous, also matches " + others.join(", ") + ")");
  }

  const pkgOnly = sdks.filter((s) => (s.package_prefixes || []).length
    && !(s.so_files || []).length && !(s.meta_data_keys || []).length).length;
  if (descriptors.length >= 20) {
    const short = descriptors.filter((d) =>
      /^[a-z]{1,2}(\$.*)?$/.test(d.split("/").pop())).length;
    if (short / descriptors.length > 0.5)
      warnings.push("dex 类名大面积混淆（短类名占比过半）：只有包名指纹的 SDK（数据集里 "
        + pkgOnly + "/" + sdks.length + " 个）可能整片漏报，申报前请结合项目依赖核对。"
        + "obfuscated dex: package-only SDKs may be missed");
  }
  if ((descriptors.length || referenced.length)
      && !matches.some((m) => m.evidence.some((e) => e.startsWith("package:"))))
    warnings.push("未见任何包名命中：若 APK 已混淆/加固，只有包名指纹的 SDK（"
      + pkgOnly + "/" + sdks.length + " 个）无法检测，结果可能不完整。");

  matches.sort((a, b) => cmpStr(a.sdk.category, b.sdk.category)
    || cmpStr(a.sdk.id, b.sdk.id));
  for (const m of matches) {
    m.confidence = confidenceOf(m.evidence);
    m.confidence_label = confidenceLabel(m.evidence);
  }
  return { matches, warnings: warnings.finish(),
           unknownPrefixes: unknownPrefixes(descriptors, sdks) };
}

// ---- 申报表导出（和 CLI --format declaration 同一套规则） ----
// 工信部/应用商店申报表五栏：SDK 名称 / 提供方 / 使用目的 /
// 收集个人信息类型 / 隐私政策链接，外加检测置信度一栏。
// 低置信候选单独隔离一节，不混进正式清单。

const DATA_TYPE_ZH = {
  device_id: "设备标识信息",
  ad_id: "广告标识信息",
  location: "位置信息",
  app_list: "应用列表信息",
  app_usage: "应用使用信息",
  network: "网络信息",
  push_token: "推送标识信息",
  social_account: "社交账号信息",
  payment: "支付信息",
  crash_log: "崩溃日志",
  device_model: "设备型号",
  browsing: "浏览信息",
  wifi_info: "Wi-Fi 信息",
  cell_info: "基站信息",
  chat_content: "聊天内容",
  audio: "语音信息",
  video: "视频信息",
  files: "文件信息",
  behavior: "行为信息",
  phone_number: "手机号码",
  account: "账号信息",
};

const DECLARATION_HEADER = ["SDK 名称", "提供方", "使用目的",
  "收集个人信息类型", "隐私政策链接", "检测置信度"];

function escCell(text) {
  // 和 Python 版 _esc 一致：控制字符压空格、竖线劈不了表，
  // [点我](https://evil) 这种 Markdown 链接注入、<img onerror>
  // 一并转义。反斜杠先处理，免得把后面的转义顶掉。
  // U+2028/2029/0085 能伪造申报行，U+202E/bidi 能搅反文字方向
  return String(text)
    .replace(/[\x00-\x1f\x7f\x85\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/[|[\]<>`]/g, (c) => "\\" + c);
}

function privacyCell(sdk) {
  // scope=sdk 才是明确覆盖该 SDK 的政策页；portal 只是厂商通用门户，
  // 必须标注不能冒充专属页；没核实的标待补充。老数据没 scope 按 portal。
  const url = sdk.privacy_url || "";
  if (!url || !url.startsWith("https://"))
    return "待补充（请填官方隐私政策链接）";
  if ((sdk.privacy_url_scope || "portal") === "sdk") return url;
  return url + "（厂商隐私门户，非 SDK 专属页，请核对）";
}

function declarationRow(m) {
  const s = m.sdk;
  const types = (s.data_types || []).map((t) => DATA_TYPE_ZH[t] || t).join("、");
  return [s.name_zh, s.vendor, s.purpose || "待补充", types,
          privacyCell(s), confidenceLabel(m.evidence)];
}

function splitByConfidence(matches) {
  return {
    confirmed: matches.filter((m) => confidenceOf(m.evidence) !== "low"),
    candidates: matches.filter((m) => confidenceOf(m.evidence) === "low"),
  };
}

// Markdown 版：与 Python to_declaration 逐行一致，测试拿两边输出对拍。
function unknownSection(candidates) {
  if (!candidates || !candidates.length) return [];
  const lines = ["", "### 未知包前缀候选（数据集未收录，勿直接申报）", "",
    "以下包前缀在 dex 里成片出现但不在数据集里，可能是未收录的"
    + "第三方 SDK，也可能是自有代码/开源库，请人工确认：", "",
    "| 包前缀 | 类数 | 样例类 |", "|---|---|---|"];
  for (const c of candidates)
    lines.push("| " + escCell(c.prefix) + " | " + c.class_count + " | "
      + escCell((c.sample_classes || []).join(", ")) + " |");
  lines.push("",
    "确认是第三方 SDK 后，点这里一键反馈（已预填候选信息）："
    + unknownIssueUrl(candidates), "");
  return lines;
}

function toDeclaration(matches, apkName, warnings, unknown) {
  const lines = [];
  lines.push("## " + (apkName
    ? "第三方 SDK 申报清单：" + escCell(apkName) : "第三方 SDK 申报清单"));
  lines.push("");
  const { confirmed, candidates } = splitByConfidence(matches);
  if (!confirmed.length) {
    lines.push("未检测到可确认的第三方 SDK。");
    lines.push("");
    lines.push("> 注意：一批 SDK 只有包名指纹，APK 若已混淆/加固会整片"
      + "漏报，「未检测到」不等于没集成，申报前请结合项目依赖核对。");
    lines.push("");
  } else {
    lines.push("| " + DECLARATION_HEADER.join(" | ") + " |");
    lines.push("|---|---|---|---|---|---|");
    for (const m of confirmed)
      lines.push("| " + declarationRow(m).map(escCell).join(" | ") + " |");
    lines.push("");
  }
  if (candidates.length) {
    lines.push("### 待人工确认（低置信候选，勿直接申报）");
    lines.push("");
    lines.push("以下 SDK 仅命中分不清具体产品的共用证据（共用 meta-data key / 太宽的 keep 规则），"
      + "请结合项目依赖人工确认后再决定是否申报：");
    lines.push("");
    for (const m of candidates)
      lines.push("- " + escCell(m.sdk.name_zh) + "（" + escCell(m.sdk.vendor)
        + "）— 置信度 " + escCell(confidenceLabel(m.evidence)));
    lines.push("");
  }
  if (matches.some((m) => m.sdk.category === "hardening"))
    lines.push("> ⚠️ 检测到加固：dex 可能已加密，只靠包名识别的 SDK 会漏报，"
      + "合规申报请扫加固前的包。");
  if (confirmed.some((m) => confidenceOf(m.evidence) === "medium"))
    lines.push("> medium 行未见包名实锤（仅 .so/meta-key/dex 类型引用），"
      + "申报前请结合项目依赖确认确实集成了该 SDK。");
  if (confirmed.some((m) => m.sdk.privacy_url
      && (m.sdk.privacy_url_scope || "portal") !== "sdk"))
    lines.push("> 标注「厂商隐私门户」的链接不是 SDK 专属隐私政策页，"
      + "申报前请换成该 SDK 官方政策页链接。");
  for (const w of warnings || []) lines.push("> ⚠️ " + escCell(w));
  lines.push(...unknownSection(unknown));
  lines.push("> 本清单由指纹匹配自动生成，申报前请逐项人工核对 SDK 名称、"
    + "使用目的与隐私政策链接，并按实际集成版本调整。");
  lines.push("");
  return lines.join("\n");
}

function tsvCell(text) {
  // TSV 里 tab/换行能伪造整行，先压成空格；以 = + - @ 开头的格子
  // 粘进 Excel 会被当公式，加个单引号掐掉（CSV/TSV 公式注入）。
  const s = String(text)
    .replace(/[\x00-\x1f\x7f\x85\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff\ud800-\udfff]/g, " ");
  // 前导空格也挡不住 Excel 认公式（" =2+2" 照样算），一起掐
  return /^ *[=+\-@]/.test(s) ? "'" + s : s;
}

// TSV 版：直接粘进 Excel/在线表格。正式清单在前，低置信候选
// 空一行隔离在后、重复表头，行内容和正式清单同为六栏，
// 确认完哪行是真的整行剪上去就行。
function declarationTsv(matches) {
  const { confirmed, candidates } = splitByConfidence(matches);
  const row = (cells) => cells.map(tsvCell).join("\t");
  const lines = [row(DECLARATION_HEADER)];
  for (const m of confirmed) lines.push(row(declarationRow(m)));
  if (candidates.length) {
    lines.push("");
    lines.push("待人工确认（低置信候选，勿直接申报）");
    lines.push(row(DECLARATION_HEADER));
    for (const m of candidates) lines.push(row(declarationRow(m)));
  }
  return lines.join("\n") + "\n";
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { scanApk, scanAab: scanApk, dexDescriptors,
                     axmlStrings, parseZip, parseAxml, parseProtoManifest,
                     classifyEntry, manifestInfo, entryData,
                     toDeclaration, declarationTsv, declarationRow,
                     unknownPrefixes, unknownIssueBody, unknownIssueUrl,
                     DECLARATION_HEADER };
}
