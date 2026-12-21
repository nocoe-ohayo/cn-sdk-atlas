// cn-sdk-atlas 浏览器版扫描器：和 Python 版同一套规则，零上传。
// APK 只在本地内存里解析（zip 中央目录 + dex type_ids + manifest
// 字符串池 + .so ELF 头），不发任何网络请求（数据集 sdks.json 除外）。
// Node 里也能 require，测试靠这个保证两边行为一致。
"use strict";

const MAX_DEX = 64 * 1024 * 1024;
const MAX_MANIFEST = 16 * 1024 * 1024;
const MAX_TOTAL = 256 * 1024 * 1024;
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
  const re = new RegExp("^" + pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*").replace(/\?/g, ".") + "$");
  return re.test(name);
}

function parseZip(buf) {
  const u8 = new Uint8Array(buf);
  const dv = new DataView(buf);
  // 从尾部找 EOCD（签名 0x06054b50），注释最长 64KiB
  let eocd = -1;
  for (let i = u8.length - 22; i >= Math.max(0, u8.length - 22 - 65536); i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("不是 zip/APK 文件（找不到中央目录）");
  const count = dv.getUint16(eocd + 10, true);
  let pos = dv.getUint32(eocd + 16, true);
  const entries = [];
  const dec = new TextDecoder();
  for (let n = 0; n < count && pos + 46 <= u8.length; n++) {
    if (dv.getUint32(pos, true) !== 0x02014b50) break;
    const method = dv.getUint16(pos + 10, true);
    const compSize = dv.getUint32(pos + 20, true);
    const size = dv.getUint32(pos + 24, true);
    const nameLen = dv.getUint16(pos + 28, true);
    const extraLen = dv.getUint16(pos + 30, true);
    const commentLen = dv.getUint16(pos + 32, true);
    const localOff = dv.getUint32(pos + 42, true);
    const name = dec.decode(u8.subarray(pos + 46, pos + 46 + nameLen));
    entries.push({ name, method, compSize, size, localOff });
    pos += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

async function entryData(buf, entry) {
  const u8 = new Uint8Array(buf);
  const dv = new DataView(buf);
  const p = entry.localOff;
  if (dv.getUint32(p, true) !== 0x04034b50) throw new Error("本地头损坏: " + entry.name);
  const nameLen = dv.getUint16(p + 26, true);
  const extraLen = dv.getUint16(p + 28, true);
  const start = p + 30 + nameLen + extraLen;
  const comp = u8.subarray(start, start + entry.compSize);
  if (entry.method === 0) return comp.slice();
  if (entry.method !== 8) throw new Error("不支持的压缩方法: " + entry.name);
  if (typeof DecompressionStream !== "undefined") {
    const stream = new Blob([comp]).stream()
      .pipeThrough(new DecompressionStream("deflate-raw"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  // Node 测试环境
  const zlib = require("zlib");
  return new Uint8Array(zlib.inflateRawSync(comp));
}

function dexDescriptors(u8) {
  if (u8.length < 112) return null;
  if (!(u8[0] === 0x64 && u8[1] === 0x65 && u8[2] === 0x78 && u8[3] === 0x0a)) return null;
  if (u8[7] !== 0) return null;
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const endian = dv.getUint32(40, true);
  const le = endian === 0x12345678;
  if (!le && endian !== 0x78563412) return null;
  if (dv.getUint32(36, le) < 112) return null;
  const strSize = dv.getUint32(56, le), strOff = dv.getUint32(60, le);
  const typeSize = dv.getUint32(64, le), typeOff = dv.getUint32(68, le);
  if (typeSize > 1000000 || strSize > 4000000) return null;
  if (strOff + strSize * 4 > u8.length || typeOff + typeSize * 4 > u8.length) return null;
  const dec = new TextDecoder();
  const dexString = (idx) => {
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
    return dec.decode(u8.subarray(pos, end));
  };
  const out = [];
  for (let i = 0; i < typeSize; i++) {
    const s = dexString(dv.getUint32(typeOff + i * 4, le));
    if (s && /^L[^\s;]+;$/.test(s)) out.push(s.slice(1, -1));
  }
  return out;
}

function axmlStrings(u8) {
  if (u8.length < 8 || u8[0] !== 0x03 || u8[1] !== 0x00) return null;
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  let pos = 8;
  while (pos + 8 <= u8.length) {
    const type = dv.getUint16(pos, true);
    const headerSize = dv.getUint16(pos + 2, true);
    const size = dv.getUint32(pos + 4, true);
    if (size < 8 || pos + size > u8.length) return null;
    if (type === 0x0001) {
      if (headerSize < 28) return null;
      const count = dv.getUint32(pos + 8, true);
      const flags = dv.getUint32(pos + 16, true);
      const stringsStart = dv.getUint32(pos + 20, true);
      if (count > 300000) return null;
      const utf8 = !!(flags & 0x100);
      const out = new Set();
      const dec = new TextDecoder();
      for (let i = 0; i < count; i++) {
        const rel = dv.getUint32(pos + headerSize + i * 4, true);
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
            out.add(dec.decode(u8.subarray(p, p + blen)));
          } else {
            let ln = dv.getUint16(p, true); p += 2;
            if (ln & 0x8000) {
              ln = ((ln & 0x7fff) << 16) | dv.getUint16(p, true); p += 2;
            }
            if (ln > 8192 || p + ln * 2 > pos + size) continue;
            out.add(new TextDecoder("utf-16le").decode(u8.subarray(p, p + ln * 2)));
          }
        } catch (e) { /* 单条坏字符串跳过 */ }
      }
      return out;
    }
    pos += size;
  }
  return null;
}

function manifestStrings(u8) {
  const axml = axmlStrings(u8);
  if (axml) return axml;
  const text = new TextDecoder().decode(u8);
  if (text.includes("<") && text.includes("manifest")) {
    const out = new Set();
    for (const m of text.matchAll(/="([^"]{1,512})"/g)) out.add(m[1]);
    return out;
  }
  const out = new Set();
  const latin = new TextDecoder("latin1").decode(u8);
  for (const m of latin.matchAll(/[\x20-\x7e]{4,}/g)) out.add(m[0]);
  return out;
}

function isElf(u8, abi) {
  if (u8.length < 20) return false;
  if (!(u8[0] === 0x7f && u8[1] === 0x45 && u8[2] === 0x4c && u8[3] === 0x46)) return false;
  if (![1, 2].includes(u8[4]) || ![1, 2].includes(u8[5])) return false;
  const dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const machine = dv.getUint16(18, u8[5] === 1);
  return machine === (ABI_MACHINE[abi] ?? machine);
}

function confidenceOf(evidence) {
  const kinds = new Set(evidence.map((e) => e.split(":")[0]));
  if (kinds.has("meta-shared") && [...kinds].every((k) => k === "meta" || k === "meta-shared"))
    return "low";
  if (kinds.has("package") || kinds.has("manifest-class")) return "high";
  if ([...kinds].filter((k) => k !== "meta-shared").length >= 2) return "high";
  return "medium";
}

function confidenceLabel(evidence) {
  const kinds = new Set(evidence.map((e) => e.split(":")[0]));
  const conf = confidenceOf(evidence);
  if (conf === "low") return "low（共用 meta-key 候选）";
  if (conf === "high") {
    if (kinds.has("package")) return "high（包名命中）";
    if (kinds.has("manifest-class")) return "high（Manifest 组件类名命中）";
    return "high（.so+meta-key 双证据）";
  }
  if (kinds.size === 1 && kinds.has("so")) return "medium（仅 .so 命中，请人工确认）";
  if (kinds.size === 1 && kinds.has("meta")) return "medium（仅 meta-key 命中，请人工确认）";
  return "medium（仅 .so/meta-key 命中，请人工确认）";
}

// 未知包前缀候选：规则和 Python 版 _unknown_prefixes 一致。
// dex 里成片出现（>=3 类）、非已知 SDK、非平台/通用库、包名段
// 不像混淆短名的，按前三段分组；自有代码也会混进来，只是候选。
function unknownPrefixes(descriptors, sdks) {
  const known = sdks.flatMap((s) => s.package_prefixes || []);
  const groups = new Map();
  for (const d of descriptors) {
    const parts = d.split("/");
    if (parts.length < 3) continue;
    const group = parts.slice(0, -1).slice(0, 3).join(".");
    const segs = group.split(".");
    if (segs.slice(1).some((seg) => /^[a-z]{1,2}\d*$/.test(seg))) continue;
    if (GENERIC_PREFIXES.some((g) => g.endsWith(".")
        ? group.startsWith(g) : group === g || group.startsWith(g + ".")))
      continue;
    if (known.some((k) => group === k || group.startsWith(k + "."))) continue;
    if (segs.length < 3 && known.some((k) => k.startsWith(group + ".")))
      continue;
    if (!groups.has(group)) groups.set(group, new Set());
    groups.get(group).add(d.replace(/\//g, "."));
  }
  return [...groups.entries()]
    .filter(([, classes]) => classes.size >= 3)
    .map(([prefix, classes]) => ({
      prefix, class_count: classes.size,
      sample_classes: [...classes].sort().slice(0, 3),
    }))
    .sort((a, b) => b.class_count - a.class_count
      || a.prefix.localeCompare(b.prefix))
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

async function scanApk(buf, sdks) {
  const warnings = [];
  let descriptors = [];
  let manifest = new Set();
  const soFiles = new Set();
  let budget = 0;
  const seen = new Set();
  for (const entry of parseZip(buf)) {
    if (seen.has(entry.name)) continue;
    seen.add(entry.name);
    const parts = entry.name.split("/");
    const base = parts[parts.length - 1];
    const isSo = parts.length === 3 && parts[0] === "lib"
      && parts[1] in ABI_MACHINE && base.toLowerCase().endsWith(".so");
    const isDex = parts.length === 1 && /^classes\d*\.dex$/.test(base);
    const isManifest = entry.name === "AndroidManifest.xml";
    if (!isSo && !isDex && !isManifest) continue;
    const cap = isDex ? MAX_DEX : isManifest ? MAX_MANIFEST : Infinity;
    if (entry.size > cap || budget + entry.size > MAX_TOTAL) {
      warnings.push(entry.name + " 解压后过大，已跳过（zip bomb 或异常条目）");
      continue;
    }
    let data;
    try {
      data = await entryData(buf, entry);
    } catch (e) {
      warnings.push(entry.name + " 读取失败已跳过：" + e.message);
      continue;
    }
    if (data.length > cap) {  // 中央目录的 size 可以撒谎，解出来再验
      warnings.push(entry.name + " 解压后过大，已跳过");
      continue;
    }
    budget += isSo ? 0 : data.length;
    if (isSo) {
      if (isElf(data.subarray(0, 64), parts[1])) soFiles.add(base);
      else warnings.push(entry.name + " 不是合法 ELF（空文件或伪造），不计为证据。");
    } else if (isDex) {
      const descs = dexDescriptors(data);
      if (descs === null) warnings.push(entry.name + " 不是合法 dex（假文件/截断/加固壳），已忽略，其中 SDK 可能漏报。");
      else descriptors = descriptors.concat(descs);
    } else {
      manifest = new Set([...manifest, ...manifestStrings(data)]);
    }
  }

  const dotted = [...manifest].filter((s) =>
    /^[a-zA-Z_$][\w$]*(\.[a-zA-Z_$][\w$]*)+$/.test(s));
  const packageHit = (prefix) => {
    const slash = prefix.replace(/\./g, "/");
    return descriptors.some((d) =>
      d === slash || d.startsWith(slash + "/") || d.startsWith(slash + "$"));
  };
  const manifestHit = (prefix) => dotted.some((s) => {
    if (!s.startsWith(prefix + ".")) return false;
    return s.slice(prefix.length + 1).split(".")
      .some((seg) => /^[A-Z]/.test(seg));
  });

  let matches = [];
  for (const sdk of sdks) {
    const evidence = [];
    for (const prefix of sdk.package_prefixes || []) {
      if (packageHit(prefix)) evidence.push("package:" + prefix);
      else if (manifestHit(prefix)) evidence.push("manifest-class:" + prefix);
    }
    for (const so of sdk.so_files || []) {
      for (const hit of [...soFiles].sort()) {
        if (globMatch(so, hit) && !GENERIC_SO.has(hit) && !GENERIC_SO.has(so))
          evidence.push("so:" + hit);
      }
    }
    for (const key of sdk.meta_data_keys || []) {
      if (manifest.has(key)) evidence.push("meta:" + key);
    }
    if (evidence.length) matches.push({ sdk, evidence });
  }

  // 共用 meta-key 消歧，规则和 Python 版一致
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
  matches = matches.filter((m) => {
    if (!metaOnly(m) || hasUnique(m)) return true;
    const keys = hitKeys(m);
    if (keys.size && [...keys].every((k) => strongKeys.has(k))) return false;
    if (keys.size && [...keys].every((k) => strongKeys.has(k) || soKeys.has(k)))
      m.evidence.push("meta-shared:" + [...keys].sort().join(",")
        + " (sibling confirmed by .so only, verify manually)");
    else if (keys.size && keys.size < 2
        && [...keys].every((k) => GENERIC_META.has(k)))
      m.evidence.push("meta-shared:" + [...keys].sort().join(",")
        + " (generic key name, verify manually)");
    return true;
  });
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

  if (descriptors.length >= 20) {
    const short = descriptors.filter((d) =>
      /^[a-z]{1,2}(\$.*)?$/.test(d.split("/").pop())).length;
    if (short / descriptors.length > 0.5) {
      const pkgOnly = sdks.filter((s) => (s.package_prefixes || []).length
        && !(s.so_files || []).length && !(s.meta_data_keys || []).length).length;
      warnings.push("dex 类名大面积混淆（短类名占比过半）：只有包名指纹的 SDK（数据集里 "
        + pkgOnly + "/" + sdks.length + " 个）可能整片漏报，申报前请结合项目依赖核对。");
    }
  }
  if (descriptors.length
      && !matches.some((m) => m.evidence.some((e) => e.startsWith("package:")))) {
    const pkgOnly = sdks.filter((s) => (s.package_prefixes || []).length
      && !(s.so_files || []).length && !(s.meta_data_keys || []).length).length;
    warnings.push("未见任何包名命中：若 APK 已混淆/加固，只有包名指纹的 SDK（"
      + pkgOnly + "/" + sdks.length + " 个）无法检测，结果可能不完整。");
  }

  matches.sort((a, b) => a.sdk.category.localeCompare(b.sdk.category)
    || a.sdk.id.localeCompare(b.sdk.id));
  for (const m of matches) {
    m.confidence = confidenceOf(m.evidence);
    m.confidence_label = confidenceLabel(m.evidence);
  }
  return { matches, warnings,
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
  // 和 Python 版 _esc 一致：控制字符压成空格（换行伪造不了申报行），
  // 竖线转义（劈不了表）。
  return String(text).replace(/[\x00-\x1f\x7f]/g, " ").replace(/\|/g, "\\|");
}

function privacyCell(sdk) {
  // scope=sdk 才是明确覆盖该 SDK 的政策页；portal 只是厂商通用门户，
  // 必须标注不能冒充专属页；没核实的标待补充。老数据没 scope 按 portal。
  const url = sdk.privacy_url || "";
  if (!url) return "待补充（请填官方隐私政策链接）";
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
    lines.push("以下 SDK 仅命中共用 meta-data key，无法区分实际集成的是哪一个，"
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
    lines.push("> medium 行仅凭 .so/meta-key 命中，未见包名证据，"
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
  const s = String(text).replace(/[\x00-\x1f\x7f]/g, " ");
  return /^[=+\-@]/.test(s) ? "'" + s : s;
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
  module.exports = { scanApk, dexDescriptors, axmlStrings, parseZip,
                     toDeclaration, declarationTsv, declarationRow,
                     unknownPrefixes, unknownIssueBody, unknownIssueUrl,
                     DECLARATION_HEADER };
}
