"""APK SDK detection.

思路很土但管用：APK 本质是个 zip。dex 里有类名（Lcom/umeng/... 这种），
lib/ 下面有 .so 文件名，AndroidManifest.xml 是二进制的但字符串池里
meta-data 的 key 是明文（utf-16 或者 utf-8 都有可能，我都扫一遍）。

不做完整的 AXML 解析——之前试过，各种厂商打包工具生成的 manifest
奇形怪状，解析器老崩。扫字符串反而稳，代价是可能有误报，
所以结果里带 evidence，让人自己判断。
"""

import fnmatch
import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

_ASCII_STR = re.compile(rb"[\x20-\x7e]{4,}")
# utf-16le 的可打印字符串：一个 ascii 字符跟一个 \x00
_UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

# 通用库谁都可能带，拿它当指纹必误报（融云曾挂 libsqlite.so，
# 带 sqlite 的 App 全被报成融云）。数据集里就算误加，匹配时也跳过。
GENERIC_SO = {
    "libsqlite.so", "libc++_shared.so", "libssl.so", "libcrypto.so",
    "libz.so", "libpng.so", "libjpeg.so", "libcurl.so", "libmmkv.so",
    # libnativeloader 是 Chromium 系通用加载器、liblbs 名字太泛，
    # 都曾挂在具体 SDK 名下，命中了也不能说明装了那个 SDK。
    "libnativeloader.so", "liblbs.so",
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
    def confidence(self) -> str:
        # 包名命中基本就是真装了；只有 .so / meta-key 就弱一点。
        # 纯共用 meta-key 命中的是候选不是结论（同厂商几个 SDK 共用
        # 一个 key，无法区分装的是哪个），给 low。
        kinds = {e.split(":", 1)[0] for e in self.evidence}
        if "meta-shared" in kinds and kinds <= {"meta", "meta-shared"}:
            return "low"
        if "package" in kinds or len(kinds - {"meta-shared"}) >= 2:
            return "high"
        return "medium"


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
        return json.load(f)["sdks"]


def scan_apk(apk_path: str | Path, sdks: list[dict]) -> list[Match]:
    dex_strings: set[str] = set()
    manifest_strings: set[str] = set()
    so_files: set[str] = set()

    with zipfile.ZipFile(apk_path) as zf:
        for name in zf.namelist():
            base = name.rsplit("/", 1)[-1]
            if name.startswith("lib/") and base.endswith(".so"):
                so_files.add(base)
            elif re.fullmatch(r"classes\d*\.dex", base):
                dex_strings |= _strings(zf.read(name))
            elif base == "AndroidManifest.xml":
                manifest_strings |= _strings(zf.read(name))

    # 包名匹配要带边界，不能子串乱撞：com.kwai 会子串命中
    # com.kwaishou，字符串常量里随口提到某个包名也不算装了。
    # 只认两种形态：
    #  1) dex 类描述符 Lcom/umeng/analytics/MobclickAgent;
    #  2) 点分全限定类名 com.umeng.analytics.MobclickAgent
    #     （前缀后必须跟大写开头的类名段，裸包名字符串不算）
    descriptors: list[str] = []
    dotted: list[str] = []
    for s in dex_strings:
        if s.startswith("L") and s.endswith(";") and "/" in s:
            descriptors.append(s[1:-1])
        elif re.fullmatch(r"[a-zA-Z_$][\w$]*(\.[a-zA-Z_$][\w$]*)+", s):
            dotted.append(s)

    def package_hit(prefix: str) -> bool:
        slash = prefix.replace(".", "/")
        for d in descriptors:
            if d == slash or d.startswith(slash + "/") or d.startswith(slash + "$"):
                return True
        for s in dotted:
            if s.startswith(prefix + "."):
                rest = s[len(prefix) + 1:]
                if rest[:1].isupper():
                    return True
        return False

    matches: list[Match] = []
    for sdk in sdks:
        evidence: list[str] = []
        for prefix in sdk.get("package_prefixes", []):
            if package_hit(prefix):
                evidence.append(f"package:{prefix}")
        for so in sdk.get("so_files", []):
            if so in GENERIC_SO:
                continue
            # so_files 支持 glob：高德这种把版本号写进文件名的
            # （libAMapSDK_MAP_v7_9_0.so）写成 libAMapSDK_MAP_v*.so，
            # 不然一升级就漏报。证据里记实际命中的文件名。
            for hit in sorted(fnmatch.filter(so_files, so)):
                evidence.append(f"so:{hit}")
        for key in sdk.get("meta_data_keys", []):
            if key in manifest_strings:
                evidence.append(f"meta:{key}")
        if evidence:
            matches.append(Match(sdk=sdk, evidence=evidence))

    # 同厂商 SDK 常共用一个 meta-key（UMENG_APPKEY 统计和推送都用）。
    # 只命中共用 key、且同 key 的另一个 SDK 已有包名实锤时，
    # 这个 meta-only 的多半是误报，滤掉。
    # 但只要命中了它独有的 key（比如友盟推送的 UMENG_MESSAGE_SECRET），
    # 那就是真装了，不能因为共用 key 也在就误删——之前就是这么误删的。
    # 全家都只有 meta 证据时都留着，让用户自己判断。
    confirmed_keys: set[str] = set()
    for m in matches:
        if any(e.startswith("package:") for e in m.evidence):
            confirmed_keys |= set(m.sdk.get("meta_data_keys", []))

    def _meta_only_shared(m: Match) -> bool:
        hit_keys = {e[5:] for e in m.evidence if e.startswith("meta:")}
        return (
            bool(hit_keys)
            and len(hit_keys) == len(m.evidence)
            and hit_keys <= confirmed_keys
        )

    matches = [m for m in matches if not _meta_only_shared(m)]

    # 全家都只有 meta 证据时（比如只看到 JPUSH_APPKEY，极光推送/统计/
    # 认证共用），整组都报成 medium 等于申报清单凭空多两个 SDK。
    # 标成 meta-shared 候选、confidence 降 low，让人核对而不是照抄。
    meta_only = [m for m in matches
                 if m.evidence and all(e.startswith("meta:") for e in m.evidence)]
    for m in meta_only:
        hit_keys = {e[5:] for e in m.evidence}
        others = sorted({o.sdk["id"] for o in meta_only if o is not m
                         and hit_keys & {e[5:] for e in o.evidence}})
        if others:
            m.evidence.append(
                f"meta-shared:{','.join(sorted(hit_keys))} "
                f"(ambiguous, also matches {', '.join(others)})")

    matches.sort(key=lambda m: (m.sdk["category"], m.sdk["id"]))
    return matches


def _esc(text: str) -> str:
    return text.replace("|", "\\|")


def to_markdown(matches: list[Match], apk_name: str = "") -> str:
    lines: list[str] = []
    title = f"SDK scan: {apk_name}" if apk_name else "SDK scan"
    lines.append(f"## {title}")
    lines.append("")
    if not matches:
        lines.append("No known Chinese SDKs detected. / 未检测到已知国产 SDK。")
        lines.append("")
        return "\n".join(lines)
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
        # 加固后 dex 是加密的，只靠包名识别的 SDK 会整片漏掉，
        # 不提醒的话用户会拿着这份清单去申报，漏报比误报麻烦。
        lines.append(
            "> ⚠️ Hardening detected: dex may be encrypted, package-name-only "
            "SDKs can be missed. Scan the pre-hardening APK for declarations. "
            "检测到加固：dex 可能已加密，只靠包名识别的 SDK 会漏报，"
            "合规申报请扫加固前的包。"
        )
    lines.append("")
    return "\n".join(lines)


def to_json(matches: list[Match]) -> str:
    payload = [
        {
            "id": m.sdk["id"],
            "name_zh": m.sdk["name_zh"],
            "name_en": m.sdk["name_en"],
            "vendor": m.sdk["vendor"],
            "category": m.sdk["category"],
            "confidence": m.confidence,
            "evidence": m.evidence,
            "data_types": m.sdk.get("data_types", []),
            "purpose": m.sdk.get("purpose", ""),
            "privacy_url": m.sdk.get("privacy_url", ""),
            "privacy_url_scope": m.sdk.get("privacy_url_scope", "none"),
        }
        for m in matches
    ]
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

# 申报表置信度列的写法：medium 只有 .so/meta-key 证据，必须提醒人工确认，
# 不然和包名实锤的 high 行长得一模一样，抄进申报表就是多报。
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


def to_declaration(matches: list[Match], apk_name: str = "") -> str:
    """生成工信部/应用商店隐私申报用的第三方 SDK 清单（Markdown 表格）。

    申报表通用五栏：SDK 名称 / 提供方 / 使用目的 / 收集个人信息类型 /
    隐私政策链接，外加一栏检测置信度——medium 行只有 .so/meta-key 证据，
    不标出来和 high 行无法区分，抄进申报表就是多报。隐私链接按
    privacy_url_scope 区分：厂商门户链接标注「非 SDK 专属页」，
    没核实过的标「待补充」，给错链接比不给更容易被商店打回。
    低置信候选单独一节，别混进正式清单。
    """
    lines: list[str] = []
    title = f"第三方 SDK 申报清单：{apk_name}" if apk_name else "第三方 SDK 申报清单"
    lines.append(f"## {title}")
    lines.append("")
    confirmed = [m for m in matches if m.confidence != "low"]
    candidates = [m for m in matches if m.confidence == "low"]
    if not confirmed:
        lines.append("未检测到可确认的第三方 SDK。")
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
                _esc(_privacy_cell(s)), CONFIDENCE_ZH[m.confidence]))
        lines.append("")
    if candidates:
        lines.append("### 待人工确认（低置信候选，勿直接申报）")
        lines.append("")
        lines.append("以下 SDK 仅命中共用 meta-data key，无法区分实际集成的是哪一个，"
                     "请结合项目依赖人工确认后再决定是否申报：")
        lines.append("")
        for m in candidates:
            lines.append(f"- {m.sdk['name_zh']}（{m.sdk['vendor']}）"
                         f"— 置信度 {CONFIDENCE_ZH[m.confidence]}")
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
    lines.append("> 本清单由指纹匹配自动生成，申报前请逐项人工核对 SDK 名称、"
                 "使用目的与隐私政策链接，并按实际集成版本调整。")
    lines.append("")
    return "\n".join(lines)
