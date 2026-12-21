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
        # 包名命中基本就是真装了；只有 .so / meta-key 就弱一点，
        # 比如 libsqlite.so 这种谁都可能带。
        kinds = {e.split(":", 1)[0] for e in self.evidence}
        if "package" in kinds or len(kinds) >= 2:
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

    # dex 里类名是 Lcom/umeng/analytics/... 这种斜杠形式，
    # 把所有字符串拼成一个大 blob 做子串查找，比逐个比对快得多。
    # 注意别用 \n 拼接后跨界匹配出假阳性——前缀里没有换行，
    # 跨界拼出来的串不可能正好等于某个前缀，所以安全。
    dex_blob = "\n".join(dex_strings)

    matches: list[Match] = []
    for sdk in sdks:
        evidence: list[str] = []
        for prefix in sdk.get("package_prefixes", []):
            slash = prefix.replace(".", "/")
            if slash in dex_blob or prefix in dex_blob:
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
        }
        for m in matches
    ]
    return json.dumps(payload, ensure_ascii=False, indent=2)
