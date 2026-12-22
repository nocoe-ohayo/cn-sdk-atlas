"""基线快照：拿上次 scan 的 json 当输入，包不用留着。

diff 以前要两个包都在手边。旧包早删了、或者 CI 里只
存了上次的扫描结果，就没法比。其实 scan --format json
--permissions 出的那份已经够了：SDK、置信度、版本、
权限、域名、未知前缀都在里面。存进仓库当基线，之后：

    cn-sdk-atlas scan app.apk --format json --permissions -o baseline.json
    cn-sdk-atlas diff baseline.json new.apk --fail-on-change
    cn-sdk-atlas check baseline.json declared.csv
    cn-sdk-atlas privacy baseline.json
    cn-sdk-atlas matrix baseline.json new.apk
    cn-sdk-atlas sbom baseline.json

scan/check/privacy/matrix/sbom 全认它（scan_any_detailed
统一入口），不只是 diff。丑话：快照多旧结果就多旧，
置信度和证据以当时记录为准，数据集和规则后来改了
不会拿新规则重算旧快照——重算会凭空变出一堆变化。
要现扫的结果就扫现包，别拿快照冒充。

老格式也认：裸数组（以前 scan --format json 的输出）
只有 SDK 列表，没有权限/域名，那就只比 SDK，权限和
域名那两块明说没记、不比——拿「没记」当「没有」，
新版每个权限都会报成新增，全是假变化。

快照里置信度以当时记录的为准。规则后来改了，拿新
规则重算旧证据，会凭空 diff 出置信度变化。证据原文
照样保留，人能看当时凭什么报的。

数据集后来删掉的 SDK id，快照里还留着名字/厂商，
照样报「移除了」，不因为现在不认识它就吞掉。
"""

import json
from pathlib import Path

from .detector import Match, ScanResult

MAX_SNAPSHOT_BYTES = 16 * 1024 * 1024
MAX_SNAPSHOT_MATCHES = 10_000
# 这两个是 RN 依赖清单，不是快照，别抢
_NOT_SNAPSHOT = {"package.json", "package-lock.json"}
_SOURCE_KINDS = {"apk", "lockfile", "archive", "iosbin",
                 "harmony", "mapping", "manifest"}


def is_snapshot_path(path: str | Path) -> bool:
    """diff 的输入是不是快照 json。只看名字：.json 结尾、
    又不是 package.json 那套依赖清单的，按快照解析，
    格式不对直接报错，不静默退回去当 apk 扫。"""
    p = Path(path)
    return p.is_file() and p.suffix.lower() == ".json" \
        and p.name not in _NOT_SNAPSHOT


def looks_like_snapshot(path: str | Path) -> bool:
    """内容长得像不像快照。scan/check 那边入口更宽：
    随便一份 .json（Unity 的 manifest.json 之类）不该
    被当成坏快照报错，先看内容像不像再认。裸数组格式
    以 [ 开头，新格式第一个键就是 matches。"""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
    except OSError:
        return False
    text = head.decode("utf-8-sig", "ignore").lstrip()
    return text.startswith("[") or (
        text.startswith("{") and '"matches"' in text)


def _str_list(value, what: str, name: str) -> list[str]:
    if not isinstance(value, list) or \
            not all(isinstance(v, str) for v in value):
        raise ValueError(
            f"{name}: snapshot field '{what}' must be a "
            "list of strings")
    return value


def load_snapshot(path: str | Path,
                  sdks: list[dict]) -> ScanResult:
    """scan json 快照 -> ScanResult。格式坏了抛 ValueError，
    别拿一份空基线去 diff，那样新版全是「新增」。"""
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_SNAPSHOT_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a "
            f"snapshot (cap {MAX_SNAPSHOT_BYTES})")
    try:
        doc = json.loads(p.read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(
            f"{p.name}: not a scan snapshot JSON ({e}); "
            "generate one with: scan <input> --format json "
            "--permissions -o baseline.json") from None

    warnings: list[str] = []
    if isinstance(doc, list):
        raw_matches = doc
        permissions: list[str] = []
        permissions_known = False
        domains: list[str] = []
        domains_known = False
        unknown: list[dict] = []
        unknown_known = False
        source_kind = None
        warnings.append(
            "这份快照是裸数组格式，只记了 SDK，没记权限/"
            "域名/未知前缀，那几块不比；重新生成一份带 "
            "--permissions 的能比全。")
    elif isinstance(doc, dict) and \
            isinstance(doc.get("matches"), list):
        raw_matches = doc["matches"]
        permissions = _str_list(doc.get("permissions", []),
                                "permissions", p.name)
        permissions_known = doc.get("permissions_known") is True
        if "permissions" in doc and not permissions_known:
            warnings.append(
                "快照里 permissions_known 不是 true，权限"
                "信息没记全，空着不等于当时没权限，"
                "diff 时那块不比。")
        domains_known = "domains" in doc
        domains = _str_list(doc.get("domains", []),
                            "domains", p.name)
        unknown_known = "unknown_prefixes" in doc
        unknown = doc.get("unknown_prefixes", [])
        if not isinstance(unknown, list) or not all(
                isinstance(c, dict)
                and isinstance(c.get("prefix"), str)
                for c in unknown):
            raise ValueError(
                f"{p.name}: snapshot 'unknown_prefixes' "
                "must be a list of {prefix, ...} objects")
        source_kind = doc.get("source_kind")
        if source_kind is not None and \
                source_kind not in _SOURCE_KINDS:
            warnings.append(
                f"快照 source_kind={source_kind!r} 不认识，"
                "权限那块不比。")
            source_kind = None
            permissions_known = False
        snap_warns = doc.get("warnings", [])
        if isinstance(snap_warns, list):
            warnings += [f"快照当时：{w}" for w in snap_warns
                         if isinstance(w, str)]
    else:
        raise ValueError(
            f"{p.name}: not a scan snapshot (expected a "
            "list, or an object with a 'matches' list); "
            "generate one with: scan <input> --format json "
            "--permissions -o baseline.json")

    if len(raw_matches) > MAX_SNAPSHOT_MATCHES:
        raise ValueError(
            f"{p.name}: {len(raw_matches)} matches in "
            "snapshot, too many to be a real scan")
    by_id = {s["id"]: s for s in sdks}
    matches: list[Match] = []
    seen: set[str] = set()
    for i, item in enumerate(raw_matches):
        if not isinstance(item, dict) or \
                not isinstance(item.get("id"), str) \
                or not item["id"]:
            raise ValueError(
                f"{p.name}: snapshot matches[{i}] has no "
                "string 'id'")
        sdk_id = item["id"]
        if sdk_id in seen:
            raise ValueError(
                f"{p.name}: snapshot lists {sdk_id} twice")
        seen.add(sdk_id)
        conf = item.get("confidence")
        if conf not in ("high", "medium", "low"):
            raise ValueError(
                f"{p.name}: snapshot {sdk_id} confidence "
                f"{conf!r} is not high/medium/low")
        evidence = _str_list(item.get("evidence", []),
                             "evidence", p.name)
        version = item.get("version")
        if version is not None and not isinstance(version, str):
            raise ValueError(
                f"{p.name}: snapshot {sdk_id} version must "
                "be a string")
        sdk = by_id.get(sdk_id)
        if sdk is None:
            # 数据集删了这条，快照里留的名字照样用，
            # 「移除了」得报得出是谁
            warnings.append(
                f"快照里的 {sdk_id} 现在数据集里没有了，"
                "按快照记录的名字报。")
            types = item.get("data_types", [])
            sdk = {
                "id": sdk_id,
                "name_zh": item.get("name_zh") or sdk_id,
                "name_en": item.get("name_en") or sdk_id,
                "vendor": item.get("vendor") or "",
                "category": item.get("category") or "unknown",
                "data_types": types if isinstance(types, list)
                and all(isinstance(t, str) for t in types)
                else [],
                "purpose": item.get("purpose") or "",
                "privacy_url": item.get("privacy_url") or "",
                "privacy_url_scope":
                    item.get("privacy_url_scope") or "none",
            }
        matches.append(Match(
            sdk=sdk,
            evidence=[f"snapshot:{conf}"] + evidence,
            version=version or None))
    matches.sort(key=lambda m: (m.sdk["category"],
                                m.sdk["id"]))
    return ScanResult(
        matches=matches, warnings=warnings,
        unknown_prefixes=unknown,
        permissions=sorted(set(permissions)),
        permissions_known=permissions_known,
        domains=sorted(set(domains)), kind="snapshot",
        snapshot_source_kind=source_kind,
        domains_known=domains_known,
        unknown_known=unknown_known)
