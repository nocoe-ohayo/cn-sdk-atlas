"""申报对账：扫出来的 SDK 跟你准备交的申报清单对一遍。

为什么要这个：被商店打回来最常见的原因就是申报表跟包里
实际有的对不上——新版偷偷多了一个广告 SDK、申报表忘了
跟着改，或者表里还留着早就删掉的 SDK。scan 负责告诉你
包里有啥，check 负责拿它跟你要交的那张表对：

    cn-sdk-atlas check app.apk declared.csv

declared 那份认四种长相：自己导出的申报表 csv/tsv、
申报表 markdown、scan 的 json 输出、或者一行一个
SDK 名字/id 的纯文本。名字怎么对：数据集 id、中文名、
英文名都认，大小写和括号后缀不敏感（「极光推送 (JPush)」
和「极光推送」是一回事）。对不上的申报行单独列出来——
可能是数据集没收录的 SDK，也可能是名字写错了，
两种都得人看一眼，不能静默吞掉。

退出码：有未申报的检出 SDK 就 exit 1，CI 里发版前跑一遍，
漏报当场红。--allow 放行的照样列出来，只是不触发 exit 1，
跟 scan 的 --allow 一个口径。low 候选不算未申报，
单独一节提醒，它本来就分不清是哪个。
"""

import csv
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .detector import Match, _esc

MAX_DECLARED_BYTES = 16 * 1024 * 1024


@dataclass
class CheckResult:
    # 检出了但申报表里没有（非 low），这是会被打回来的
    undeclared: list[Match] = field(default_factory=list)
    # 申报了且检出了
    ok: list[Match] = field(default_factory=list)
    # 申报了但没检出：(申报原文, 数据集 id 或 None)
    # id 是 None 的是名字根本对不上数据集的
    declared_missing: list[tuple[str, str | None]] = \
        field(default_factory=list)
    # low 候选，单独提醒不算未申报
    candidates: list[Match] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _norm_name(name: str) -> str:
    """名字归一：去括号后缀、去空白标点、转小写。
    「极光推送 (JPush)」-> 极光推送，「JPush」-> jpush。"""
    name = re.split(r"[（(]", name, maxsplit=1)[0]
    return re.sub(r"[\s\-_·/]+", "", name).lower()


def _name_index(sdks: list[dict]) -> dict[str, str]:
    index = {}
    for s in sdks:
        for key in (s["id"], s["name_zh"], s["name_en"]):
            index.setdefault(_norm_name(key), s["id"])
            index.setdefault(key.lower(), s["id"])
    return index


def parse_declared(text: str, filename: str = "") -> list[str]:
    """申报文件 -> 申报条目原文列表（第一列/每行一个）。
    认不出格式抛 ValueError，别拿空清单去对账，
    那样全部 SDK 都成未申报，纯属吓人。"""
    stripped = text.strip()
    if not stripped:
        raise ValueError("declared file is empty")
    if stripped.startswith(("[", "{")):
        return _parse_declared_json(stripped)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    # markdown 表格：| SDK 名称 | ... |，跳表头和分隔行
    if any(ln.lstrip().startswith("|") for ln in lines):
        entries = []
        for ln in lines:
            cells = [c.strip() for c in ln.strip().strip("|")
                     .split("|")]
            if not cells or not cells[0]:
                continue
            if set(cells[0]) <= set("-: "):
                continue  # 分隔行
            if cells[0] in ("SDK 名称", "SDK", "名称"):
                continue  # 表头
            entries.append(cells[0])
        if entries:
            return entries
        raise ValueError("no SDK rows in declared markdown table")
    # csv/tsv：第一列是名字，表头跳过。分隔符看第一行
    first = lines[0]
    if "\t" in first or "," in first:
        delim = "\t" if "\t" in first else ","
        entries = []
        for row in csv.reader(io.StringIO(text), delimiter=delim):
            if not row or not row[0].strip():
                continue
            cell = row[0].strip().lstrip("'")
            if cell in ("SDK 名称", "SDK", "名称"):
                continue
            entries.append(cell)
        if entries:
            return entries
        raise ValueError("no SDK rows in declared csv/tsv")
    # 纯文本一行一个，# 是注释
    entries = [ln.split("#", 1)[0].strip() for ln in lines]
    entries = [e for e in entries if e]
    if not entries:
        raise ValueError("no SDK entries in declared file")
    return entries


def _parse_declared_json(text: str) -> list[str]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"declared file is not valid JSON ({e})") \
            from None
    if isinstance(doc, dict):
        doc = doc.get("matches") or doc.get("sdks") or []
    if not isinstance(doc, list):
        raise ValueError("declared JSON is not a list")
    entries = []
    for item in doc:
        if isinstance(item, str):
            entries.append(item)
        elif isinstance(item, dict):
            for key in ("id", "name_zh", "name", "name_en"):
                if isinstance(item.get(key), str) and item[key]:
                    entries.append(item[key])
                    break
    if not entries:
        raise ValueError("no SDK entries in declared JSON")
    return entries


def read_declared(path: str | Path) -> list[str]:
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_DECLARED_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a declared "
            f"list (cap {MAX_DECLARED_BYTES})")
    try:
        text = p.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError(
            f"{p.name}: not valid UTF-8 text") from None
    return parse_declared(text, p.name)


def check_declared(matches: list[Match], declared: list[str],
                   sdks: list[dict]) -> CheckResult:
    """检出结果跟申报条目对账。申报条目先归一到数据集 id，
    对不上的留原文单独报。"""
    index = _name_index(sdks)
    declared_ids: dict[str, str] = {}   # sdk id -> 申报原文
    unresolved: list[str] = []
    for entry in declared:
        sdk_id = index.get(_norm_name(entry)) \
            or index.get(entry.strip().lower())
        if sdk_id:
            declared_ids.setdefault(sdk_id, entry)
        elif entry not in unresolved:
            unresolved.append(entry)
    result = CheckResult()
    detected_ids = set()
    for m in matches:
        if m.confidence == "low":
            result.candidates.append(m)
            continue
        detected_ids.add(m.sdk["id"])
        if m.sdk["id"] in declared_ids:
            result.ok.append(m)
        else:
            result.undeclared.append(m)
    for sdk_id, entry in declared_ids.items():
        if sdk_id not in detected_ids:
            result.declared_missing.append((entry, sdk_id))
    for entry in unresolved:
        result.declared_missing.append((entry, None))
    return result


def check_to_markdown(result: CheckResult, input_name: str = "",
                      allowed: set[str] | None = None) -> str:
    allowed = allowed or set()
    lines = [f"## 申报对账：{_esc(input_name)}" if input_name
             else "## 申报对账", ""]
    if result.undeclared:
        lines.append(
            f"⚠️ 检出但未申报 {len(result.undeclared)} 个，"
            "交上去大概率被打回来：")
        lines.append("")
        lines.append("| SDK | 置信度 | 证据 |")
        lines.append("|---|---|---|")
        for m in result.undeclared:
            s = m.sdk
            tag = " (allowlisted)" if s["id"] in allowed else ""
            lines.append("| {} | {} | {} |".format(
                _esc(f"{s['name_zh']} ({s['name_en']})"),
                m.confidence + tag,
                _esc(", ".join(m.evidence))))
        lines.append("")
    else:
        lines.append("✅ 检出的 SDK 都在申报清单里。")
        lines.append("")
    if result.ok:
        names = "、".join(m.sdk["name_zh"] for m in result.ok)
        lines.append(f"已申报且检出 {len(result.ok)} 个：{names}。")
        lines.append("")
    if result.declared_missing:
        lines.append(
            f"申报了但没检出 {len(result.declared_missing)} 个"
            "（可能早就删了、或名字对不上数据集，确认后从"
            "申报表里删掉或改名）：")
        lines.append("")
        for entry, sdk_id in result.declared_missing:
            suffix = f"（数据集 id: {sdk_id}）" if sdk_id \
                else "（数据集里对不上这个名字）"
            lines.append(f"- {_esc(entry)}{suffix}")
        lines.append("")
    if result.candidates:
        names = "、".join(
            f"{m.sdk['name_zh']} ({m.sdk['name_en']})"
            for m in result.candidates)
        lines.append(
            f"low 候选 {len(result.candidates)} 个不算未申报，"
            f"但确认一下是不是真接了：{names}。")
        lines.append("")
    for w in result.warnings:
        lines.append(f"> ⚠️ {_esc(w)}")
    return "\n".join(lines).rstrip() + "\n"


def check_to_json(result: CheckResult,
                  allowed: set[str] | None = None) -> str:
    allowed = allowed or set()

    def brief(m: Match):
        return {"id": m.sdk["id"], "name_zh": m.sdk["name_zh"],
                "name_en": m.sdk["name_en"],
                "confidence": m.confidence,
                "evidence": m.evidence,
                **({"allowed": True}
                   if m.sdk["id"] in allowed else {})}

    payload = {
        "undeclared": [brief(m) for m in result.undeclared],
        "ok": [brief(m) for m in result.ok],
        "declared_missing": [
            {"declared": entry, "id": sdk_id}
            for entry, sdk_id in result.declared_missing],
        "candidates": [brief(m) for m in result.candidates],
        "warnings": result.warnings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
