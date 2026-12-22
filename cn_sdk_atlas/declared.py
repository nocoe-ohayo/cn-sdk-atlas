"""申报对账：扫出来的 SDK 跟你准备交的申报清单对一遍。

为什么要这个：被商店打回来最常见的原因就是申报表跟包里
实际有的对不上——新版偷偷多了一个广告 SDK、申报表忘了
跟着改，或者表里还留着早就删掉的 SDK。scan 负责告诉你
包里有啥，check 负责拿它跟你要交的那张表对：

    cn-sdk-atlas check app.apk declared.csv

declared 那份认这些长相：自己导出的申报表 csv/tsv、
申报表 markdown、商店模板的 .xlsx、Word 里改完的
.docx、scan 的 json 输出、或者一行一个 SDK 名字/id
的纯文本。自己导出表里的低置信区不算已申报，确认
完剪到正式区才算。名字怎么对：数据集 id、中文名、
英文名都认，大小写和括号后缀不敏感（「极光推送 (JPush)」
和「极光推送」是一回事）。对不上的申报行单独列出来——
可能是数据集没收录的 SDK，也可能是名字写错了，
两种都得人看一眼，不能静默吞掉。

不光对名字。申报表带了厂商/用途/数据类型/隐私链接
这几栏的，逐栏也对：栏空着、链接是占位符「待补充」
这种交上去必被打回来的算 error；厂商跟数据集对不上、
数据类型少报多报、链接跟数据集登记的不一样算提醒——
数据集是照公开文档攒的、没逐个实测，你填的可能才是
对的（链接更新了、可选功能没开），提醒你看一眼，
不替你判死刑。纯文本清单没有栏，就只对名字。

退出码：有未申报的检出 SDK、或字段 error，就 exit 1，
CI 里发版前跑一遍，漏报当场红。--allow 放行的照样
列出来，只是不触发 exit 1，跟 scan 的 --allow 一个
口径。low 候选不算未申报，单独一节提醒，它本来就
分不清是哪个。

check --fix 修好的.csv 还能直接把修好的申报表写出来：
漏报的 SDK 补上行、空栏和占位符拿数据集填、重复行
删掉。你手填的非空字段一字不动——你填的链接可能比
数据集新、可选功能可能真没开，工具没资格覆盖。
申报了但没检出的、名字对不上数据集的，原样保留并
标出来：扫不到不等于没接（静态链接、混淆都可能），
删不删你决定。low 候选不补，它连是哪个都没确认。

申报表之外还有一份要同步的：隐私政策正文。商店要求
政策里列第三方 SDK 清单，包里多了一个、政策忘了改，
一样被打回来。check --policy 拿政策文本（txt/md/html
都行）跟检出结果对：政策里精确提到具体 SDK 才算数，
只提品牌（「友盟」「腾讯」）分不清哪个产品，单独列
出来不算过；「我们不使用友盟统计」这种否定句不算
申报。提及处带原文片段，自己核对它是不是真在 SDK
清单那一节。
"""

import csv
import html as _html
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .detector import (DATA_TYPE_ZH, DECLARATION_HEADER,
                       Match, _declaration_row, _esc,
                       _privacy_cell, _sheet_cell)

MAX_DECLARED_BYTES = 16 * 1024 * 1024


@dataclass
class DeclaredRow:
    """申报表一行。字段是 None = 这份文件根本没有这一栏
    （纯文本清单、只有名字的 csv），不对它做字段检查；
    是空字符串 = 有这一栏但没填，那是要报的。"""
    name: str
    vendor: str | None = None
    purpose: str | None = None
    data_types: str | None = None
    privacy_url: str | None = None


@dataclass
class FieldIssue:
    sdk_id: str
    declared_name: str
    field: str          # vendor / purpose / data_types / privacy_url / row
    severity: str       # error（交上去大概率被打回来）/ warn（提醒确认）
    message: str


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
    # 申报表字段问题（厂商/用途/数据类型/隐私链接逐栏对的）
    field_issues: list[FieldIssue] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # 隐私政策对账（--policy）才填：精确提及 / 只提品牌 /
    # 否定提及，见 check_policy
    is_policy: bool = False
    mentions: dict = field(default_factory=dict)
    brand_mentions: list = field(default_factory=list)
    negated_mentions: list = field(default_factory=list)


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


# 申报表表头 -> 字段。自己导出的六栏和商店表格常见的
# 叫法都认；认不出的栏不猜，宁可只对名字。
_HEADER_FIELDS = {
    "sdk 名称": "name", "sdk名称": "name", "sdk": "name",
    "名称": "name", "name": "name",
    "提供方": "vendor", "服务商": "vendor", "厂商": "vendor",
    "vendor": "vendor",
    "使用目的": "purpose", "用途": "purpose",
    "purpose": "purpose",
    "收集个人信息类型": "data_types",
    "收集的个人信息类型": "data_types",
    "个人信息类型": "data_types", "数据类型": "data_types",
    "data_types": "data_types",
    "隐私政策链接": "privacy_url", "隐私链接": "privacy_url",
    "隐私政策": "privacy_url", "privacy_url": "privacy_url",
}

# 自己导出申报表时低置信区前面那行标记，不是申报条目
_CANDIDATE_MARKER = "待人工确认（低置信候选"


def _clean_cell(cell: str) -> str:
    # csv 公式注入防护加的前导单引号、markdown 转义的竖线，
    # 读回来要还原，不然厂商名对不上
    cell = cell.strip().replace("\\|", "|")
    return cell[1:] if cell.startswith("'") else cell


# 不是申报表的表头（未知包前缀那张、权限清单那种）。
# 认出来就把栏位映射清掉，后面的行别按上一张表的
# 栏位硬套——未知前缀被当申报行是纯噪声
_OTHER_HEADERS = {"包前缀", "类数", "样例类", "检测置信度",
                  "confidence", "权限", "permission"}


def _rows_from_table(table: list[list[str]]) -> list[DeclaredRow]:
    rows = []
    columns: dict[int, str] | None = None
    # 商店模板常在表头上面压一行标题（「第三方 SDK 清单」
    # 合并单元格那种）。表里后面有正经表头时，表头上面
    # 的行是标题不是申报条目；整张表没表头才按第一列
    # 是名字认
    has_header = any(
        "name" in {_HEADER_FIELDS.get(_clean_cell(c).lower())
                   for c in cells}
        for cells in table)
    seen_header = False
    for cells in table:
        cells = [_clean_cell(c) for c in cells]
        if not cells or not any(cells):
            continue
        if set(cells[0]) <= set("-: "):
            continue  # markdown 分隔行
        if cells[0].startswith(_CANDIDATE_MARKER):
            # 自己导出的表低置信区在标记下面，整区都不算
            # 已申报——确认完哪行是真的，整行剪到标记
            # 上面才算。以前这里只跳标记行，候选行照样
            # 被读成申报，拿自己的表对账永远不红
            break
        header = {i: _HEADER_FIELDS[c.lower()]
                  for i, c in enumerate(cells)
                  if c.lower() in _HEADER_FIELDS}
        if "name" in header.values():
            columns = header  # 表头（多 sheet/多表会重复）
            seen_header = True
            continue
        if has_header and not seen_header:
            continue  # 表头上面的标题行
        known = sum(1 for c in cells
                    if c.lower() in _HEADER_FIELDS
                    or c.lower() in _OTHER_HEADERS)
        if known >= 2:
            # 一张没有名字栏的表（未知前缀那种），它下面
            # 的行不是申报行，等下一张申报表表头再认
            columns = {}
            continue
        if columns is not None and not columns:
            continue
        if columns:
            values = {f: (cells[i] if i < len(cells) else "")
                      for i, f in columns.items()}
            if not values.get("name"):
                continue
            rows.append(DeclaredRow(
                name=values["name"],
                vendor=values.get("vendor"),
                purpose=values.get("purpose"),
                data_types=values.get("data_types"),
                privacy_url=values.get("privacy_url")))
        elif cells[0]:
            # 没表头就只认第一列是名字，其余栏顺序不猜
            rows.append(DeclaredRow(name=cells[0]))
    return rows


def parse_declared_rows(text: str,
                        filename: str = "") -> list[DeclaredRow]:
    """申报文件 -> 申报行列表（名字 + 有的字段）。
    认不出格式抛 ValueError，别拿空清单去对账，
    那样全部 SDK 都成未申报，纯属吓人。"""
    stripped = text.strip()
    if not stripped:
        raise ValueError("declared file is empty")
    if stripped.startswith(("[", "{")):
        return _parse_declared_json_rows(stripped)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if any(ln.lstrip().startswith("|") for ln in lines):
        table = [[c.strip() for c in ln.strip().strip("|")
                  .split("|")]
                 for ln in lines
                 if ln.lstrip().startswith("|")]
        rows = _rows_from_table(table)
        if rows:
            return rows
        raise ValueError("no SDK rows in declared markdown table")
    first = lines[0]
    if "\t" in first or "," in first:
        delim = "\t" if "\t" in first else ","
        table = list(csv.reader(io.StringIO(text),
                                delimiter=delim))
        rows = _rows_from_table(table)
        if rows:
            return rows
        raise ValueError("no SDK rows in declared csv/tsv")
    # 纯文本一行一个，# 是注释
    rows = [DeclaredRow(name=ln.split("#", 1)[0].strip())
            for ln in lines]
    rows = [r for r in rows if r.name]
    if not rows:
        raise ValueError("no SDK entries in declared file")
    return rows


def parse_declared(text: str, filename: str = "") -> list[str]:
    """申报文件 -> 申报条目原文列表（只要名字时用这个）。"""
    return [r.name for r in parse_declared_rows(text, filename)]


def _parse_declared_json_rows(text: str) -> list[DeclaredRow]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"declared file is not valid JSON ({e})") \
            from None
    if isinstance(doc, dict):
        doc = doc.get("matches") or doc.get("sdks") or []
    if not isinstance(doc, list):
        raise ValueError("declared JSON is not a list")
    rows = []
    for item in doc:
        if isinstance(item, str):
            rows.append(DeclaredRow(name=item))
        elif isinstance(item, dict):
            name = next((item[k] for k in
                         ("id", "name_zh", "name", "name_en")
                         if isinstance(item.get(k), str)
                         and item[k]), None)
            if not name:
                continue
            types = item.get("data_types")
            if isinstance(types, list):
                types = "、".join(str(t) for t in types)
            rows.append(DeclaredRow(
                name=name,
                vendor=item.get("vendor")
                if isinstance(item.get("vendor"), str) else None,
                purpose=item.get("purpose")
                if isinstance(item.get("purpose"), str) else None,
                data_types=types if isinstance(types, str)
                else None,
                privacy_url=item.get("privacy_url")
                if isinstance(item.get("privacy_url"), str)
                else None))
    if not rows:
        raise ValueError("no SDK entries in declared JSON")
    return rows


def read_declared_rows(path: str | Path) -> list[DeclaredRow]:
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_DECLARED_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a declared "
            f"list (cap {MAX_DECLARED_BYTES})")
    if p.suffix.lower() in (".xlsx", ".docx"):
        # 商店模板是 Excel、材料在 Word 里改完的，直接读
        # 表格，不用先另存 csv（另存最容易存错 sheet）。
        # 说明/待确认 sheet 和低置信区不算已申报，office
        # 那边和 _rows_from_table 各挡一层
        from .office import read_office_rows
        rows = _rows_from_table(read_office_rows(p))
        if not rows:
            raise ValueError(
                f"{p.name}: no SDK rows in declaration table "
                "(表头得有 SDK 名称那一栏）")
        return rows
    if p.suffix.lower() == ".xls":
        raise ValueError(
            f"{p.name}: 老 .xls 二进制格式读不了，另存成 "
            ".xlsx 或 csv 再对账")
    try:
        text = p.read_bytes().decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError(
            f"{p.name}: not valid UTF-8 text") from None
    return parse_declared_rows(text, p.name)


def read_declared(path: str | Path) -> list[str]:
    return [r.name for r in read_declared_rows(path)]


def _norm_vendor(text: str) -> str:
    return re.sub(r"[\s（）()·,，.。\-_]+", "", text).lower()


def _check_row_fields(row: DeclaredRow, sdk: dict) -> list[FieldIssue]:
    issues = []

    def add(field_name, severity, message):
        issues.append(FieldIssue(sdk["id"], row.name, field_name,
                                 severity, message))

    if row.vendor is not None:
        if not row.vendor.strip():
            add("vendor", "error", "提供方一栏空着，交上去会被打回来")
        else:
            declared = _norm_vendor(row.vendor)
            known = _norm_vendor(sdk.get("vendor", ""))
            # 填品牌简称（极光）或全称都算对，互为子串就放行；
            # 完全对不上才提醒——主体写错是真会被拒的，
            # 但也可能是代理商/子公司，所以只提醒不判死
            if declared and known and declared not in known \
                    and known not in declared:
                add("vendor", "warn",
                    f"提供方填的是「{row.vendor}」，数据集登记的"
                    f"是「{sdk.get('vendor', '')}」，确认主体没写错")
    if row.purpose is not None:
        if not row.purpose.strip() or \
                row.purpose.strip().startswith("待补充"):
            add("purpose", "error", "使用目的没填（或还是占位符）")
    if row.data_types is not None:
        if not row.data_types.strip():
            add("data_types", "error",
                "收集个人信息类型一栏空着")
        else:
            zh_to_id = {v: k for k, v in DATA_TYPE_ZH.items()}
            declared_types, unknown = set(), []
            for token in re.split(r"[、,，/;；\s]+",
                                  row.data_types):
                token = token.strip()
                if not token:
                    continue
                if token in zh_to_id:
                    declared_types.add(zh_to_id[token])
                elif token in DATA_TYPE_ZH:
                    declared_types.add(token)
                else:
                    unknown.append(token)
            known_types = set(sdk.get("data_types", []))
            missing = known_types - declared_types
            extra = declared_types - known_types
            if missing:
                names = "、".join(DATA_TYPE_ZH.get(t, t)
                                  for t in sorted(missing))
                add("data_types", "warn",
                    f"少报了 {names}（数据集登记这个 SDK 会收，"
                    "确认是真没开这个功能还是漏填）")
            if extra:
                names = "、".join(DATA_TYPE_ZH.get(t, t)
                                  for t in sorted(extra))
                add("data_types", "warn",
                    f"多报了 {names}（数据集没登记，"
                    "确认是不是别的 SDK 的写串行了）")
            if unknown:
                add("data_types", "warn",
                    "这几项认不出是什么数据类型："
                    + "、".join(unknown))
    if row.privacy_url is not None:
        url = row.privacy_url.strip()
        # 自己导出时加的标注不是链接的一部分，剥掉再比
        url = re.split(r"[（(]", url, maxsplit=1)[0].strip()
        if not url or url.startswith("待补充"):
            add("privacy_url", "error",
                "隐私政策链接没填（或还是「待补充」占位符）")
        elif not url.startswith("https://"):
            add("privacy_url", "error",
                f"隐私政策链接不是 https:// 开头：{url}")
        else:
            known_url = sdk.get("privacy_url") or ""
            if known_url and url != known_url:
                add("privacy_url", "warn",
                    f"链接跟数据集登记的不一样（申报 {url}，"
                    f"数据集 {known_url}），确认填的是这个 SDK "
                    "的政策页、不是抄错行")
            elif known_url and \
                    sdk.get("privacy_url_scope") == "portal":
                add("privacy_url", "warn",
                    "这个链接只是厂商隐私门户、不是 SDK 专属页，"
                    "商店可能不认，找找有没有专属页")
    return issues


def check_declared(matches: list[Match], declared: list[str],
                   sdks: list[dict],
                   rows: list[DeclaredRow] | None = None
                   ) -> CheckResult:
    """检出结果跟申报条目对账。申报条目先归一到数据集 id，
    对不上的留原文单独报。给了 rows（带字段的申报行）
    就顺带逐栏查字段问题。"""
    index = _name_index(sdks)
    by_id = {s["id"]: s for s in sdks}
    if rows is None:
        rows = [DeclaredRow(name=name) for name in declared]
    declared_ids: dict[str, str] = {}   # sdk id -> 申报原文
    unresolved: list[str] = []
    result = CheckResult()
    seen_ids: set[str] = set()
    for row in rows:
        entry = row.name
        sdk_id = index.get(_norm_name(entry)) \
            or index.get(entry.strip().lower())
        if not sdk_id:
            if entry not in unresolved:
                unresolved.append(entry)
            continue
        if sdk_id in seen_ids:
            result.field_issues.append(FieldIssue(
                sdk_id, entry, "row", "warn",
                "申报表里重复出现了这一行，删掉一行"))
        seen_ids.add(sdk_id)
        declared_ids.setdefault(sdk_id, entry)
        result.field_issues += _check_row_fields(
            row, by_id[sdk_id])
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
                      allowed: set[str] | None = None,
                      fixed=None) -> str:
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
    if result.field_issues:
        errors = [i for i in result.field_issues
                  if i.severity == "error"]
        lines.append(
            f"申报表字段问题 {len(result.field_issues)} 处"
            f"（error {len(errors)} 处交上去大概率被打回来，"
            "其余是提醒确认，数据集登记的也可能过时）：")
        lines.append("")
        for issue in result.field_issues:
            mark = "⚠️" if issue.severity == "error" else "提醒"
            tag = " (allowlisted)" \
                if issue.sdk_id in allowed else ""
            lines.append("- {} {}（{}）{}：{}".format(
                mark, _esc(issue.declared_name),
                _esc(issue.field), tag, _esc(issue.message)))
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
    if fixed is not None:
        lines.append("修好的申报表已写出：补了 "
                     f"{len(fixed.added)} 个漏报行、填了 "
                     f"{len(fixed.filled)} 个空栏、删了 "
                     f"{len(fixed.dropped_duplicates)} 个重复行；"
                     f"申报了没检出的 {len(fixed.kept_missing)} 个、"
                     f"对不上数据集的 {len(fixed.kept_unresolved)} 个"
                     "原样保留（扫不到不等于没接，删不删你决定）。"
                     "你手填的非空字段没动。")
        lines.append("")
        if fixed.remaining_errors:
            lines.append("⚠️ 修完还剩 "
                         f"{len(fixed.remaining_errors)} 处字段"
                         "空缺，数据集也没得填，自己补：")
            lines.append("")
            for issue in fixed.remaining_errors:
                lines.append(f"- {_esc(issue.declared_name)}"
                             f"（{_esc(issue.field)}）")
            lines.append("")
    for w in result.warnings:
        lines.append(f"> ⚠️ {_esc(w)}")
    return "\n".join(lines).rstrip() + "\n"


def check_to_json(result: CheckResult,
                  allowed: set[str] | None = None,
                  fixed=None) -> str:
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
        "field_issues": [
            {"id": i.sdk_id, "declared": i.declared_name,
             "field": i.field, "severity": i.severity,
             "message": i.message,
             **({"allowed": True} if i.sdk_id in allowed
                else {})}
            for i in result.field_issues],
        "warnings": result.warnings,
    }
    if fixed is not None:
        payload["fixed"] = {
            "added": fixed.added,
            "filled": fixed.filled,
            "dropped_duplicates": fixed.dropped_duplicates,
            "kept_missing": fixed.kept_missing,
            "kept_unresolved": fixed.kept_unresolved,
            "remaining_errors": [
                {"id": i.sdk_id, "declared": i.declared_name,
                 "field": i.field, "message": i.message}
                for i in fixed.remaining_errors],
        }
    return json.dumps(payload, ensure_ascii=False, indent=2)


@dataclass
class FixedDeclaration:
    """--fix 写出来的修好申报表 + 它动了什么。

    rows 是六栏（跟申报表表头一一对应）的字符串行，
    顺序：你原来的行序在前（删重复），补上的漏报行
    在后——版本控制里 diff 最小，别把整张表重排。
    remaining_errors 是修完还剩的字段 error（数据集
    也没链接可填、或没收录的 SDK 字段空着），exit 1
    看它，不看修之前的问题：修好了还红没道理。
    """
    rows: list[list[str]] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    filled: list[str] = field(default_factory=list)
    dropped_duplicates: list[str] = field(default_factory=list)
    kept_missing: list[str] = field(default_factory=list)
    kept_unresolved: list[str] = field(default_factory=list)
    remaining_errors: list[FieldIssue] = field(
        default_factory=list)


def _is_placeholder(value: str | None) -> bool:
    return not value or not value.strip() \
        or value.strip().startswith("待补充")


def build_fixed_declaration(matches: list[Match],
                            rows: list[DeclaredRow],
                            sdks: list[dict],
                            allowed: set[str] | None = None
                            ) -> FixedDeclaration:
    """申报行 + 检出结果 -> 修好的申报表。

    原则就一条：你填了的非空字段不覆盖。链接你填的
    可能比数据集新，数据类型少报可能是可选功能真没
    开，工具只补空缺和漏行，剩下的提醒归 check 报告。
    """
    allowed = allowed or set()
    index = _name_index(sdks)
    by_id = {s["id"]: s for s in sdks}
    detected = {m.sdk["id"]: m for m in matches
                if m.confidence != "low"}
    fixed = FixedDeclaration()
    seen_ids: set[str] = set()
    seen_unresolved: set[str] = set()
    row_ids: list[str] = []  # 和 rows 平行，算 remaining 用

    for row in rows:
        sdk_id = index.get(_norm_name(row.name)) \
            or index.get(row.name.strip().lower())
        if not sdk_id:
            if row.name in seen_unresolved:
                fixed.dropped_duplicates.append(row.name)
                continue
            seen_unresolved.add(row.name)
            fixed.kept_unresolved.append(row.name)
            fixed.rows.append([
                row.name, row.vendor or "", row.purpose or "",
                row.data_types or "", row.privacy_url or "",
                "数据集未收录，请确认"])
            row_ids.append("")
            continue
        if sdk_id in seen_ids:
            fixed.dropped_duplicates.append(row.name)
            continue
        seen_ids.add(sdk_id)
        sdk = by_id[sdk_id]
        match = detected.get(sdk_id)
        if match is not None:
            base = _declaration_row(match, allowed)
        else:
            fixed.kept_missing.append(row.name)
            base = [sdk["name_zh"], sdk["vendor"],
                    sdk.get("purpose") or "待补充",
                    "、".join(DATA_TYPE_ZH.get(t, t)
                              for t in sdk.get("data_types", [])),
                    _privacy_cell(sdk),
                    "未检出，请确认是否还集成"]
        # 名字保留你写的（商店认的可能是这个写法），
        # 其余四栏：你填了就用你的，空/占位才拿数据集补
        out = [row.name]
        for col, user_value in enumerate(
                (row.vendor, row.purpose, row.data_types,
                 row.privacy_url), start=1):
            if _is_placeholder(user_value):
                if user_value is not None:
                    fixed.filled.append(
                        f"{row.name}：{DECLARATION_HEADER[col]}")
                out.append(base[col])
            else:
                out.append(user_value.strip())
        out.append(base[5])
        fixed.rows.append(out)
        row_ids.append(sdk_id)

    for m in matches:
        if m.confidence == "low" or m.sdk["id"] in seen_ids:
            continue  # low 没确认是哪个，不补行
        seen_ids.add(m.sdk["id"])
        fixed.added.append(m.sdk["id"])
        fixed.rows.append(_declaration_row(m, allowed))
        row_ids.append(m.sdk["id"])

    for cells, sdk_id in zip(fixed.rows, row_ids):
        for col, field_name in ((1, "vendor"), (2, "purpose"),
                                (3, "data_types"),
                                (4, "privacy_url")):
            value = cells[col].strip()
            bare = re.split(r"[（(]", value,
                            maxsplit=1)[0].strip()
            bad = _is_placeholder(value) or (
                field_name == "privacy_url"
                and not bare.startswith("https://"))
            if bad:
                fixed.remaining_errors.append(FieldIssue(
                    sdk_id, cells[0], field_name, "error",
                    f"{DECLARATION_HEADER[col]}修完还是空的/"
                    "占位符/非 https，数据集也没得填，"
                    "自己补上再交"))
    return fixed


def _fixed_sheet(fixed: FixedDeclaration,
                 delimiter: str) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter,
                        lineterminator="\n")
    writer.writerow(DECLARATION_HEADER)
    for row in fixed.rows:
        # 你手填的格子也过公式注入防护，= 开头的照样掐
        writer.writerow([_sheet_cell(c) for c in row])
    return buf.getvalue()


def fixed_to_csv(fixed: FixedDeclaration) -> str:
    return _fixed_sheet(fixed, ",")


def fixed_to_tsv(fixed: FixedDeclaration) -> str:
    return _fixed_sheet(fixed, "\t")


def fixed_to_markdown(fixed: FixedDeclaration) -> str:
    lines = ["| " + " | ".join(DECLARATION_HEADER) + " |",
             "|---|---|---|---|---|---|"]
    for row in fixed.rows:
        lines.append("| " + " | ".join(_esc(c) for c in row)
                     + " |")
    return "\n".join(lines) + "\n"


# ---- 隐私政策正文对账 ----
#
# 政策里列 SDK 的写法五花八门：「极光推送 SDK（深圳市和讯
# 华谷…）」「友盟+」「Bugly」。口径分三档：
# 精确提及 = 具体产品名/英文名/id/包名前缀/数据集登记的
# 隐私链接，算申报；只提品牌 = 友盟/极光/腾讯这种分不清
# 哪个产品的，单独列、不算过（商店要的是具体 SDK）；
# 否定提及 = 「不使用/未接入/已移除」句里的名字，不算。
# 品牌词是算出来的：产品名去掉类别后缀（友盟统计->友盟），
# 同一个词被多个 SDK 共用、或本身是手机/大厂品牌名，
# 就只算品牌；只属于一个 SDK 的简称（穿山甲、Bugly、
# 融云）算精确提及。

_POLICY_SUFFIXES = (
    "号码认证一键登录", "一键登录", "开放平台 SDK", "开放平台",
    "设备指纹/风控", "浏览服务 X5", "广告联盟", "移动统计",
    "统计", "推送", "分享", "广告", "联盟", "聚合", "崩溃",
    "地图", "定位", "语音", "支付", "验证", "加固", "云存储",
    "数据", "互联", " IM", " RTC", " SDK", " OAID",
)
# 裸提这些词说明不了接了哪个 SDK，哪怕数据集里只对应
# 一个（小米/华为是手机品牌，政策里提它多半在说设备）
_GENERIC_BRANDS = {
    "腾讯", "腾讯云", "百度", "微信", "网易", "阿里云",
    "小米", "华为", "oppo", "vivo", "魅族", "荣耀", "银联",
    "360", "mobtech",
}
_NEGATION = re.compile(
    r"不使用|未使用|没有使用|不会使用|不接入|未接入|不集成"
    r"|未集成|不涉及|已移除|已删除|不再使用|不采用|未采用"
    r"|do not use|does not use|not use|no longer use", re.I)

MAX_POLICY_BYTES = 8 * 1024 * 1024


@dataclass
class PolicyMention:
    sdk_id: str
    term: str        # 政策里实际出现的写法
    context: str     # 提及处原文片段，自己核对用
    negated: bool = False


def _core_name(name_zh: str) -> str:
    core = name_zh.strip()
    changed = True
    while changed:
        changed = False
        for suffix in _POLICY_SUFFIXES:
            if core.endswith(suffix) \
                    and len(core) > len(suffix) + 1:
                core = core[:-len(suffix)].strip()
                changed = True
    return core


def _vendor_brand(vendor: str) -> str | None:
    m = re.search(r"[（(]([^（）()]+)[）)]\s*$", vendor)
    if not m:
        return None
    brand = m.group(1).strip().rstrip("+")
    return brand if len(brand) >= 2 else None


def _policy_terms(sdks):
    """-> (精确词表 [(词, sdk id)], 品牌词表 {词: {sdk id}})。
    精确词按长度降序，长的先占位：AMap Location SDK 里
    的 amap 不该再算成高德地图。"""
    cores: dict[str, set[str]] = {}
    brands: dict[str, set[str]] = {}
    for s in sdks:
        cores.setdefault(_core_name(s["name_zh"]),
                         set()).add(s["id"])
        brand = _vendor_brand(s["vendor"])
        if brand:
            brands.setdefault(brand, set()).add(s["id"])
    exact: list[tuple[str, str]] = []
    brand_terms: dict[str, set[str]] = {}

    def add_exact(term, sdk_id):
        term = (term or "").strip()
        if len(term) >= 2 and (term, sdk_id) not in exact:
            exact.append((term, sdk_id))

    for s in sdks:
        sdk_id = s["id"]
        add_exact(s["name_zh"], sdk_id)
        add_exact(s["name_zh"].replace(" ", ""), sdk_id)
        for part in s["name_en"].split(" / "):
            add_exact(part, sdk_id)
        add_exact(sdk_id, sdk_id)
        for prefix in s["package_prefixes"]:
            add_exact(prefix, sdk_id)
        if s.get("privacy_url"):
            add_exact(s["privacy_url"], sdk_id)
        core = _core_name(s["name_zh"])
        if len(cores[core]) == 1 \
                and core.lower() not in _GENERIC_BRANDS:
            add_exact(core, sdk_id)
        else:
            brand_terms.setdefault(core, set()).update(
                cores[core])
        brand = _vendor_brand(s["vendor"])
        if brand:
            if len(brands[brand]) == 1 \
                    and brand.lower() not in _GENERIC_BRANDS:
                add_exact(brand, sdk_id)
            else:
                brand_terms.setdefault(brand, set()).update(
                    brands[brand])
    # 品牌词如果同时是某个 SDK 的精确词（支付宝），
    # 精确那边说了算
    exact_words = {term.lower() for term, _ in exact}
    brand_terms = {k: v for k, v in brand_terms.items()
                   if k.lower() not in exact_words
                   and len(k) >= 2}
    exact.sort(key=lambda x: -len(x[0]))
    return exact, brand_terms


def _find_term(text_low: str, term: str):
    """词在文本里的所有出现位置（最多 20 处）。
    纯 ASCII 词要求词边界，amap 不能命中 amapx，
    gdt 不能命中一串字母中间。"""
    needle = term.lower()
    ascii_term = all(ord(c) < 128 for c in needle)
    out = []
    start = 0
    while len(out) < 20:
        i = text_low.find(needle, start)
        if i < 0:
            break
        if ascii_term:
            before = text_low[i - 1] if i > 0 else ""
            after = text_low[i + len(needle)] \
                if i + len(needle) < len(text_low) else ""
            if (before.isalnum() or before == "_") \
                    or (after.isalnum() or after == "_"):
                start = i + 1
                continue
        out.append(i)
        start = i + len(needle)
    return out


def _context(text: str, pos: int, length: int) -> str:
    """提及处所在句，太长就截提及前后一段。"""
    start = max(text.rfind(c, 0, pos) for c in "。；;\n") + 1
    ends = [text.find(c, pos + length) for c in "。；;\n"]
    ends = [e for e in ends if e >= 0]
    end = min(ends) if ends else len(text)
    snippet = text[start:end].strip()
    if len(snippet) > 90:
        lo = max(0, pos - start - 35)
        snippet = ("…" if lo else "") \
            + snippet[lo:lo + 90] + "…"
    return snippet


def _is_negated(text: str, pos: int, length: int) -> bool:
    start = max(text.rfind(c, 0, pos) for c in "。；;\n") + 1
    ends = [text.find(c, pos + length) for c in "。；;\n"]
    ends = [e for e in ends if e >= 0]
    end = min(ends) if ends else len(text)
    return bool(_NEGATION.search(text[start:end]))


def check_policy(matches: list[Match], text: str,
                 sdks: list[dict]) -> CheckResult:
    """检出结果跟隐私政策正文对账。精确提及算申报，
    只提品牌不算（单独列），否定句里的提及不算。"""
    if not text.strip():
        raise ValueError("privacy policy text is empty")
    exact_terms, brand_terms = _policy_terms(sdks)
    text_low = text.lower()
    claimed: list[tuple[int, int]] = []  # 已被精确词占的位置
    mentions: dict[str, list[PolicyMention]] = {}
    negated: list[PolicyMention] = []

    def overlaps(pos, length):
        return any(pos < e and s < pos + length
                   for s, e in claimed)

    for term, sdk_id in exact_terms:
        for pos in _find_term(text_low, term):
            if overlaps(pos, len(term)):
                continue
            claimed.append((pos, pos + len(term)))
            mention = PolicyMention(
                sdk_id, text[pos:pos + len(term)],
                _context(text, pos, len(term)),
                _is_negated(text, pos, len(term)))
            if mention.negated:
                negated.append(mention)
            else:
                mentions.setdefault(sdk_id, []).append(mention)

    brand_mentions = []
    for term, sdk_ids in sorted(brand_terms.items()):
        for pos in _find_term(text_low, term):
            if overlaps(pos, len(term)):
                continue
            if _is_negated(text, pos, len(term)):
                continue
            brand_mentions.append({
                "term": text[pos:pos + len(term)],
                "sdk_ids": sorted(sdk_ids),
                "context": _context(text, pos, len(term)),
            })
            break  # 一个品牌词报一处就够看清了

    result = CheckResult(is_policy=True, mentions=mentions,
                         brand_mentions=brand_mentions,
                         negated_mentions=negated)
    detected_ids = set()
    for m in matches:
        if m.confidence == "low":
            result.candidates.append(m)
            continue
        detected_ids.add(m.sdk["id"])
        if m.sdk["id"] in mentions:
            result.ok.append(m)
        else:
            result.undeclared.append(m)
    by_id = {s["id"]: s for s in sdks}
    for sdk_id in mentions:
        if sdk_id not in detected_ids:
            result.declared_missing.append(
                (by_id[sdk_id]["name_zh"], sdk_id))
    return result


def read_policy_text(path: str | Path) -> str:
    """读隐私政策文件。html 剥标签（script/style 整段扔），
    编码先 utf-8 再 gb18030——国内政策 txt 是 GBK 的不少，
    直接报错等于没法用。"""
    p = Path(path)
    size = p.stat().st_size
    if size > MAX_POLICY_BYTES:
        raise ValueError(
            f"{p.name} is {size} bytes, too big for a "
            f"privacy policy (cap {MAX_POLICY_BYTES})")
    raw = p.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw.decode("gb18030")
        except UnicodeDecodeError:
            raise ValueError(
                f"{p.name}: not UTF-8 or GB18030 text") \
                from None
    if p.suffix.lower() in (".html", ".htm") \
            or text.lstrip().lower().startswith(
                ("<!doctype html", "<html")):
        text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ",
                      text)
        text = re.sub(
            r"(?i)</(p|div|li|tr|h[1-6]|section|article)>"
            r"|<br\s*/?>", "\n", text)
        text = re.sub(r"<[^>]+>", " ", text)
        text = _html.unescape(text)
    return text


def policy_to_markdown(result: CheckResult,
                       input_name: str = "",
                       allowed: set[str] | None = None) -> str:
    allowed = allowed or set()
    lines = [f"## 隐私政策对账：{_esc(input_name)}"
             if input_name else "## 隐私政策对账", ""]
    if result.undeclared:
        lines.append(
            f"⚠️ 检出但政策里没提 {len(result.undeclared)} 个，"
            "政策的 SDK 清单没跟着包走，交上去大概率被"
            "打回来：")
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
        lines.append("✅ 检出的 SDK 政策里都提到了。")
        lines.append("")
    if result.ok:
        lines.append(f"政策已提及且检出 {len(result.ok)} 个：")
        lines.append("")
        for m in result.ok:
            first = result.mentions[m.sdk["id"]][0]
            lines.append("- {}（政策写法「{}」）：{}".format(
                _esc(m.sdk["name_zh"]), _esc(first.term),
                _esc(first.context)))
        lines.append("")
    # 只提品牌、且品牌底下有检出但没精确提及的 SDK：
    # 这堆最容易自以为写了其实没写清
    undeclared_ids = {m.sdk["id"] for m in result.undeclared}
    vague = [b for b in result.brand_mentions
             if undeclared_ids & set(b["sdk_ids"])]
    if vague:
        lines.append("政策里只提了品牌、没提具体 SDK 的"
                     "（不算申报，商店要具体产品名）：")
        lines.append("")
        for b in vague:
            ids = "、".join(sorted(
                undeclared_ids & set(b["sdk_ids"])))
            lines.append("- 「{}」可能指 {}：{}".format(
                _esc(b["term"]), _esc(ids),
                _esc(b["context"])))
        lines.append("")
    if result.negated_mentions:
        lines.append("政策里在否定句中提到的（不算申报，"
                     "确认是真没接、不是写反了）：")
        lines.append("")
        for mention in result.negated_mentions:
            lines.append("- {}（{}）：{}".format(
                _esc(mention.term), _esc(mention.sdk_id),
                _esc(mention.context)))
        lines.append("")
    if result.declared_missing:
        lines.append(
            f"政策提了但没检出 {len(result.declared_missing)} "
            "个（可能早就删了政策没改，也可能混淆/静态"
            "链接扫不到，确认后改政策或留着）：")
        lines.append("")
        for entry, sdk_id in result.declared_missing:
            first = result.mentions[sdk_id][0]
            lines.append("- {}（数据集 id: {}，政策写法"
                         "「{}」）：{}".format(
                             _esc(entry), _esc(sdk_id),
                             _esc(first.term),
                             _esc(first.context)))
        lines.append("")
    if result.candidates:
        names = "、".join(
            f"{m.sdk['name_zh']} ({m.sdk['name_en']})"
            for m in result.candidates)
        lines.append(
            f"low 候选 {len(result.candidates)} 个不算漏提，"
            f"但确认一下是不是真接了：{names}。")
        lines.append("")
    lines.append("> 提及只证明政策里写了这个名字，写没写清"
                 "收集什么、给谁、怎么关，还得自己看那一节。")
    for w in result.warnings:
        lines.append(f"> ⚠️ {_esc(w)}")
    return "\n".join(lines).rstrip() + "\n"


def policy_to_json(result: CheckResult,
                   allowed: set[str] | None = None) -> str:
    allowed = allowed or set()

    def brief(m: Match):
        return {"id": m.sdk["id"], "name_zh": m.sdk["name_zh"],
                "name_en": m.sdk["name_en"],
                "confidence": m.confidence,
                "evidence": m.evidence,
                **({"allowed": True}
                   if m.sdk["id"] in allowed else {})}

    def mention_dict(mention: PolicyMention):
        return {"id": mention.sdk_id, "term": mention.term,
                "context": mention.context,
                "negated": mention.negated}

    payload = {
        "policy": True,
        "undeclared": [brief(m) for m in result.undeclared],
        "ok": [brief(m) for m in result.ok],
        "mentioned_missing": [
            {"declared": entry, "id": sdk_id}
            for entry, sdk_id in result.declared_missing],
        "candidates": [brief(m) for m in result.candidates],
        "mentions": {sdk_id: [mention_dict(m) for m in ms]
                     for sdk_id, ms in result.mentions.items()},
        "brand_mentions": result.brand_mentions,
        "negated_mentions": [mention_dict(m)
                             for m in result.negated_mentions],
        "warnings": result.warnings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
