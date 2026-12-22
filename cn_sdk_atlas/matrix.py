"""多包矩阵：几个包/清单摆一起，哪个 SDK 在哪个里面。

diff 是两个版本对着看。但实际发版经常是一堆包：免费版/
付费版、几个渠道包、Android 和 iOS 一起、鸿蒙再来一份。
每个单独 scan 一遍再人肉对表，漏看一个渠道包里多塞的
广告 SDK 就是申报事故。matrix 一次扫完摆成表：

    cn-sdk-atlas matrix free.apk paid.apk app.ipa entry.hap
    cn-sdk-atlas matrix *.apk --only-diff
    cn-sdk-atlas matrix free.apk paid.apk --forbid alipay

--expect / --forbid 是给 CI 的：每个包都必须有某个 SDK
（比如崩溃上报别在某个渠道包里丢了），或者哪个包都不
许有某个 SDK（免费版不许带支付）。low 候选不算「有」
——它连是不是这个 SDK 都没确认，拿它满足 expect 是
自欺；forbid 也不被 low 触发，但格子里照样标出来，
自己看一眼。
"""

import csv
import io
import json
from dataclasses import dataclass, field

from .detector import DATA_TYPE_ZH, Match, ScanResult, _esc, \
    _sheet_cell


@dataclass
class MatrixRow:
    sdk: dict
    # 和 labels 一一对应，没检出是 None
    cells: list[Match | None] = field(default_factory=list)

    @property
    def present_count(self) -> int:
        """确认检出（非 low）的输入个数。"""
        return sum(1 for c in self.cells
                   if c is not None and c.confidence != "low")

    def is_uniform(self, total: int) -> bool:
        """每个输入都有、置信度和版本还都一样——
        --only-diff 时这种行藏起来，表只剩真正不一样的。"""
        if self.present_count != total:
            return False
        seen = {(c.confidence, c.version) for c in self.cells
                if c is not None}
        return len(seen) == 1


@dataclass
class MatrixResult:
    labels: list[str] = field(default_factory=list)
    rows: list[MatrixRow] = field(default_factory=list)
    # 每个输入的扫描警告，(label, warning)
    warnings: list[tuple[str, str]] = field(default_factory=list)
    # 每个输入确认 SDK 收集的数据类型并集
    data_types: list[list[str]] = field(default_factory=list)
    only_diff: bool = False
    hidden_uniform: int = 0
    # --only-diff 藏掉的行 id，门禁判断要用，不能藏了就当不存在
    hidden_ids: list[str] = field(default_factory=list)

    @property
    def in_all(self) -> list[MatrixRow]:
        return [r for r in self.rows
                if r.present_count == len(self.labels)]

    @property
    def in_some(self) -> list[MatrixRow]:
        return [r for r in self.rows
                if 0 < r.present_count < len(self.labels)]


def build_matrix(named: list[tuple[str, ScanResult]],
                 only_diff: bool = False) -> MatrixResult:
    """[(label, 扫描结果), ...] -> 矩阵。至少两个输入，
    一个输入那叫 scan，不叫矩阵。"""
    if len(named) < 2:
        raise ValueError("matrix needs at least two inputs")
    labels = [label for label, _ in named]
    by_id: dict[str, MatrixRow] = {}
    result = MatrixResult(labels=labels, only_diff=only_diff)
    for i, (label, scan) in enumerate(named):
        types: set[str] = set()
        for m in scan.matches:
            row = by_id.get(m.sdk["id"])
            if row is None:
                row = by_id[m.sdk["id"]] = MatrixRow(
                    sdk=m.sdk, cells=[None] * len(named))
            row.cells[i] = m
            if m.confidence != "low":
                types.update(m.sdk.get("data_types", []))
        result.data_types.append(sorted(types))
        result.warnings += [(label, w) for w in scan.warnings]
    rows = sorted(by_id.values(),
                  key=lambda r: (r.sdk["category"], r.sdk["id"]))
    if only_diff:
        kept = [r for r in rows
                if not r.is_uniform(len(labels))]
        result.hidden_uniform = len(rows) - len(kept)
        result.hidden_ids = [r.sdk["id"] for r in rows
                             if r.is_uniform(len(labels))]
        rows = kept
    result.rows = rows
    return result


def check_expectations(result: MatrixResult,
                       expect: set[str] | None = None,
                       forbid: set[str] | None = None) -> list[str]:
    """expect：每个输入都得确认有；forbid：哪个输入都
    不许确认有。返回违规说明列表，空 = 过。"""
    violations = []
    rows = {r.sdk["id"]: r for r in result.rows}
    # only_diff 藏起来的行不在 rows 里，但 id 记在
    # hidden_ids 里：被藏的恰好是每个都有的一致行，
    # expect 它必然满足、forbid 它必然违规，藏不藏不能
    # 改变门禁结论；根本没检出的 id 该违规照样违规。
    for sdk_id in sorted(expect or set()):
        row = rows.get(sdk_id)
        if row is None:
            if sdk_id not in result.hidden_ids:
                violations.append(
                    f"expect {sdk_id}：每个输入都没确认检出")
            continue
        missing = [result.labels[i]
                   for i, c in enumerate(row.cells)
                   if c is None or c.confidence == "low"]
        if missing:
            violations.append(
                f"expect {sdk_id}：{', '.join(missing)} "
                "里没确认检出")
    for sdk_id in sorted(forbid or set()):
        row = rows.get(sdk_id)
        if row is None:
            if sdk_id in result.hidden_ids:
                violations.append(
                    f"forbid {sdk_id}：每个输入里都有"
                    "（--only-diff 藏了这一行，门禁照样算）")
            continue
        present = [result.labels[i]
                   for i, c in enumerate(row.cells)
                   if c is not None and c.confidence != "low"]
        if present:
            violations.append(
                f"forbid {sdk_id}：{', '.join(present)} "
                "里确认检出了")
    return violations


def _cell_text(cell: Match | None) -> str:
    if cell is None:
        return "—"
    text = cell.confidence
    if cell.version:
        text += f"@{cell.version}"
    return text


def matrix_to_markdown(result: MatrixResult,
                       violations: list[str] | None = None) -> str:
    n = len(result.labels)
    lines = [f"## SDK 矩阵：{n} 个输入", ""]
    total = len(result.rows) + result.hidden_uniform
    lines.append(
        f"并集 {total} 个 SDK，{len(result.in_all) + result.hidden_uniform} "
        f"个每个输入都有，{len(result.in_some)} 个只有部分输入有"
        "（这部分最容易漏申报）。")
    if result.hidden_uniform:
        lines.append(f"--only-diff 藏了 {result.hidden_uniform} "
                     "行每个输入都一样的行。")
    lines.append("")
    if result.rows:
        header = ["SDK"] + result.labels
        lines.append("| " + " | ".join(_esc(h) for h in header)
                     + " |")
        lines.append("|" + "---|" * len(header))
        for row in result.rows:
            name = f"{row.sdk['name_zh']} ({row.sdk['id']})"
            cells = [name] + [_cell_text(c) for c in row.cells]
            lines.append("| " + " | ".join(_esc(c) for c in cells)
                         + " |")
        lines.append("")
        lines.append("格子里是置信度，有确切版本带 @版本；"
                     "— 是没检出，low 是共用指纹候选不算确认有。")
        lines.append("")
    else:
        lines.append("一个 SDK 都没检出。没检出不等于没接，"
                     "混淆和动态加载的它本来就瞎。")
        lines.append("")
    lines.append("每个输入确认 SDK 收集的数据类型：")
    lines.append("")
    for label, types in zip(result.labels, result.data_types):
        zh = "、".join(DATA_TYPE_ZH.get(t, t) for t in types)
        lines.append(f"- {_esc(label)}：{_esc(zh) if zh else '无'}")
    lines.append("")
    if violations:
        lines.append("⚠️ 门禁没过：")
        lines.append("")
        for v in violations:
            lines.append(f"- {_esc(v)}")
        lines.append("")
    for label, w in result.warnings:
        lines.append(f"> ⚠️ {_esc(label)}：{_esc(w)}")
    return "\n".join(lines).rstrip() + "\n"


def matrix_to_csv(result: MatrixResult) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([_sheet_cell(h) for h in
                     ["SDK 名称", "id", "类别"] + result.labels])
    for row in result.rows:
        writer.writerow([_sheet_cell(c) for c in
                         [row.sdk["name_zh"], row.sdk["id"],
                          row.sdk["category"]]
                         + ["" if c is None else _cell_text(c)
                            for c in row.cells]])
    return buf.getvalue()


def matrix_to_json(result: MatrixResult,
                   violations: list[str] | None = None) -> str:
    payload = {
        "inputs": result.labels,
        "only_diff": result.only_diff,
        "hidden_uniform": result.hidden_uniform,
        "rows": [{
            "id": row.sdk["id"],
            "name_zh": row.sdk["name_zh"],
            "name_en": row.sdk["name_en"],
            "category": row.sdk["category"],
            "present_count": row.present_count,
            "cells": [None if c is None else {
                "confidence": c.confidence,
                "version": c.version,
                "evidence": c.evidence,
            } for c in row.cells],
        } for row in result.rows],
        "data_types": {label: types for label, types
                       in zip(result.labels, result.data_types)},
        "violations": violations or [],
        "warnings": [{"input": label, "warning": w}
                     for label, w in result.warnings],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)
