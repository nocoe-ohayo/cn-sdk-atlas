"""把扫描结果导出成 SARIF 2.1.0，给 GitHub code scanning 那类工具吃。

为什么要这个：--fail-on 只能让 CI 红一下，红完还得翻日志找是哪个
SDK。SARIF 喂给 code scanning 之后，每条检出是一条 alert，带规则、
证据、置信度，在 PR 里直接看，修没修它自己跟踪。

丑话一样：这是指纹匹配，不是实锤。所以 level 按置信度分——
high 是 error，medium 是 warning，low 候选只是 note，别拿
共用 meta-key 的候选去吓人。数据集里没有的未知包前缀也进，
note 级、单独一条规则，它是「去看看这是啥」不是结论。
allowlist 里的 SDK 带 SARIF 的 suppressions 标记：alert 还在，
只是标了已确认接受，不藏。
"""

import json

from .detector import _clean, _unknown_of, _warnings_of

_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_UNKNOWN_RULE = "unknown-package-prefix"


def _tool_version() -> str:
    # 和 sbom.py 一样延迟 import，躲开 __init__ 的半成品状态
    from . import __version__
    return __version__


def _rule_for(m) -> dict:
    s = m.sdk
    types = ", ".join(s.get("data_types", [])) or "unknown"
    return {
        "id": s["id"],
        "name": s["id"],
        "shortDescription": {
            "text": f"Detected SDK: {s['name_zh']} ({s['name_en']})",
        },
        "fullDescription": {
            "text": (f"{s.get('purpose', '')} Vendor: {s['vendor']}. "
                     f"Category: {s['category']}. "
                     f"Data types: {types}."),
        },
        "help": {
            "text": ("Fingerprint match only — verify before filing store "
                     "privacy declarations. 指纹匹配仅供参考，申报前请人工核对。"),
        },
        "defaultConfiguration": {"level": _LEVEL[m.confidence]},
        "properties": {
            "tags": ["cn-sdk-atlas", s["category"]],
            "category": s["category"],
            "vendor": s["vendor"],
        },
    }


def to_sarif(matches, apk_name: str = "",
             warnings: list[str] | None = None,
             unknown: list[dict] | None = None,
             allowed: set[str] | None = None) -> str:
    """SARIF 2.1.0 JSON。没检出就是 results 为空的合法文档。"""
    allowed = allowed or set()
    uri = apk_name or "app.apk"
    rules: dict[str, dict] = {}
    results = []
    for m in matches:
        s = m.sdk
        # 同一个 SDK 只出一条规则；置信度以这条检出为准，
        # 数据集里 id 唯一，不会出现两条同 id 检出打架
        rules.setdefault(s["id"], _rule_for(m))
        props = {
            # 版本只有 iOS 依赖清单扫得出来，没有就不写
            **({"version": m.version} if getattr(m, "version", None)
               else {}),
            "confidence": m.confidence,
            "confidence_label": m.confidence_label,
            "evidence": list(m.evidence),
            "category": s["category"],
            "vendor": s["vendor"],
            "data_types": list(s.get("data_types", [])),
        }
        url = s.get("privacy_url") or ""
        if url.startswith("https://"):
            props["privacy_url"] = url
            props["privacy_url_scope"] = s.get("privacy_url_scope", "portal")
        result = {
            "ruleId": s["id"],
            "level": _LEVEL[m.confidence],
            "message": {
                "text": (f"{s['name_zh']} ({s['name_en']}) detected "
                         f"({m.confidence_label}); evidence: "
                         f"{', '.join(m.evidence)}"),
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                },
            }],
            # 指纹只挂 SDK id：换个版本包重新扫，同一条 alert
            # 不会因为证据字符串变了就被当成新问题刷屏
            "partialFingerprints": {"cn-sdk-atlas/sdk-id": s["id"]},
            "properties": props,
        }
        if s["id"] in allowed:
            result["suppressions"] = [{
                "kind": "external",
                "justification": "allowlisted via cn-sdk-atlas --allow; "
                                 "still present, still needs declaring",
            }]
            props["allowed"] = True
        results.append(result)

    cands = _unknown_of(matches, unknown)
    if cands:
        rules[_UNKNOWN_RULE] = {
            "id": _UNKNOWN_RULE,
            "name": _UNKNOWN_RULE,
            "shortDescription": {
                "text": "Unknown package prefix (not in dataset)",
            },
            "fullDescription": {
                "text": ("A package prefix appears in the dex but is not "
                         "in the cn-sdk-atlas dataset. It may be an "
                         "unlisted third-party SDK, or your own code / "
                         "an open-source library. 数据集未收录的包前缀，"
                         "请人工确认，勿直接申报。"),
            },
            "defaultConfiguration": {"level": "note"},
            "properties": {"tags": ["cn-sdk-atlas", "unknown"]},
        }
        for c in cands:
            results.append({
                "ruleId": _UNKNOWN_RULE,
                "level": "note",
                "message": {
                    "text": (f"Unknown package prefix {c['prefix']} "
                             f"({c['class_count']} classes), e.g. "
                             f"{', '.join(c.get('sample_classes', []))}"),
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                    },
                }],
                "partialFingerprints": {
                    "cn-sdk-atlas/unknown-prefix": c["prefix"],
                },
                "properties": {
                    "prefix": c["prefix"],
                    "class_count": c["class_count"],
                    "sample_classes": list(c.get("sample_classes", [])),
                },
            })

    run = {
        "tool": {
            "driver": {
                "name": "cn-sdk-atlas",
                "version": _tool_version(),
                "informationUri":
                    "https://github.com/nocoe-ohayo/cn-sdk-atlas",
                "rules": list(rules.values()),
            },
        },
        "results": results,
    }
    warns = _warnings_of(matches, warnings)
    if warns:
        # 扫描不完整这事不能只留在 stderr，SARIF 里也得说，
        # 不然 code scanning 上一片绿、其实半个包没扫到
        run["invocations"] = [{
            "executionSuccessful": True,
            "toolExecutionNotifications": [
                {"level": "warning", "message": {"text": w}}
                for w in warns
            ],
        }]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(_clean(doc), ensure_ascii=False, indent=2)
