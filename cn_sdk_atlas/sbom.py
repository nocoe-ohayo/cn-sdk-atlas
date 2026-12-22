"""把扫描结果导出成 SBOM（CycloneDX 1.5 / SPDX 2.3，都是 JSON）。

为什么要这个：申报表是给商店看的，SBOM 是给工具链看的。
Dependency-Track、Syft、Grype 这类东西吃 CycloneDX/SPDX，
不吃 Markdown 表格。扫出来的国产 SDK 塞进 SBOM，就能跟
Gradle/Maven 那边生成的依赖清单拼到一起看。

丑话写在前面：这是指纹匹配的结果，不是构建系统给的依赖
清单。APK 指纹扫不出 SDK 的确切版本，component 里就没有
version 字段——编一个版本号进去，漏洞匹配就会拿假版本
去对 CVE，比没有更糟。只有 iOS 依赖清单扫出来的才写
version，那是锁文件里解析到的真版本。purl 也是 pkg:generic/cn-sdk-atlas/<id>
这种自家标识，只说明「数据集里这条指纹」，不冒充 Maven
坐标。置信度和证据放在 properties / annotations 里，
low 候选也照样进 SBOM，但标着 low，下游自己决定信不信。
数据集里没有的未知包前缀不进 components（连是谁都不知道，
硬造一个 component 是撒谎），只记在 metadata properties /
document comment 里。
"""

import json
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from .detector import _clean, _unknown_of, _warnings_of


def _tool_version() -> str:
    # 延迟 import：__init__ 先 import detector 再定 __version__，
    # 这里顶层 import 包会绕回来拿到半成品
    from . import __version__
    return __version__


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _purl(sdk: dict, version: str | None = None) -> str:
    # generic 类型 + 自家命名空间：id 是数据集指纹 id，
    # 不是任何包仓库里的坐标，别让下游拿去查 Maven。
    # version 只在依赖清单给得出时才拼，purl 语法里 @ 后面。
    purl = "pkg:generic/cn-sdk-atlas/" + quote(sdk["id"], safe="-._~")
    if version:
        purl += "@" + quote(version, safe="-._~")
    return purl


def _https(url: str) -> str:
    # 数据集校验挡一层，这里再挡一层：绕过 load_dataset
    # 直接传 dict 进来时 javascript: 也进不了 SBOM
    return url if url and url.startswith("https://") else ""


def to_cyclonedx(matches, apk_name: str = "",
                 warnings: list[str] | None = None,
                 unknown: list[dict] | None = None) -> str:
    """CycloneDX 1.5 JSON。没检出就是 components 为空的合法 SBOM。"""
    components = []
    for m in matches:
        s = m.sdk
        props = [
            {"name": "cn-sdk-atlas:id", "value": s["id"]},
            {"name": "cn-sdk-atlas:name-zh", "value": s["name_zh"]},
            {"name": "cn-sdk-atlas:category", "value": s["category"]},
            {"name": "cn-sdk-atlas:confidence", "value": m.confidence},
            {"name": "cn-sdk-atlas:evidence",
             "value": "; ".join(m.evidence)},
        ]
        if s.get("data_types"):
            props.append({"name": "cn-sdk-atlas:data-types",
                          "value": ", ".join(s["data_types"])})
        sdk_version = getattr(m, "version", None)
        comp = {
            "type": "library",
            "bom-ref": _purl(s, sdk_version),
            "supplier": {"name": s["vendor"]},
            "name": s["name_en"],
            **({"version": sdk_version} if sdk_version else {}),
            "description": s.get("purpose", ""),
            "purl": _purl(s, sdk_version),
            "properties": props,
        }
        url = _https(s.get("privacy_url", ""))
        if url:
            comp["externalReferences"] = [{
                "type": "website",
                "url": url,
                "comment": "privacy policy (scope: %s)"
                           % s.get("privacy_url_scope", "portal"),
            }]
        components.append(comp)

    meta_props = [{"name": "cn-sdk-atlas:warning", "value": w}
                  for w in _warnings_of(matches, warnings)]
    meta_props += [{
        "name": "cn-sdk-atlas:unknown-prefix",
        "value": "%s (%d classes)" % (c["prefix"], c["class_count"]),
    } for c in _unknown_of(matches, unknown)]

    metadata = {
        "timestamp": _now(),
        "tools": [{"vendor": "nocoe", "name": "cn-sdk-atlas",
                   "version": _tool_version()}],
        "component": {
            "type": "application",
            "bom-ref": "app",
            "name": apk_name or "app",
        },
    }
    if meta_props:
        metadata["properties"] = meta_props

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": [{
            "ref": "app",
            "dependsOn": [c["bom-ref"] for c in components],
        }],
    }
    return json.dumps(_clean(doc), ensure_ascii=False, indent=2)


def _spdx_id(sdk_id: str) -> str:
    # SPDXID 只许字母数字 . - +，数据集 id 本来就合规，
    # 但绕过校验传进来的 dict 不保证，清洗一遍免得产出废文档
    return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.+-]", "-", sdk_id)


def to_spdx(matches, apk_name: str = "",
            warnings: list[str] | None = None,
            unknown: list[dict] | None = None) -> str:
    """SPDX 2.3 JSON。没检出时 packages 里只有 app 本身。"""
    version = _tool_version()
    created = _now()
    app_id = "SPDXRef-Package-App"
    packages = [{
        "name": apk_name or "app",
        "SPDXID": app_id,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "primaryPackagePurpose": "APPLICATION",
    }]
    relationships = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relatedSpdxElement": app_id,
        "relationshipType": "DESCRIBES",
    }]
    for m in matches:
        s = m.sdk
        note = ("confidence=%s; category=%s; name_zh=%s; evidence=%s"
                % (m.confidence, s["category"], s["name_zh"],
                   "; ".join(m.evidence)))
        if s.get("data_types"):
            note += "; data_types=" + ", ".join(s["data_types"])
        sdk_version = getattr(m, "version", None)
        pkg = {
            "name": s["name_en"],
            "SPDXID": _spdx_id(s["id"]),
            **({"versionInfo": sdk_version} if sdk_version else {}),
            "supplier": "Organization: " + s["vendor"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "description": s.get("purpose", ""),
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": _purl(s, sdk_version),
            }],
            "annotations": [{
                "annotationType": "OTHER",
                "annotator": "Tool: cn-sdk-atlas-" + version,
                "annotationDate": created,
                "comment": note,
            }],
        }
        url = _https(s.get("privacy_url", ""))
        if url:
            pkg["homepage"] = url
        packages.append(pkg)
        relationships.append({
            "spdxElementId": app_id,
            "relatedSpdxElement": pkg["SPDXID"],
            "relationshipType": "DEPENDS_ON",
        })

    comment = ("Fingerprint match only (cn-sdk-atlas dataset); "
               "versions are written only when a dependency file "
               "pinned them, otherwise omitted. "
               "指纹匹配结果，版本只有依赖清单给得出时才写，申报前人工核对。")
    warns = _warnings_of(matches, warnings)
    if warns:
        comment += " Warnings: " + " | ".join(warns)
    cands = _unknown_of(matches, unknown)
    if cands:
        comment += " Unknown package prefixes (not in dataset): " + \
            ", ".join("%s (%d classes)" % (c["prefix"], c["class_count"])
                      for c in cands)

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "cn-sdk-atlas SBOM for " + (apk_name or "app"),
        "documentNamespace":
            "https://github.com/nocoe-ohayo/cn-sdk-atlas/sbom/"
            + str(uuid.uuid4()),
        "creationInfo": {
            "created": created,
            "creators": ["Tool: cn-sdk-atlas-" + version],
        },
        "comment": comment,
        "packages": packages,
        "relationships": relationships,
    }
    return json.dumps(_clean(doc), ensure_ascii=False, indent=2)
