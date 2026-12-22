"""Apple 隐私标签 / Google Data safety 草稿。

国内商店那张申报表 scan --format declaration 已经能出了。
但上 App Store 要填 App Privacy（隐私标签），上 Google
Play 要填 Data safety，两边的分类体系跟数据集里的
data_types（device_id、location 这种）对不上，手工翻
一遍又烦又容易漏。privacy 命令把检出的 SDK 按两家的
分类聚合一遍，给个草稿：

    cn-sdk-atlas privacy app.ipa                 # 两家都出
    cn-sdk-atlas privacy app.apk --platform google
    cn-sdk-atlas privacy app.ipa --format json

丑话写在代码里也写在输出里：这是按数据集 data_types
做的映射草稿，不是结论。指纹本身是公开文档抠的、没
逐个 SDK 实测验证过它到底收不收某类数据；「是否与
用户身份关联」「是否共享给第三方」「是否用于追踪」
这类问题光看包里有哪个 SDK 回答不了，输出里一律标
需确认，不替你填。用途是按 SDK 类别推断的（广告类
-> 第三方广告），你实际开了什么功能只有你知道。
"""

import json

from .detector import DATA_TYPE_ZH, Match, _esc

# data_type -> (apple (类别, 类型) 或 None,
#               google (类别, 类型) 或 None, 备注或 None)
# 备注是映射里拿不准的地方，跟着条目一起输出。
# 映射不到的给 None，进「无对应项」一节，不静默丢掉——
# 丢了你以为不用报，其实是它没地方放。
_MAP = {
    "device_id": (("Identifiers", "Device ID"),
                  ("Device or other IDs", "Device or other IDs"),
                  None),
    "ad_id": (("Identifiers", "Device ID"),
              ("Device or other IDs", "Device or other IDs"),
              "广告标识（IDFA/GAID 类），追踪相关，ATT/广告 ID "
              "声明别漏"),
    "push_token": (("Identifiers", "Device ID"),
                   ("Device or other IDs", "Device or other IDs"),
                   "推送 token 按设备标识报"),
    "location": (("Location", "Precise Location"),
                 ("Location", "Precise location"),
                 "数据集分不清精确/粗略，先按精确报；只用粗略"
                 "定位的改成 Coarse/Approximate"),
    "wifi_info": (("Location", "Coarse Location"),
                  ("Location", "Approximate location"),
                  "Wi-Fi 信息能反推位置，按粗略位置报"),
    "cell_info": (("Location", "Coarse Location"),
                  ("Location", "Approximate location"),
                  "基站信息能反推位置，按粗略位置报"),
    "app_usage": (("Usage Data", "Product Interaction"),
                  ("App activity", "App interactions"), None),
    "behavior": (("Usage Data", "Other Usage Data"),
                 ("App activity", "Other actions"), None),
    "app_list": (("Usage Data", "Other Usage Data"),
                 ("App activity", "Installed apps"),
                 "Apple 没有「已安装应用列表」这一项，暂放 "
                 "Other Usage Data"),
    "browsing": (("Browsing History", "Browsing History"),
                 ("Web browsing", "Web browsing history"), None),
    "account": (("Identifiers", "User ID"),
                ("Personal info", "User IDs"),
                "只报了账号标识；如果还拿到姓名/邮箱/手机号，"
                "Contact Info / Personal info 里自己补"),
    "social_account": (("Identifiers", "User ID"),
                       ("Personal info", "User IDs"),
                       "第三方登录拿到的标识；头像昵称之类算 "
                       "User Content / Personal info，自己确认"),
    "phone_number": (("Contact Info", "Phone Number"),
                     ("Personal info", "Phone number"), None),
    "payment": (("Financial Info", "Payment Info"),
                ("Financial info", "Payment info"),
                "只走系统支付/只拿订单号的不一定算，确认实际"
                "经手了什么"),
    "crash_log": (("Diagnostics", "Crash Data"),
                  ("App info and performance", "Crash logs"), None),
    "device_model": (("Diagnostics", "Other Diagnostic Data"),
                     ("App info and performance", "Diagnostics"),
                     None),
    "audio": (("User Content", "Audio Data"),
              ("Audio files", "Voice or sound recordings"), None),
    "video": (("User Content", "Photos or Videos"),
              ("Photos and videos", "Videos"), None),
    "chat_content": (("User Content", "Other User Content"),
                     ("Messages", "Other in-app messages"), None),
    "files": (("User Content", "Other User Content"),
              ("Files and docs", "Files and docs"), None),
    "network": (("Other Data", "Other Data Types"), None,
                "IP/网络信息在 Google Data safety 没有直接对应"
                "项，可能落 Device or other IDs，自己确认；"
                "Apple 暂放 Other Data Types"),
}

# SDK 类别 -> (Apple 用途, Google 用途)。推断的，不是实测的。
_PURPOSE = {
    "ads": ("Third-Party Advertising", "Advertising or marketing"),
    "ads_mediation": ("Third-Party Advertising",
                      "Advertising or marketing"),
    "analytics": ("Analytics", "Analytics"),
    "push": ("App Functionality", "Developer communications"),
    "security": ("App Functionality",
                 "Fraud prevention, security and compliance"),
    "hardening": ("App Functionality",
                  "Fraud prevention, security and compliance"),
    "auth": ("App Functionality", "Account management"),
    "device_id": ("App Functionality", "Account management"),
}
_DEFAULT_PURPOSE = ("App Functionality", "App functionality")

# 光看包里有哪个 SDK 回答不了的问题。输出里明说，
# 不给默认值——填错「不关联用户」比留空更坑。
_NEEDS_CONFIRMATION = {
    "apple": [
        "每类数据是否与用户身份关联（Linked to You）："
        "数据集里没有这个信息，按你账号体系确认",
        "是否用于追踪（Used to Track You）：广告标识已标，"
        "其余标识类数据如果跨 app/网站拼用户也要算追踪",
        "你自己代码收集的数据不在这份草稿里，标签要填的是"
        "整个 app，不只是第三方 SDK",
    ],
    "google": [
        "每类数据是收集（collected）还是共享（shared）："
        "SDK 传给厂商服务器一般算共享，逐项确认",
        "是否必需、传输是否加密、用户能否请求删除："
        "包里看不出来，按各 SDK 文档和你的实现填",
        "你自己代码收集的数据不在这份草稿里，Data safety "
        "要填的是整个 app，不只是第三方 SDK",
    ],
}

_PLATFORMS = ("apple", "google")


def _is_tracking(sdk: dict, data_type: str) -> bool:
    # 广告标识本身就是追踪用途；广告类 SDK 拿的设备标识
    # 大概率也拿去拼人。其它情况不敢替你下结论，
    # needs_confirmation 里提醒了。
    return data_type == "ad_id" or (
        data_type == "device_id"
        and sdk.get("category") in ("ads", "ads_mediation"))


def build_privacy_report(matches: list[Match],
                         platform: str) -> dict:
    """检出结果 -> 一家的隐私标签草稿（结构化）。

    low 候选不进条目，单独列——它连是哪个 SDK 都没确认，
    拿它生成标签等于把猜测写进商店后台。medium 进，
    但来源里标着 medium，确认完再填。
    """
    if platform not in _PLATFORMS:
        raise ValueError(f"unknown platform: {platform!r} "
                         "(apple or google)")
    idx = 0 if platform == "apple" else 1
    entries: dict[tuple[str, str], dict] = {}
    unmapped: dict[str, dict] = {}
    candidates = []
    for m in matches:
        s = m.sdk
        if m.confidence == "low":
            candidates.append({"id": s["id"],
                               "name_zh": s["name_zh"],
                               "name_en": s["name_en"]})
            continue
        purpose = _PURPOSE.get(s.get("category"),
                               _DEFAULT_PURPOSE)[idx]
        for dt in s.get("data_types", []):
            mapped = _MAP.get(dt)
            target = mapped[idx] if mapped else None
            note = mapped[2] if mapped else \
                "数据集里没见过的 data_type，没有映射规则"
            if target is None:
                slot = unmapped.setdefault(dt, {
                    "data_type": dt,
                    "data_type_zh": DATA_TYPE_ZH.get(dt, dt),
                    "sdks": [], "note": note})
                if s["id"] not in slot["sdks"]:
                    slot["sdks"].append(s["id"])
                continue
            entry = entries.setdefault(target, {
                "category": target[0], "type": target[1],
                "purposes": [], "source_data_types": [],
                "sources": [], "tracking": False, "notes": []})
            if purpose not in entry["purposes"]:
                entry["purposes"].append(purpose)
            if dt not in entry["source_data_types"]:
                entry["source_data_types"].append(dt)
            if not any(src["id"] == s["id"]
                       for src in entry["sources"]):
                entry["sources"].append({
                    "id": s["id"], "name_zh": s["name_zh"],
                    "confidence": m.confidence})
            if platform == "apple" and _is_tracking(s, dt):
                entry["tracking"] = True
            if note and note not in entry["notes"]:
                entry["notes"].append(note)
    ordered = [entries[k] for k in sorted(entries)]
    for e in ordered:
        e["purposes"].sort()
        e["source_data_types"].sort()
        e["sources"].sort(key=lambda src: src["id"])
    return {
        "platform": platform,
        "entries": ordered,
        "unmapped": [unmapped[k] for k in sorted(unmapped)],
        "candidates": candidates,
        "needs_confirmation": list(_NEEDS_CONFIRMATION[platform]),
    }


def privacy_to_json(matches: list[Match],
                    platform: str = "both") -> str:
    if platform == "both":
        payload = {p: build_privacy_report(matches, p)
                   for p in _PLATFORMS}
    else:
        payload = build_privacy_report(matches, platform)
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _report_markdown(report: dict) -> list[str]:
    title = ("Apple App Privacy（隐私标签）草稿"
             if report["platform"] == "apple"
             else "Google Play Data safety 草稿")
    lines = [f"### {title}", ""]
    if not report["entries"] and not report["unmapped"]:
        lines.append("没检出可确认的 SDK，这份草稿是空的。"
                     "空不等于 app 不收集数据，你自己代码"
                     "收的照样要填。")
        lines.append("")
    if report["entries"]:
        lines.append("| 数据类别 | 类型 | 用途（按 SDK 类别推断）"
                     " | 来源 SDK | 备注 |")
        lines.append("|---|---|---|---|---|")
        for e in report["entries"]:
            sources = "、".join(
                src["name_zh"] if src["confidence"] == "high"
                else f"{src['name_zh']}（{src['confidence']}，"
                     "请确认）"
                for src in e["sources"])
            notes = list(e["notes"])
            if e["tracking"]:
                notes.insert(0, "⚠️ 可能用于追踪（Used to "
                                "Track You），ATT 一起确认")
            lines.append("| {} | {} | {} | {} | {} |".format(
                _esc(e["category"]), _esc(e["type"]),
                _esc(", ".join(e["purposes"])), _esc(sources),
                _esc("；".join(notes))))
        lines.append("")
    if report["unmapped"]:
        lines.append("下面这几类数据在这家没有直接对应项，"
                     "没丢掉，列出来自己判断落哪：")
        lines.append("")
        for u in report["unmapped"]:
            lines.append("- {}（{}）：来源 {}。{}".format(
                _esc(u["data_type_zh"]), _esc(u["data_type"]),
                _esc("、".join(u["sdks"])),
                _esc(u["note"] or "")))
        lines.append("")
    if report["candidates"]:
        names = "、".join(c["name_zh"]
                          for c in report["candidates"])
        lines.append(f"low 候选没进草稿（{names}），确认真接了"
                     "再手动补它的数据类型。")
        lines.append("")
    lines.append("填之前必须自己确认的（包里看不出来，"
                 "工具不替你填）：")
    lines.append("")
    for item in report["needs_confirmation"]:
        lines.append(f"- {_esc(item)}")
    lines.append("")
    return lines


def privacy_to_markdown(matches: list[Match], input_name: str = "",
                        platform: str = "both",
                        warnings: list[str] | None = None) -> str:
    lines = [f"## 隐私标签草稿：{_esc(input_name)}" if input_name
             else "## 隐私标签草稿", ""]
    lines.append("按检出 SDK 在数据集里登记的 data_types 映射"
                 "的。指纹和数据类型都来自各家公开文档、没逐个"
                 "实测验证，映射是草稿不是结论，填进商店后台"
                 "之前逐项对一遍。")
    lines.append("")
    platforms = _PLATFORMS if platform == "both" else (platform,)
    for p in platforms:
        lines += _report_markdown(build_privacy_report(matches, p))
    for w in warnings or []:
        lines.append(f"> ⚠️ {_esc(w)}")
    return "\n".join(lines).rstrip() + "\n"
