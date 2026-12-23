"""数据集反查：一个 SDK 在各平台叫啥、靠什么指纹认。

为什么要这个：别名表散在 ios/gradle/crossplat/harmony/
unity 五个模块里，数据集本身在 data/sdks.json。想确认
「极光在 iOS 清单里叫啥、Flutter 包名是啥、鸿蒙靠哪个
品牌词认、哪些面根本认不出它」，以前得翻源码。接 SDK
之前查覆盖、申报时查厂商/用途/隐私链接、扫不到时查
是不是压根没登记别名，都用得上。

    cn-sdk-atlas show jpush
    cn-sdk-atlas show Bugly          # 别名也能查
    cn-sdk-atlas show 极光推送
    cn-sdk-atlas list --search 友盟
    cn-sdk-atlas list --category push --data-type location

丑话照旧：没登记别名的面就是认不出，show 里明说，
不装全覆盖。弱证据别名（UMCommon、友盟 common 那种
共用基础库）标出来，单独出现只给 medium。
"""

import json
import re

from .crossplat import _NPM_ALIASES, _PUB_ALIASES
from .detector import DATA_TYPE_ZH, _esc
from .gradle import _COORDS, _PLUGIN_IDS
from .harmony import _BRAND_TOKENS
from .ios import _ALIASES as _IOS_ALIASES
from .ios import _REPO_ALIASES
from .unity import _COMBOS as _UNITY_COMBOS

_SCOPE_ZH = {
    "sdk": "SDK 专属政策页",
    "portal": "厂商隐私门户，非 SDK 专属页，请核实",
    "none": "还没核实到链接，待补充",
}


def sdk_aliases(sdk_id: str, sdk: dict | None = None) -> dict:
    """一个 SDK 在各依赖清单里的登记名。
    -> {平台: [(名字, 弱证据?)]}，没登记的平台是空列表。"""
    ios = [(name, weak) for name, (sid, weak)
           in _IOS_ALIASES.items() if sid == sdk_id]
    ios += [(repo, weak) for repo, (sid, weak)
            in _REPO_ALIASES.items() if sid == sdk_id]
    gradle = [(coord, weak) for coord, hits in _COORDS.items()
              for sid, weak in hits if sid == sdk_id]
    gradle_plugin = [(pid, weak)
                     for pid, hits in _PLUGIN_IDS.items()
                     for sid, weak in hits if sid == sdk_id]
    pub = [(name, weak) for name, (sid, weak)
           in _PUB_ALIASES.items() if sid == sdk_id]
    npm = [(name, weak) for name, (sid, weak)
           in _NPM_ALIASES.items() if sid == sdk_id]
    harmony = [(token, False) for token, sid
               in _BRAND_TOKENS.items() if sid == sdk_id]
    unity = [("+".join(sorted(combo)), False)
             for combo, sid in _UNITY_COMBOS if sid == sdk_id]
    unity += [(token, False) for token, sid
              in _BRAND_TOKENS.items() if sid == sdk_id]
    # 桌面没有精确别名表，跟 unity 同一套品牌词/组合
    desktop = [(token, False) for token, sid
               in _BRAND_TOKENS.items() if sid == sdk_id]
    desktop += [("+".join(sorted(combo)), False)
                for combo, sid in _UNITY_COMBOS
                if sid == sdk_id]
    web = [(h, False) for h in (sdk or {}).get("web_hosts", [])]
    return {"ios": sorted(ios), "gradle": sorted(gradle),
            "gradle-plugin": sorted(gradle_plugin),
            "pub": sorted(pub), "npm": sorted(npm),
            "harmony": sorted(harmony),
            "unity": sorted(set(unity)),
            "desktop": sorted(set(desktop)),
            "web": sorted(web)}


def _norm(text: str) -> str:
    return re.sub(r"[-_.\s/]+", "", text).lower()


def find_sdks(sdks: list[dict], query: str) -> list[dict]:
    """按 id/中英文名/厂商/别名/包名前缀/.so/meta-key 找。
    精确命中的排前面，子串命中的在后。"""
    q = query.strip()
    if not q:
        return []
    q_low, q_norm = q.lower(), _norm(q)
    exact, partial = [], []
    for s in sdks:
        aliases = [name for names in
                   sdk_aliases(s["id"], s).values()
                   for name, _ in names]
        fields = [s["id"], s["name_zh"], s["name_en"],
                  s["vendor"]] + aliases \
            + s["package_prefixes"] + s["so_files"] \
            + s["meta_data_keys"] + s.get("web_hosts", [])
        if any(q_low == f.lower() or q_norm == _norm(f)
               for f in fields):
            exact.append(s)
        elif any(q_low in f.lower() or q_norm in _norm(f)
                 for f in fields):
            partial.append(s)
    key = lambda s: (s["category"], s["id"])  # noqa: E731
    return sorted(exact, key=key) + sorted(partial, key=key)


def _shared_meta(sdks, sdk) -> dict:
    """这个 SDK 的 meta-key 里哪些是跟兄弟共用的。"""
    owners: dict[str, list[str]] = {}
    for s in sdks:
        for k in s["meta_data_keys"]:
            owners.setdefault(k, []).append(s["id"])
    return {k: [i for i in owners[k] if i != sdk["id"]]
            for k in sdk["meta_data_keys"]
            if len(owners.get(k, [])) > 1}


def coverage(sdk: dict, aliases: dict | None = None) -> dict:
    """每个扫描面能不能认出这个 SDK，靠什么。
    没登记别名的面明说认不出，不装全覆盖。"""
    aliases = aliases if aliases is not None \
        else sdk_aliases(sdk["id"], sdk)
    apk_bits = []
    if sdk["package_prefixes"]:
        apk_bits.append("包名 " + "、".join(
            sdk["package_prefixes"]))
    if sdk["so_files"]:
        apk_bits.append(".so " + "、".join(sdk["so_files"]))
    if sdk["meta_data_keys"]:
        apk_bits.append("meta-key " + "、".join(
            sdk["meta_data_keys"]))
    return {
        "apk/aab/aar": "；".join(apk_bits) or "没登记指纹，认不出",
        "ios 清单/ipa": "、".join(
            n for n, _ in aliases["ios"])
            + "（Podfile/Package.swift/Cartfile/project.pbxproj 声明版同名认）"
            if aliases["ios"]
            else "没登记 pod/SPM 别名，清单和 framework 都认不出",
        "gradle/maven/bazel": ("、".join(
            n for n, _ in aliases["gradle"])
            or "没登记精确坐标；groupId 正好是包名前缀"
               "（或在它底下）时靠前缀规则认")
            + ("；插件声明 " + "、".join(
                n for n, _ in aliases.get("gradle-plugin", []))
               + "（plugins {}/apply plugin/catalog [plugins]，"
                 "单独只给 medium）"
               if aliases.get("gradle-plugin") else ""),
        "flutter pub": "、".join(
            n for n, _ in aliases["pub"])
            or "没登记 pub 包名，pubspec 认不出",
        "npm/rn": "、".join(n for n, _ in aliases["npm"])
            or "没登记 npm 包名，package.json 认不出",
        "鸿蒙 ohpm": "品牌词 " + "、".join(
            n for n, _ in aliases["harmony"])
            if aliases["harmony"]
            else "没登记品牌词，oh-package 认不出"
                 "（hap 本体靠 .so/abc 字符串）",
        "unity upm/edm4u": "品牌词/组合 " + "、".join(
            n for n, _ in aliases["unity"])
            if aliases["unity"]
            else "没登记品牌词，UPM 包名认不出"
                 "（EDM4U 坐标/pod 名照上面两张表）",
        "桌面 nuget/vcpkg/conan": "品牌词/组合 " + "、".join(
            n for n, _ in aliases["desktop"])
            + "（包名带独立词段才 high，子串沾边 medium；"
              "服务端 API 客户端也会命中，自己分）"
            if aliases["desktop"]
            else "没登记品牌词，.csproj/vcpkg.json/"
                 "conanfile 认不出",
        "androidmanifest 源码": "组件类名靠包名前缀认："
            + "、".join(sdk["package_prefixes"])
            + "；meta-key " + "、".join(sdk["meta_data_keys"])
            + "（依赖库合并进来的组件不在源码这份里）"
            if sdk["package_prefixes"] or sdk["meta_data_keys"]
            else "没登记包名前缀/meta-key，源码 manifest 里认不出",
        "r8 mapping/seeds": "原始类名靠包名前缀认："
            + "、".join(sdk["package_prefixes"])
            + "（-keep 保住原名的类不在 mapping 里）"
            if sdk["package_prefixes"]
            else "没登记包名前缀，mapping/seeds 里也认不出",
        "网页/H5 脚本": "脚本域名 " + "、".join(
            n for n, _ in aliases.get("web", []))
            + "（证据只留 host+path，query 里的 id/key "
              "不进报告）"
            if aliases.get("web")
            else "没登记网页脚本域名，index.html 里认不出",
        "proguard keep 规则": "包名模式靠包名前缀认："
            + "、".join(sdk["package_prefixes"])
            + "（单独一条只给 medium，规则可能是删 SDK "
              "后剩下的；太宽的规则分不清产品只给 low）"
            if sdk["package_prefixes"]
            else "没登记包名前缀，keep 规则里也认不出",
    }


def show_to_json(sdk: dict, sdks: list[dict]) -> str:
    aliases = sdk_aliases(sdk["id"], sdk)
    payload = {
        **sdk,
        "data_types_zh": [DATA_TYPE_ZH.get(t, t)
                          for t in sdk["data_types"]],
        "aliases": {platform: [
            {"name": name, "weak": weak}
            for name, weak in names]
            for platform, names in aliases.items()},
        "shared_meta_keys": _shared_meta(sdks, sdk),
        "coverage": coverage(sdk, aliases),
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def show_to_markdown(sdk: dict, sdks: list[dict]) -> str:
    aliases = sdk_aliases(sdk["id"], sdk)
    shared = _shared_meta(sdks, sdk)
    types = "、".join(
        f"{t}（{DATA_TYPE_ZH[t]}）" if t in DATA_TYPE_ZH else t
        for t in sdk["data_types"]) or "没登记"
    lines = [
        f"## {_esc(sdk['name_zh'])} ({_esc(sdk['name_en'])})",
        "",
        f"- id：`{_esc(sdk['id'])}`，类别 {sdk['category']}",
        f"- 厂商：{_esc(sdk['vendor'])}",
        f"- 用途：{_esc(sdk['purpose'])}",
        f"- 数据类型：{_esc(types)}",
        "- 隐私链接：{}（{}）".format(
            _esc(sdk["privacy_url"] or "待补充"),
            _SCOPE_ZH.get(sdk["privacy_url_scope"],
                          sdk["privacy_url_scope"])),
        "",
        "### 指纹（apk/aab/aar 本体）",
        "",
        "- 包名前缀：" + ("、".join(
            f"`{_esc(p)}`" for p in sdk["package_prefixes"])
            or "没登记，混淆了就瞎"),
        "- .so：" + ("、".join(
            f"`{_esc(p)}`" for p in sdk["so_files"]) or "没登记"),
        "- meta-key：" + ("、".join(
            f"`{_esc(k)}`" + (
                f"（跟 {'、'.join(shared[k])} 共用，"
                "单独出现分不清）" if k in shared else "")
            for k in sdk["meta_data_keys"]) or "没登记"),
        "",
        "### 各平台登记名 / 覆盖",
        "",
    ]
    weak_note = {
        "ios": aliases["ios"], "gradle": aliases["gradle"],
        "pub": aliases["pub"], "npm": aliases["npm"],
    }
    for surface, basis in coverage(sdk, aliases).items():
        lines.append(f"- {surface}：{_esc(basis)}")
    weak = [(platform, name)
            for platform, names in weak_note.items()
            for name, is_weak in names if is_weak]
    if weak:
        lines.append("")
        lines.append("弱证据别名（共用基础库，单独出现只给 "
                     "medium）：" + "、".join(
                         f"{name}（{platform}）"
                         for platform, name in weak) + "。")
    lines.append("")
    lines.append("> 数据集照公开文档攒的，没逐个实测；"
                 "没登记别名的面扫不到不等于没接。")
    return "\n".join(lines) + "\n"
