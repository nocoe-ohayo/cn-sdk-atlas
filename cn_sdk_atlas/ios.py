"""iOS 依赖清单扫描：Podfile.lock / Package.resolved /
Cartfile.resolved，外加声明版 Podfile / Package.swift /
Cartfile。

为什么要这个：iOS 那边申报第三方 SDK 一样要填清单，但没有
apk 给你扫，工程里现成的就是这三份锁文件。它们是构建系统
解析出来的确切版本，比指纹还硬一点——所以证据里带版本号，
SBOM 里也能正经写 version（apk 扫的还是没有，不编）。

锁文件还没生成（新工程、CI 里 pod install 之前、只拿到
源码没跑过构建）时，声明文件也能扫：Podfile 里 pod 那行、
Package.swift 里 .package 那行、Cartfile 里 github 那行。
声明写的是版本约束不是确切版本，证据里照实写约束，
version 字段只在精确 pin（pod 'X', '1.0.0' / .exact /
Cartfile ==）时才填。传递依赖声明里没有，锁文件才有，
两份都在时扫目录会合并。

丑话一样说前面：锁文件证明「解析到了这个版本」，不证明它
链进了上架的 target。测试 target、macOS target 的依赖也在
里面；反过来手动拖进工程的 .xcframework、本地路径依赖，
清单里根本没有（xcframework 本体现在能单独扫、扫工程
目录时也会合并，见 ipa.py）。还有 mediation adapter 那种套娃（AnyThink
的 GDT adapter pod）这里只认 adapter 自己的名字，被它带进来
的广告 SDK 不会因为 adapter 在就报出来，别指望。

别名表是手攒的 pod 名 / SPM identity / 仓库名，照各家公开
接入文档写的。没把握的名字宁可不写——写错一个，别人工程里
同名的无辜库就被报成国产 SDK。JCore、AMapFoundation、
MOBFoundation 这种共用基础库故意不映射：它在只能说明接了
这家某个 SDK，分不清哪个。UMCommon 例外给了弱证据（它本身
带统计），单独出现只报 medium 候选。
"""

import json
import re
from pathlib import Path

from .detector import (MatchList, ScanResult, _MatchCollector,
                       _Warnings)

LOCKFILE_NAMES = ("Podfile.lock", "Package.resolved", "Cartfile.resolved")
# 声明版：约束不是确切版本，证据和 version 口径见各 parser
MANIFEST_NAMES = ("Podfile", "Package.swift", "Cartfile")

# 清单正常就几十 KB，16MiB 是给异常文件留的顶，别把一个
# 误传的视频读进内存当文本解析
MAX_LOCKFILE_BYTES = 16 * 1024 * 1024
MAX_LOCKFILES_IN_DIR = 20

# pod 名 / SPM identity / 仓库名 -> 数据集 id。
# 匹配时大小写和 - _ . 空格都不敏感（Ads-Global、adsglobal、
# SPM identity 本来就是小写），所以表里按官方写法写就行。
# 值是 (id, 弱证据?)：弱证据单独出现只给 medium，见 UMCommon。
_ALIASES = {
    # 友盟：UMCommon 自带统计，但接推送/分享也会带它进来，
    # 单独出现分不清，给弱证据；UMPush/UMShare 是实锤
    "UMCommon": ("umeng-analytics", True),
    "UMAnalytics": ("umeng-analytics", False),
    "UMPush": ("umeng-push", False),
    "UMShare": ("umeng-share", False),
    "GTSDK": ("getui", False),
    "JPush": ("jpush", False),
    "JAnalytics": ("janalytics", False),
    "JVerification": ("jiguang-verify", False),
    # 穿山甲国内版 Ads-CN、海外版 Ads-Global，Bytedance-UnionAD 是旧名
    "Ads-CN": ("pangle", False),
    "Ads-Global": ("pangle", False),
    "Bytedance-UnionAD": ("pangle", False),
    "GDTMobSDK": ("gdt", False),
    "KSAdSDK": ("kuaishou-ads", False),
    "BaiduMobAdSDK": ("baidu-mobads", False),
    "SigmobAd-iOS": ("sigmob", False),
    "SigmobAd": ("sigmob", False),
    "MintegralAdSDK": ("mintegral", False),
    "AnyThinkSDK": ("topon", False),
    "TradPlusAds": ("tradplus", False),
    "SensorsAnalyticsSDK": ("sensors", False),
    "TalkingData": ("talkingdata", False),
    "TalkingDataSDK": ("talkingdata", False),
    "GrowingAnalytics": ("growingio", False),
    "ZhugeAnalytics": ("zhugeio", False),
    "BaiduMobStat": ("baidu-mobstat", False),
    "Bugly": ("bugly", False),
    "WechatOpenSDK": ("wechat", False),
    "TencentOpenAPI": ("qq-sdk", False),
    "AlipaySDK-iOS": ("alipay", False),
    "AlipaySDK": ("alipay", False),
    "UPPay": ("unionpay", False),
    "BaiduMapKit": ("baidu-map", False),
    "BMKLocationKit": ("baidu-location", False),
    "AMap3DMap": ("amap", False),
    "AMap2DMap": ("amap", False),
    "AMapSearch": ("amap", False),
    "AMapLocation": ("amap-location", False),
    "QMapKit": ("tencent-map", False),
    "TencentMapSDK": ("tencent-map", False),
    "RongCloudIM": ("rongcloud", False),
    "Hyphenate": ("hyphenate", False),
    "HyphenateLite": ("hyphenate", False),
    "EaseIMKit": ("hyphenate", False),
    "NIMSDK": ("netease-nim", False),
    "NIMSDK_LITE": ("netease-nim", False),
    "NIMKit": ("netease-nim", False),
    "TXIMSDK_Plus_iOS": ("tencent-im", False),
    "TXIMSDK_TUIKit_iOS": ("tencent-im", False),
    "AgoraRtcEngine_iOS": ("agora", False),
    "AgoraRtm_iOS": ("agora", False),
    "ZegoExpressEngine": ("zego", False),
    "TXLiteAVSDK_TRTC": ("tencent-trtc", False),
    "AliyunOSSiOS": ("aliyun-oss", False),
    "QCloudCOSXML": ("tencent-cos", False),
    "Qiniu": ("qiniu", False),
    "GT3Captcha": ("geetest", False),
    "GT4Captcha": ("geetest", False),
    "NTESVerifyCode": ("netease-yidun", False),
    "ShanYanSDK": ("shanyan", False),
    "CLShanYanSDK": ("shanyan", False),
    "iflyMSC": ("iflytek", False),
    "BaiduSpeech": ("baidu-speech", False),
    "ShareSDK3": ("mob-sharesdk", False),
    "ShareSDK": ("mob-sharesdk", False),
    "SecVerify": ("mob-secverify", False),
    "Weibo_SDK": ("weibo-sdk", False),
    "SMAntiFraud": ("shumei", False),
    "TPNS-iOS": ("tpns", False),
    "TPNS": ("tpns", False),
}

# SPM/Carthage 里仓库名和 pod 名对不上的，靠 owner/repo 认。
# 只写有把握的，写错就是把别人的仓库报成国产 SDK。
_REPO_ALIASES = {
    "sensorsdata/sa-sdk-ios": ("sensors", False),
    "rongcloud/rongcloud-im-ios-sdk": ("rongcloud", False),
}


def _norm(name: str) -> str:
    return re.sub(r"[-_.\s]+", "", name).lower()


_ALIAS_BY_NORM = {_norm(k): v for k, v in _ALIASES.items()}


def _lookup(name: str):
    """名字（可带 /子规格）-> (sdk id, 弱证据?) 或 None。"""
    root = name.split("/", 1)[0].strip()
    return _ALIAS_BY_NORM.get(_norm(root))


def _lookup_repo(owner_repo: str):
    hit = _REPO_ALIASES.get(owner_repo.lower())
    if hit:
        return hit
    return _lookup(owner_repo.rsplit("/", 1)[-1])


class _Collector(_MatchCollector):
    """iOS 这边的 add 收的是 (id, 弱证据?) 元组，见 _ALIASES。"""

    def add(self, hit, evidence: str, version: str | None):
        # hit 是 (id, 弱证据?) 元组；目录合并扫时 Gradle 那边
        # 直接传 id 字符串进来，两种都认
        if hit:
            super().add(hit[0] if isinstance(hit, tuple) else hit,
                        evidence, version)


def _read_lockfile(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_LOCKFILE_BYTES:
        raise ValueError(
            f"{path.name} is {size} bytes, too big for a lockfile "
            f"(cap {MAX_LOCKFILE_BYTES}); refusing to parse")
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # 清单里混了非 utf-8 字节就不是正经清单，别 replace
        # 之后把乱码当名字匹配
        raise ValueError(f"{path.name}: not valid UTF-8 text, "
                         "doesn't look like a lockfile") from None


# Podfile.lock 的 PODS 段：顶层条目 2 空格缩进，
# 子规格和它的依赖 4 空格。只认顶层，子规格的根 pod
# 本来就会以顶层条目出现（或本身就是顶层条目带 /子规格）。
_POD_LINE = re.compile(r"^  - (.+?) \(([^)]+)\)(:)?\s*$")
_POD_DEP_LINE = re.compile(r"^  - ([^(\s]+)")


def _parse_podfile(text: str, col: _Collector, name: str):
    lines = text.splitlines()
    sections: dict[str, list[str]] = {}
    current = None
    for line in lines:
        if line and not line[0].isspace() and line.rstrip().endswith(":"):
            current = line.rstrip()[:-1]
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    if "PODS" not in sections:
        raise ValueError(
            f"{name}: no PODS section, doesn't look like Podfile.lock")
    # DEPENDENCIES 是 Podfile 里直接写的，标出来：直接依赖和
    # 被别人带进来的传递依赖，申报时心里有数程度不一样
    direct = set()
    for line in sections.get("DEPENDENCIES", []):
        m = _POD_DEP_LINE.match(line)
        if m:
            direct.add(_norm(m.group(1).split("/", 1)[0]))
    for line in sections["PODS"]:
        m = _POD_LINE.match(line)
        if not m:
            continue
        pod, version = m.group(1), m.group(2)
        hit = _lookup(pod)
        if not hit:
            continue
        kind = "pod-shared" if hit[1] else "pod"
        ev = f"{kind}:{pod}@{version}"
        if _norm(pod.split("/", 1)[0]) in direct:
            ev += " (direct)"
        col.add(hit, ev, version)


def _parse_package_resolved(text: str, col: _Collector, name: str):
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{name}: not valid JSON ({e}), "
                         "doesn't look like Package.resolved") from None
    pins = None
    if isinstance(doc, dict):
        if isinstance(doc.get("pins"), list):
            pins = doc["pins"]                    # v2 / v3
        elif isinstance(doc.get("object"), dict) \
                and isinstance(doc["object"].get("pins"), list):
            pins = doc["object"]["pins"]          # v1
    if pins is None:
        raise ValueError(f"{name}: no pins list, "
                         "doesn't look like Package.resolved")
    for pin in pins:
        if not isinstance(pin, dict):
            continue
        identity = pin.get("identity") or pin.get("package") or ""
        location = pin.get("location") or pin.get("repositoryURL") or ""
        state = pin.get("state") if isinstance(pin.get("state"), dict) \
            else {}
        version = state.get("version") or None
        hit = _lookup(identity) if identity else None
        if not hit and location:
            # location 形如 https://github.com/owner/repo(.git)
            path = re.sub(r"\.git/?$", "", location.rstrip("/"))
            parts = [p for p in path.split("/") if p]
            if len(parts) >= 2:
                hit = _lookup_repo("/".join(parts[-2:]))
        if not hit:
            continue
        label = identity or location.rsplit("/", 1)[-1]
        if version:
            ev = f"spm:{label}@{version}"
        elif state.get("branch"):
            ev = f"spm:{label}@branch:{state['branch']}"
        elif state.get("revision"):
            ev = f"spm:{label}@rev:{str(state['revision'])[:12]}"
        else:
            ev = f"spm:{label}"
        col.add(hit, ev, version if isinstance(version, str) else None)


_CARTFILE_LINE = re.compile(
    r'^(github|git|binary)\s+"([^"]+)"(?:\s+"([^"]*)")?\s*$')


def _parse_cartfile(text: str, col: _Collector, name: str):
    parsed = skipped = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _CARTFILE_LINE.match(line)
        if not m:
            skipped += 1
            continue
        parsed += 1
        source, target, version = m.group(1), m.group(2), m.group(3)
        if source == "github":
            hit = _lookup_repo(target)
            label = target
        elif source == "git":
            path = re.sub(r"\.git/?$", "", target.rstrip("/"))
            parts = [p for p in path.split("/") if p]
            hit = _lookup_repo("/".join(parts[-2:])) \
                if len(parts) >= 2 else None
            label = "/".join(parts[-2:]) if len(parts) >= 2 else target
        else:  # binary: URL 指向一个 JSON，文件名常就是 SDK 名
            stem = target.rstrip("/").rsplit("/", 1)[-1]
            stem = re.sub(r"\.(json|zip)$", "", stem, flags=re.I)
            hit = _lookup(stem)
            label = stem
        if hit:
            ev = f"carthage:{label}" + (f"@{version}" if version else "")
            col.add(hit, ev, version or None)
    if parsed == 0:
        raise ValueError(f"{name}: no github/git/binary lines, "
                         "doesn't look like Cartfile.resolved")
    if skipped:
        col.warnings.append(
            f"{name}: {skipped} 行认不出来已跳过，"
            "清单可能不完整。unparsed lines skipped")


# ---- Podfile：声明，版本是约束 ----
# pod 'JPush', '~> 5.0' / pod 'UMShare/Social/WeChat' /
# pod 'Bugly', :path => '../Bugly'（本地 pod 名字照样认，
# 这正是锁文件里只有名字、清单扫不到的那种，声明里反而
# 写得明明白白）。test target 里的 pod 只给 medium，
# 跟 gradle testImplementation 一个口径。
_POD_DECL = re.compile(r"^\s*pod\s+(['\"])(.+?)\1\s*(?:,(.*))?$")
_TARGET_DECL = re.compile(
    r"^\s*(?:abstract_)?target\s+(['\"])(.+?)\1\s+do\b")
_BLOCK_OPEN = re.compile(
    r"^\s*(?:post_install|pre_install|def|if|unless|case|"
    r"begin|while|until|for)\b")
_VERSION_SPEC = re.compile(
    r"(['\"])\s*(~>|>=|<=|>|<|=)?\s*"
    r"([0-9][0-9A-Za-z.\-+]*)\s*\1")
_POD_OPTION = re.compile(
    r"(?::(git|path|podspec|tag|branch|commit)\s*=>|"
    r"\b(git|path|podspec|tag|branch|commit):)\s*"
    r"(['\"])(.+?)\3")


def _strip_comment(line: str, marker: str) -> str:
    """去掉引号外的注释。Podfile 的 #、Package.swift 的 //，
    字符串里带 marker 的（URL 里的 //）不能误伤。"""
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif line.startswith(marker, i):
            return line[:i]
        i += 1
    return line


def _parse_podfile_decl(text: str, col: _Collector, name: str):
    # 续行：pod 'X', 换行 :git => ...，逗号结尾的拼回去
    raw_lines = [_strip_comment(ln, "#")
                 for ln in text.splitlines()]
    lines: list[str] = []
    for ln in raw_lines:
        if lines and lines[-1].rstrip().endswith(","):
            lines[-1] += " " + ln.strip()
        else:
            lines.append(ln)
    stack: list[str | None] = []
    pods = unparsed = 0
    markers = 0
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if re.match(r"(platform|source|use_frameworks|"
                    r"use_modular_headers|install!|plugin|"
                    r"inhibit_all_warnings|workspace)\b",
                    stripped):
            markers += 1
            continue
        m = _TARGET_DECL.match(line)
        if m:
            stack.append(m.group(2))
            markers += 1
            continue
        if stripped == "end" or stripped.startswith("end "):
            if stack:
                stack.pop()
            continue
        m = _POD_DECL.match(line)
        if m:
            pods += 1
            pod, rest = m.group(2), m.group(3) or ""
            hit = _lookup(pod)
            if not hit:
                continue
            in_test = any(t and re.search(r"test|spec", t, re.I)
                          for t in stack)
            constraint = None
            version = None
            vm = _VERSION_SPEC.search(rest)
            if vm:
                op = vm.group(2) or "="
                constraint = f"@{op}{vm.group(3)}" \
                    if op != "=" else f"@{vm.group(3)}"
                if op == "=":
                    version = vm.group(3)
            suffix = ""
            for om in _POD_OPTION.finditer(rest):
                opt = om.group(1) or om.group(2)
                val = om.group(4)
                if opt == "path":
                    suffix = " (path)"
                elif opt in ("tag", "branch", "commit"):
                    # tag/branch 不是确切版本，照实标，
                    # version 留空
                    constraint = f"@{opt}:{val}"
                # git/podspec 的 URL 不进证据：里面可能
                # 塞着 token，抄进申报表等于帮人泄密
            if in_test:
                kind = "podfile-test"
                suffix += " (test target)"
            elif hit[1]:
                kind = "podfile-shared"
            else:
                kind = "podfile"
            col.add(hit, f"{kind}:{pod}{constraint or ''}"
                    f"{suffix}", version)
            continue
        if re.match(r"pod\b", stripped):
            unparsed += 1  # pod 变量之类，认不出
            continue
        if _BLOCK_OPEN.match(line) \
                and not stripped.endswith("end"):
            stack.append(None)
    if pods == 0 and markers == 0:
        raise ValueError(
            f"{name}: no pod/target/platform lines, "
            "doesn't look like a Podfile")
    if unparsed:
        col.warnings.append(
            f"{name}：{unparsed} 行 pod 声明认不出来"
            "（变量拼的名字？）已跳过，清单可能不完整。"
            "unparsed pod lines skipped")


# ---- Package.swift：.package 声明 ----
# .package(url: "https://github.com/owner/repo.git",
#          from: "1.0.0") 这种。URL 只取 owner/repo 进
# 证据，整串不抄——私有仓库 URL 里可能带 token。
_PKG_CALL = re.compile(r"\.package\s*\(")
_SWIFT_STR = re.compile(r'"([^"]*)"')


def _swift_arg(body: str, key: str) -> str | None:
    m = re.search(rf"\b{key}:\s*\"([^\"]*)\"", body)
    return m.group(1) if m else None


def _parse_package_swift(text: str, col: _Collector,
                         name: str):
    cleaned = "\n".join(_strip_comment(ln, "//")
                        for ln in text.splitlines())
    bodies = []
    for m in _PKG_CALL.finditer(cleaned):
        depth, i = 1, m.end()
        while i < len(cleaned) and depth:
            if cleaned[i] == "(":
                depth += 1
            elif cleaned[i] == ")":
                depth -= 1
            i += 1
        if depth == 0:
            bodies.append(cleaned[m.end():i - 1])
    if not bodies and "swift-tools-version" not in text \
            and "Package(" not in cleaned:
        raise ValueError(
            f"{name}: no .package(...) declarations, "
            "doesn't look like Package.swift")
    local_unmatched = 0
    for body in bodies:
        url = _swift_arg(body, "url")
        pkg_name = _swift_arg(body, "name")
        path = _swift_arg(body, "path")
        constraint, version = "", None
        exact = _swift_arg(body, "exact")
        frm = _swift_arg(body, "from")
        branch = _swift_arg(body, "branch")
        revision = _swift_arg(body, "revision")
        rng = re.search(r'"([^"]+)"\s*\.\.<\s*"([^"]+)"', body)
        if exact:
            constraint, version = f"@{exact}", exact
        elif frm:
            kind_req = "upToNextMinor" \
                if ".upToNextMinor" in body else "from"
            constraint = f"@{kind_req}:{frm}"
        elif branch:
            constraint = f"@branch:{branch}"
        elif revision:
            constraint = f"@rev:{revision[:12]}"
        elif rng:
            constraint = f"@>={rng.group(1)},<{rng.group(2)}"
        hit, label = None, None
        if url:
            p = re.sub(r"\.git/?$", "", url.rstrip("/"))
            parts = [x for x in p.split("/") if x]
            if len(parts) >= 2:
                label = "/".join(parts[-2:])
                hit = _lookup_repo(label)
            if not hit and pkg_name:
                hit, label = _lookup(pkg_name), pkg_name
        elif path:
            label = path.rstrip("/").rsplit("/", 1)[-1]
            hit = _lookup(label)
            constraint += " (path)"
            if not hit:
                local_unmatched += 1
        elif pkg_name:
            hit, label = _lookup(pkg_name), pkg_name
        if hit:
            kind = "package-swift-shared" if hit[1] \
                else "package-swift"
            col.add(hit, f"{kind}:{label}{constraint}",
                    version)
    if local_unmatched:
        col.warnings.append(
            f"{name}：{local_unmatched} 个本地 path 依赖"
            "名字对不上数据集，认不出来——本地包里可能"
            "就是手动拖的 SDK，自己核对。")


# ---- Cartfile：声明，约束没引号 ----
# github "owner/repo" ~> 1.0 / git "https://..." "branch" /
# binary "https://.../Name.json" ~> 1.0
_CARTFILE_DECL = re.compile(
    r'^(github|git|binary)\s+"([^"]+)"'
    r'(?:\s+(~>|>=|<=|>|<|==)\s*"?([0-9][\w.\-+]*)"?'
    r'|\s+"([^"]+)")?\s*$')


def _parse_cartfile_decl(text: str, col: _Collector,
                         name: str):
    parsed = skipped = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _CARTFILE_DECL.match(line)
        if not m:
            skipped += 1
            continue
        parsed += 1
        source, target = m.group(1), m.group(2)
        op, ver, quoted = m.group(3), m.group(4), m.group(5)
        constraint, version = "", None
        if op and ver:
            constraint = f"@{op}{ver}"
            if op == "==":
                version = ver
        elif quoted:
            constraint = f"@{quoted}"
        if source == "github":
            hit, label = _lookup_repo(target), target
        elif source == "git":
            p = re.sub(r"\.git/?$", "", target.rstrip("/"))
            parts = [x for x in p.split("/") if x]
            label = "/".join(parts[-2:]) \
                if len(parts) >= 2 else target
            hit = _lookup_repo(label) if len(parts) >= 2 \
                else None
        else:
            stem = target.rstrip("/").rsplit("/", 1)[-1]
            stem = re.sub(r"\.(json|zip)$", "", stem,
                          flags=re.I)
            hit, label = _lookup(stem), stem
        if hit:
            kind = "cartfile-shared" if hit[1] else "cartfile"
            col.add(hit, f"{kind}:{label}{constraint}",
                    version)
    if parsed == 0:
        raise ValueError(
            f"{name}: no github/git/binary lines, "
            "doesn't look like a Cartfile")
    if skipped:
        col.warnings.append(
            f"{name}: {skipped} 行认不出来已跳过，"
            "清单可能不完整。unparsed lines skipped")


_PARSERS = {
    "Podfile.lock": _parse_podfile,
    "Package.resolved": _parse_package_resolved,
    "Cartfile.resolved": _parse_cartfile,
    "Podfile": _parse_podfile_decl,
    "Package.swift": _parse_package_swift,
    "Cartfile": _parse_cartfile_decl,
}


def lockfile_kind(path: str | Path) -> str | None:
    """靠文件名认清单种类，认不出返回 None。"""
    return Path(path).name if Path(path).name in _PARSERS else None


def _sniff_kind(path: Path) -> str | None:
    """文件名对不上时靠内容认：改过名的清单也该能扫，
    但 zip（apk）别误认，先看魔数。"""
    try:
        with open(path, "rb") as f:
            head = f.read(65536)
    except OSError:
        return None
    if head.startswith(b"PK\x03\x04"):
        return None
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        return None
    stripped = text.lstrip()
    if stripped.startswith("{") and '"pins"' in text:
        return "Package.resolved"
    if re.search(r"^PODS:\s*$", text, re.M) \
            and re.search(r"^DEPENDENCIES:\s*$", text, re.M):
        return "Podfile.lock"
    if "swift-tools-version" in text \
            or re.search(r"\.package\s*\(\s*(url|path|name):",
                         text):
        return "Package.swift"
    if re.search(r"^\s*pod\s+['\"]", text, re.M) and \
            re.search(r"^\s*(platform|target|source|"
                      r"use_frameworks)\b", text, re.M):
        return "Podfile"
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if lines and all(_CARTFILE_LINE.match(ln) for ln in lines):
        return "Cartfile.resolved"
    if lines and all(_CARTFILE_DECL.match(ln)
                     for ln in lines):
        # 带 ~>/>= 约束的是声明版；裸 github 行两边都像，
        # 上面 resolved 先认了，这里只剩声明长相的
        return "Cartfile"
    return None


def find_lockfiles(directory: str | Path) -> list[Path]:
    """目录里找 iOS 清单，锁文件和声明版都找，合并扫。
    Package.resolved 常埋在 *.xcworkspace/xcshareddata/
    swiftpm/ 底下，所以往下找几层；Pods/.build/DerivedData
    里的是生成物，跳过，扫了只会重复报。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"Pods", ".build", "DerivedData", "node_modules", ".git"}
    stack = [(root, 0)]
    visited = 0
    while stack:
        cur, depth = stack.pop()
        visited += 1
        if visited > 5000:
            break  # 拿 home 目录当工程扫也不该把整棵树走完
        try:
            entries = sorted(cur.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_dir() and not e.is_symlink():
                if e.name not in skip and depth < 4:
                    stack.append((e, depth + 1))
            elif e.is_file() and e.name in _PARSERS:
                found.append(e)
    return sorted(found)


def scan_lockfile_detailed(path: str | Path,
                           sdks: list[dict]) -> ScanResult:
    """扫一份 iOS 依赖清单。种类靠文件名认，改过名靠内容认；
    都认不出、或内容根本不像清单，抛 ValueError，别静默报空。"""
    p = Path(path)
    kind = lockfile_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not a Podfile(.lock) / "
            "Package.resolved / Package.swift / "
            "Cartfile(.resolved) (by name or content)")
    col = _Collector(sdks)
    _PARSERS[kind](_read_lockfile(p), col, p.name)
    return col.result()


def scan_lockfile(path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_lockfile_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)


def scan_any_detailed(path: str | Path, sdks: list[dict],
                      collect_domains: bool = False) -> ScanResult:
    """scan 的统一入口：目录就合并扫里面的依赖清单（iOS 的
    Podfile.lock 那套 + Android 的 gradle.lockfile /
    build.gradle / settings.gradle / libs.versions.toml /
    pom.xml）再加上
    本地本体（Android 的 .aar/.jar、iOS 手动拖的
    .xcframework/.framework，清单里只有文件名/根本不在
    清单里，打开看才知道），跨端工程一次扫完；
    清单文件扫清单，本地库/ipa 扫本体，其余按 APK/AAB 扫。"""
    from .archive import (MAX_ARCHIVES_IN_DIR, archive_kind,
                          find_archives, merge_results,
                          scan_archive_detailed)
    from .archive import _sniff_kind as _archive_sniff
    from .detector import scan_apk_detailed
    from .gradle import (_DepCollector, _gradle_properties,
                         _parse_build_gradle, _read_dep_file,
                         dep_file_kind, find_dep_files,
                         scan_dep_file_detailed)
    from .gradle import _PARSERS as _DEP_PARSERS
    from .gradle import _sniff_kind as _dep_sniff
    from .gradle import MAX_DEP_FILES_IN_DIR
    from .ipa import (MAX_IOS_BUNDLES_IN_DIR, find_ios_binaries,
                      ios_binary_kind, scan_ios_binary_detailed)
    from .ipa import _sniff_kind as _iosbin_sniff
    from .crossplat import (MAX_CROSS_FILES_IN_DIR, _CrossCollector,
                            _PARSERS as _CROSS_PARSERS,
                            _read_cross_file, cross_file_kind,
                            find_cross_files,
                            scan_cross_file_detailed)
    from .crossplat import _sniff_kind as _cross_sniff
    from .harmony import (MAX_HARMONY_IN_DIR, _OhpmCollector,
                          _PARSERS as _OH_PARSERS, _read_oh_package,
                          find_harmony_files, harmony_file_kind,
                          scan_harmony_detailed)
    from .harmony import _sniff_kind as _harmony_sniff
    from .unity import (MAX_UNITY_IN_DIR, _PARSERS as _UNITY_PARSERS,
                        _UnityCollector, _read_unity_file,
                        find_unity_files, scan_unity_detailed,
                        unity_file_kind)
    from .unity import _sniff_kind as _unity_sniff
    from .r8mapping import (MAX_KEEP_FILES_IN_DIR,
                            MAX_MAPPING_FILES_IN_DIR,
                            find_keep_files,
                            find_mapping_files, keep_kind,
                            mapping_kind,
                            scan_keep_rules_detailed,
                            scan_mapping_detailed)
    from .r8mapping import _sniff_keep_kind
    from .r8mapping import _sniff_kind as _mapping_sniff
    from .srcmanifest import (MAX_MANIFESTS_IN_DIR,
                              find_manifest_files,
                              manifest_kind,
                              scan_manifest_detailed)
    from .srcmanifest import _sniff_kind as _manifest_sniff
    from .xcodeproj import (MAX_PBXPROJ_IN_DIR,
                            find_pbxproj_files, pbxproj_kind,
                            scan_pbxproj_detailed)
    from .xcodeproj import _sniff_kind as _pbxproj_sniff
    from .bazel import (MAX_BAZEL_FILES_IN_DIR, bazel_kind,
                        find_bazel_files, scan_bazel_detailed)
    from .bazel import _sniff_kind as _bazel_sniff
    from .desktop import (MAX_DESKTOP_IN_DIR, desktop_kind,
                          find_desktop_files,
                          parse_cpm_versions,
                          scan_desktop_detailed)
    from .desktop import _read_desktop_file
    from .desktop import _sniff_kind as _desktop_sniff
    from .websdk import (MAX_WEB_FILES_IN_DIR, find_web_files,
                         scan_web_detailed, web_kind)
    from .websdk import _sniff_web_kind
    p = Path(path)
    if p.is_dir() and p.name.endswith(".xcodeproj") \
            and (p / "project.pbxproj").is_file():
        return scan_pbxproj_detailed(p, sdks)
    if p.is_dir() and (ios_binary_kind(p) in
                       ("xcframework", "framework", "app")
                       or _iosbin_sniff(p)):
        # 直接扫一个 bundle 目录，别把它当工程目录去里面
        # 找锁文件（里面没有，只会报错）
        return scan_ios_binary_detailed(p, sdks)
    if p.is_dir():
        ios_files = find_lockfiles(p)
        dep_files = find_dep_files(p)
        cross_files = find_cross_files(p)
        harmony_files = find_harmony_files(p)
        unity_files = find_unity_files(p)
        oh_manifests = [f for f in harmony_files
                        if f.name in _OH_PARSERS]
        har_files = [f for f in harmony_files
                     if f.suffix.lower() == ".har"]
        archives = find_archives(p)
        ios_bundles = find_ios_binaries(p)
        mapping_files = find_mapping_files(p)
        keep_files = find_keep_files(p)
        web_files = find_web_files(p)
        manifest_files = find_manifest_files(p)
        pbxproj_files = find_pbxproj_files(p)
        bazel_files = find_bazel_files(p)
        desktop_files = find_desktop_files(p)
        if unity_files:
            # Unity 工程：Library/Temp 是生成缓存，里面的
            # PackageCache 副本/aar 跟 manifest 重复报；
            # embedded 包的 package.json 归 Unity 那边认，
            # 别再当 npm 清单扫一遍
            def _in_unity_cache(f):
                try:
                    parts = f.relative_to(p).parts
                except ValueError:
                    return False
                return "Library" in parts or "Temp" in parts
            cross_files = [f for f in cross_files
                           if f not in unity_files
                           and not _in_unity_cache(f)]
            archives = [f for f in archives
                        if not _in_unity_cache(f)]
            ios_bundles = [f for f in ios_bundles
                           if not _in_unity_cache(f)]
            mapping_files = [f for f in mapping_files
                             if not _in_unity_cache(f)]
            keep_files = [f for f in keep_files
                          if not _in_unity_cache(f)]
            web_files = [f for f in web_files
                         if not _in_unity_cache(f)]
            manifest_files = [f for f in manifest_files
                              if not _in_unity_cache(f)]
            pbxproj_files = [f for f in pbxproj_files
                             if not _in_unity_cache(f)]
            bazel_files = [f for f in bazel_files
                           if not _in_unity_cache(f)]
            desktop_files = [f for f in desktop_files
                             if not _in_unity_cache(f)]
        if not ios_files and not dep_files and not cross_files \
                and not oh_manifests and not har_files \
                and not unity_files \
                and not archives and not ios_bundles \
                and not mapping_files and not manifest_files \
                and not pbxproj_files and not bazel_files \
                and not desktop_files and not keep_files \
                and not web_files:
            raise ValueError(
                f"{p}: no dependency files found in directory "
                "(Podfile.lock / Package.resolved / "
                "Cartfile.resolved / gradle.lockfile / "
                "build.gradle / settings.gradle / "
                "libs.versions.toml / pom.xml / "
                "pubspec.lock / package.json / yarn.lock / "
                "oh-package.json5 / Unity Packages/"
                "manifest.json / EDM4U *Dependencies.xml / "
                "local .aar/.jar/.xcframework/.framework/.har / "
                "R8 mapping.txt/seeds.txt / "
                "src/**/AndroidManifest.xml / "
                "*.xcodeproj/project.pbxproj / "
                "maven_install.json/MODULE.bazel/WORKSPACE / "
                "*.csproj/packages.lock.json/vcpkg.json/"
                "conanfile.txt / proguard-rules.pro / "
                "index.html)")
        result = None
        if ios_files or dep_files or cross_files or oh_manifests \
                or unity_files:
            col = _Collector(sdks)
            if len(ios_files) > MAX_LOCKFILES_IN_DIR:
                col.warnings.append(
                    f"目录里找到 {len(ios_files)} 份 iOS 清单，只扫前 "
                    f"{MAX_LOCKFILES_IN_DIR} 份，结果可能不完整。")
                ios_files = ios_files[:MAX_LOCKFILES_IN_DIR]
            for f in ios_files:
                _PARSERS[f.name](_read_lockfile(f), col, f.name)
            if dep_files:
                dep_col = _DepCollector(sdks)
                # 两边共用一个 collector，证据/版本合并口径一致
                dep_col.inner = col
                if len(dep_files) > MAX_DEP_FILES_IN_DIR:
                    col.warnings.append(
                        f"目录里找到 {len(dep_files)} 份 Android 依赖文件，"
                        f"只扫前 {MAX_DEP_FILES_IN_DIR} 份，结果可能不完整。")
                    dep_files = dep_files[:MAX_DEP_FILES_IN_DIR]
                has_catalog = any(f.name == "libs.versions.toml"
                                  for f in dep_files)
                if not has_catalog:
                    # settings 里声明了自定义 catalog 也算带上
                    # 了，libs.* 引用不再报未解析
                    for f in dep_files:
                        if f.name.startswith("settings.gradle"):
                            try:
                                if "versionCatalogs" in \
                                        _read_dep_file(f):
                                    has_catalog = True
                            except (OSError, ValueError):
                                pass
                for f in dep_files:
                    text = _read_dep_file(f)
                    if f.name.startswith("settings.gradle"):
                        # 自定义 catalog 路径以 settings 所在
                        # 目录为准
                        _DEP_PARSERS[f.name](text, dep_col,
                                             f.name, f.parent)
                    elif f.name in ("build.gradle",
                                    "build.gradle.kts"):
                        # 变量可能在工程根的 gradle.properties 里，
                        # 也可能在模块自己的，先根后模块
                        variables = _gradle_properties(p)
                        variables.update(_gradle_properties(f.parent))
                        _parse_build_gradle(
                            text, dep_col, f.name, variables,
                            count_catalog_refs=not has_catalog)
                    else:
                        _DEP_PARSERS[f.name](text, dep_col, f.name)
                if cross_files or oh_manifests or unity_files:
                    dep_col.flush_warnings()
                else:
                    result = dep_col.result()
            if cross_files:
                # 跨端清单跟原生清单共用一个 collector，
                # Flutter 工程 android/ 里的 gradle 和根目录
                # pubspec 扫出来是一个结果，不各报一份
                cross_col = _CrossCollector(sdks)
                cross_col.inner = col
                if len(cross_files) > MAX_CROSS_FILES_IN_DIR:
                    col.warnings.append(
                        f"目录里找到 {len(cross_files)} 份跨端清单，"
                        f"只扫前 {MAX_CROSS_FILES_IN_DIR} 份，"
                        "结果可能不完整。")
                    cross_files = cross_files[:MAX_CROSS_FILES_IN_DIR]
                for f in cross_files:
                    _CROSS_PARSERS[f.name](
                        _read_cross_file(f), cross_col, f.name)
                if oh_manifests or unity_files:
                    pass  # result 等后面清单并完再出，collector 共用
                else:
                    result = cross_col.result()
            if oh_manifests:
                oh_col = _OhpmCollector(sdks)
                oh_col.inner = col
                for f in oh_manifests[:MAX_HARMONY_IN_DIR]:
                    _OH_PARSERS[f.name](
                        _read_oh_package(f), oh_col, f.name)
                if len(oh_manifests) > MAX_HARMONY_IN_DIR:
                    col.warnings.append(
                        f"目录里找到 {len(oh_manifests)} 份鸿蒙清单，"
                        f"只扫前 {MAX_HARMONY_IN_DIR} 份，"
                        "结果可能不完整。")
                if not unity_files:
                    result = oh_col.result()
            if unity_files:
                unity_col = _UnityCollector(sdks)
                unity_col.inner = col
                if len(unity_files) > MAX_UNITY_IN_DIR:
                    col.warnings.append(
                        f"目录里找到 {len(unity_files)} 份 Unity "
                        f"依赖文件，只扫前 {MAX_UNITY_IN_DIR} "
                        "份，结果可能不完整。")
                    unity_files = unity_files[:MAX_UNITY_IN_DIR]
                for f in unity_files:
                    _UNITY_PARSERS[unity_file_kind(f)](
                        _read_unity_file(f), unity_col, f.name)
                result = unity_col.result()
            elif not dep_files and not cross_files \
                    and not oh_manifests:
                result = col.result()
        # 本地本体（aar/jar + xcframework/framework）跟清单
        # 合并扫，口径一样：一个坏的不连累整目录、证据带
        # 文件名、版本对不上留空警告。mapping/seeds 也走
        # 这条，证据标父目录名——几份 flavor 的 mapping
        # 全叫 mapping.txt，光标文件名分不清是哪份
        # .NET 集中版本管理：props 里的版本号给没写版本
        # 的 csproj 补上，props 本身不算集成证据（扫到
        # 它时只出警告不报 SDK，见 desktop.py）
        cpm_versions = {}
        for f in desktop_files:
            if f.name == "Directory.Packages.props":
                try:
                    cpm_versions.update(parse_cpm_versions(
                        _read_desktop_file(f), f.name))
                except Exception:
                    pass  # 坏 props 扫到它时自己会报警告

        def _scan_desktop(f, sdks, _cpm=cpm_versions):
            return scan_desktop_detailed(
                f, sdks, cpm_versions=_cpm)

        local = [(f, scan_archive_detailed, "archive", f.name)
                 for f in archives[:MAX_ARCHIVES_IN_DIR]] + \
            [(f, scan_ios_binary_detailed, "iosbin", f.name)
             for f in ios_bundles[:MAX_IOS_BUNDLES_IN_DIR]] + \
            [(f, scan_harmony_detailed, "harmony", f.name)
             for f in har_files[:MAX_HARMONY_IN_DIR]] + \
            [(f, scan_mapping_detailed, "mapping",
              f"{f.parent.name}/{f.name}")
             for f in mapping_files[:MAX_MAPPING_FILES_IN_DIR]] + \
            [(f, scan_manifest_detailed, "manifest",
              f"{f.parent.name}/{f.name}")
             for f in manifest_files[:MAX_MANIFESTS_IN_DIR]] + \
            [(f, scan_pbxproj_detailed, "pbxproj",
              f"{f.parent.name}/{f.name}")
             for f in pbxproj_files[:MAX_PBXPROJ_IN_DIR]] + \
            [(f, scan_bazel_detailed, "bazel", f.name)
             for f in bazel_files[:MAX_BAZEL_FILES_IN_DIR]] + \
            [(f, _scan_desktop, "desktop",
              f"{f.parent.name}/{f.name}")
             for f in desktop_files[:MAX_DESKTOP_IN_DIR]] + \
            [(f, scan_keep_rules_detailed, "keep",
              f"{f.parent.name}/{f.name}")
             for f in keep_files[:MAX_KEEP_FILES_IN_DIR]] + \
            [(f, scan_web_detailed, "web",
              f"{f.parent.name}/{f.name}")
             for f in web_files[:MAX_WEB_FILES_IN_DIR]]
        warns = []
        if mapping_files:
            # build 产物可能是上次构建剩下的，跟当前代码/
            # 要申报的包对不上，合并前先把话说清
            warns.append(
                f"目录里扫了 {min(len(mapping_files), MAX_MAPPING_FILES_IN_DIR)} "
                "份 mapping/seeds（build 产物），可能是旧"
                "构建或别的 flavor 的，跟要申报的包对一下"
                "是不是同一次构建。")
        if len(mapping_files) > MAX_MAPPING_FILES_IN_DIR:
            warns.append(
                f"目录里找到 {len(mapping_files)} 份 "
                f"mapping/seeds，只扫前 "
                f"{MAX_MAPPING_FILES_IN_DIR} 份，"
                "结果可能不完整。")
        if len(bazel_files) > MAX_BAZEL_FILES_IN_DIR:
            warns.append(
                f"目录里找到 {len(bazel_files)} 份 Bazel "
                f"依赖文件，只扫前 {MAX_BAZEL_FILES_IN_DIR} "
                "份，结果可能不完整。")
        if len(web_files) > MAX_WEB_FILES_IN_DIR:
            warns.append(
                f"目录里找到 {len(web_files)} 份网页文件，"
                f"只扫前 {MAX_WEB_FILES_IN_DIR} 份，"
                "结果可能不完整。")
        if len(keep_files) > MAX_KEEP_FILES_IN_DIR:
            warns.append(
                f"目录里找到 {len(keep_files)} 份 keep 规则，"
                f"只扫前 {MAX_KEEP_FILES_IN_DIR} 份，"
                "结果可能不完整。")
        if len(desktop_files) > MAX_DESKTOP_IN_DIR:
            warns.append(
                f"目录里找到 {len(desktop_files)} 份桌面"
                f"依赖文件，只扫前 {MAX_DESKTOP_IN_DIR} "
                "份，结果可能不完整。")
        if len(pbxproj_files) > MAX_PBXPROJ_IN_DIR:
            warns.append(
                f"目录里找到 {len(pbxproj_files)} 份 "
                f"project.pbxproj，只扫前 "
                f"{MAX_PBXPROJ_IN_DIR} 份，结果可能不完整。")
        if len(manifest_files) > MAX_MANIFESTS_IN_DIR:
            warns.append(
                f"目录里找到 {len(manifest_files)} 份源码 "
                f"AndroidManifest.xml，只扫前 "
                f"{MAX_MANIFESTS_IN_DIR} 份，结果可能不完整。")
        if len(archives) > MAX_ARCHIVES_IN_DIR:
            warns.append(
                f"目录里找到 {len(archives)} 个本地 aar/jar，"
                f"只扫前 {MAX_ARCHIVES_IN_DIR} 个，结果可能不完整。")
        if len(ios_bundles) > MAX_IOS_BUNDLES_IN_DIR:
            warns.append(
                f"目录里找到 {len(ios_bundles)} 个本地 "
                f"xcframework/framework，只扫前 "
                f"{MAX_IOS_BUNDLES_IN_DIR} 个，结果可能不完整。")
        for f, scanner, kind, label in local:
            try:
                arc = scanner(f, sdks)
            except Exception as e:
                arc = ScanResult(
                    matches=[],
                    warnings=[f"{label} 扫不了已跳过：{e}"],
                    permissions_known=False, kind=kind)
            for m in arc.matches:
                m.evidence = [f"{ev} ({label})"
                              if not ev.startswith("meta-shared:")
                              else ev for ev in m.evidence]
            result = arc if result is None \
                else merge_results(result, arc)
        if warns and result is not None:
            result.warnings.extend(warns)
        return result
    # 先按文件名/后缀认完，再靠内容嗅探：oh-package.json5
    # 的内容长得像 package.json，嗅探抢先就会认错
    if lockfile_kind(p):
        return scan_lockfile_detailed(p, sdks)
    if dep_file_kind(p):
        return scan_dep_file_detailed(p, sdks)
    if unity_file_kind(p):
        return scan_unity_detailed(p, sdks)
    if cross_file_kind(p):
        return scan_cross_file_detailed(p, sdks)
    if harmony_file_kind(p):
        return scan_harmony_detailed(p, sdks)
    if ios_binary_kind(p):
        return scan_ios_binary_detailed(p, sdks)
    if archive_kind(p):
        return scan_archive_detailed(p, sdks)
    if manifest_kind(p):
        return scan_manifest_detailed(p, sdks)
    if pbxproj_kind(p):
        return scan_pbxproj_detailed(p, sdks)
    if bazel_kind(p):
        return scan_bazel_detailed(p, sdks)
    if desktop_kind(p):
        return scan_desktop_detailed(p, sdks)
    if mapping_kind(p):
        # usage.txt 也在这条：scan_mapping_detailed
        # 会明确拒绝它，别让它掉进 apk 扫描报个怪错
        return scan_mapping_detailed(p, sdks)
    if keep_kind(p):
        return scan_keep_rules_detailed(p, sdks)
    if web_kind(p):
        return scan_web_detailed(p, sdks)
    from .snapshot import (is_snapshot_path, load_snapshot,
                           looks_like_snapshot)
    if is_snapshot_path(p) and looks_like_snapshot(p):
        # 基线快照当通用输入：check/privacy/matrix/sbom
        # 都走这个入口，旧包不用留着也能对账。名字认完
        # 再看它，packages-lock.json 那种清单不会被抢
        return load_snapshot(p, sdks)
    if _sniff_kind(p):
        return scan_lockfile_detailed(p, sdks)
    if _dep_sniff(p):
        return scan_dep_file_detailed(p, sdks)
    if _unity_sniff(p):
        return scan_unity_detailed(p, sdks)
    if _cross_sniff(p):
        return scan_cross_file_detailed(p, sdks)
    if _harmony_sniff(p):
        return scan_harmony_detailed(p, sdks)
    if _iosbin_sniff(p):
        return scan_ios_binary_detailed(p, sdks)
    if _archive_sniff(p):
        return scan_archive_detailed(p, sdks)
    if _mapping_sniff(p):
        return scan_mapping_detailed(p, sdks)
    if _sniff_keep_kind(p):
        return scan_keep_rules_detailed(p, sdks)
    if _sniff_web_kind(p):
        return scan_web_detailed(p, sdks)
    if _manifest_sniff(p):
        return scan_manifest_detailed(p, sdks)
    if _pbxproj_sniff(p):
        return scan_pbxproj_detailed(p, sdks)
    if _bazel_sniff(p):
        return scan_bazel_detailed(p, sdks)
    if _desktop_sniff(p):
        return scan_desktop_detailed(p, sdks)
    return scan_apk_detailed(p, sdks, collect_domains=collect_domains)
