"""Android 依赖清单扫描：gradle.lockfile / build.gradle(.kts) /
settings.gradle(.kts) / libs.versions.toml / pom.xml。

iOS 那边扫锁文件，Android 这边以前只能扫打好的包。工程里
现成的依赖声明其实更早能查：CI 里还没打包就知道新塞了
哪个 SDK，申报表也能提前对。gradle.lockfile 是解析完的
确切版本，最硬；build.gradle / version catalog / pom.xml
是声明，版本可能被冲突解决改掉，证据里照实写声明的那个，
丑话在 README 里说。

坐标怎么认 SDK，两条路。一条是下面手攒的精确坐标表，照
各家公开接入文档写的（友盟、极光、个推、穿山甲、优量汇、
高德、百度地图那批，坐标和包名对不上的只能靠它）。另一条
是 groupId 本身就是数据集里的包名前缀、或在它底下
（com.tencent.bugly:crashreport、com.huawei.hms:push
这种），那是厂商自己的命名空间，不用另攒。没把握的坐标
宁可不写：写错一个，别人工程里同名的无辜库就被报成国产
SDK。JCore、gtc、友盟 asms/utdid 这种共用基础库不映射，
它在只能说明接了这家某个 SDK；友盟 common 例外，它本身
带统计功能，单独出现只给 medium 候选，跟 iOS 的 UMCommon
一个待遇。

构建期用的东西不算集成：buildscript 的 classpath、
kapt/ksp/annotationProcessor、compileOnly（不打包）、
BOM（只管版本不带代码）、*-gradle-plugin 坐标。例外是
插件声明本身：神策/GrowingIO 的无埋点插件、华为
AGConnect、MobSDK 这几家，插件就是接入的一半（Mob 的
依赖干脆是插件按配置块塞进去的，清单里根本没有坐标），
plugins {} / apply plugin / catalog 的 [plugins] 里写了
就报，但只给 medium——插件在构建期跑、apply false 还
只是给子模块备着，单独出现不实锤运行时真装了，版本
也是插件的版本不是 SDK 的，version 字段不填。Mob 插件
分不清接的是 ShareSDK 还是秒验，看同文件 MobSDK {}
里的配置块，两个块都没写就两个都只给 low 候选。
settings.gradle 里 dependencyResolutionManagement 声明
的自定义 version catalog（不叫 libs.versions.toml 的
那种）顺着 from(files(...)) 一起扫。test/debug
配置里声明的照样报，但只给 medium 并标出来——它不进
上架包，申报时得剔，藏起来反而容易漏看。注释掉的依赖
不算，解析前先把注释剥掉。本地 aar/jar（implementation
files(...)、flatDir）清单里只有文件名，这里认不出来，
得打开本体扫，见 archive.py；扫工程目录时两边会合并。
iOS 手动拖的 xcframework 本体能扫，见 ipa.py。
"""

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .detector import MatchList, ScanResult, _MatchCollector, _Warnings

DEP_FILE_NAMES = ("gradle.lockfile", "build.gradle", "build.gradle.kts",
                  "settings.gradle", "settings.gradle.kts",
                  "libs.versions.toml", "pom.xml")

MAX_DEP_FILE_BYTES = 16 * 1024 * 1024
MAX_DEP_FILES_IN_DIR = 40

# 精确坐标 -> [(sdk id, 弱证据?)]。一个坐标带两个 SDK 的
# （高德 3dmap-location-search 合包）两个都报。
# 依据：各厂商公开接入文档里的 Gradle 依赖写法，2026-12 核对。
_COORDS = {
    # 友盟：common 是基础组件库、本身含统计，单独出现分不清
    # 接的是统计还是推送/分享，给弱证据；asms/utdid/link/apm
    # 是共用件，不映射
    "com.umeng.umsdk:analytics": [("umeng-analytics", False)],
    "com.umeng.umsdk:common": [("umeng-analytics", True)],
    "com.umeng.umsdk:push": [("umeng-push", False)],
    "com.umeng.umsdk:share-core": [("umeng-share", False)],
    "com.umeng.umsdk:share-board": [("umeng-share", False)],
    "com.umeng.umsdk:share-wx": [("umeng-share", False)],
    "com.umeng.umsdk:share-qq": [("umeng-share", False)],
    "com.umeng.umsdk:share-sina": [("umeng-share", False)],
    "com.umeng.umsdk:share-alipay": [("umeng-share", False)],
    "com.umeng.umsdk:share-dingding": [("umeng-share", False)],
    # 老坐标（7.5.4 以前 com.umeng.sdk）
    "com.umeng.sdk:analytics": [("umeng-analytics", False)],
    "com.umeng.sdk:common": [("umeng-analytics", True)],
    # 极光：jcore 是三兄弟共用的，不映射
    "cn.jiguang.sdk:jpush": [("jpush", False)],
    "cn.jiguang.sdk:jverification": [("jiguang-verify", False)],
    # 个推：gtc 是核心组件、好几个产品共用，不映射
    "com.getui:gtsdk": [("getui", False)],
    # 穿山甲国内版；mediation-sdk 是 GroMore 融合包、含穿山甲，
    # mediation-*-adapter 只是适配层，没配对应 SDK 不算装了，
    # 不映射（跟 iOS adapter 一个口径）
    "com.pangle.cn:ads-sdk": [("pangle", False)],
    "com.pangle.cn:ads-sdk-pro": [("pangle", False)],
    "com.pangle.cn:mediation-sdk": [("pangle", False)],
    "com.qq.e.union:union": [("gdt", False)],
    # 高德：合包坐标一个 jar 含地图+定位(+搜索)，两个都报
    "com.amap.api:3dmap": [("amap", False)],
    "com.amap.api:map2d": [("amap", False)],
    "com.amap.api:search": [("amap", False)],
    "com.amap.api:location": [("amap-location", False)],
    "com.amap.api:3dmap-location-search": [("amap", False),
                                           ("amap-location", False)],
    "com.amap.api:navi-3dmap": [("amap", False)],
    "com.amap.api:navi-3dmap-location-search": [("amap", False),
                                                ("amap-location", False)],
    # 百度地图组件拆得细，定位组件单独算定位 SDK；
    # NaviTts 是导航语音件，不冒充百度语音
    "com.baidu.lbsyun:BaiduMapSDK_Map": [("baidu-map", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Search": [("baidu-map", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Util": [("baidu-map", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Map-BWNavi": [("baidu-map", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Map-Navi": [("baidu-map", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Map-AllNavi": [("baidu-map", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Panorama": [("baidu-map", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Location": [("baidu-location", False)],
    "com.baidu.lbsyun:BaiduMapSDK_Location_All": [("baidu-location",
                                                   False)],
    # 神策 / GrowingIO（groupId 也在包名前缀底下，写明不靠猜）
    "com.sensorsdata.analytics.android:SensorsAnalyticsSDK":
        [("sensors", False)],
    "com.growingio.android:vds-android-agent": [("growingio", False)],
    "com.growingio.android:autotracker": [("growingio", False)],
    # IM / RTC：融云 rtc_lib 是音视频件，数据集里没有对应条目，
    # 不硬塞进融云 IM
    "cn.rongcloud.sdk:im_lib": [("rongcloud", False)],
    "cn.rongcloud.sdk:im_kit": [("rongcloud", False)],
    "io.hyphenate:hyphenate-chat": [("hyphenate", False)],
    "im.zego:express-video": [("zego", False)],
    # 微博新坐标在 io.github 底下，老坐标 groupId 就是包名前缀
    "io.github.sinaweibosdk:core": [("weibo-sdk", False)],
    # 魅族推送 / 腾讯 COS / 七牛：groupId 跟包名对不上
    "com.meizu.flyme.internet:push-internal": [("meizu-push", False)],
    "com.qcloud.cos:cos-android": [("tencent-cos", False)],
    "com.qcloud.cos:cos-android-lite": [("tencent-cos", False)],
    "com.qcloud.cos:cos-android-nobeacon": [("tencent-cos", False)],
    "com.qcloud.cos:cos-android-lite-nobeacon": [("tencent-cos", False)],
    "com.qiniu:qiniu-android-sdk": [("qiniu", False)],
    # 聚合：TradPlus 的 groupId 带 ad 后缀，跟包名对不上；
    # adapter 件（tradplus-ironsource 那种）只认 tradplus 本体
    "com.tradplusad:tradplus": [("tradplus", False)],
}

# 插件 id -> [(sdk id, 共用分不清?)]。只收接入文档里明说
# 要 apply 的：神策/GrowingIO 无埋点插件、华为 AGConnect
# （读 agconnect-services.json，HMS 那批的标配）、MobSDK
# （依赖是插件按 MobSDK {} 配置块塞的）。没把握的不写，
# 比如 Bugly 的符号表插件 id 各家写法不一，宁可漏。
# 依据：各厂商公开接入文档，2026-12 核对。
_PLUGIN_IDS = {
    "com.sensorsdata.analytics.android": [("sensors", False)],
    "com.growingio.android.autotracker": [("growingio", False)],
    "com.huawei.agconnect": [("huawei-hms", False)],
    # Mob 一个插件管 ShareSDK 和秒验两个产品，配置块
    # 没写明时分不清，两个都给 low 候选不替人猜
    "com.mob.sdk": [("mob-sharesdk", True),
                    ("mob-secverify", True)],
}

# MobSDK {} 里写了哪个配置块就是接了哪个，照 MobTech
# 公开接入文档：ShareSDK { devInfo {...} } / SecVerify {}
_MOB_BLOCKS = {
    "ShareSDK": "mob-sharesdk",
    "SecVerify": "mob-secverify",
}

# 坐标长得像 SDK、其实是构建期/共用件的，groupId 规则
# 命中也得放过：LiteAVSDK_Live/UGC/Player 是直播/短视频/
# 播放器，不是 TRTC，报成 TRTC 是张冠李戴；agcp 是华为
# 构建插件；*-bom 只管版本不带代码。
_SKIP_ARTIFACT = re.compile(
    r"(?i)(^agcp$|-bom$|^bom$|gradle-plugin|android-gradle-plugin)")


def _lookup_coord(group: str, artifact: str, sdks_by_prefix):
    """坐标 -> [(sdk id, 弱证据?)]，认不出返回 []。"""
    if _SKIP_ARTIFACT.search(artifact):
        return []
    hit = _COORDS.get(f"{group}:{artifact}")
    if hit:
        return hit
    if group == "com.tencent.liteav":
        # 只有 TRTC 版才算 TRTC，其余 LiteAV 件数据集里没条目
        return [("tencent-trtc", False)] if "trtc" in artifact.lower() \
            else []
    # groupId 就是包名前缀、或在它底下：厂商自己的命名空间。
    # 反过来 groupId 是前缀的父级时（com.amap.api + location）
    # 拼上 artifact 正好等于前缀也算，拼不上的不猜。
    out = []
    for prefix, sdk_id in sdks_by_prefix:
        if group == prefix or group.startswith(prefix + ".") \
                or f"{group}.{artifact}" == prefix:
            if (sdk_id, False) not in out:
                out.append((sdk_id, False))
    return out


def _prefix_index(sdks):
    return [(p, s["id"]) for s in sdks for p in s["package_prefixes"]]


# 配置名分类。构建期/不打包的直接跳过（classpath、注解
# 处理器、compileOnly）；只进 test/debug 包的标 test。
_SKIP_CONFIG = re.compile(
    r"(?i)^(classpath|kapt|ksp|annotationprocessor|lintchecks"
    r"|provided|providedcompile"
    r"|.*compileonly.*|.*annotationprocessor)$")
_TEST_CONFIG = re.compile(r"(?i)^(test|androidtest|debug)")


def _config_kind(config: str | None) -> str:
    """配置名 -> skip / test / normal。认不出的按 normal：
    flavor 配置（freeImplementation 那种）是真进包的。"""
    if not config:
        return "normal"
    if _SKIP_CONFIG.match(config):
        return "skip"
    if _TEST_CONFIG.match(config):
        return "test"
    return "normal"


# $ 不管在开头还是中间（5.0-$buildNum）都是没解析掉的
# 变量，照实写进证据、version 留空，别把半截变量当确切版本
_DYNAMIC_VERSION = re.compile(
    r"(\+|\*|\[|\]|\(|\)|,|\$|latest\.|SNAPSHOT$)", re.I)


def _exact_version(version: str | None) -> str | None:
    """动态版本（+、latest.integration、区间、没解析掉的
    变量）不是确切版本，version 字段留空，证据里照实写
    声明的样子。"""
    if not version or _DYNAMIC_VERSION.search(version):
        return None
    return version


class _DepCollector:
    """把各清单解析出的坐标攒进 _MatchCollector，
    顺手数动态版本/没解析的引用，结尾汇总警告。"""

    def __init__(self, sdks):
        self.inner = _MatchCollector(sdks)
        self.prefixes = _prefix_index(sdks)
        self.dynamic = 0
        self.unresolved = 0
        # Mob 插件声明和 MobSDK {} 配置块常常不在同一份
        # 文件里（根 build.gradle 声明 apply false、app
        # 模块里写配置块），先攒着，全部文件扫完再定
        # 哪个产品，别一份文件报 low 候选、另一份又确认，
        # 合并后确认的那个还被共用证据拉回 low。
        self.mob_labels: list[str] = []
        self.mob_blocks: set[str] = set()
        self._mob_flushed = False

    @property
    def warnings(self):
        return self.inner.warnings

    def add_coord(self, group, artifact, version, config_kind="normal",
                  source="gradle"):
        if config_kind == "skip":
            return
        hits = _lookup_coord(group, artifact, self.prefixes)
        if not hits:
            return
        exact = _exact_version(version)
        if version and not exact:
            self.dynamic += 1
        label = f"{group}:{artifact}" + (f"@{version}" if version else "")
        for sdk_id, weak in hits:
            if config_kind == "test":
                kind = f"{source}-test"
                ev = f"{kind}:{label} (test/debug)"
            elif weak:
                ev = f"{source}-shared:{label}"
            else:
                ev = f"{source}:{label}"
            self.inner.add(sdk_id, ev, exact)

    def note_mob_blocks(self, text):
        """记下这份文件里 MobSDK {} 写了哪个产品块。
        配置块所在文件未必有插件声明，扫 build/settings
        时都顺手记，定产品时跨文件一起看。"""
        for block, sid in _MOB_BLOCKS.items():
            if re.search(rf"\b{block}\s*\{{", text):
                self.mob_blocks.add(sid)

    def _emit_mob(self, label):
        if self.mob_blocks:
            for sid in _MOB_BLOCKS.values():
                if sid in self.mob_blocks:
                    self.inner.add(
                        sid, f"gradle-plugin:{label}", None)
        else:
            for sid in _MOB_BLOCKS.values():
                self.inner.add(
                    sid, f"gradle-plugin-shared:{label}", None)

    def add_plugin(self, plugin_id, version=None, text=None):
        """插件声明 -> medium 证据（Mob 分不清产品时 low）。
        text 是声明所在文件的全文，Mob 靠它找配置块；
        catalog 里声明的没有配置块上下文，等全部文件
        扫完还没见着配置块才照共用处理。
        插件版本不是 SDK 版本，只进证据不填 version。"""
        hits = _PLUGIN_IDS.get(plugin_id)
        if not hits:
            return
        label = plugin_id + (f"@{version}" if version else "")
        if plugin_id == "com.mob.sdk":
            if text:
                self.note_mob_blocks(text)
            if self._mob_flushed:
                self._emit_mob(label)
            elif label not in self.mob_labels:
                self.mob_labels.append(label)
            return
        for sdk_id, shared in hits:
            kind = "gradle-plugin-shared" if shared \
                else "gradle-plugin"
            self.inner.add(sdk_id, f"{kind}:{label}", None)

    def flush_warnings(self):
        # Mob 证据等全部清单扫完再发（见 __init__），
        # 目录合并时 result 可能由共用 collector 的另一
        # 边出，flush 是两条路都会经过的点
        if not self._mob_flushed:
            self._mob_flushed = True
            for label in self.mob_labels:
                self._emit_mob(label)
        # 目录合并扫时 collector 是共用的，result() 只能调
        # 一次（多版本警告会重复），警告单独刷出来
        if self.dynamic:
            self.warnings.append(
                f"{self.dynamic} 个 SDK 依赖用了动态版本"
                "（+ / latest / 区间 / 变量），清单里没有确切"
                "版本号，version 字段留空；要确切版本扫 "
                "锁文件/钉版文件。")
        if self.unresolved:
            self.warnings.append(
                f"{self.unresolved} 处依赖引用没解析出来"
                "（version catalog 的 libs.* 引用、没找到的变量、"
                "拼的列表），结果可能不完整；扫整个工程目录"
                "能把相关清单一起带上。")

    def result(self) -> ScanResult:
        self.flush_warnings()
        return self.inner.result()


def _read_dep_file(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_DEP_FILE_BYTES:
        raise ValueError(
            f"{path.name} is {size} bytes, too big for a dependency "
            f"file (cap {MAX_DEP_FILE_BYTES}); refusing to parse")
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{path.name}: not valid UTF-8 text, "
                         "doesn't look like a dependency file") from None


# ---- gradle.lockfile：解析完的确切版本，最硬 ----

_LOCK_LINE = re.compile(r"^([\w.-]+):([\w.-]+):([^\s=]+)=([^\s]*)$")


def _parse_lockfile(text: str, col: _DepCollector, name: str):
    parsed = 0
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line == "empty=":
            parsed += 1
            continue
        m = _LOCK_LINE.match(line)
        if not m:
            continue
        parsed += 1
        group, artifact, version, configs = m.groups()
        kinds = {_config_kind(c) for c in configs.split(",") if c}
        # 配置里只要有一个是正常进包的（releaseRuntimeClasspath
        # 那种）就算 normal；全是 test/debug 才标 test。
        # lockfile 的配置名是 debugRuntimeClasspath 这种长名，
        # _TEST_CONFIG 按前缀认，testDebugUnitTestRuntimeClasspath
        # 以 test 开头，debug 开头的同理。
        kind = "normal" if "normal" in kinds or not kinds else \
            "test" if "test" in kinds else "skip"
        col.add_coord(group, artifact, version, kind)
    if parsed == 0:
        raise ValueError(
            f"{name}: no group:artifact:version=config lines, "
            "doesn't look like gradle.lockfile")


# ---- build.gradle / build.gradle.kts：声明 ----

def _strip_comments(text: str) -> str:
    """剥 // 和 /* */ 注释，但别把字符串里的 https:// 剥了。
    注释掉的依赖不算集成，这步不做就会把删掉的 SDK 报回来。"""
    out = []
    i, n = 0, len(text)
    quote = None
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
        elif c in "'\"":
            # 三引号字符串（Groovy/Kotlin 都有）整段跳过内容判断
            if text.startswith(c * 3, i):
                end = text.find(c * 3, i + 3)
                end = n if end < 0 else end + 3
                out.append(text[i:end])
                i = end
            else:
                quote = c
                out.append(c)
                i += 1
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
        elif text.startswith("/*", i):
            # Kotlin 的块注释能嵌套 /* /* */ 还在注释里 */，
            # 按层数剥；Groovy 合法文件里不会出现这种形状
            # （内层 */ 后面还跟 */ 直接语法错误），一并处理
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


# 'group:artifact:version' / "group:artifact:version:classifier@aar"
_COORD_STR = re.compile(
    r"""(['"])((?:[\w-]+\.)+[\w-]+):([\w.-]+)"""
    r"""(?::([^\s'":@]+)(?::[^\s'":@]+)?)?(?:@[\w]+)?\1""")
# 配置名在坐标前面：implementation '...' / implementation("...")
# / implementation platform('...') / dependencies.add("api", "...")
_CONFIG_BEFORE = re.compile(
    r"(\w+)\s*(?:\(\s*)?$"
    r"|dependencies\.add\(\s*['\"](\w+)['\"]\s*,\s*$")
# map 写法：group: 'g', name: 'a', version: 'v'（Groovy）
# 或 group = "g", name = "a", version = "v"（Kotlin mapOf）
_MAP_DEP = re.compile(
    r"""(?:"group"\s+to\s+|group\s*[:=]\s*)(['"])([\w.-]+)\1\s*,\s*"""
    r"""(?:"name"\s+to\s+|name\s*[:=]\s*)(['"])([\w.-]+)\3"""
    r"""(?:\s*,\s*(?:"version"\s+to\s+|version\s*[:=]\s*)"""
    r"""(['"])([^\s'"]+)\5)?""")
# def foo = '1.0' / val foo = "1.0" / ext.foo = '1.0'
_VAR_DEF = re.compile(
    r"""(?:^|\n)\s*(?:def|val|var)?\s*(?:ext\.)?(\w+)\s*=\s*(['"])([^'"]+)\2""")
_CATALOG_REF = re.compile(r"\blibs\.[\w.]+")


def _resolve_vars(version: str, variables: dict) -> str:
    def sub(m):
        return variables.get(m.group(1) or m.group(2), m.group(0))
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", sub, version)


# plugins {} 块里的声明：id 'x' version 'v' apply false /
# id("x") version "v"。只在块里认 id，免得把别处的 id
# 字段误认成插件。alias(libs.plugins.x) 这里解析不了，
# catalog 的 [plugins] 段单独扫，单文件时 libs.* 引用
# 照旧计未解析警告。
_PLUGIN_ID_DECL = re.compile(
    r"""\bid\s*\(?\s*(['"])([\w.-]+)\1\s*\)?"""
    r"""(?:\s*version\b\s*\(?\s*(['"])([^'"]+)\3\s*\)?)?""")
# 老写法：apply plugin: 'x' / apply(plugin = "x")
_APPLY_PLUGIN = re.compile(
    r"""apply\s+plugin\s*:\s*(['"])([\w.-]+)\1"""
    r"""|apply\s*\(\s*plugin\s*=\s*(['"])([\w.-]+)\3\s*\)""")


def _plugins_block_bodies(text: str):
    """plugins { ... } 块体（花括号配平，字符串里的括号
    不算）。pluginManagement 不是 plugins，词边界挡住。"""
    for m in re.finditer(r"\bplugins\s*\{", text):
        depth, i, quote = 1, m.end(), None
        while i < len(text) and depth:
            c = text[i]
            if quote:
                if c == "\\":
                    i += 1
                elif c == quote:
                    quote = None
            elif c in "'\"":
                quote = c
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        yield text[m.end():i - 1] if depth == 0 else text[m.end():]


def _parse_plugin_decls(text: str, col: _DepCollector) -> int:
    """扫插件声明，返回认到的声明数（不认识的 id 也算，
    根 build.gradle 只有 plugins 块时靠它判断文件像不像）。
    text 须已剥注释。"""
    found = 0
    for body in _plugins_block_bodies(text):
        for m in _PLUGIN_ID_DECL.finditer(body):
            found += 1
            version = m.group(4)
            if version and "$" in version:
                version = None  # 变量没解析，证据里不写假版本
            col.add_plugin(m.group(2), version, text)
    for m in _APPLY_PLUGIN.finditer(text):
        found += 1
        col.add_plugin(m.group(2) or m.group(4), None, text)
    return found


def _parse_build_gradle(text: str, col: _DepCollector, name: str,
                        variables: dict | None = None,
                        count_catalog_refs: bool = True):
    text = _strip_comments(text)
    col.note_mob_blocks(text)
    variables = dict(variables or {})
    for m in _VAR_DEF.finditer(text):
        variables.setdefault(m.group(1), m.group(3))
    found = 0
    for m in _COORD_STR.finditer(text):
        group, artifact, version = m.group(2), m.group(3), m.group(4)
        before = text[max(0, m.start() - 80):m.start()]
        cm = _CONFIG_BEFORE.search(before)
        config = (cm.group(1) or cm.group(2)) if cm else None
        # platform()/enforcedPlatform() 包着的是 BOM，不管
        # 配置名叫啥都不带代码
        if re.search(r"(?:platform|enforcedPlatform)\s*\(\s*$", before):
            continue
        found += 1
        col.add_coord(group, artifact,
                      _resolve_vars(version, variables)
                      if version else None,
                      _config_kind(config))
    for m in _MAP_DEP.finditer(text):
        before = text[max(0, m.start() - 80):m.start()]
        cm = _CONFIG_BEFORE.search(before)
        config = (cm.group(1) or cm.group(2)) if cm else None
        found += 1
        version = m.group(6)
        col.add_coord(m.group(2), m.group(4),
                      _resolve_vars(version, variables)
                      if version else None,
                      _config_kind(config))
    # 插件声明：神策/GrowingIO/华为/Mob 那几家插件就是
    # 接入的一半，坐标表那边 classpath 照旧跳过
    found += _parse_plugin_decls(text, col)
    # libs.xxx 引用单扫 build.gradle 解析不出来，数一下提醒；
    # 扫目录时 toml 会被单独扫到，不重复提醒由调用方决定
    if count_catalog_refs:
        col.unresolved += len(_CATALOG_REF.findall(text))
    if found == 0 and "dependencies" not in text \
            and "plugins" not in text:
        raise ValueError(
            f"{name}: no dependencies block or coordinates, "
            "doesn't look like build.gradle")


# ---- libs.versions.toml：version catalog ----

def _toml_brace_delta(line: str) -> int:
    """一行里没闭合的 { 数。注释和字符串里的花括号不算
    ——[libraries] # { deps 这种注释以前会把后面整份
    catalog 拼成一行全吞掉，还不报警告。"""
    depth, quote, i = 0, None, 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "#":
            break
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
        i += 1
    return depth


def _parse_catalog(text: str, col: _DepCollector, name: str):
    versions: dict[str, str] = {}
    section = None
    # inline table 可能跨行，先把没闭合的行拼起来
    lines, buf, depth = [], "", 0
    for raw in text.splitlines():
        buf = f"{buf} {raw.strip()}" if buf else raw
        depth += _toml_brace_delta(raw)
        if depth > 0:
            continue
        lines.append(buf)
        buf, depth = "", 0
    if buf:
        lines.append(buf)
    entries = []
    plugin_entries = []
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"\[([\w.-]+)\]", s)
        if m:
            section = m.group(1)
            continue
        # 键带引号也是合法 TOML："my.jpush" = "..."
        m = re.match(
            r"""(?:"([\w.-]+)"|'([\w.-]+)'|([\w.-]+))"""
            r"""\s*=\s*(.+)""", s)
        if not m:
            continue
        key = m.group(1) or m.group(2) or m.group(3)
        val = m.group(4).strip()
        if section == "versions":
            vm = re.match(r"""(['"])([^'"]+)\1""", val)
            if vm:
                versions[key] = vm.group(2)
        elif section == "libraries":
            entries.append((key, val))
        elif section == "plugins":
            plugin_entries.append((key, val))
    if section is None and not entries and not versions \
            and not plugin_entries:
        raise ValueError(
            f"{name}: no [versions]/[libraries]/[plugins] "
            "sections, doesn't look like libs.versions.toml")
    for _key, val in entries:
        sm = re.match(r"""(['"])((?:[\w-]+\.)+[\w-]+):([\w.-]+)"""
                      r"""(?::([^\s'":@]+))?(?:@[\w]+)?\1""", val)
        if sm:
            col.add_coord(sm.group(2), sm.group(3), sm.group(4))
            continue
        fields = {k: v for k, _q, v in re.findall(
            r"""([\w.]+)\s*=\s*(['"])([^'"]+)\2""", val)}
        group = artifact = None
        if "module" in fields and ":" in fields["module"]:
            group, artifact = fields["module"].split(":", 1)
        elif "group" in fields and "name" in fields:
            group, artifact = fields["group"], fields["name"]
        if not group:
            continue
        version = fields.get("version")
        if not version and "version.ref" in fields:
            version = versions.get(fields["version.ref"])
            if version is None:
                col.unresolved += 1
        col.add_coord(group, artifact, version)
    # [plugins] 段：agcp = { id = "com.huawei.agconnect",
    # version.ref = "agcp" } 或字符串 "id:version"（华为
    # 官方文档就是这么教声明的）。catalog 里声明了不等于
    # 真 apply 了，跟 libraries 一个口径报，但插件本来
    # 就只给 medium。
    for _key, val in plugin_entries:
        sm = re.match(r"""(['"])([\w.-]+)(?::([^'"]+))?\1""", val)
        if sm:
            col.add_plugin(sm.group(2), sm.group(3))
            continue
        fields = {k: v for k, _q, v in re.findall(
            r"""([\w.]+)\s*=\s*(['"])([^'"]+)\2""", val)}
        if "id" not in fields:
            continue
        version = fields.get("version")
        if not version and "version.ref" in fields:
            version = versions.get(fields["version.ref"])
            if version is None:
                col.unresolved += 1
        col.add_plugin(fields["id"], version)


# ---- settings.gradle(.kts)：插件声明 + 自定义 catalog ----

_SETTINGS_MARKERS = ("pluginManagement",
                     "dependencyResolutionManagement",
                     "versionCatalogs", "rootProject",
                     "include", "plugins")
# dependencyResolutionManagement { versionCatalogs {
#   create("deps") { from(files("gradle/deps.versions.toml")) } } }
_CATALOG_FROM = re.compile(
    r"""from\s*\(\s*files?\s*\(\s*(['"])([^'"]+\.toml)\1""")


def _parse_settings(text: str, col: _DepCollector, name: str,
                    base_dir: Path | None = None):
    text = _strip_comments(text)
    if text.strip() and not any(m in text
                                 for m in _SETTINGS_MARKERS):
        raise ValueError(
            f"{name}: no pluginManagement / "
            "dependencyResolutionManagement / include, "
            "doesn't look like settings.gradle")
    _parse_plugin_decls(text, col)
    # 自定义 version catalog：名字不叫 libs.versions.toml
    # 时目录扫描认不出来，settings 里写了路径就顺着扫。
    # 只认工程目录里的 .toml：绝对路径不跟，../ 跳出去
    # 的、软链接指到工程外的也不跟——扫个工程不该顺手
    # 去读工程外的文件。光查 is_absolute 挡不住 ../，
    # 解析完再比对是不是还在 base_dir 底下。
    for m in _CATALOG_FROM.finditer(text):
        rel = m.group(2)
        target = None
        if base_dir and not Path(rel).is_absolute():
            cand = (base_dir / rel).resolve()
            if cand.is_relative_to(base_dir.resolve()) \
                    and cand.is_file():
                target = cand
        if target is None:
            col.warnings.append(
                f"settings 里声明的 version catalog {rel} "
                "没找到（或不在工程目录里），没扫到，结果"
                "可能不完整。")
            continue
        try:
            _parse_catalog(_read_dep_file(target), col,
                           target.name)
        except (OSError, ValueError) as e:
            col.warnings.append(
                f"settings 里声明的 version catalog {rel} "
                f"扫不了已跳过：{e}")


# ---- pom.xml：Maven 声明 ----

def _parse_pom(text: str, col: _DepCollector, name: str):
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise ValueError(f"{name}: not valid XML ({e}), "
                         "doesn't look like pom.xml") from None

    def local(tag):
        return tag.rsplit("}", 1)[-1]

    if local(root.tag) != "project":
        raise ValueError(f"{name}: root element is not <project>, "
                         "doesn't look like pom.xml")
    props = {}
    for el in root.iter():
        if local(el.tag) == "properties":
            for child in el:
                if child.text:
                    props[local(child.tag)] = child.text.strip()

    def resolve(val):
        if not val:
            return None
        def sub(m):
            return props.get(m.group(1), m.group(0))
        return re.sub(r"\$\{([\w.-]+)\}", sub, val.strip())

    # 只认 project 直属的 dependencies；dependencyManagement
    # 是管版本的声明、不是真用了，parent/build 插件同理
    for el in root:
        if local(el.tag) != "dependencies":
            continue
        for dep in el:
            if local(dep.tag) != "dependency":
                continue
            fields = {local(c.tag): (c.text or "").strip()
                      for c in dep}
            group, artifact = fields.get("groupId"), \
                fields.get("artifactId")
            if not group or not artifact:
                continue
            scope = fields.get("scope", "compile")
            if scope in ("provided", "system", "import"):
                kind = "skip"
            elif scope == "test":
                kind = "test"
            else:
                kind = "normal"
            col.add_coord(resolve(group), resolve(artifact),
                          resolve(fields.get("version")), kind,
                          source="maven")


_PARSERS = {
    "gradle.lockfile": _parse_lockfile,
    "build.gradle": _parse_build_gradle,
    "build.gradle.kts": _parse_build_gradle,
    "settings.gradle": _parse_settings,
    "settings.gradle.kts": _parse_settings,
    "libs.versions.toml": _parse_catalog,
    "pom.xml": _parse_pom,
}


def dep_file_kind(path: str | Path) -> str | None:
    """靠文件名认依赖文件种类，认不出返回 None。"""
    return Path(path).name if Path(path).name in _PARSERS else None


def _sniff_kind(path: Path) -> str | None:
    """改过名的清单靠内容认：lockfile 和 pom 特征够明显，
    build.gradle 改了名就不猜了，误认比漏认更坑。"""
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
    if stripped.startswith("<?xml") or stripped.startswith("<project"):
        return "pom.xml" if "<project" in text else None
    lines = [ln.strip() for ln in text.splitlines()
             if ln.strip() and not ln.strip().startswith("#")]
    if lines and all(_LOCK_LINE.match(ln) or ln == "empty="
                     for ln in lines[:20]):
        return "gradle.lockfile"
    if re.search(r"^\[(versions|libraries|plugins)\]", text, re.M):
        return "libs.versions.toml"
    # pluginManagement / rootProject 只出现在 settings 里，
    # 改过名也认；build.gradle 改名照旧不猜
    if "pluginManagement" in text or "rootProject" in text \
            or "dependencyResolutionManagement" in text:
        return "settings.gradle"
    return None


def find_dep_files(directory: str | Path) -> list[Path]:
    """工程目录里找依赖文件。模块的 build.gradle 在 app/ 底下、
    catalog 在 gradle/ 底下，所以往下找几层；build/.gradle
    里的是生成物，跳过。"""
    root = Path(directory)
    found: list[Path] = []
    skip = {"build", ".gradle", "node_modules", ".git", "Pods",
            ".build", "DerivedData", "target"}
    stack = [(root, 0)]
    visited = 0
    while stack:
        cur, depth = stack.pop()
        visited += 1
        if visited > 5000:
            break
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


def _gradle_properties(directory: Path) -> dict:
    """gradle.properties 里的版本变量，build.gradle 里
    $foo 引用靠它解析。"""
    props = {}
    f = directory / "gradle.properties"
    try:
        text = f.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return props
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")) or "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def scan_dep_file_detailed(path: str | Path,
                           sdks: list[dict]) -> ScanResult:
    """扫一份 Android 依赖文件。种类靠文件名认，改过名靠
    内容认；都认不出、或内容根本不像，抛 ValueError，
    别静默报空。"""
    p = Path(path)
    kind = dep_file_kind(p) or _sniff_kind(p)
    if kind is None:
        raise ValueError(
            f"{p.name}: not a gradle.lockfile / build.gradle(.kts) / "
            "settings.gradle(.kts) / libs.versions.toml / "
            "pom.xml (by name or content)")
    col = _DepCollector(sdks)
    text = _read_dep_file(p)
    if kind in ("settings.gradle", "settings.gradle.kts"):
        # 自定义 catalog 的相对路径以 settings 所在目录为准
        _parse_settings(text, col, p.name, p.parent)
    elif kind in ("build.gradle", "build.gradle.kts"):
        # 版本变量常在工程根的 gradle.properties，模块在
        # app/ 底下，往上找两层，近的覆盖远的
        variables = {}
        for parent in list(p.parents)[:3][::-1]:
            variables.update(_gradle_properties(parent))
        _parse_build_gradle(text, col, p.name, variables)
    else:
        _PARSERS[kind](text, col, p.name)
    return col.result()


def scan_dep_file(path: str | Path, sdks: list[dict]) -> MatchList:
    result = scan_dep_file_detailed(path, sdks)
    return MatchList(result.matches, result.warnings,
                     result.unknown_prefixes)
