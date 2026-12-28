"""APK SDK detection.

APK 本质是个 zip。不反编译，只看三处指纹：

1. classes*.dex 的 class_defs / type_ids——class_defs 里定义了
   的类才算真装了（package, high）；type_ids 里只是被引用、
   类本身不在包里的（compileOnly、mediation adapter 引用了
   没装的广告 SDK）只给 package-ref, medium。以前只看
   type_ids，引用了就报 high，误报。再以前是全 dex 扫可打印字符串，
   结果真实 dex 里 string_data_item 的 uleb128 长度前缀只要落在
   可打印区间（描述符长 32–126 时），就会和描述符连成一串，
   startswith("L") 失败，标志性类名整片漏报；反过来字符串常量里
   随口写个类名又会被当真。解析 header 的 string_ids/type_ids
   两个问题一起没了。
2. lib/<abi>/ 下的 .so 文件名——要验 ELF 头，0 字节空文件、
   assets 里塞的假 .so 都不算。
3. AndroidManifest.xml 里 meta-data 的 android:name 和组件类名
   （activity/service/receiver/provider 的 android:name，混淆后
   通常保留，是 dex 被混淆时少有的包名证据）。注意只认元素上
   的属性：字符串池里随便躺个点分字符串（meta-data 的 value、
   权限名、反射类名常量）不算装了 SDK，以前那样能凑 high。

APK 和 AAB 都扫，靠内容认不靠扩展名：zip 里有 BundleConfig.pb
就是 AAB，按模块扫 <module>/dex、<module>/manifest、
<module>/lib（base + 动态功能模块都算，功能模块里的 SDK
一样要申报）；没有就是 APK，扫根目录那套。两套结构同时在
（往 AAB 根目录塞干净的 classes.dex、或往 APK 里塞
BundleConfig.pb + base/）就两套都扫并警告——只挑一套扫，
另一套正好藏 SDK。没 BundleConfig.pb 但只有模块结构、没有
根目录 APK 结构的，也按 AAB 扫（删掉 BundleConfig.pb 不该
让整包瞎掉）。AAB 的 manifest 不是二进制 AXML，是 aapt2 的
protobuf XmlNode，下面手写了个 wire 解析器读它，不引
protobuf 依赖。assets/、BUNDLE-METADATA/ 里塞的 dex/.so
不算证据——Android 不会从那些地方加载代码；但
<module>/root/ 例外：官方格式说 root/ 里的文件会原样搬到
生成 APK 的根目录，root/classes2.dex、root/lib/<abi>/*.so
是真能加载的，以前一律不认是漏报。assets/res 里藏的
dex/apk/jar/.so 可能是动态加载的插件，不算证据但要警告，
别一声不吭。xapk/apks/apkm 那种套娃（外层没 dex/manifest、
里面一堆 split .apk）会钻进去扫内层。

解压全程流式带上限：zip bomb 的 dex 解压后可以几个 G，
无上限读进内存 CI 直接 OOM。超限的条目跳过并给 warning，
不装作扫过了。

结果带 evidence + confidence，让人自己判断，申报前人工核对。
"""

import csv
import io
import json
import re
import struct
import zipfile
from urllib.parse import quote
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

_ASCII_STR = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_STR = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
# 描述符可以是数组型（[Lcom/foo/Bar;，只引用了数组也算引用了这个类）。
# 段里不许有点/连字符/空段：Lcom.umeng.Foo; 这种点分写法 dex 里根本
# 不存在，认了就是给伪造描述符开门。
_DESCRIPTOR = re.compile(r"\[*L([^\x00-\x20\x7f.;\[\]/-]+(?:/[^\x00-\x20\x7f.;\[\]/-]+)*);")
_MAX_DESCRIPTOR = 2048  # 真类名再长也到不了这，超了是拿别名膨胀内存的

# 解压上限。正常 multidex 单个 dex 很少超 32MiB，64MiB 已经很宽；
# 总量 256MiB 是给 CI 留的命，超了跳过并警告。
MAX_DEX_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_ENTRIES = 100_000
MAX_TYPE_IDS = 1_000_000
MAX_POOL_STRINGS = 300_000
MAX_WARNINGS = 50          # 警告也得封顶，2 万个假 .so 能刷 2 万条
MAX_NESTED_APKS = 64       # xapk/apks 里的 split 数，正常不到这个
MAX_NESTED_BYTES = 256 * 1024 * 1024  # 单个内层 apk 读进内存的上限

# 通用库谁都可能带，拿它当指纹必误报（融云曾挂 libsqlite.so，
# 带 sqlite 的 App 全被报成融云）。数据集里就算误加，匹配时也跳过；
# glob 形式（libsqlite*.so）命中通用库同样跳过，看命中文件名不看模式。
GENERIC_SO = {
    "libsqlite.so", "libc++_shared.so", "libssl.so", "libcrypto.so",
    "libz.so", "libpng.so", "libjpeg.so", "libcurl.so", "libmmkv.so",
    # libnativeloader 是 Chromium 系通用加载器、liblbs 名字太泛，
    # 都曾挂在具体 SDK 名下，命中了也不能说明装了那个 SDK。
    "libnativeloader.so", "liblbs.so",
}

# 名字太泛的 meta-key：个推的 PUSH_APPID 这种，谁家推送/自有配置
# 都可能叫这名。三个一起出现也不算实锤（自有推送配置同样会凑齐
# APPID+APPKEY+APPSECRET），只靠它们一律 low 候选，包名/.so 说了算。
GENERIC_META_KEYS = {"PUSH_APPID", "PUSH_APPKEY", "PUSH_APPSECRET"}

# 未知前缀发现时排除的平台/通用开源库前缀：这些谁都可能带，
# 报出来只会淹没真正的国产 SDK 候选。清单是启发式，漏排的
# 通用库会以候选形式出现，靠人工确认过滤（见 _unknown_prefixes）。
GENERIC_PREFIXES = (
    "java.", "javax.", "kotlin.", "kotlinx.", "android.", "androidx.",
    "dalvik.", "sun.", "jdk.", "com.sun.", "com.android.", "com.google.",
    "org.json", "org.w3c.", "org.xml", "org.jetbrains", "org.intellij",
    "okhttp3", "okio", "retrofit2", "com.squareup", "io.reactivex",
    "org.reactivestreams", "com.bumptech.glide", "org.greenrobot",
    "io.netty", "org.bouncycastle", "com.fasterxml", "io.grpc",
    "org.slf4j", "org.apache.commons", "org.apache.http", "io.ktor",
    "org.koin", "com.airbnb.lottie",
)

# 一键 issue 反馈指向的仓库（和 README 里的仓库一致）
ISSUE_REPO = "nocoe-ohayo/cn-sdk-atlas"

# lib/<abi>/ 只认这几个 abi 目录，assets/lib/... 之类塞的假 .so 不算。
_ABI_MACHINE = {  # abi -> ELF e_machine
    "arm64-v8a": 183, "armeabi-v7a": 40, "armeabi": 40,
    "x86": 3, "x86_64": 62, "mips": 8, "mips64": 8,
}


def _strings(blob: bytes) -> set[str]:
    out = {m.group().decode("ascii", "ignore") for m in _ASCII_STR.finditer(blob)}
    for m in _UTF16_STR.finditer(blob):
        try:
            out.add(m.group().decode("utf-16-le"))
        except UnicodeDecodeError:
            pass
    return out


class _Warnings(list):
    """警告列表封顶：2 万个假 .so / 重复条目能刷出 2 万条警告，
    申报表和 CI 日志直接被淹。超过上限的计数，结尾汇总一句。"""

    def __init__(self):
        super().__init__()
        self.suppressed = 0

    def append(self, w):
        if len(self) < MAX_WARNINGS:
            super().append(w)
        else:
            self.suppressed += 1

    def extend(self, ws):
        for w in ws:
            self.append(w)

    def finish(self):
        if self.suppressed:
            super().append(
                f"另有 {self.suppressed} 条警告被省略"
                f"（警告太多，这包本身就不正常）。"
                f"{self.suppressed} more warnings suppressed")
            self.suppressed = 0
        return self


@dataclass
class Match:
    sdk: dict
    evidence: list[str] = field(default_factory=list)
    # 只有依赖清单（Podfile.lock、gradle.lockfile 那类）能给出
    # 确切版本，APK 指纹扫不出来就留 None，不编。清单里同一
    # SDK 出现两个版本时也留 None 并警告，证据里两个都写着。
    version: str | None = None

    @property
    def _kinds(self) -> set[str]:
        return {e.split(":", 1)[0] for e in self.evidence}

    @property
    def confidence(self) -> str:
        # 包名/组件类名命中基本就是真装了；.so+meta-key 双证据也够硬；
        # 只有一种弱证据是 medium；纯共用 meta-key 分不清兄弟 SDK
        # 的是候选不是结论，给 low。
        kinds = self._kinds
        # 基线快照里记的置信度以快照为准：规则后来改了，
        # 拿新规则重算旧快照会凭空 diff 出变化来
        for e in self.evidence:
            if e.startswith("snapshot:") and \
                    e[9:] in ("high", "medium", "low"):
                return e[9:]
        if kinds & {"meta-shared", "keep-shared",
                    "gradle-plugin-shared"} and kinds <= {
                "meta", "meta-shared", "keep-shared",
                "gradle-plugin-shared"}:
            # 共用 meta-key / 太宽的 keep 规则 / Mob 插件
            # 分不清 ShareSDK 还是秒验：是候选不是结论。
            # 但已经有 gradle-plugin / keep-warn 这种指向
            # 具体产品的 medium 证据时，共用候选不能把
            # 它反过来拉成 low——证据只增不减。
            return "low"
        if kinds & {"package", "manifest-class"}:
            return "high"
        # mapping/seeds 里写的原始类名：mapping 的是被改名
        # 保留下来的类，seeds 的是 keep 住的入口类，都真在
        # 构建产物里，跟包名命中一个硬度。反过来不在里面
        # 说明不了什么，见 r8mapping.py 的丑话
        if kinds & {"mapping", "seeds"}:
            return "high"
        # 依赖清单里解析到了确切版本：比 dex 里引用一下硬，
        # 至少构建图里真有它。pod-shared / gradle-shared 是
        # UMCommon、友盟 common 那种共用基础库，分不清接的是
        # 统计还是推送，单独出现只给 medium；gradle-test 是
        # 只在 test/debug 配置里声明的依赖，不进上架包，也
        # 只给 medium，申报前自己剔。
        if kinds & {"pod", "spm", "carthage", "gradle", "maven",
                    "pub", "npm", "ohpm", "upm", "edm4u",
                    "edm4u-pod", "podfile", "package-swift",
                    "cartfile", "pbxproj-spm", "bazel",
                    "nuget", "vcpkg", "conan",
                    "web", "web-import"}:
            # nuget/vcpkg/conan 是桌面包名带独立品牌词段
            # 命中，跟 upm/ohpm 一个口径；子串沾边走
            # *-name，测试/host/build 依赖走 *-test/
            # *-host/*-build，都只给 medium
            # podfile/package-swift/cartfile 是声明版：
            # 直接依赖写在那儿，跟 build.gradle/pubspec.yaml
            # 声明一个硬度；版本是约束不是确切值，证据里
            # 照实写，version 只在精确 pin 时填
            return "high"
        # iOS 本体：embedded framework 里真有 Mach-O 二进制、
        # 或 bundle id 就是厂商命名空间，跟包名命中一个硬度。
        # *-shared 是 UMCommon 那种共用基础库，*-name 是只有
        # 名字没真二进制，都只给 medium（下面计数也排除）
        if kinds & {"framework", "bundle-id", "static-lib", "dylib"}:
            return "high"
        # package-ref 单独出现只是 medium（引用了≠装了），
        # 和 .so/meta 凑双证据时走下面的 >=2 -> high。
        # 通用 key 名（PUSH_APPID 谁家自有推送都可能叫）
        # 不构成第二证据：以前只挡了 .so+meta，引用+
        # 通用 key 照样凑出 high，现在计数时直接不算它。
        weak = set()
        # 目录合并扫会给证据缀 " (文件名)"，比对前先切掉
        meta_keys = {e[5:].split(" (", 1)[0]
                     for e in self.evidence
                     if e.startswith("meta:")}
        if meta_keys and meta_keys <= GENERIC_META_KEYS:
            weak.add("meta")
        if len(kinds - weak - {"meta-shared", "pod-shared",
                        "podfile-shared", "podfile-test",
                        "package-swift-shared",
                        "cartfile-shared",
                        "gradle-shared", "maven-shared",
                        "gradle-test", "maven-test",
                        "pub-shared", "pub-dev", "npm-dev",
                        "ohpm-name", "ohpm-dev", "upm-name",
                        "edm4u-shared", "edm4u-pod-shared",
                        "framework-shared", "static-lib-shared",
                        "dylib-shared", "framework-name",
                        "static-lib-name", "dylib-name",
                        "pbxproj-spm-shared",
                        "pbxproj-spm-test",
                        "bazel-shared",
                        "nuget-name", "nuget-test",
                        "vcpkg-name", "vcpkg-host",
                        "conan-name", "conan-build",
                        "keep-shared", "keep-warn",
                        "gradle-plugin", "gradle-plugin-shared",
                        "web-local", "web-config"}) >= 2:
            return "high"
        return "medium"

    @property
    def confidence_label(self) -> str:
        """置信度 + 证据来源，申报表里用。

        以前 high 一律写「包名命中」，但 .so+meta-key 凑出来的 high
        根本没见过包名，标签撒谎比置信度本身更误导人。
        """
        kinds = self._kinds
        conf = self.confidence
        if "snapshot" in kinds:
            return f"{conf}（基线快照记录）"
        if conf == "low":
            if "gradle-plugin-shared" in kinds and \
                    "meta-shared" not in kinds:
                return "low（Mob 插件分不清 ShareSDK 还是秒验）"
            if "keep-shared" in kinds and \
                    "meta-shared" not in kinds:
                return "low（keep 规则太宽，分不清哪个产品）"
            return "low（共用 meta-key 候选）"
        if conf == "high":
            if "package" in kinds:
                return "high（包名命中）"
            if "manifest-class" in kinds:
                return "high（Manifest 组件类名命中）"
            if "mapping" in kinds:
                return "high（R8 mapping 原始类名命中）"
            if "seeds" in kinds:
                return "high（seeds 入口类命中）"
            if kinds & {"pod", "spm", "carthage"}:
                return "high（iOS 依赖清单命中）"
            if kinds & {"podfile", "package-swift",
                        "cartfile"}:
                return "high（iOS 依赖声明命中，版本为约束）"
            if "pbxproj-spm" in kinds:
                return "high（Xcode 工程 SPM 声明命中，版本为约束）"
            if kinds & {"gradle", "maven"}:
                return "high（Gradle/Maven 依赖清单命中）"
            if "bazel" in kinds:
                return "high（Bazel Maven 依赖清单命中）"
            if kinds & {"nuget", "vcpkg", "conan"}:
                return "high（桌面依赖清单命中）"
            if kinds & {"web", "web-import"}:
                return "high（网页脚本地址命中）"
            if kinds & {"pub", "npm"}:
                return "high（Flutter/RN 依赖清单命中）"
            if "ohpm" in kinds:
                return "high（鸿蒙依赖清单命中）"
            if kinds & {"upm", "edm4u", "edm4u-pod"}:
                return "high（Unity 依赖清单命中）"
            if kinds & {"abc", "so"} and "abc" in kinds:
                return "high（鸿蒙 abc 字符串 + .so 双证据）"
            if kinds & {"framework", "bundle-id", "static-lib",
                        "dylib"}:
                return "high（iOS embedded framework 命中）"
            if "manifest-src-class" in kinds:
                return "high（源码 Manifest 组件类名 + meta-key 双证据）"
            if kinds & {"package-ref", "manifest-class-ref"}:
                return "high（引用/组件类名 + .so/meta-key 双证据）"
            return "high（.so+meta-key 双证据）"
        if kinds == {"so"}:
            return "medium（仅 .so 命中，请人工确认）"
        if kinds == {"meta"}:
            return "medium（仅 meta-key 命中，请人工确认）"
        if kinds == {"package-ref"}:
            return "medium（仅 dex 类型引用、未见类定义，请人工确认）"
        if kinds == {"manifest-class-ref"}:
            return "medium（Manifest 组件类名命中、dex 里没这个类，请人工确认）"
        if kinds == {"manifest-src-class"}:
            return "medium（仅源码 Manifest 组件类名命中、未见 dex，请人工确认）"
        if kinds == {"pod-shared"}:
            return "medium（仅 iOS 共用基础库命中，请人工确认接的是哪个）"
        if kinds & {"podfile-shared", "package-swift-shared",
                    "cartfile-shared", "pbxproj-spm-shared"}:
            return "medium（仅 iOS 共用基础库声明，请人工确认接的是哪个）"
        if kinds == {"pbxproj-spm-test"}:
            return "medium（仅 test target 里声明，不进上架包，申报前请剔除）"
        if kinds == {"podfile-test"}:
            return "medium（仅 test target 里声明，不进上架包，申报前请剔除）"
        if kinds & {"gradle-shared", "maven-shared",
                    "bazel-shared"}:
            return "medium（仅共用基础库命中，请人工确认接的是哪个）"
        if kinds & {"gradle-test", "maven-test"}:
            return "medium（仅 test/debug 配置里声明，不进上架包，申报前请剔除）"
        if kinds == {"pub-shared"}:
            return "medium（仅友盟 common 件命中，请人工确认接的是哪个）"
        if kinds & {"pub-dev", "npm-dev", "ohpm-dev"}:
            return "medium（仅 dev 依赖里声明，不进上架包，申报前请剔除）"
        if kinds == {"ohpm-name"}:
            return "medium（仅鸿蒙包名沾品牌词，请人工确认是啥）"
        if kinds == {"upm-name"}:
            return "medium（仅 Unity 包名沾品牌词，请人工确认是啥）"
        if kinds & {"nuget-name", "vcpkg-name", "conan-name"}:
            return "medium（仅桌面包名沾品牌词，请人工确认是啥）"
        if kinds & {"nuget-test", "vcpkg-host", "conan-build"}:
            return "medium（仅测试/host/build 依赖里声明，不进上架包，申报前请剔除）"
        if kinds & {"edm4u-shared", "edm4u-pod-shared"}:
            return "medium（仅共用基础库命中，请人工确认接的是哪个）"
        if kinds == {"web-local"}:
            return "medium（仅本地脚本文件名命中，请人工确认）"
        if kinds == {"web-config"}:
            return "medium（仅数据接收地址配置命中，请人工确认）"
        if kinds == {"keep"}:
            return "medium（仅 keep 规则命中，可能是删 SDK 后剩的规则，请人工确认）"
        if kinds == {"keep-warn"}:
            return "medium（仅 -dontwarn 规则命中，请人工确认）"
        if kinds == {"gradle-plugin"}:
            return "medium（仅 Gradle 插件声明命中，插件在构建期跑，请人工确认运行时真装了）"
        if kinds == {"abc"}:
            return "medium（仅鸿蒙 abc 字符串命中，请人工确认）"
        if kinds & {"framework-shared", "static-lib-shared",
                    "dylib-shared"}:
            return "medium（仅 iOS 共用基础库命中，请人工确认接的是哪个）"
        if kinds & {"framework-name", "static-lib-name",
                    "dylib-name"}:
            return "medium（仅 framework 名字命中、未见真二进制，请人工确认）"
        return "medium（仅 .so/meta-key 命中，请人工确认）"


@dataclass
class ScanResult:
    matches: list[Match]
    warnings: list[str] = field(default_factory=list)
    # 数据集里没有、但 dex 里成片出现的包前缀候选（可能是没收录的
    # SDK，也可能是自有代码/开源库），见 _unknown_prefixes。
    unknown_prefixes: list[dict] = field(default_factory=list)
    # Manifest 里声明的 uses-permission。manifest 解析不了退回
    # 字符串扫描时 permissions_known=False，空列表不等于没权限，
    # diff 时要把这话说清，别把「看不见」报成「删了」。
    permissions: list[str] = field(default_factory=list)
    permissions_known: bool = True
    # dex 字符串里写死的 URL 域名。只有 diff 时才扫（全字符串池
    # 过一遍不便宜），普通 scan 不填。动态下发/拼出来的域名
    # 这里看不见，它不是抓包。
    domains: list[str] = field(default_factory=list)
    # 扫的是啥："apk"（含 aab/套娃）、"lockfile"（依赖清单，
    # 含扫目录合并多份清单）、"archive"（本地 aar/jar 本体）
    # 还是 "iosbin"（ipa/app/xcframework/framework 本体）。
    # 输出措辞和 diff 的权限口径靠它分，清单里没有权限信息
    # 不等于没申请权限。
    kind: str = "apk"
    # kind="snapshot" 时（diff 拿上次 scan 的 json 当旧版），
    # 快照当初扫的是哪类输入。权限能不能比靠它：拿 ipa 的
    # 快照对 apk，权限命名空间都不一样，比了全是假变化。
    snapshot_source_kind: str | None = None
    # 快照里没记域名/未知前缀时是 False，diff 跳过那两块，
    # 不拿「没记」当「没有」。真扫的包恒为 True。
    domains_known: bool = True
    unknown_known: bool = True


class MatchList(list):
    """scan_apk 的返回值：list[Match]，另带 .warnings。

    老调用方 `for m in scan_apk(...)` 不受影响；想看警告
    （zip bomb 跳过、疑似混淆之类）读 .warnings 或用
    scan_apk_detailed。
    """

    def __init__(self, matches, warnings, unknown_prefixes=None):
        super().__init__(matches)
        self.warnings = warnings
        self.unknown_prefixes = unknown_prefixes or []


class _MatchCollector:
    """把依赖清单解析出的 (sdk id, 证据, 版本) 攒成 Match。

    iOS 清单和 Gradle/Maven 清单共用：同一 SDK 多份清单都
    出现就合并证据；版本不一致时警告并把 version 留空——
    两个版本哪个进了包，清单说了不算，证据里都写着，
    人自己看。"""

    def __init__(self, sdks):
        self.by_id = {s["id"]: s for s in sdks}
        self.evidence: dict[str, list[str]] = {}
        self.versions: dict[str, set[str]] = {}
        self.warnings = _Warnings()

    def add(self, sdk_id, evidence: str, version: str | None):
        if sdk_id not in self.by_id:
            # 自定义数据集删了这条，静默跳过，别 KeyError
            return
        evs = self.evidence.setdefault(sdk_id, [])
        if evidence not in evs:
            evs.append(evidence)
        if version:
            self.versions.setdefault(sdk_id, set()).add(version)

    def result(self) -> ScanResult:
        matches = []
        for sdk_id, evs in self.evidence.items():
            versions = set(self.versions.get(sdk_id, set()))
            version = versions.pop() if len(versions) == 1 else None
            if len(versions) > 1:
                self.warnings.append(
                    f"{sdk_id} 在清单里出现多个版本"
                    f"（{', '.join(sorted(versions))}），"
                    "哪个进了上架包请人工确认，version 字段留空。")
            matches.append(Match(sdk=self.by_id[sdk_id],
                                 evidence=evs, version=version))
        matches.sort(key=lambda m: (m.sdk["category"], m.sdk["id"]))
        return ScanResult(matches=matches,
                          warnings=self.warnings.finish(),
                          permissions_known=False, kind="lockfile")


_REQUIRED_FIELDS = {
    "id": str, "name_zh": str, "name_en": str, "vendor": str,
    "category": str, "package_prefixes": list, "so_files": list,
    "meta_data_keys": list, "data_types": list, "purpose": str,
    "privacy_url": str, "privacy_url_scope": str,
}


def default_dataset_path() -> Path | None:
    # 仓库里跑的时候 data/ 在上一级；装成包之后走 package data 兜底
    here = Path(__file__).resolve().parent
    for cand in (here.parent / "data" / "sdks.json", here / "data" / "sdks.json"):
        if cand.exists():
            return cand
    return None


def load_dataset(path: str | Path | None = None) -> list[dict]:
    if path is None:
        path = default_dataset_path()
        if path is None:
            raise FileNotFoundError("sdks.json not found; pass --data")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    # --data 指错文件/手改坏了时给句人话，别甩 KeyError traceback
    if not isinstance(data, dict) or not isinstance(data.get("sdks"), list):
        raise ValueError(f"{path}: expected JSON object with a 'sdks' list")
    for i, sdk in enumerate(data["sdks"]):
        if not isinstance(sdk, dict):
            raise ValueError(f"{path}: sdks[{i}] is not an object")
        for fname, ftype in _REQUIRED_FIELDS.items():
            if not isinstance(sdk.get(fname), ftype):
                raise ValueError(
                    f"{path}: sdks[{i}] ({sdk.get('id', '?')}) "
                    f"field '{fname}' missing or not {ftype.__name__}")
        # JSON 里 "\ud800" 这种孤代理能读进来，写申报表/JSON 时
        # utf-8 编码直接炸。数据集里不许有，入口就拒。
        for fname in _REQUIRED_FIELDS:
            vals = sdk[fname] if isinstance(sdk[fname], list) else [sdk[fname]]
            if any(isinstance(v, str)
                   and any(0xD800 <= ord(c) <= 0xDFFF for c in v)
                   for v in vals):
                raise ValueError(
                    f"{path}: {sdk.get('id', '?')} field '{fname}' "
                    "contains lone surrogates")
        if sdk["privacy_url_scope"] not in ("sdk", "portal", "none"):
            raise ValueError(
                f"{path}: {sdk['id']} privacy_url_scope must be sdk/portal/none")
        # 列表字段只验了是 list，元素塞个 int 进去以前要等扫到一半
        # 才 AttributeError 炸掉；空前缀/尾巴带点的前缀更阴，
        # 不报错、静默漏报。指纹格式在这一次验清。
        for fname in ("package_prefixes", "so_files", "meta_data_keys",
                      "data_types"):
            vals = sdk[fname]
            if not all(isinstance(v, str) and v for v in vals):
                raise ValueError(
                    f"{path}: {sdk['id']} {fname} must be non-empty strings")
            if len(set(vals)) != len(vals):
                raise ValueError(f"{path}: {sdk['id']} {fname} has duplicates")
        for prefix in sdk["package_prefixes"]:
            if not re.fullmatch(r"[^\s./;\[\]-]+(\.[^\s./;\[\]-]+)*", prefix) \
                    or ".." in prefix or prefix.endswith("."):
                raise ValueError(
                    f"{path}: {sdk['id']} bad package_prefix {prefix!r}")
        for so in sdk["so_files"]:
            if "/" in so or not so.endswith(".so"):
                raise ValueError(f"{path}: {sdk['id']} bad so_file {so!r}")
        for key in sdk["meta_data_keys"]:
            if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in key):
                raise ValueError(f"{path}: {sdk['id']} bad meta key {key!r}")
        # web_hosts 是可选字段（网页 SDK 脚本域名），
        # 有就验格式：只许主机名，不许塞 scheme/query
        # 进来，证据里出现 token 就从这儿漏的
        web_hosts = sdk.get("web_hosts", [])
        if not isinstance(web_hosts, list) or not all(
                isinstance(h, str) and re.fullmatch(
                    r"(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+", h)
                for h in web_hosts):
            raise ValueError(
                f"{path}: {sdk['id']} bad web_hosts")
        url = sdk["privacy_url"]
        if url and not url.startswith("https://"):
            # javascript:/data: 塞进申报表链接栏就是注入，数据集 PR 也得防
            raise ValueError(f"{path}: {sdk['id']} privacy_url must be https")
    ids = [sdk["id"] for sdk in data["sdks"]]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{path}: duplicate sdk id")
    return data["sdks"]


def _read_capped(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int,
                 budget: list[int], warnings: list[str]) -> bytes | None:
    """流式读一个条目，超 cap 或超总预算就放弃（不把 zip bomb 解进内存）。

    中央目录里的 file_size 可以撒谎，所以边读边数，数超了立刻停。
    单条目 CRC 坏/加密只跳过这一条，不连累整份扫描。
    """
    if budget[0] >= MAX_TOTAL_BYTES:
        warnings.append(
            f"{info.filename} 已跳过：解压总量已达上限 {MAX_TOTAL_BYTES}。"
            f"skipped oversized entry {info.filename}")
        return None
    if info.file_size > cap:
        warnings.append(
            f"{info.filename} 解压后 {info.file_size} 字节，超过上限 {cap}，已跳过"
            f"（zip bomb 或异常条目）。skipped oversized entry {info.filename}")
        return None
    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info) as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > cap or budget[0] + total > MAX_TOTAL_BYTES:
                    # 解压的活已经干了就得记账：不记的话一百个模块
                    # 各塞一个刚超 cap 的 dex，能把 64MiB 解一百遍，
                    # 总量上限形同虚设
                    budget[0] += total
                    warnings.append(
                        f"{info.filename} 解压超过上限，已跳过（zip bomb 或异常条目）。"
                        f"skipped oversized entry {info.filename}")
                    return None
                chunks.append(chunk)
    except Exception as e:  # CRC 坏、加密条目、压缩方法不支持……
        budget[0] += total  # CRC 是读到尾才发现的，活干了记账
        warnings.append(f"{info.filename} 读取失败已跳过：{e}")
        return None
    budget[0] += total
    return b"".join(chunks)


# dex 字符串里写死的 URL 域名。只认带 scheme 的：裸域名和包名
# 长得太像（com.example.foo），全收就是噪音。user@host 这种
# 带 userinfo 的也认，端口不算域名的一部分。
_URL_HOST = re.compile(
    r"(?i)\b(?:https?|wss?)://(?:[^/@\s]+@)?"
    r"([a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d+)?")
MAX_DOMAINS = 20_000  # 真包写死域名到不了这，超了是塞字符串刷屏


def _dex_descriptors(blob: bytes, want_domains: bool = False):
    """解析 dex header，回 (defined, referenced) 两个描述符列表。

    defined 是 class_defs 里真定义了的类；referenced 是
    type_ids 里出现但没定义的（引用了外部类）。以前只看
    type_ids：compileOnly 依赖、mediation adapter 引用了没装
    的广告 SDK，类根本不在包里却报 package high。分开之后
    引用只给 medium。
    不是合法 dex（假 classes.dex、截断、偏移越界）回 None，
    调用方当没这个 dex——字符串常量伪造的类名不再算证据。
    """
    if len(blob) < 112 or not blob.startswith(b"dex\n"):
        return None
    # magic 是 dex\n035\0 这种，版本号三位数字
    if not blob[4:7].isdigit() or blob[7] != 0:
        return None
    endian = struct.unpack_from("<I", blob, 40)[0]
    if endian == 0x12345678:
        fmt = "<"
    elif endian == 0x78563412:
        fmt = ">"
    else:
        return None
    header_size = struct.unpack_from(fmt + "I", blob, 36)[0]
    if header_size != 112:
        return None
    # header 里写的 file_size 和实际对不上 = 截断/拼接的假 dex。
    # 以前只验 type 表在界内，尾巴砍掉一半照样出 high。
    if struct.unpack_from(fmt + "I", blob, 32)[0] != len(blob):
        return None
    string_ids_size, string_ids_off = struct.unpack_from(fmt + "II", blob, 56)
    type_ids_size, type_ids_off = struct.unpack_from(fmt + "II", blob, 64)
    class_defs_size, class_defs_off = struct.unpack_from(
        fmt + "II", blob, 96)
    if type_ids_size > MAX_TYPE_IDS or string_ids_size > MAX_TYPE_IDS * 4:
        return None
    if class_defs_size > MAX_TYPE_IDS:
        return None
    if string_ids_size and string_ids_off < header_size:
        return None
    if type_ids_size and type_ids_off < header_size:
        return None
    if class_defs_size and class_defs_off < header_size:
        return None
    if string_ids_off + string_ids_size * 4 > len(blob):
        return None
    if type_ids_off + type_ids_size * 4 > len(blob):
        return None
    # class_def_item 32 字节一个，表越界 = 假 dex
    if class_defs_off + class_defs_size * 32 > len(blob):
        return None

    cache: dict[int, str | None] = {}

    def dex_string(idx: int) -> str | None:
        # 一百万个 type_id 全指向同一条长描述符是现成的内存炸弹：
        # 不缓存的话每条都重新解码一份。实测 20 万别名 = 12 亿字符。
        if idx in cache:
            return cache[idx]
        cache[idx] = None  # 先占位，下面各 return 点不用逐个写缓存
        if idx >= string_ids_size:
            return None
        off = struct.unpack_from(fmt + "I", blob, string_ids_off + idx * 4)[0]
        if off >= len(blob):
            return None
        # string_data_item: uleb128 utf16 长度 + MUTF-8 字节 + \0
        pos = off
        for _ in range(5):  # uleb128 最多 5 字节，跳过它
            if pos >= len(blob):
                return None
            b = blob[pos]
            pos += 1
            if not b & 0x80:
                break
        else:
            return None
        end = blob.find(b"\x00", pos, min(len(blob), pos + 8192))
        if end < 0:
            return None
        cache[idx] = blob[pos:end].decode("utf-8", "replace")
        return cache[idx]

    # type_idx -> 描述符（不合规的槽位 None），class_defs 靠它查
    by_type: list[str | None] = [None] * type_ids_size
    array_types: set[int] = set()
    referenced: list[str] = []
    seen: set[str] = set()
    for i in range(type_ids_size):
        desc_idx = struct.unpack_from(fmt + "I", blob, type_ids_off + i * 4)[0]
        s = dex_string(desc_idx)
        if not s or len(s) > _MAX_DESCRIPTOR:
            continue
        m = _DESCRIPTOR.fullmatch(s)
        if m:
            by_type[i] = m.group(1)
            if s.startswith("["):
                array_types.add(i)
            if m.group(1) not in seen:
                seen.add(m.group(1))
                referenced.append(m.group(1))
    domains: set[str] = set()
    if want_domains:
        # 全字符串池过一遍，只在 diff 时开。没 "://" 的直接跳，
        # 大部分字符串（类名/方法名）走不到正则那步。
        for i in range(string_ids_size):
            if len(domains) >= MAX_DOMAINS:
                break
            s = dex_string(i)
            if s and len(s) <= 2048 and "://" in s:
                domains.update(m.lower() for m in _URL_HOST.findall(s))
    defined: list[str] = []
    defined_seen: set[str] = set()
    for i in range(class_defs_size):
        class_idx = struct.unpack_from(
            fmt + "I", blob, class_defs_off + i * 32)[0]
        if class_idx >= type_ids_size or class_idx in array_types:
            # class_defs 指向不存在的类型或数组型，假 dex
            # （真 class_def 的 class_idx 必须是类类型）
            return None
        d = by_type[class_idx]
        if d and d not in defined_seen:
            defined_seen.add(d)
            defined.append(d)
    if want_domains:
        return defined, referenced, domains
    return defined, referenced


def _axml_pool(blob, pos, size, header_size):
    """读一个字符串池 chunk，回 list（坏掉的槽位是 None，保下标）。

    以前靠正则扫 utf-16 字符串，长度前缀落在可打印区间时会把
    前一个字符粘到字符串头上。池子本来有偏移表，照着读就行。
    池头本身烂了回 None，单条字符串烂了只空那个槽。
    """
    if header_size < 28 or size < header_size:
        return None
    count, _styles, flags, strings_start = struct.unpack_from(
        "<IIII", blob, pos + 8)
    if count > MAX_POOL_STRINGS:
        return None
    utf8 = bool(flags & 0x100)
    offsets_at = pos + header_size
    if offsets_at + count * 4 > pos + size:
        return None
    if strings_start > size:
        return None
    out: list = [None] * count
    cache: dict[int, str | None] = {}
    for i in range(count):
        rel = struct.unpack_from("<I", blob, offsets_at + i * 4)[0]
        if rel in cache:
            # 偏移表全指向同一条 8000 字字符串：不缓存就是
            # 30 万份拷贝，96KB 的 manifest 解出 160MB
            out[i] = cache[rel]
            continue
        p = pos + strings_start + rel
        if p >= pos + size:
            cache[rel] = None
            continue
        try:
            if utf8:
                # 两个长度（utf16 长、utf8 长），各 1-2 字节，跳过第一个
                b = blob[p]; p += 1 + (1 if b & 0x80 else 0)
                b = blob[p]
                if b & 0x80:
                    blen = ((b & 0x7F) << 8) | blob[p + 1]
                    p += 2
                else:
                    blen = b
                    p += 1
                if blen > 8192 or p + blen > pos + size:
                    cache[rel] = None
                    continue
                out[i] = cache[rel] = blob[p:p + blen].decode(
                    "utf-8", "replace")
            else:
                ln = struct.unpack_from("<H", blob, p)[0]
                p += 2
                if ln & 0x8000:
                    ln = ((ln & 0x7FFF) << 16) | struct.unpack_from(
                        "<H", blob, p)[0]
                    p += 2
                if ln > 8192 or p + ln * 2 > pos + size:
                    cache[rel] = None
                    continue
                # 孤代理 decode 不报错、原样留在 str 里，后面写
                # JSON/申报表文件时 utf-8 编码直接炸。换成 �，
                # 和 JS TextDecoder 一个口径。
                out[i] = cache[rel] = re.sub(
                    "[\ud800-\udfff]", "\ufffd",
                    blob[p:p + ln * 2].decode("utf-16-le", "replace"))
        except (IndexError, struct.error):
            cache[rel] = None
            continue
    return out


# 组件标签：android:name 是类名。application 也算（加固的 StubApp
# 就挂这），instrumentation 同理。
_COMPONENT_TAGS = {"activity", "activity-alias", "service", "receiver",
                   "provider", "application", "instrumentation"}


def _is_android_ns(ns):
    return ns.rstrip("/").endswith("/apk/res/android")


def _resolve_class(name, pkg):
    # Manifest 里组件名可以写相对的（.PushService / PushService）
    if name.startswith("."):
        return pkg + name if pkg else name
    if "." not in name and pkg:
        return pkg + "." + name
    return name


# meta-data 能挂的父元素。组件只能挂 application 底下，
# application/instrumentation 只能挂 manifest 底下。挂错地方的
# service/meta-data 系统根本不注册，以前一律认，queries 里塞个
# service 就能凑 manifest-class high。
_META_PARENTS = {"application", "activity", "activity-alias", "service",
                 "receiver", "provider", "instrumentation"}

_PERMISSION_TAGS = {"uses-permission", "uses-permission-sdk-23"}


def _placement_ok(tag, parent_tag, parent_ok, is_root):
    """元素位置合不合法（父元素本身也得在合法位置上）。"""
    if is_root:
        return tag == "manifest"
    if not parent_ok:
        return False
    if tag in ("application", "instrumentation"):
        return parent_tag == "manifest"
    if tag in _COMPONENT_TAGS:
        return parent_tag == "application"
    if tag == "meta-data":
        return parent_tag in _META_PARENTS
    if tag in _PERMISSION_TAGS:
        # 权限只能挂 manifest 底下，塞进 application/queries 里
        # 系统不认，diff 里也不能算它申请了
        return parent_tag == "manifest"
    return True  # uses-sdk/queries/intent-filter 之类，位置不挑


def _parse_axml(blob):
    """二进制 Manifest -> (meta, comps, perms, pool, broken, saw_el)。

    只认元素属性：meta-data 的 android:name 是 key，组件的
    android:name 是类名。池子里躺着的其它字符串一概不算。
    属性命名空间要分清：name/targetActivity 必须是 android 命名
    空间的（无命名空间的 name、app:name 系统都不认，以前无 ns
    的放行是个洞），package 反过来必须是无命名空间的。元素本身
    带异命名空间（foo:service）或挂错父元素（queries 里的
    service）也不算，系统不会注册它。
    畸形 chunk 跳过接着扫（broken=True），别一烂全烂。
    """
    if len(blob) < 8 or blob[:4] != b"\x03\x00\x08\x00":
        return None
    pool = None
    meta, comps, perms, pkg = set(), set(), set(), ""
    saw_el = broken = False
    stack: list[tuple] = []  # (tag, placement_ok)
    stack_tags: Counter = Counter()  # 免得错位 end element 时
    # 全栈扫一遍找标签（深嵌套+错位关闭是现成的 O(n^2)）
    pos = 8
    while pos + 8 <= len(blob):
        ctype, hdr, size = struct.unpack_from("<HHI", blob, pos)
        if size < 8 or hdr < 8 or hdr > size or pos + size > len(blob):
            broken = True
            break
        try:
            if ctype == 0x0001 and pool is None:  # 字符串池
                pool = _axml_pool(blob, pos, size, hdr)
                if pool is None:
                    broken = True
            elif ctype == 0x0103 and pool is not None:  # end element
                name_idx = struct.unpack_from("<I", blob, pos + 20)[0] \
                    if size >= 24 else None
                tag = pool[name_idx] if name_idx is not None \
                    and name_idx < len(pool) else None
                if stack and stack[-1][0] == tag:
                    stack_tags[stack.pop()[0]] -= 1
                elif tag is not None and stack_tags.get(tag):
                    broken = True  # 嵌套对不上，弹到匹配处接着扫
                    while stack and stack[-1][0] != tag:
                        stack_tags[stack.pop()[0]] -= 1
                    stack_tags[stack.pop()[0]] -= 1
                else:
                    broken = True
            elif ctype == 0x0102 and pool is not None:  # start element
                saw_el = True
                if size < 36:
                    broken = True
                    stack.append((None, False))
                    stack_tags[None] += 1
                else:
                    el_ns_idx, name_idx = struct.unpack_from(
                        "<II", blob, pos + 16)
                    tag = pool[name_idx] if name_idx < len(pool) else None
                    el_ns = pool[el_ns_idx] if el_ns_idx < len(pool) else None
                    # 元素命名空间：无 ns 或 android ns 才认，
                    # foo:service 这种系统当不认识的标签忽略
                    ns_ok = el_ns_idx == 0xFFFFFFFF or not el_ns \
                        or _is_android_ns(el_ns)
                    parent_tag, parent_ok = stack[-1] if stack else (None, True)
                    ok = ns_ok and tag is not None and _placement_ok(
                        tag, parent_tag, parent_ok, not stack)
                    if not stack and tag != "manifest":
                        broken = True  # 根元素不是 manifest
                    astart, asize, acount = struct.unpack_from(
                        "<HHH", blob, pos + 24)
                    attrs = {}  # (ns_kind, name) -> value
                    for a in range(acount):
                        ap = pos + 16 + astart + a * max(asize, 20)
                        if ap + 20 > pos + size:
                            broken = True
                            break
                        ans, aname, araw = struct.unpack_from("<III", blob, ap)
                        atype = blob[ap + 15]
                        adata = struct.unpack_from("<I", blob, ap + 16)[0]
                        if aname >= len(pool) or not pool[aname]:
                            continue
                        if ans == 0xFFFFFFFF:
                            kind = "none"
                        else:
                            ns = pool[ans] if ans < len(pool) else None
                            if not ns:
                                kind = "none"
                            elif _is_android_ns(ns):
                                kind = "android"
                            else:
                                continue  # app:name 之类不算
                        if araw != 0xFFFFFFFF and araw < len(pool):
                            val = pool[araw]
                        elif atype == 3 and adata < len(pool):
                            val = pool[adata]
                        else:
                            continue
                        if val and (kind, pool[aname]) not in attrs:
                            attrs[(kind, pool[aname])] = val
                    if ok:
                        if tag == "manifest":
                            pkg = attrs.get(("none", "package"), pkg)
                        elif tag == "meta-data" \
                                and attrs.get(("android", "name")):
                            meta.add(attrs[("android", "name")])
                        elif tag in _PERMISSION_TAGS \
                                and attrs.get(("android", "name")):
                            perms.add(attrs[("android", "name")])
                        elif tag in _COMPONENT_TAGS:
                            if attrs.get(("android", "name")):
                                comps.add(attrs[("android", "name")])
                            if attrs.get(("android", "targetActivity")):
                                comps.add(attrs[("android", "targetActivity")])
                    stack.append((tag, ok))
                    stack_tags[tag] += 1
        except (IndexError, struct.error):
            broken = True  # 这个 chunk 烂了，下一个接着来
        pos += size
    if pool is None:
        return None
    comps = {_resolve_class(c, pkg) for c in comps}
    return (meta, comps, perms, {s for s in pool if s},
            broken or not saw_el, saw_el)


# AAB 的 manifest 是 protobuf（aapt2 Resources.proto 的 XmlNode），
# 字段号照官方 schema：XmlNode.element=1；XmlElement 的
# namespace_uri=2、name=3、attribute=4、child=5；XmlAttribute 的
# namespace_uri=1、name=2、value=3（source/resource_id/compiled_item
# 是 4/5/6，跳过）。手写 wire 解析，零依赖的老规矩。
MAX_PROTO_DEPTH = 64      # manifest 正常嵌套不到 10 层，64 已经很宽
MAX_PROTO_ELEMENTS = 100_000


def _proto_fields(blob, start, end):
    """迭代一段 protobuf 消息的 (field, wire, value)。

    varint 回 int，length-delimited 回 memoryview 切片（不拷贝：
    嵌套 64 层每层拷一份 16MiB 是现成的放大器），32/64 位回
    原始字节。结构烂了（截断、wire type 非法、field 0、varint
    超长）抛 ValueError，调用方整份放弃走 fallback——proto 没有
    AXML 那种 chunk 边界可以跳过烂的接着扫。
    """
    pos = start
    while pos < end:
        key, pos = _proto_varint(blob, pos, end)
        field, wire = key >> 3, key & 7
        if field == 0:
            raise ValueError("proto field 0")
        if wire == 0:
            value, pos = _proto_varint(blob, pos, end)
            yield field, wire, value
        elif wire == 2:
            size, pos = _proto_varint(blob, pos, end)
            if size > end - pos:
                raise ValueError("proto length overrun")
            yield field, wire, blob[pos:pos + size]
            pos += size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            if size > end - pos:
                raise ValueError("proto fixed overrun")
            yield field, wire, blob[pos:pos + size]
            pos += size
        else:  # 3/4 是已废弃的 group，6/7 不存在
            raise ValueError(f"proto wire type {wire}")


def _proto_varint(blob, pos, end):
    result = shift = 0
    for _ in range(10):  # 64 位 varint 最多 10 字节
        if pos >= end:
            raise ValueError("proto varint truncated")
        b = blob[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
    raise ValueError("proto varint too long")


def _proto_str(raw):
    # proto3 的 string 必须是合法 UTF-8，烂了就是整份不可信
    return bytes(raw).decode("utf-8")


def _parse_proto_manifest(blob):
    """protobuf XmlNode manifest -> (meta, comps, perms) 或 None。

    认法和 AXML 一致：只认元素属性，meta-data 的 android:name
    是 key、组件的 android:name 是类名；别的命名空间下的同名
    属性（app:name）不算，meta-data 的 value、文本节点里写个
    key 也不算。根元素不是 manifest 就不是 manifest，回 None
    让调用方走 fallback，别把任意 proto 当清单读。
    """
    try:
        blob = memoryview(blob)
        root = None
        for field, wire, value in _proto_fields(blob, 0, len(blob)):
            if field == 1 and wire == 2:
                root = value  # oneof element，后出现的覆盖先前的
        if root is None:
            return None
        meta, comps, perms, pkg = set(), set(), set(), ""
        # 显式栈迭代，嵌套再深也不爆 Python 递归
        stack = [(root, 0, None, True)]
        elements = 0
        while stack:
            raw, depth, parent_tag, parent_ok = stack.pop()
            if depth > MAX_PROTO_DEPTH:
                return None
            elements += 1
            if elements > MAX_PROTO_ELEMENTS:
                return None
            tag = ""
            el_ns = ""
            attrs = {}
            children = []
            for field, wire, value in _proto_fields(raw, 0, len(raw)):
                if wire != 2:
                    continue
                if field == 2:
                    el_ns = _proto_str(value)
                elif field == 3:
                    tag = _proto_str(value)
                elif field == 4:
                    ns = name = val = ""
                    for af, aw, av in _proto_fields(value, 0, len(value)):
                        if aw != 2:
                            continue
                        if af == 1:
                            ns = _proto_str(av)
                        elif af == 2:
                            name = _proto_str(av)
                        elif af == 3:
                            val = _proto_str(av)
                    # 分清命名空间：package 是无 ns 的，
                    # name/targetActivity 必须是 android ns 的，
                    # app:name 和无 ns 的 name 系统都不认
                    if name and val:
                        if not ns:
                            attrs.setdefault(("none", name), val)
                        elif _is_android_ns(ns):
                            attrs.setdefault(("android", name), val)
                elif field == 5:
                    children.append(value)
                    if len(children) > MAX_PROTO_ELEMENTS:
                        # 一个元素挂几百万子节点，元素计数还没轮到
                        # 查，children/stack 先把内存吃光
                        return None
            if depth == 0 and tag != "manifest":
                return None
            ns_ok = not el_ns or _is_android_ns(el_ns)
            ok = ns_ok and _placement_ok(tag, parent_tag, parent_ok,
                                         depth == 0)
            if ok:
                if tag == "manifest":
                    pkg = attrs.get(("none", "package"), pkg)
                elif tag == "meta-data" and attrs.get(("android", "name")):
                    meta.add(attrs[("android", "name")])
                elif tag in _PERMISSION_TAGS \
                        and attrs.get(("android", "name")):
                    perms.add(attrs[("android", "name")])
                elif tag in _COMPONENT_TAGS:
                    if attrs.get(("android", "name")):
                        comps.add(attrs[("android", "name")])
                    if attrs.get(("android", "targetActivity")):
                        comps.add(attrs[("android", "targetActivity")])
            for child in reversed(children):
                # XmlNode 里 element=1 才是元素，text=2 是文本节点不算
                for field, wire, value in _proto_fields(
                        child, 0, len(child)):
                    if field == 1 and wire == 2:
                        stack.append((value, depth + 1, tag, ok))
    except (ValueError, UnicodeDecodeError):
        return None
    return meta, {_resolve_class(c, pkg) for c in comps}, perms



def _xml_attr(attrs: str, name: str):
    """从标签属性串里抽一个属性值，属性名必须精确匹配。

    以前 (?:android:)?name 的正则能被 app:name、username=
    这种后缀蒙混，注释里的 meta-data 也照单全收。
    """
    m = re.search(r"(?<![\w:.-])" + re.escape(name) +
                  r"\s*=\s*(?:\"([^\"]{1,512})\"|'([^']{1,512})')", attrs)
    if not m:
        return None
    val = m.group(1) if m.group(1) is not None else m.group(2)
    # XML 实体是真解析器会解的：UMENG&#95;APPKEY 就是 UMENG_APPKEY，
    # 不解就是漏报；&amp; 最后解，免得 &amp;#95; 被二次展开
    def _ent(mo):
        body = mo.group(1)
        if body.startswith("#x"):
            return chr(int(body[2:], 16)) if int(body[2:], 16) < 0x110000 \
                else mo.group(0)
        if body.startswith("#"):
            return chr(int(body[1:])) if int(body[1:]) < 0x110000 \
                else mo.group(0)
        return {"lt": "<", "gt": ">", "quot": '"', "apos": "'"}.get(
            body, mo.group(0))
    val = re.sub(r"&(#x[0-9a-fA-F]+|#\d+|lt|gt|quot|apos);", _ent, val)
    return val.replace("&amp;", "&")


def _parse_plain_manifest(text: str):
    """apktool 明文 XML -> (meta, comps, perms)。

    不引 XML 解析器（内部实体展开是另一口锅），手写 token 扫描：
    先剥注释/CDATA/处理指令/DOCTYPE（里面的标签不算数），再按
    引号感知的标签正则走栈，命名空间和父元素位置的口径和
    AXML/proto 版一致。属性值里带 > 或假标签也骗不过去。
    android 命名空间不一定绑在 android 前缀上：
    xmlns:and=".../apk/res/android" + and:name 是合法写法，
    aapt 认，只认字面 android:name 会漏报；反过来 android
    前缀被绑到别的 URI 时 android:name 就不是系统认的那个。
    """
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    text = re.sub(r"<!\[CDATA\[.*?\]\]>", "", text, flags=re.S)
    text = re.sub(r"<\?.*?\?>", "", text, flags=re.S)
    text = re.sub(r"<!DOCTYPE(?:[^>\[]|\[.*?\])*>", "", text, flags=re.S)
    meta, comps, perms, pkg = set(), set(), set(), ""
    stack = []  # (tag, placement_ok, default_ns, {prefix: ns_uri})
    stack_tags: Counter = Counter()
    for m in re.finditer(
            # 属性串里不许有裸 <：以前 [^>"'] 把 "<a <a <a..." 整串
            # 吞进属性里回溯，5 万个就挂死（明文 manifest 上限
            # 16MiB，够塞几百万个）
            r"<(/?)([A-Za-z_][\w:.-]*)((?:[^>\"'<]|\"[^\"]*\"|'[^']*')*?)(/?)>",
            text):
        closing, tag, attrs, self_closing = m.groups()
        if closing:
            if stack_tags.get(tag):
                while stack and stack[-1][0] != tag:
                    stack_tags[stack.pop()[0]] -= 1
                stack_tags[stack.pop()[0]] -= 1
            continue
        parent_tag, parent_ok, parent_ns, parent_prefixes = \
            stack[-1] if stack else (None, True, "", {})
        default_ns = _xml_attr(attrs, "xmlns")
        if default_ns is None:
            default_ns = parent_ns
        prefixes = dict(parent_prefixes)
        for pm in re.finditer(
                r"(?<![\w:.-])xmlns:([A-Za-z_][\w.-]*)\s*=\s*"
                r"(?:\"([^\"]*)\"|'([^']*)')", attrs):
            prefixes[pm.group(1)] = pm.group(2) \
                if pm.group(2) is not None else pm.group(3)
        android_prefixes = [pfx for pfx, uri in prefixes.items()
                            if _is_android_ns(uri)]
        ns_ok = ":" not in tag and (not default_ns
                                    or _is_android_ns(default_ns))
        ok = ns_ok and _placement_ok(tag, parent_tag, parent_ok,
                                     not stack)

        def android_attr(local, attrs=attrs, prefixes=prefixes,
                         android_prefixes=android_prefixes):
            names = [f"{pfx}:{local}" for pfx in android_prefixes]
            if "android" not in prefixes and not android_prefixes:
                # 没声明 android 前缀的手写 manifest，以前认
                # android:name，现在也别突然不认；声明了但绑
                # 错 URI 的不走这条
                names.append(f"android:{local}")
            for attr in names:
                val = _xml_attr(attrs, attr)
                if val:
                    return val
            return None

        if ok:
            if tag == "manifest":
                pkg = _xml_attr(attrs, "package") or pkg
            elif tag == "meta-data":
                name = android_attr("name")
                if name:
                    meta.add(name)
            elif tag in _PERMISSION_TAGS:
                name = android_attr("name")
                if name:
                    perms.add(name)
            elif tag in _COMPONENT_TAGS:
                for local in ("name", "targetActivity"):
                    name = android_attr(local)
                    if name:
                        comps.add(name)
        if not self_closing:
            stack.append((tag, ok, default_ns, prefixes))
            stack_tags[tag] += 1
    return meta, {_resolve_class(c, pkg) for c in comps}, perms

def _manifest_info(blob, warnings):
    """Manifest -> (meta_keys, components, permissions, perms_known)。

    解析不了就退回字符串扫描找 meta-key（medium 证据），但组件
    类名不认了——任意点分字符串凑 high 就是这么来的。权限同理：
    退回时 perms_known=False，diff 不许把「看不见」报成「删了」。
    退回时给 warning，别静默。
    """
    if not blob:
        return set(), set(), set(), False
    parsed = _parse_axml(blob)
    if parsed is not None:
        meta, comps, perms, pool, broken, saw_el = parsed
        if broken:
            warnings.append(
                "AndroidManifest.xml 结构畸形/不完整（无元素或 chunk 损坏），"
                "meta-key/组件证据可能漏报。malformed manifest")
            if not saw_el and not meta and not comps:
                # 只剩池子（元素全被截掉）key 还能捞；元素在但
                # 位置/命名空间不合法时不许退回池子，不然塞个
                # 假 service 再附个烂 chunk 就把 key 捞回来了
                return pool, set(), set(), False
        return meta, comps, perms, not broken
    if blob[:4] == b"\x03\x00\x08\x00":
        warnings.append(
            "AndroidManifest.xml 是畸形 AXML，解析失败，退回字符串扫描，"
            "meta-key 可能漏报、组件类名不计证据。malformed manifest")
        return _strings(blob), set(), set(), False
    # AAB 的 manifest（和 aapt2 --proto-format 的中间产物）是
    # protobuf XmlNode。明文 XML 以 < 开头，先分开再试 proto，
    # 免得 proto 里某个属性值带 < 和 manifest 字样被当明文抽。
    if not blob.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"<"):
        proto = _parse_proto_manifest(blob)
        if proto is not None:
            return proto[0], proto[1], proto[2], True
    text = blob.decode("utf-8", "replace")
    if text.lstrip("\ufeff \t\r\n").startswith("<") and "manifest" in text:
        meta, comps, perms = _parse_plain_manifest(text)
        return meta, comps, perms, True
    warnings.append(
        "AndroidManifest.xml 无法解析（AXML/明文 XML/protobuf 都不是或已损坏），"
        "退回字符串扫描，meta-key 可能漏报、组件类名不计证据。"
        "unparseable manifest")
    return _strings(blob), set(), set(), False


# abi -> (ELF class, e_machine)：arm64/x86_64/mips64 是 64 位，
# 其余 32 位。光对 e_machine 不够，64 位头塞进 armeabi 目录
# 以前也算数（mips/mips64 的 e_machine 还一样，全靠 class 分）。
_ABI_ELF = {
    "arm64-v8a": (2, 183), "armeabi-v7a": (1, 40), "armeabi": (1, 40),
    "x86": (1, 3), "x86_64": (2, 62), "mips": (1, 8), "mips64": (2, 8),
}


def _is_elf(head: bytes, abi: str, file_size: int | None = None) -> bool:
    """验 ELF 头：魔数、class/e_machine 对 abi、ET_DYN、程序头表在文件内。

    以前 20 字节的假头（ET_REL 的 .o 改名都行）就算 .so 证据，
    配个 meta-key 直接凑 high。真 .so 是 ET_DYN 且必有程序头表，
    这两条卡住，伪造成本就不是写几个字节了。head 只读了头
    64 字节，程序头表是否落在文件内拿 file_size 验。
    """
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return False
    ei_class, ei_data, ei_version = head[4], head[5], head[6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return False
    if _ABI_ELF.get(abi, (ei_class, None))[0] != ei_class:
        return False
    ehsize = 64 if ei_class == 2 else 52
    if len(head) < ehsize:
        return False
    fmt = "<" if ei_data == 1 else ">"
    e_type, machine = struct.unpack_from(fmt + "HH", head, 16)
    if e_type != 3:  # ET_DYN，.o 是 ET_REL=1
        return False
    if machine != _ABI_ELF.get(abi, (ei_class, machine))[1]:
        return False
    if ei_class == 2:
        phoff = struct.unpack_from(fmt + "Q", head, 32)[0]
        phentsize, phnum = struct.unpack_from(fmt + "HH", head, 54)
        real_ehsize = struct.unpack_from(fmt + "H", head, 52)[0]
    else:
        phoff = struct.unpack_from(fmt + "I", head, 28)[0]
        phentsize, phnum = struct.unpack_from(fmt + "HH", head, 42)
        real_ehsize = struct.unpack_from(fmt + "H", head, 40)[0]
    if real_ehsize != ehsize or phoff == 0 or phnum == 0:
        return False
    if phentsize != (56 if ei_class == 2 else 32):
        return False
    if file_size is not None and phnum < 0xFFFF \
            and phoff + phnum * phentsize > file_size:
        return False
    return True

def _unknown_prefixes(descriptors: list[str], sdks: list[dict]) -> list[dict]:
    """发现数据集未收录的包前缀候选。

    dex 里成片出现（>=3 个类）、非已知 SDK、非平台/通用库、包名段
    不像混淆短名的，按前三段分组。启发式而已，自有代码也会混进来，
    只叫「候选」。按类数降序，最多 20 个。

    坑：分组只有三段，已知前缀常有四段（com.amap.api.maps），
    组 com.amap.api 是它的父包。以前只排「组在已知前缀下面」，
    高德/穿山甲（com.bytedance.sdk）/支付宝（com.alipay.android）/
    腾讯云（com.tencent.qcloud）全被报成未知。父包也算已知家族，
    两个方向都排。代价：同父包下真出了新 SDK 会被吞，认了——
    把已知 SDK 报成未知更误导。
    """
    known = {p for sdk in sdks for p in sdk.get("package_prefixes", [])}
    # 已知前缀的全部祖先：组落在里面 = 已知家族的父包/本身
    known_anc = set()
    for k in known:
        segs = k.split(".")
        for i in range(1, len(segs) + 1):
            known_anc.add(".".join(segs[:i]))
    generic = {g.rstrip(".") for g in GENERIC_PREFIXES}

    def keep(group):
        segs = group.split(".")
        # 混淆包名段是 a/b/c1 这种短名；首段 cn/com 本来就短，不算
        if any(re.fullmatch(r"[a-z]{1,2}\d*", s) for s in segs[1:]):
            return False
        # 组或组的任一祖先命中已知/通用 = 不报（祖先命中即组在它下面）
        for i in range(1, len(segs) + 1):
            anc = ".".join(segs[:i])
            if anc in generic:
                return False
            if anc in known:
                return False
        return group not in known_anc

    # 先按组过滤再计数：以前每个类都拿 ~130 条前缀逐个 startswith，
    # 6 万个类的 dex 光这步就一秒多。组判定缓存一下，类只管数数。
    verdict: dict[str, bool] = {}
    groups: dict[str, list] = {}  # group -> [类数, 样例(留最小3个)]
    for d in descriptors:
        parts = d.split("/")
        if len(parts) < 3:
            continue  # 包名至少两段（com.vendor.Class）
        group = ".".join(parts[:3]) if len(parts) > 3 else ".".join(parts[:-1])
        ok = verdict.get(group)
        if ok is None:
            ok = verdict[group] = keep(group)
        if not ok:
            continue
        ent = groups.get(group)
        if ent is None:
            ent = groups[group] = [0, []]
        ent[0] += 1
        dotted = d.replace("/", ".")
        samples = ent[1]
        if len(samples) < 3:
            samples.append(dotted)
            samples.sort()
        elif dotted < samples[-1]:
            samples[-1] = dotted
            samples.sort()
    out = [{"prefix": g, "class_count": n, "sample_classes": samples}
           for g, (n, samples) in groups.items() if n >= 3]
    out.sort(key=lambda c: (-c["class_count"], c["prefix"]))
    return out[:20]

def unknown_issue_body(candidates: list[dict]) -> str:
    """未知前缀反馈 issue 的正文模板（预填候选，人工补 SDK 信息）。"""
    lines = [
        "扫描 APK 时发现以下包前缀不在 cn-sdk-atlas 数据集里，",
        "疑似未收录的第三方 SDK（也可能是自有代码/开源库，请先确认）：",
        "",
        "| 包前缀 | 类数 | 样例类 |",
        "|---|---|---|",
    ]
    for c in candidates:
        lines.append("| {} | {} | {} |".format(
            _esc(c["prefix"]), c["class_count"],
            _esc(", ".join(c.get("sample_classes", [])))))
    lines += [
        "",
        "请补充（知道多少填多少，不要贴 APK 文件或个人信息）：",
        "- SDK 名称 / 厂商：",
        "- 官方集成文档链接（证明包名前缀出处）：",
        "- 官方隐私政策链接：",
        "- .so 文件名 / Manifest meta-data key（如有）：",
        "- 收集的个人信息类型 / 使用目的：",
    ]
    return "\n".join(lines)


def unknown_issue_url(candidates: list[dict]) -> str:
    """一键打开预填好的 GitHub issue（标题+正文 URL 编码）。"""
    if not candidates:
        return ""
    title = "[dataset] 未知 SDK 包前缀候选：{}".format(candidates[0]["prefix"])
    if len(candidates) > 1:
        title += " 等 {} 个".format(len(candidates))
    return ("https://github.com/{}/issues/new?title={}&body={}".format(
        ISSUE_REPO, quote(title, safe=""),
        quote(unknown_issue_body(candidates), safe="")))


_DEX_NAME = re.compile(r"classes(?:([2-9]|[1-9]\d+))?\.dex")


def _classify_entry(name: str, is_aab: bool):
    """zip 条目 -> (kind, abi, module)，kind 是 dex/manifest/so/None。

    APK 认根目录那套；AAB 认每个模块目录下的 dex/、manifest/、
    lib/<abi>/（base 和动态功能模块一视同仁），外加 root/ 下
    会被搬到生成 APK 根目录的 classes*.dex 和 lib/<abi>/*.so
    ——官方格式写明 root/ 原样 relocated，以前一律不认，
    SDK 塞 root/classes2.dex 就整片漏报。assets/、
    BUNDLE-METADATA/ 下的同名文件不算，Android 不从那儿
    加载代码（assets 里的代码载荷另有警告，见 _collect）。
    dex 编号只认 classes.dex 和 classes2.dex 起：classes0/1/01
    系统根本不加载，以前塞个 classes1.dex 就能凑 package high。
    """
    parts = name.split("/")
    base = parts[-1]
    if is_aab:
        module = parts[0]
        # 模块名是 split 名，字符集就字母数字下划线连字符；
        # ../dex/classes.dex 这种路径穿越式条目不算模块
        # assets/res/lib 这些是 APK 里的目录名，不是模块名：
        # assets/lib/<abi>/x.so 是载荷，不是模块的 lib
        if module in ("BUNDLE-METADATA", "META-INF", "assets", "res",
                      "lib", "dex", "manifest", "root") \
                or len(parts) < 3 \
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", module):
            return None, None, None
        if (len(parts) == 3 and parts[1] == "dex"
                and _DEX_NAME.fullmatch(base)):
            return "dex", None, module
        if (len(parts) == 3 and parts[1] == "root"
                and _DEX_NAME.fullmatch(base)):
            return "dex", None, module
        if (len(parts) == 3 and parts[1] == "manifest"
                and base == "AndroidManifest.xml"):
            return "manifest", None, module
        if (len(parts) == 4 and parts[1] == "lib"
                and parts[2] in _ABI_MACHINE
                and base.lower().endswith(".so")):
            return "so", parts[2], module
        if (len(parts) == 5 and parts[1] == "root" and parts[2] == "lib"
                and parts[3] in _ABI_MACHINE
                and base.lower().endswith(".so")):
            return "so", parts[3], module
        return None, None, None
    if (len(parts) == 3 and parts[0] == "lib" and parts[1] in _ABI_MACHINE
            and base.lower().endswith(".so")):
        return "so", parts[1], None
    if len(parts) == 1 and _DEX_NAME.fullmatch(base):
        return "dex", None, None
    if name == "AndroidManifest.xml":
        return "manifest", None, None
    return None, None, None


def _glob_match(pattern: str, name: str) -> bool:
    """so_files 的 glob：只有 * 和 ? 是通配，其余字面，大小写敏感。

    以前翻成正则：fnmatch 在 Windows 上大小写不敏感、[BX] 是
    字符类，JS 版两样都不是，同一包两边结果不一样。正则还有
    回溯问题，数据集里塞个 lib*a*a*a*...*.so 就能把扫描器
    挂死（实测 12 个 * 就够）。双指针贪心匹配，没指数回溯。
    """
    p = n = 0
    star = -1   # 最近一个 * 在 pattern 里的位置
    mark = 0    # 那个 * 已经吞到 name 的哪
    while n < len(name):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == name[n]):
            p += 1
            n += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, n
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            n = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def _classify_both(name, scan_root, scan_modules):
    if scan_modules:
        kind, abi, module = _classify_entry(name, True)
        if kind:
            return kind, abi, module
    if scan_root:
        return _classify_entry(name, False)
    return None, None, None


def _is_payload(name: str) -> bool:
    """assets/res 里藏的代码载荷：不算证据（Android 不直接加载），
    但动态加载的插件 dex/apk/.so 就藏这儿，静默放过等于漏报。"""
    if not name.lower().endswith((".dex", ".apk", ".jar", ".so")):
        return False
    parts = name.split("/")
    if parts[0] in ("assets", "res"):
        return True
    # AAB 模块的 assets/、res/ 同理（BUNDLE-METADATA 不打包进 APK）
    return len(parts) > 2 and parts[0] != "BUNDLE-METADATA" \
        and parts[1] in ("assets", "res")


def _collect(zf, sdks, st, depth):
    """从一个 zip（APK/AAB/套娃内层）里收集证据进 st。

    布局判定靠内容：根目录 APK 结构、模块结构、BundleConfig.pb
    三者组合决定扫哪套。两套都在就两套都扫——只挑一套，
    另一套正好是藏 SDK 的地方。
    """
    warnings = st["warnings"]
    infos = zf.infolist()
    names = [info.filename for info in infos]
    if len(infos) > MAX_ENTRIES:
        # 以前超过上限只扫前 10 万条：塞 10 万个垃圾文件在前面，
        # 真 dex/manifest 被挤出扫描范围，整包漏报。相关条目
        # 不管排第几都扫，无关条目本来就只过一遍分类。
        warnings.append(
            f"条目数 {len(infos)} 超过上限 {MAX_ENTRIES}，"
            "无关条目不扫、相关条目照扫。"
            "too many entries, relevant entries still scanned")
    root_layout = any(_classify_entry(n, False)[0] for n in names)
    module_layout = any(_classify_entry(n, True)[0] for n in names)
    has_bundle = "BundleConfig.pb" in names

    # xapk/apks/apkm 套娃：外层没有 dex/manifest 结构，里面是
    # 一堆 split .apk。以前直接报「未找到 dex」完事，SDK 全在
    # 内层。只在外层不像 APK/AAB 时钻——真 APK 的 assets 里
    # 塞的 .apk 是插件/载荷，不是 split，走下面的载荷警告。
    nested = [info for info in infos if re.fullmatch(
        r"(?:splits/|standalones/)?[^/]+\.apk", info.filename, re.I)]
    if nested and not root_layout and not module_layout:
        if depth:
            warnings.append(
                "内层还有嵌套 .apk，套娃太深未继续扫描，"
                "里面的 SDK 可能漏报。nested apk too deep, not scanned")
            return
        warnings.append(
            f"外层没有 dex/manifest、里面有 {len(nested)} 个 .apk，"
            "按 split 容器（xapk/apks/apkm）扫描内层。"
            "split container, scanning nested apks")
        for info in nested[:MAX_NESTED_APKS]:
            blob = _read_capped(zf, info, MAX_NESTED_BYTES,
                                st["nested_budget"], warnings)
            if blob is None:
                continue
            try:
                with zipfile.ZipFile(io.BytesIO(blob)) as inner:
                    _collect(inner, sdks, st, depth + 1)
            except Exception as e:
                warnings.append(f"{info.filename} 不是合法 apk/zip，"
                                f"已跳过：{e}")
        if len(nested) > MAX_NESTED_APKS:
            warnings.append(
                f"内层 .apk 超过 {MAX_NESTED_APKS} 个，"
                f"只扫了前面 {MAX_NESTED_APKS} 个，其余未扫描。")
        return

    scan_root = root_layout or not module_layout
    scan_modules = module_layout and (has_bundle or not root_layout)
    if has_bundle and root_layout and module_layout:
        warnings.append(
            "有 BundleConfig.pb、根目录 APK 结构和模块结构同时存在，"
            "两套都扫并合并证据（只扫一套，另一套正好藏 SDK）；"
            "真 AAB 根目录不会有 APK 结构、真 APK 不该有模块结构，"
            "请确认文件没被动过手脚。"
            "BundleConfig.pb with both APK and module layout, "
            "scanned both")
    elif has_bundle and root_layout:
        warnings.append(
            "有 BundleConfig.pb 但根目录也有 APK 结构"
            "（AndroidManifest.xml/classes*.dex/lib），按 APK 扫描；"
            "真 AAB 根目录不会有这些，请确认文件没被动过手脚。"
            "BundleConfig.pb present but root looks like an APK, "
            "scanned as APK")
    elif module_layout and not has_bundle and not root_layout:
        warnings.append(
            "有模块结构（<module>/dex 等）但没有 BundleConfig.pb，"
            "按 AAB 扫描（删掉它不该让整包瞎掉）；请确认文件完整。"
            "BundleConfig.pb missing, scanned as AAB anyway")
    elif module_layout and not has_bundle and root_layout:
        warnings.append(
            "有模块结构（<module>/dex 等）但没有 BundleConfig.pb、"
            "根目录又是 APK 结构，按 APK 扫描，模块路径未扫描；"
            "请确认文件没损坏，或用 bundletool 生成 universal APK 再扫。"
            "looks like an AAB but BundleConfig.pb is missing")

    payloads = [n for n in names if _is_payload(n)]
    if root_layout and depth == 0:
        # 真 APK 根目录躺着另一个 .apk 不是 split，是载荷
        payloads += [info.filename for info in nested
                     if "/" not in info.filename]
    if payloads:
        shown = ", ".join(payloads[:5])
        if len(payloads) > 5:
            shown += f" 等 {len(payloads)} 个"
        warnings.append(
            f"assets/res 里有未扫描的代码载荷（{shown}）："
            "可能是动态加载的插件 dex/apk/.so，里面的 SDK 扫不到，"
            "申报前请人工确认。unscanned code payloads in assets/res")

    # dex 编号必须从 classes.dex 开始连续：ART 按编号顺序找
    # secondary dex，缺号就停。classes.dex + classes3.dex 里
    # classes3 根本不加载，认了是误报；只有 classes2.dex 同理。
    dex_indices: dict[str, set[int]] = {}
    for name in names:
        kind, _abi, module = _classify_both(name, scan_root, scan_modules)
        if kind == "dex":
            m = _DEX_NAME.fullmatch(name.rsplit("/", 1)[-1])
            dex_indices.setdefault(module or "", set()).add(
                int(m.group(1)) if m.group(1) else 1)
    dex_allowed: dict[str, set[int]] = {}
    for scope, indices in dex_indices.items():
        n = 1
        while n in indices:
            n += 1
        dex_allowed[scope] = set(range(1, n))
        gap = sorted(indices - dex_allowed[scope])
        if gap:
            shown = ", ".join(
                "classes.dex" if i == 1 else f"classes{i}.dex"
                for i in gap[:5])
            if len(gap) > 5:
                shown += f" 等 {len(gap)} 个"
            warnings.append(
                f"{scope + '/' if scope else ''}dex 编号不连续"
                f"（缺 {'classes.dex' if n == 1 else f'classes{n}.dex'}）："
                f"{shown} 前面缺号，"
                "ART 按编号顺序加载、缺号就停，这些 dex 不会加载，"
                "未扫描。dex sequence gap, skipped")

    # .so 只验数据集认得的文件名：2 万个无关 .so 以前每个都
    # 解压验 ELF 还刷一条警告，纯属给 CI 添堵
    so_patterns = [so for sdk in sdks for so in sdk.get("so_files", [])
                   if so not in GENERIC_SO]
    seen_counts: Counter = Counter()
    dup_warned: set[str] = set()
    for info in infos:
        name = info.filename
        kind, abi, module = _classify_both(name, scan_root, scan_modules)
        if kind is None:
            continue
        if seen_counts[name] and name not in dup_warned:
            # 重复条目：不同解析器认第一份还是最后一份不一致
            # （master-key 那套），只扫一份正好藏 SDK。两份都扫
            # 合并证据，警告说清这包不正常。
            warnings.append(
                f"重复条目 {name}，两份都扫并合并证据"
                "（只扫一份能藏 SDK）。"
                "duplicate entry, scanned both copies")
            dup_warned.add(name)
        seen_counts[name] += 1
        if module:
            st["modules"].add(module)
        base = name.rsplit("/", 1)[-1]
        if kind == "so":
            if base in GENERIC_SO or not any(
                    _glob_match(pat, base) for pat in so_patterns):
                continue
            # 只读头 64 字节验 ELF，不把整个 .so 解出来
            try:
                with zf.open(info) as fh:
                    head = fh.read(64)
            except Exception as e:
                warnings.append(f"{name} 读取失败已跳过：{e}")
                continue
            if _is_elf(head, abi, info.file_size):
                st["so_files"].add(base)
            else:
                warnings.append(
                    f"{name} 不是合法 ELF（空文件或伪造），不计为证据。")
        elif kind == "dex":
            m = _DEX_NAME.fullmatch(base)
            index = int(m.group(1)) if m.group(1) else 1
            if index not in dex_allowed.get(module or "", set()):
                continue  # 缺号后面的 dex，上面已经警告过
            st["dex_seen"] = True
            blob = _read_capped(zf, info, MAX_DEX_BYTES,
                                st["budget"], warnings)
            if blob is None:
                continue
            parsed = _dex_descriptors(blob, st["want_domains"])
            if parsed is None:
                warnings.append(
                    f"{name} 不是合法 dex（假文件/截断/加固壳），已忽略，"
                    f"其中 SDK 可能漏报。")
            else:
                defined, referenced = parsed[0], parsed[1]
                if st["want_domains"]:
                    st["domains"] |= parsed[2]
                # 边扫边去重：一百个模块各放一份同样的类表，
                # 全攒到最后再去重是白占内存
                for d in defined:
                    if d not in st["defined_set"]:
                        st["defined_set"].add(d)
                        st["defined"].append(d)
                for d in referenced:
                    if d not in st["referenced_set"]:
                        st["referenced_set"].add(d)
                        st["referenced"].append(d)
        elif kind == "manifest":
            st["manifest_seen"] = True
            blob = _read_capped(zf, info, MAX_MANIFEST_BYTES,
                                st["budget"], warnings)
            if blob is not None:
                if not blob:
                    warnings.append(
                        f"{name} 为空，meta-key/组件类名"
                        "无法检测，结果可能不完整。empty manifest")
                mk, comps, perms, perms_known = _manifest_info(blob, warnings)
                st["meta_keys"] |= mk
                st["components"] |= comps
                st["permissions"] |= perms
                if not perms_known:
                    st["permissions_known"] = False


def _build_matches(sdks, descriptors, referenced, meta_keys,
                   components, so_files) -> list[Match]:
    """证据集 -> Match 列表。APK/AAB 和本地 aar/jar 共用：
    包名实锤、引用降级、.so/meta、共用 meta-key 消歧，
    口径只有一份，两个入口别各写各的。descriptors 是真
    定义的类（dex class_defs / jar 里的 .class），
    referenced 是只被引用的类型（aar/jar 没有这一层，
    传空）。"""
    # 包名命中按前两段分桶：以前 ~90 条前缀 × 全部类逐个扫，
    # 大 dex 直接秒级。桶里通常没几个类。定义和引用各一份桶。
    def bucketize(descs):
        by2: dict[str, list[str]] = {}
        for d in descs:
            by2.setdefault("/".join(d.split("/", 2)[:2]), []).append(d)
        return by2

    defined_by2 = bucketize(descriptors)
    referenced_by2 = bucketize(referenced)

    def package_hit(prefix: str, by2, all_descs) -> bool:
        slash = prefix.replace(".", "/")
        # 桶不存在 = 没有这个前两段的类，直接没命中；只有一段的
        # 前缀（数据集里没有，自定义才有）才回退全表
        bucket = by2.get("/".join(slash.split("/")[:2]), ()) \
            if "/" in slash else all_descs
        return any(d == slash or d.startswith(slash + "/")
                   or d.startswith(slash + "$") for d in bucket)

    # 组件类名建祖先集查前缀。application 类名恰好等于前缀
    # （com.stub.StubApp 这种）也算实锤，所以全名一并收。
    comp_anc = set()
    for c in components:
        segs = c.replace("$", ".").split(".")
        for i in range(1, len(segs) + 1):
            comp_anc.add(".".join(segs[:i]))

    def manifest_hit(prefix: str) -> bool:
        return prefix in comp_anc

    matches: list[Match] = []
    for sdk in sdks:
        evidence: list[str] = []
        for prefix in sdk.get("package_prefixes", []):
            if not prefix:
                continue  # 空前缀能被相对组件名凑出祖先 ""，别认
            if package_hit(prefix, defined_by2, descriptors):
                evidence.append(f"package:{prefix}")
            elif manifest_hit(prefix):
                if (descriptors or referenced) and not package_hit(
                        prefix, referenced_by2, referenced):
                    # Manifest 里声明了组件、dex 里却没有任何这个
                    # 包的类：手写一条假 service 就能凑 high，
                    # 也可能是 split/加固。降 medium。dex 完全
                    # 没类型（无代码 split）时没法核对，保持 high。
                    evidence.append(f"manifest-class-ref:{prefix}")
                else:
                    evidence.append(f"manifest-class:{prefix}")
            elif package_hit(prefix, referenced_by2, referenced):
                # 只被引用、类不在包里：compileOnly / adapter
                # 引用了没装的 SDK 都是这样，只给 medium
                evidence.append(f"package-ref:{prefix}")
        for so in sdk.get("so_files", []):
            # so_files 支持 glob：高德这种把版本号写进文件名的
            # （libAMapSDK_MAP_v7_9_0.so）写成 libAMapSDK_MAP_v*.so。
            # 通用库黑名单看命中的实际文件名，glob 绕不过去。
            for hit in sorted(f for f in so_files if _glob_match(so, f)):
                if hit in GENERIC_SO or so in GENERIC_SO:
                    continue
                evidence.append(f"so:{hit}")
        for key in sdk.get("meta_data_keys", []):
            if key in meta_keys:
                evidence.append(f"meta:{key}")
        evidence = list(dict.fromkeys(evidence))
        if evidence:
            matches.append(Match(sdk=sdk, evidence=evidence))

    # ---- 共用 meta-key 消歧 ----
    # 同厂商 SDK 常共用一个 key（UMENG_APPKEY 统计/推送都用、
    # JPUSH_APPKEY 极光三兄弟共用、百度/高德地图定位共用）。
    # 规则：
    #  * 独有 key/包名实锤了一个兄弟，只靠共用 key 的另一个降 low
    #    候选——以前直接滤掉，真实共存（统计+推送都装、推送 dex
    #    被混淆只剩 key）会被误杀。降级不删除，申报表隔离展示；
    #  * 兄弟只有 .so 实锤时，共用 key 那条降 low 候选不进申报表
    #    （百度地图靠 .so 命中，百度定位只命中共用 key 以前是
    #    medium 直接进正式清单，多报位置/Wi-Fi 数据类型）；
    #  * 全家都只有共用 key 时整组标 low 候选，让人核对；
    #  * 名字太泛的 key（PUSH_APPID，个推那套）只靠它命中一律 low，
    #    凑齐三个也不行。
    key_owners = Counter(k for s in sdks for k in s.get("meta_data_keys", []))

    def hit_keys(m: Match) -> set[str]:
        return {e[5:] for e in m.evidence if e.startswith("meta:")}

    def meta_only(m: Match) -> bool:
        return bool(m.evidence) and all(e.startswith("meta:") for e in m.evidence)

    def has_unique_key(m: Match) -> bool:
        return any(key_owners[k] == 1 and k not in GENERIC_META_KEYS
                   for k in hit_keys(m))

    strong_keys: set[str] = set()   # 包名/组件/独有 key 实锤者的全部 key
    so_keys: set[str] = set()       # 只有 .so 实锤者的 key
    for m in matches:
        kinds = m._kinds
        if kinds & {"package", "manifest-class",
                    "manifest-src-class"} or has_unique_key(m):
            strong_keys |= set(m.sdk.get("meta_data_keys", []))
        elif "so" in kinds:
            so_keys |= set(m.sdk.get("meta_data_keys", []))

    for m in matches:
        if meta_only(m) and not has_unique_key(m):
            keys = hit_keys(m)
            if not keys:
                continue
            if keys <= GENERIC_META_KEYS:
                note = "generic key name, verify manually"
            elif keys <= strong_keys:
                note = ("sibling confirmed, shared key only - "
                        "may or may not be installed, verify manually")
            elif keys <= (strong_keys | so_keys):
                note = "sibling confirmed by .so only, verify manually"
            else:
                continue  # 全家只有共用 key，下面整组标
            m.evidence.append(
                f"meta-shared:{','.join(sorted(keys))} ({note})")

    # 全家都只有共用 key 证据时整组标候选
    ambiguous = [m for m in matches if meta_only(m) and not has_unique_key(m)
                 and not any(e.startswith("meta-shared:") for e in m.evidence)]
    for m in ambiguous:
        others = sorted({o.sdk["id"] for o in ambiguous if o is not m
                         and hit_keys(m) & hit_keys(o)})
        if others:
            m.evidence.append(
                f"meta-shared:{','.join(sorted(hit_keys(m)))} "
                f"(ambiguous, also matches {', '.join(others)})")

    return matches


def scan_apk_detailed(apk_path: str | Path, sdks: list[dict],
                      collect_domains: bool = False) -> ScanResult:
    """扫一个 APK 或 AAB（靠内容认，不靠扩展名；xapk/apks 套娃也钻）。

    collect_domains=True 时顺带扫 dex 字符串里写死的 URL 域名
    （diff 用，普通 scan 不开，省得全字符串池白过一遍）。
    """
    warnings = _Warnings()
    st = {
        "warnings": warnings,
        "defined": [], "defined_set": set(),
        "referenced": [], "referenced_set": set(),
        "meta_keys": set(), "components": set(), "so_files": set(),
        "modules": set(), "budget": [0], "nested_budget": [0],
        "dex_seen": False, "manifest_seen": False,
        "permissions": set(), "permissions_known": True,
        "domains": set(), "want_domains": collect_domains,
    }
    with zipfile.ZipFile(apk_path) as zf:
        _collect(zf, sdks, st, depth=0)

    descriptors = st["defined"]
    referenced = st["referenced"]
    meta_keys, components, so_files = \
        st["meta_keys"], st["components"], st["so_files"]

    # 没 dex / 没 manifest 以前全是静默「未检测到」，拿着空清单
    # 去申报最坑。缺啥喊啥。
    if st["modules"] - {"base"}:
        # 功能模块里的 SDK 一样要申报，扫是扫了，提醒一句它在里面
        mods = sorted(st["modules"])
        shown = ", ".join(mods[:10])
        if len(mods) > 10:
            shown += f" 等 {len(mods)} 个"
        warnings.append(
            "AAB 含 {} 个模块（{}），动态功能模块里的 SDK 已一并扫描，"
            "申报时别漏。aab modules scanned: {}".format(
                len(mods), shown, shown))
    if not st["dex_seen"]:
        warnings.append(
            "未找到 classes*.dex：包名指纹无法检测，结果可能不完整"
            "（无 dex 的 split 包/加固壳都会这样）。no dex found")
    if not st["manifest_seen"]:
        warnings.append(
            "未找到 AndroidManifest.xml：meta-key/组件类名无法检测，"
            "结果可能不完整。no manifest found")

    matches = _build_matches(sdks, descriptors, referenced,
                             meta_keys, components, so_files)

    # ---- 混淆警告 ----
    # 一批 SDK 只有包名指纹，R8 混淆后整片漏报且以前一声不吭，
    # 用户拿着「未检测到」去申报。类名大面积变短就是混淆的信号。
    # 数字现算，别写死（数据集扩了写死就撒谎）。只看定义类，
    # 引用的框架类名本来就长，会把比例冲淡。
    pkg_only = sum(1 for s in sdks if s.get("package_prefixes")
                   and not s.get("so_files") and not s.get("meta_data_keys"))
    if len(descriptors) >= 20:
        short = sum(1 for d in descriptors
                    if re.fullmatch(r"[a-z]{1,2}(\$.*)?", d.rsplit("/", 1)[-1]))
        if short / len(descriptors) > 0.5:
            warnings.append(
                "dex 类名大面积混淆（短类名占比过半）：只有包名指纹的 SDK"
                f"（数据集里 {pkg_only}/{len(sdks)} 个）可能整片漏报，申报前请结合项目依赖核对。"
                "obfuscated dex: package-only SDKs may be missed")
    if not any(e.startswith("package:") for m in matches for e in m.evidence) \
            and (descriptors or referenced):
        warnings.append(
            "未见任何包名命中：若 APK 已混淆/加固，只有包名指纹的 SDK"
            f"（{pkg_only}/{len(sdks)} 个）无法检测，结果可能不完整。")

    matches.sort(key=lambda m: (m.sdk["category"], m.sdk["id"]))
    if collect_domains and len(st["domains"]) >= MAX_DOMAINS:
        warnings.append(
            f"写死域名超过 {MAX_DOMAINS} 个，已截断，域名 diff 可能不全。"
            "domain list truncated")
    return ScanResult(matches=matches, warnings=warnings.finish(),
                      unknown_prefixes=_unknown_prefixes(descriptors, sdks),
                      permissions=sorted(st["permissions"]),
                      permissions_known=st["permissions_known"]
                      and st["manifest_seen"],
                      domains=sorted(st["domains"]))

def scan_apk(apk_path: str | Path, sdks: list[dict]) -> MatchList:
    """扫 APK 或 AAB 都行，靠内容认格式，不看扩展名。"""
    result = scan_apk_detailed(apk_path, sdks)
    return MatchList(result.matches, result.warnings, result.unknown_prefixes)


# 同一个入口，名字给拿着 .aab 的人顺手用
scan_aab = scan_apk
scan_aab_detailed = scan_apk_detailed


# U+2028/U+2029/U+0085 在不少渲染器里是换行，能伪造申报行；
# U+202E 和 bidi 隔离符能把文字方向搅反（Trojan Source 那套）。
_CTRL = re.compile(r"[\x00-\x1f\x7f\x85\u2028\u2029\u202a-\u202e"
                   r"\u2066-\u2069\ufeff\ud800-\udfff]")


def _clean(obj):
    """JSON 输出前把孤代理换成 �：zip 条目名（cp437 解的）、
    绕过 load_dataset 直接传的 dict 都可能带，ensure_ascii=False
    吐出去写文件/打印时 utf-8 编码会炸。"""
    if isinstance(obj, str):
        return re.sub(r"[\ud800-\udfff]", "\ufffd", obj)
    if isinstance(obj, list):
        return [_clean(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _clean(v) for k, v in obj.items()}
    return obj


def _esc(text: str) -> str:
    # 注入面一锅端：换行伪造申报行、| 劈表、ANSI 伪造 CI 日志，
    # 还有 Markdown 链接——[点我](https://evil) 塞进厂商名/文件名/
    # 隐私链接栏，渲染出来就是个真链接，<img onerror> 同理。
    # 反斜杠先转义，免得 \[ 这种把后面的转义顶掉。
    s = _CTRL.sub(" ", str(text)).replace("\\", "\\\\")
    for ch in "|[]<>`":
        s = s.replace(ch, "\\" + ch)
    return s


def _warnings_of(matches, warnings) -> list[str]:
    if warnings is not None:
        return list(warnings)
    return list(getattr(matches, "warnings", []) or [])


def _unknown_of(matches, unknown) -> list[dict]:
    if unknown is not None:
        return list(unknown)
    return list(getattr(matches, "unknown_prefixes", []) or [])


def _unknown_section(candidates: list[dict]) -> list[str]:
    """未知前缀候选一节：Markdown/申报表共用，JS 版逐行一致。"""
    if not candidates:
        return []
    lines = ["", "### 未知包前缀候选（数据集未收录，勿直接申报）", "",
             "以下包前缀在 dex 里成片出现但不在数据集里，可能是未收录的"
             "第三方 SDK，也可能是自有代码/开源库，请人工确认：", "",
             "| 包前缀 | 类数 | 样例类 |", "|---|---|---|"]
    for c in candidates:
        lines.append("| {} | {} | {} |".format(
            _esc(c["prefix"]), c["class_count"],
            _esc(", ".join(c.get("sample_classes", [])))))
    lines += ["",
              "确认是第三方 SDK 后，点这里一键反馈（已预填候选信息）："
              + unknown_issue_url(candidates), ""]
    return lines


_LOCKFILE_KINDS = {"pod", "pod-shared", "spm", "carthage",
                   "podfile", "podfile-shared", "podfile-test",
                   "package-swift", "package-swift-shared",
                   "cartfile", "cartfile-shared",
                   "gradle", "gradle-shared", "gradle-test",
                   "maven", "maven-shared", "maven-test",
                   "pub", "pub-shared", "pub-dev",
                   "npm", "npm-dev",
                   "ohpm", "ohpm-name", "ohpm-dev",
                   "pbxproj-spm", "pbxproj-spm-shared",
                   "pbxproj-spm-test", "bazel",
                   "bazel-shared",
                   "nuget", "nuget-name", "nuget-test",
                   "vcpkg", "vcpkg-name", "vcpkg-host",
                   "conan", "conan-name", "conan-build"}


def _is_lockfile_scan(matches, source_kind: str | None) -> bool:
    # 没检出时证据里看不出来，靠调用方传 source_kind；
    # 检出了就看证据种类，库用户不传也对。
    if source_kind is not None:
        return source_kind == "lockfile"
    return any(m._kinds & _LOCKFILE_KINDS for m in matches)


def is_sensitive_permission(permission: str) -> bool:
    """定位/相机/录音那批。清单在下面 SENSITIVE_PERMISSIONS，
    不求全：标了的是真敏感，没标的不代表没事。"""
    return permission in SENSITIVE_PERMISSIONS


def permissions_to_markdown(permissions: list[str],
                            permissions_known: bool = True,
                            source_kind: str | None = None) -> str:
    """单包的权限清单。以前权限只在 diff 里露面，扫一个包
    想看它到底申请了啥还得自己翻 Manifest，解析明明已经
    做完了，藏着没道理。

    丑话：这是整个包合并后的声明，分不清哪个权限是哪个
    SDK 申请的、哪个是你自己申请的，别硬往 SDK 头上安。
    known=False 时空列表不等于没权限，明说。"""
    perms = sorted(set(permissions))
    sensitive = [p for p in perms if is_sensitive_permission(p)]
    lines = [f"### 权限清单（{len(perms)} 个，"
             f"敏感 {len(sensitive)} 个）", ""]
    if not permissions_known:
        lines += [
            "> ⚠️ 这份输入没有可信的权限信息（依赖清单里"
            "根本没有，或 Manifest/Info.plist 没解析出来），"
            "上面这个数不算数，空着不等于没申请权限。"
            "要权限清单，扫打好的包。",
            ""]
        return "\n".join(lines)
    if not perms:
        lines += ["没声明任何权限（uses-permission / "
                  "Info.plist 用途串 / ohos 权限都没有）。", ""]
        return "\n".join(lines)
    # 敏感的排前面，申报时先看这批；怪包塞几百个权限
    # 也别把报告刷爆，完整清单走 --format json
    ordered = sensitive + [p for p in perms
                           if p not in sensitive]
    for p in ordered[:200]:
        mark = " ⚠️敏感权限" if p in sensitive else ""
        lines.append(f"- `{_esc(p)}`{mark}")
    if len(ordered) > 200:
        lines.append(f"- …等 {len(ordered)} 个，完整清单用 "
                     "--format json --permissions 看")
    if source_kind == "manifest":
        lines += ["",
                  "> 这是源码 manifest 里声明的权限，依赖库合并"
                  "进来的还没算；也分不清哪个是哪个 SDK 申请的、"
                  "哪个是你自己申请的，申报权限用途时自己对。", ""]
    else:
        lines += ["",
                  "> 权限是整个包合并后的声明，分不清哪个是"
                  "哪个 SDK 申请的、哪个是你自己申请的，"
                  "申报权限用途时自己对。", ""]
    return "\n".join(lines)


def to_markdown(matches: list[Match], apk_name: str = "",
                warnings: list[str] | None = None,
                unknown: list[dict] | None = None,
                allowed: set[str] | None = None,
                source_kind: str | None = None,
                permissions: list[str] | None = None,
                permissions_known: bool = True) -> str:
    allowed = allowed or set()
    lockfile = _is_lockfile_scan(matches, source_kind)
    lines: list[str] = []
    title = f"SDK scan: {_esc(apk_name)}" if apk_name else "SDK scan"
    lines.append(f"## {title}")
    lines.append("")
    if not matches:
        lines.append("No known Chinese SDKs detected. / 未检测到已知国产 SDK。")
        lines.append("")
        if lockfile:
            lines.append(
                "> 注意：依赖清单里没匹配到已知 SDK 指纹，不等于没集成——"
                "手动拖进工程的本地库（.xcframework/.aar/.jar）、本地路径依赖"
                "都不在清单里（扫工程目录会合并本体，单扫清单不会），"
                "申报前请结合工程核对。")
        elif source_kind == "archive":
            lines.append(
                "> 注意：这个 aar/jar 里没匹配到已知 SDK 指纹，不等于它"
                "干净——类名混淆/relocate 过、或 SDK 藏在 assets 动态"
                "加载的载荷里，都会漏报，申报前请结合厂商文档核对。")
        elif source_kind == "iosbin":
            lines.append(
                "> 注意：embedded framework 里没匹配到已知 SDK，不等于"
                "没接——静态链接进主二进制的 SDK 这里看不见，申报前请"
                "结合锁文件和工程核对。")
        elif source_kind == "harmony":
            lines.append(
                "> 注意：鸿蒙本体只认 .so 文件名和 abc 字符串里的"
                "包名前缀，纯 ArkTS 实现、或字符串被混淆的 SDK "
                "会漏报，「未检测到」不等于没集成，申报前请结合"
                "oh-package.json5 核对。")
        elif source_kind == "mapping":
            lines.append(
                "> 注意：mapping 里只有被改名的类、seeds 里只有"
                "入口类，-keep 保住原名的 SDK 类不在里面，"
                "「未检测到」不等于没集成；mapping 还得跟要"
                "申报的包同一次构建。")
        elif source_kind == "manifest":
            lines.append(
                "> 注意：源码 manifest 里没匹配到已知 SDK，不等于"
                "没集成——依赖库 aar 合并进来的组件/meta-key "
                "不在源码这份里，申报前请结合依赖清单核对。")
        elif source_kind == "keep":
            lines.append(
                "> 注意：keep 规则里没认出已知 SDK，不等于没接——"
                "没写规则的 SDK 这里看不见，写了的也可能是删 "
                "SDK 后剩下的，申报前请结合依赖清单核对。")
        elif source_kind == "web":
            lines.append(
                "> 注意：网页入口里没认出已知 SDK 脚本，不等于"
                "没接——动态拼地址、服务端注入、没登记域名的"
                "都看不见，申报前请结合工程核对。")
        elif source_kind == "snapshot":
            lines.append(
                "> 注意：这是上次 scan 存的基线快照，不是现扫"
                "的包。快照多旧结果就多旧，当时没扫到的现在"
                "也不会凭空出现。")
        else:
            lines.append(
                "> 注意：一批 SDK 只有包名指纹，APK 若已混淆/加固会整片"
                "漏报，「未检测到」不等于没集成，申报前请结合项目依赖核对。")
    else:
        lines.append(f"Detected {len(matches)} SDK(s). / 共检测到 {len(matches)} 个 SDK。")
        lines.append("")
        lines.append("| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |")
        lines.append("|---|---|---|---|---|---|")
        for m in matches:
            s = m.sdk
            name = f"{s['name_zh']} ({s['name_en']})"
            lines.append(
                "| {} | {} | {} | {} | {} | {} |".format(
                    _esc(name),
                    _esc(s["vendor"]),
                    _esc(s["category"]),
                    m.confidence + (" (allowlisted)" if s["id"] in allowed else ""),
                    _esc(", ".join(m.evidence)),
                    _esc(", ".join(s.get("data_types", []))),
                )
            )
        lines.append("")
        if any(m.confidence == "low" for m in matches):
            lines.append(
                "> Low-confidence rows are candidates that cannot be told "
                "apart from sibling SDKs (shared meta-data key or an "
                "over-broad keep rule) — not confirmed installs. "
                "低置信行是分不清具体产品的候选（共用 meta-key / "
                "太宽的 keep 规则），别直接抄进申报清单。"
            )
        lines.append(
            "> Fingerprint match only — verify before filing store privacy declarations. "
            "指纹匹配仅供参考，申报前请人工核对。"
        )
        if lockfile:
            lines.append(
                "> 依赖清单/声明证明构建图里有它（锁文件是解析到"
                "的确切版本，声明版只是约束），不证明它链进了"
                "上架的包——测试、其他平台、其他 flavor 的依赖"
                "也在清单里，申报前确认它真在出货的包里。")
        if source_kind == "archive":
            lines.append(
                "> 这是扫 aar/jar 本体的结果：它证明这个库文件里有这些 "
                "SDK，不证明你的 app 真的引用了它、或引用的是这一份，"
                "申报前确认它真在出货的包里。")
        if source_kind == "iosbin":
            lines.append(
                "> 这是扫 iOS 本体的结果：embedded framework 在包里"
                "基本就是真链进去了；但静态链接进主二进制的 SDK "
                "这里看不见，没报出来的不等于没接。")
        if source_kind == "harmony":
            lines.append(
                "> 这是扫鸿蒙本体的结果：abc 只有字符串没有类定义"
                "表，单独命中只给 medium；纯 ArkTS 的 SDK 可能"
                "整片漏报，没报出来的不等于没接。")
        if source_kind == "mapping":
            lines.append(
                "> 这是扫 mapping/seeds 的结果：报出来的类真在"
                "那次构建里；但 -keep 保住原名的类不在 mapping "
                "里，没报出来的不等于没接，mapping 跟包不是"
                "同一次构建的话整份都别信。")
        if source_kind == "manifest":
            lines.append(
                "> 这是扫源码 AndroidManifest.xml 的结果：组件/"
                "meta-key 是声明不是 dex 实锤，依赖库合并进来"
                "的组件不在里面，没报出来的不等于没接。")
        if source_kind == "web":
            lines.append(
                "> 这是扫网页入口的结果：脚本地址写在页面里"
                "不等于线上真加载了，模板占位符和示例代码"
                "分不出来；动态拼地址的看不见。")
        if source_kind == "keep":
            lines.append(
                "> 这是扫 keep 规则的结果：规则是人手贴的，"
                "单独一条只给 medium，可能是删 SDK 后剩下的；"
                "没写规则的 SDK 这里看不见，没报出来的不等于没接。")
        if source_kind == "snapshot":
            lines.append(
                "> 这是基线快照记录的结果，不是现扫的包："
                "置信度和证据以当时为准，数据集/规则后来改了"
                "不会重算。快照多旧结果就多旧。")
        if any(m.sdk["id"] in allowed for m in matches):
            lines.append(
                "> allowlisted 的 SDK 只是不触发 --fail-on，照样在包里、"
                "照样要申报，别当没检出。"
            )
        if any(m.sdk["category"] == "hardening" for m in matches):
            lines.append(
                "> ⚠️ Hardening detected: dex may be encrypted, package-name-only "
                "SDKs can be missed. Scan the pre-hardening APK for declarations. "
                "检测到加固：dex 可能已加密，只靠包名识别的 SDK 会漏报，"
                "合规申报请扫加固前的包。"
            )
    if permissions is not None:
        lines.append("")
        lines.append(permissions_to_markdown(
            permissions, permissions_known,
            source_kind=source_kind).rstrip())
    for w in _warnings_of(matches, warnings):
        lines.append(f"> ⚠️ {_esc(w)}")
    lines.extend(_unknown_section(_unknown_of(matches, unknown)))
    lines.append("")
    return "\n".join(lines)


def to_json(matches: list[Match], warnings: list[str] | None = None,
            unknown: list[dict] | None = None,
            allowed: set[str] | None = None,
            permissions: list[str] | None = None,
            permissions_known: bool = True,
            source_kind: str | None = None,
            domains: list[str] | None = None) -> str:
    allowed = allowed or set()
    payload = [
        {
            "id": m.sdk["id"],
            # 只在真用了 allowlist 时加这个字段，没用的人输出不变
            **({"allowed": m.sdk["id"] in allowed} if allowed else {}),
            # 版本只有依赖清单扫得出来，没有就不加字段，不编
            **({"version": m.version} if m.version else {}),
            "name_zh": m.sdk["name_zh"],
            "name_en": m.sdk["name_en"],
            "vendor": m.sdk["vendor"],
            "category": m.sdk["category"],
            "confidence": m.confidence,
            "confidence_label": m.confidence_label,
            "evidence": m.evidence,
            "data_types": m.sdk.get("data_types", []),
            "purpose": m.sdk.get("purpose", ""),
            "privacy_url": m.sdk.get("privacy_url", ""),
            "privacy_url_scope": m.sdk.get("privacy_url_scope", "none"),
        }
        for m in matches
    ]
    warns = _warnings_of(matches, warnings)
    cands = _unknown_of(matches, unknown)
    if permissions is not None:
        # 要了权限就包一层，字段齐全、顺序稳定，这份 json
        # 存下来就是基线快照，之后 diff 能直接拿它当旧版
        perms = sorted(set(permissions))
        out = {"matches": payload,
               "permissions": perms,
               "sensitive_permissions": [
                   p for p in perms
                   if is_sensitive_permission(p)],
               "permissions_known": permissions_known,
               "warnings": warns}
        if source_kind:
            out["source_kind"] = source_kind
        if domains is not None:
            out["domains"] = sorted(set(domains))
        # 快照模式下未知前缀恒写（空也写）：不写的话之后
        # diff 分不清「当时没有」还是「当时没记」
        out["unknown_prefixes"] = cands
        if cands:
            out["unknown_issue_url"] = unknown_issue_url(cands)
        return json.dumps(_clean(out), ensure_ascii=False,
                          indent=2)
    if warns or cands:
        # 有警告/未知候选时包一层，别让调用方把不完整结果当完整清单；
        # 都没有保持原来的裸数组，老脚本不用改。
        out = {"matches": payload, "warnings": warns}
        if cands:
            out["unknown_prefixes"] = cands
            out["unknown_issue_url"] = unknown_issue_url(cands)
        return json.dumps(_clean(out), ensure_ascii=False, indent=2)
    return json.dumps(_clean(payload), ensure_ascii=False, indent=2)


# 申报表里「收集个人信息类型」那一栏要写中文，data_types 是英文代号，翻一下。
# 没收录的代号原样输出，宁可露怯也别瞎翻。
DATA_TYPE_ZH = {
    "device_id": "设备标识信息",
    "ad_id": "广告标识信息",
    "location": "位置信息",
    "app_list": "应用列表信息",
    "app_usage": "应用使用信息",
    "network": "网络信息",
    "push_token": "推送标识信息",
    "social_account": "社交账号信息",
    "payment": "支付信息",
    "crash_log": "崩溃日志",
    "device_model": "设备型号",
    "browsing": "浏览信息",
    "wifi_info": "Wi-Fi 信息",
    "cell_info": "基站信息",
    "chat_content": "聊天内容",
    "audio": "语音信息",
    "video": "视频信息",
    "files": "文件信息",
    "behavior": "行为信息",
    "phone_number": "手机号码",
    "account": "账号信息",
}

# 兼容旧引用；申报表实际用 Match.confidence_label（带证据来源）
CONFIDENCE_ZH = {
    "high": "high（包名命中）",
    "medium": "medium（仅 .so/meta-key 命中，请人工确认）",
    "low": "low（分不清具体产品的候选）",
}


def _privacy_cell(sdk: dict) -> str:
    """申报表隐私政策链接栏。

    scope=sdk 的是明确覆盖该 SDK 的开发者平台政策页，可以直接填；
    scope=portal 的只是厂商通用隐私门户/公司级政策（privacy.qq.com
    这种根路径），冒充 SDK 专属页贴进申报有被打回的风险，必须标注；
    没链接的标待补充。老数据集没 scope 字段时按 portal 保守处理。
    """
    url = sdk.get("privacy_url") or ""
    if not url or not url.startswith("https://"):
        # 数据集校验挡一层，这里再挡一层：绕过 load_dataset
        # 直接传 dict 进来时 javascript: 也进不了申报表
        return "待补充（请填官方隐私政策链接）"
    if sdk.get("privacy_url_scope", "portal") == "sdk":
        return url
    return f"{url}（厂商隐私门户，非 SDK 专属页，请核对）"


# 申报表六栏。Markdown / CSV / TSV 和浏览器版共用这一份，
# 各写各的迟早有一边口径漂移（测试拿 TSV 和 JS 版逐字对拍）。
DECLARATION_HEADER = ["SDK 名称", "提供方", "使用目的",
                      "收集个人信息类型", "隐私政策链接", "检测置信度"]


def _declaration_row(m: Match, allowed: set[str] | None = None) -> list[str]:
    s = m.sdk
    types = "、".join(DATA_TYPE_ZH.get(t, t) for t in s.get("data_types", []))
    label = m.confidence_label
    if allowed and s["id"] in allowed:
        # allowlist 只免 --fail-on。申报表里不标出来，抄表的人
        # 容易以为这行不用报了——它在包里，该报还得报。
        label += "（allowlisted，仍需申报）"
    return [s["name_zh"], s["vendor"], s.get("purpose") or "待补充",
            types, _privacy_cell(s), label]


def _sheet_cell(text: str) -> str:
    # 表格版的格子：tab/换行能伪造整行，先压成空格；以 = + - @
    # 开头的格子粘进 Excel 会被当公式执行（CSV 公式注入），
    # 前导空格也挡不住，一起加单引号掐掉。和浏览器版 tsvCell 一致。
    s = _CTRL.sub(" ", str(text))
    return "'" + s if re.match(r" *[=+\-@]", s) else s


def _declaration_sheet_rows(matches, allowed=None) -> list[list[str]]:
    confirmed = [m for m in matches if m.confidence != "low"]
    candidates = [m for m in matches if m.confidence == "low"]
    rows = [list(DECLARATION_HEADER)]
    rows += [_declaration_row(m, allowed) for m in confirmed]
    if candidates:
        # 低置信空一行隔离在后、重复表头：确认完哪行是真的，
        # 整行剪上去就行，不用重新抄
        rows.append([])
        rows.append(["待人工确认（低置信候选，勿直接申报）"])
        rows.append(list(DECLARATION_HEADER))
        rows += [_declaration_row(m, allowed) for m in candidates]
    return rows


def to_declaration_tsv(matches: list[Match],
                       allowed: set[str] | None = None) -> str:
    """申报表 TSV 版，粘进 Excel / 在线表格。和浏览器版逐字一致。"""
    return "\n".join("\t".join(_sheet_cell(c) for c in row)
                     for row in _declaration_sheet_rows(matches, allowed)) + "\n"


def to_declaration_csv(matches: list[Match],
                       allowed: set[str] | None = None) -> str:
    """申报表 CSV 版。逗号/引号走 csv 模块正经引用，别自己拼。"""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    for row in _declaration_sheet_rows(matches, allowed):
        writer.writerow([_sheet_cell(c) for c in row])
    return buf.getvalue()


def _empty_declaration_note(source_kind, lockfile) -> str:
    """没检出时那句丑话。Markdown/docx/html 共用一份，
    各写各的迟早有一边把「未检测到≠没集成」写丢。"""
    if lockfile:
        return ("注意：依赖清单里没匹配到已知 SDK 指纹，不等于没集成——"
                "手动拖进工程的本地库（.xcframework/.aar/.jar）、本地路径依赖"
                "都不在清单里（扫工程目录会合并本体，单扫清单不会），"
                "申报前请结合工程核对。")
    if source_kind == "archive":
        return ("注意：这个 aar/jar 里没匹配到已知 SDK 指纹，不等于它"
                "干净——类名混淆/relocate 过都会漏报，申报前请结合"
                "厂商文档核对。")
    if source_kind == "iosbin":
        return ("注意：embedded framework 里没匹配到已知 SDK，"
                "不等于没接——静态链接进主二进制的 SDK 这里"
                "看不见，申报前请结合锁文件和工程核对。")
    if source_kind == "mapping":
        return ("注意：mapping 里只有被改名的类、seeds 里只有"
                "入口类，-keep 保住原名的 SDK 类不在里面，"
                "「未检测到」不等于没集成。")
    if source_kind == "manifest":
        return ("注意：源码 manifest 里没匹配到已知 SDK，"
                "依赖库合并进来的组件不在这份里，"
                "申报前请结合依赖清单核对。")
    if source_kind == "keep":
        return ("注意：keep 规则里没匹配到已知 SDK，不等于"
                "没集成——没写规则的 SDK 这里看不见，申报前"
                "请结合依赖清单核对。")
    if source_kind == "web":
        return ("注意：网页入口里没匹配到已知 SDK 脚本，不"
                "等于没集成——动态注入的看不见，申报前请"
                "结合工程核对。")
    if source_kind == "snapshot":
        return ("注意：这是基线快照记录，不是现扫的包，"
                "快照多旧结果就多旧。")
    return ("注意：一批 SDK 只有包名指纹，APK 若已混淆/加固会整片"
            "漏报，「未检测到」不等于没集成，申报前请结合项目依赖核对。")


def _declaration_notes(matches, confirmed, source_kind,
                       lockfile) -> list[str]:
    """申报表表尾的丑话清单（不带格式前缀）。
    Markdown/docx/html 共用，口径只维护一份。"""
    notes = []
    if any(m.sdk["category"] == "hardening" for m in matches):
        notes.append("⚠️ 检测到加固：dex 可能已加密，只靠包名识别的 SDK 会漏报，"
                     "合规申报请扫加固前的包。")
    if any(m.confidence == "medium" for m in confirmed):
        if lockfile:
            notes.append("medium 行只有共用基础库证据（如 UMCommon、友盟 common），"
                         "或只在 test/debug 配置里声明，分不清/不进上架包，"
                         "申报前请结合工程确认。")
        elif source_kind == "manifest":
            notes.append("medium 行只有源码 manifest 里的组件类名或 "
                         "meta-key 一样证据，未见 dex，可能是依赖删了"
                         "留下的残留声明，申报前请结合依赖确认。")
        elif source_kind == "iosbin":
            notes.append("medium 行只有共用基础库或 framework 名字证据，"
                         "分不清接的是哪个/没见真二进制，申报前请结合"
                         "工程确认。")
        else:
            notes.append("medium 行未见包名实锤（仅 .so/meta-key/dex 类型引用），"
                         "申报前请结合项目依赖确认确实集成了该 SDK。")
    if lockfile and confirmed:
        notes.append("本表来自依赖清单/声明：锁文件证明解析到了确切版本、"
                     "声明版只是约束，都不证明它链进了上架的 target，"
                     "测试/其他平台 target 的依赖请剔除后再申报。")
    if any(e.startswith("gradle-plugin")
           for m in matches for e in m.evidence):
        notes.append("带 Gradle 插件声明证据的行：插件在构建期跑，"
                     "apply false 只是给子模块备着，证据里的版本是"
                     "插件版本不是 SDK 版本，申报前确认运行时真装了。")
    if source_kind == "archive" and confirmed:
        notes.append("本表来自扫 aar/jar 本体：它证明库文件里有这些 SDK，"
                     "不证明 app 真的引用了这一份，申报前确认它真在"
                     "出货的包里。")
    if source_kind == "iosbin" and confirmed:
        notes.append("本表来自扫 iOS 本体（ipa/xcframework/framework）："
                     "静态链接进主二进制的 SDK 看不见，锁文件里有、"
                     "这里没报的别漏申报。")
    if source_kind == "mapping" and confirmed:
        notes.append("本表来自扫 mapping/seeds：-keep 保住原名的类"
                     "不在 mapping 里，没报出来的不等于没接；"
                     "mapping 跟包不是同一次构建的话整份都别信。")
    if source_kind == "manifest" and confirmed:
        notes.append("本表来自扫源码 AndroidManifest.xml：依赖库"
                     "合并进来的组件不在这份里，没报出来的别漏申报，"
                     "申报前请结合依赖清单核对。")
    if source_kind == "web" and confirmed:
        notes.append("本表来自扫网页/H5 入口：脚本地址写在"
                     "页面里不等于线上真加载，申报前确认它真在"
                     "出货的页面里；动态注入的 SDK 这里看不见。")
    if source_kind == "keep" and confirmed:
        notes.append("本表来自扫 keep 规则：规则是人手贴的，"
                     "可能是删 SDK 后剩下的、也可能是预先贴了还没接，"
                     "没写规则的 SDK 还会漏，申报前请结合依赖清单核对。")
    if source_kind == "snapshot" and confirmed:
        notes.append("本表来自基线快照记录，不是现扫的包："
                     "置信度以当时为准，快照多旧结果就多旧，"
                     "申报前确认快照对应的是要交的那个版本。")
    if any(m.sdk.get("privacy_url") and m.sdk.get("privacy_url_scope", "portal") != "sdk"
           for m in confirmed):
        notes.append("标注「厂商隐私门户」的链接不是 SDK 专属隐私政策页，"
                     "申报前请换成该 SDK 官方政策页链接。")
    return notes


DECLARATION_DISCLAIMER = (
    "本清单由指纹匹配自动生成，申报前请逐项人工核对 SDK 名称、"
    "使用目的与隐私政策链接，并按实际集成版本调整。")


def to_declaration(matches: list[Match], apk_name: str = "",
                   warnings: list[str] | None = None,
                   unknown: list[dict] | None = None,
                   allowed: set[str] | None = None,
                   source_kind: str | None = None,
                   permissions: list[str] | None = None,
                   permissions_known: bool = True) -> str:
    """生成工信部/应用商店隐私申报用的第三方 SDK 清单（Markdown 表格）。

    申报表通用五栏：SDK 名称 / 提供方 / 使用目的 / 收集个人信息类型 /
    隐私政策链接，外加一栏检测置信度（带证据来源：包名命中和
    .so+meta-key 凑的 high 长得不一样）。低置信候选单独一节，
    别混进正式清单。所有字段过 _esc，换行/竖线伪造不了申报行。
    """
    lockfile = _is_lockfile_scan(matches, source_kind)
    lines: list[str] = []
    title = f"第三方 SDK 申报清单：{_esc(apk_name)}" if apk_name else "第三方 SDK 申报清单"
    lines.append(f"## {title}")
    lines.append("")
    confirmed = [m for m in matches if m.confidence != "low"]
    candidates = [m for m in matches if m.confidence == "low"]
    if not confirmed:
        lines.append("未检测到可确认的第三方 SDK。")
        lines.append("")
        lines.append("> " + _empty_declaration_note(
            source_kind, lockfile))
        lines.append("")
    else:
        lines.append("| " + " | ".join(DECLARATION_HEADER) + " |")
        lines.append("|---|---|---|---|---|---|")
        for m in confirmed:
            lines.append("| " + " | ".join(
                _esc(c) for c in _declaration_row(m, allowed)) + " |")
        lines.append("")
    if candidates:
        lines.append("### 待人工确认（低置信候选，勿直接申报）")
        lines.append("")
        lines.append("以下 SDK 仅命中分不清具体产品的共用证据（共用 meta-data key / 太宽的 keep 规则），"
                     "请结合项目依赖人工确认后再决定是否申报：")
        lines.append("")
        for m in candidates:
            lines.append(f"- {_esc(m.sdk['name_zh'])}（{_esc(m.sdk['vendor'])}）"
                         f"— 置信度 {_esc(_declaration_row(m, allowed)[5])}")
        lines.append("")
    for note in _declaration_notes(matches, confirmed,
                                   source_kind, lockfile):
        lines.append("> " + note)
    if permissions is not None:
        lines.append("")
        lines.append(permissions_to_markdown(
            permissions, permissions_known,
            source_kind=source_kind).rstrip())
    for w in _warnings_of(matches, warnings):
        lines.append(f"> ⚠️ {_esc(w)}")
    lines.extend(_unknown_section(_unknown_of(matches, unknown)))
    lines.append("> " + DECLARATION_DISCLAIMER)
    lines.append("")
    return "\n".join(lines)


# ---- 版本 diff：新版偷偷加了什么 ----
#
# 更新一个 app，最想知道的不是它现在有什么，是这次更新多了什么：
# 新塞的广告 SDK、新申请的定位权限、新连的域名。单包扫描答不了
# 这个，两个包各扫一遍再对着看才行。申报表也一样：新版多了 SDK
# 就得改申报，先知道多了哪个。

# Android 危险权限（运行时要用户点头的那批）里最常被 SDK 带进来
# 的几个。diff 里标出来，新增一个 RECORD_AUDIO 和新增一个
# INTERNET 不是一回事。清单不求全，标了的是真敏感，没标的不
# 代表没事。
SENSITIVE_PERMISSIONS = {
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.GET_INSTALLED_APPS",
    # iOS 那边 Info.plist 的用途串，diff ipa 时同样标敏感：
    # ATT 的 NSUserTrackingUsageDescription 多出来和定位
    # 多出来一个性质，都是申报要跟着改的
    "NSUserTrackingUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSLocationAlwaysUsageDescription",
    "NSCameraUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSContactsUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSHealthShareUsageDescription",
    "NSHealthUpdateUsageDescription",
    "NSFaceIDUsageDescription",
    "NSSpeechRecognitionUsageDescription",
    "NSPhotoLibraryAddUsageDescription",
    "NSLocationUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
    "NSLocalNetworkUsageDescription",
    # 鸿蒙 ohos.permission.*，同理，定位/相机/麦克风/
    # 通讯录/通话记录这批先标上
    "ohos.permission.LOCATION",
    "ohos.permission.APPROXIMATELY_LOCATION",
    "ohos.permission.CAMERA",
    "ohos.permission.MICROPHONE",
    "ohos.permission.READ_CONTACTS",
    "ohos.permission.WRITE_CONTACTS",
    "ohos.permission.READ_CALL_LOG",
}


@dataclass
class DiffResult:
    """两个版本扫完对出来的差别。added/removed 是 Match 列表，
    changed 是 (旧 Match, 新 Match)——同一个 SDK 置信度变了，
    比如上版只有 meta-key 候选、这版包名实锤了。"""
    old_name: str
    new_name: str
    added: list[Match] = field(default_factory=list)
    removed: list[Match] = field(default_factory=list)
    changed: list[tuple] = field(default_factory=list)
    permissions_added: list[str] = field(default_factory=list)
    permissions_removed: list[str] = field(default_factory=list)
    # 任一包的 manifest 没解析出来时权限清单不可信，diff 输出
    # 必须明说，免得把「看不见」读成「删了/没加」
    permissions_known: bool = True
    domains_added: list[str] = field(default_factory=list)
    domains_removed: list[str] = field(default_factory=list)
    # 快照没记域名时 False，那块跳过，不拿没记当没有
    domains_known: bool = True
    # 新版确认 SDK（非 low 候选）带来的、旧版没有的数据类型，
    # 和反过来的。申报表要改的就是这块。
    new_data_types: list[str] = field(default_factory=list)
    gone_data_types: list[str] = field(default_factory=list)
    unknown_added: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed
                    or self.permissions_added or self.permissions_removed
                    or self.domains_added or self.domains_removed
                    or self.unknown_added)


def diff_apks(old_path: str | Path, new_path: str | Path,
              sdks: list[dict]) -> DiffResult:
    """扫两边对出 SDK/权限/域名差别。APK/AAB 可以混着比，
    依赖清单（Podfile.lock 那类，含目录）、本地 aar/jar、
    ipa/xcframework 也能比——清单没有权限/域名信息，那两块
    自动标不可信，不装作没变化；aar 对 aar 的权限能比
    （manifest 都在），ipa 对 ipa 比 Info.plist 用途串，
    追踪域名来自 PrivacyInfo.xcprivacy。任一边也可以是
    上次 scan --format json --permissions 存的基线快照
    （.json），旧包不用留着，见 snapshot.py。"""
    # ios.py 顶层 import 本模块，这里延迟 import 躲循环
    from .ios import scan_any_detailed
    from .snapshot import is_snapshot_path, load_snapshot

    def load_side(path):
        if is_snapshot_path(path):
            return load_snapshot(path, sdks)
        return scan_any_detailed(path, sdks,
                                 collect_domains=True)

    old = load_side(old_path)
    new = load_side(new_path)
    old_by_id = {m.sdk["id"]: m for m in old.matches}
    new_by_id = {m.sdk["id"]: m for m in new.matches}

    def confirmed_types(result: ScanResult) -> set[str]:
        return {t for m in result.matches if m.confidence != "low"
                for t in m.sdk.get("data_types", [])}

    old_unknown = {c["prefix"] for c in old.unknown_prefixes}
    # 权限能比的前提：同类输入，且真有权限信息。apk/archive
    # 沿用旧口径（manifest 解析一半也列出来并警告）；iosbin
    # 里 xcframework 本体没有用途串，两边都解析到 app
    # Info.plist 才比，不然拿 ipa 对 xcframework 会把整串
    # 用途报成「新增权限」
    def eff_kind(r):
        # 快照看它当初扫的是哪类，不是 "snapshot" 本身
        return r.snapshot_source_kind if r.kind == "snapshot" \
            else r.kind

    snapshot_involved = "snapshot" in (old.kind, new.kind)
    perm_ok = eff_kind(old) is not None and \
        eff_kind(old) == eff_kind(new) and (
            eff_kind(old) in ("apk", "archive", "harmony",
                              "manifest")
            or (eff_kind(old) == "iosbin"
                and old.permissions_known
                and new.permissions_known))
    if snapshot_involved:
        # 快照权限没记全就不比，旧口径那种「列出来加警告」
        # 对快照不成立：它记的可能只是当时解析到的一半
        perm_ok = perm_ok and old.permissions_known \
            and new.permissions_known
    domains_known = old.domains_known and new.domains_known
    unknown_known = old.unknown_known and new.unknown_known
    return DiffResult(
        old_name=Path(old_path).name,
        new_name=Path(new_path).name,
        added=[new_by_id[i] for i in sorted(new_by_id.keys()
                                            - old_by_id.keys())],
        removed=[old_by_id[i] for i in sorted(old_by_id.keys()
                                              - new_by_id.keys())],
        # 置信度变了算变化；依赖清单两边版本都确切且不一样也算，
        # SDK 没换但悄悄升了大版本，申报的隐私链接可能就过期了
        changed=[(old_by_id[i], new_by_id[i])
                 for i in sorted(old_by_id.keys() & new_by_id.keys())
                 if old_by_id[i].confidence != new_by_id[i].confidence
                 or (old_by_id[i].version and new_by_id[i].version
                     and old_by_id[i].version != new_by_id[i].version)],
        permissions_added=sorted(set(new.permissions)
                                 - set(old.permissions))
        if perm_ok else [],
        permissions_removed=sorted(set(old.permissions)
                                   - set(new.permissions))
        if perm_ok else [],
        permissions_known=perm_ok and old.permissions_known
        and new.permissions_known,
        domains_added=sorted(set(new.domains) - set(old.domains))
        if domains_known else [],
        domains_removed=sorted(set(old.domains) - set(new.domains))
        if domains_known else [],
        domains_known=domains_known,
        new_data_types=sorted(confirmed_types(new)
                              - confirmed_types(old)),
        gone_data_types=sorted(confirmed_types(old)
                               - confirmed_types(new)),
        unknown_added=[c for c in new.unknown_prefixes
                       if c["prefix"] not in old_unknown]
        if unknown_known else [],
        warnings=[f"旧版 {w}" for w in old.warnings]
        + [f"新版 {w}" for w in new.warnings],
    )


def _diff_sdk_table(matches: list[Match]) -> list[str]:
    lines = ["| SDK | Vendor / 厂商 | Category / 类别 | Confidence | "
             "Evidence / 证据 | Data types / 数据类型 |",
             "|---|---|---|---|---|---|"]
    for m in matches:
        s = m.sdk
        lines.append("| {} | {} | {} | {} | {} | {} |".format(
            _esc(f"{s['name_zh']} ({s['name_en']})"), _esc(s["vendor"]),
            _esc(s["category"]), m.confidence,
            _esc(", ".join(m.evidence)),
            _esc(", ".join(s.get("data_types", [])))))
    return lines


def _diff_list_section(title: str, items: list[str],
                       cap: int = 50) -> list[str]:
    if not items:
        return []
    lines = [f"### {title}（{len(items)}）", ""]
    for item in items[:cap]:
        mark = " ⚠️敏感权限" if item in SENSITIVE_PERMISSIONS else ""
        lines.append(f"- `{_esc(item)}`{mark}")
    if len(items) > cap:
        lines.append(f"- …等 {len(items)} 个，完整清单用 --format json 看")
    lines.append("")
    return lines


def diff_to_markdown(diff: DiffResult) -> str:
    lines = [f"## SDK diff: {_esc(diff.old_name)} -> {_esc(diff.new_name)}",
             ""]
    if not diff.has_changes:
        lines += [
            "两个包扫出来没区别。SDK、权限、域名都一样。",
            "",
            "> 别高兴太早：混淆/加固/动态加载的 SDK、动态下发的域名，"
            "这工具看不见。「没变化」是「没扫出变化」。",
            "",
        ]
    else:
        bits = []
        if diff.added:
            bits.append(f"多了 {len(diff.added)} 个 SDK")
        if diff.removed:
            bits.append(f"少了 {len(diff.removed)} 个 SDK")
        if diff.changed:
            bits.append(f"{len(diff.changed)} 个 SDK 置信度/版本变了")
        if diff.permissions_added:
            bits.append(f"多了 {len(diff.permissions_added)} 个权限")
        if diff.permissions_removed:
            bits.append(f"少了 {len(diff.permissions_removed)} 个权限")
        if diff.domains_added:
            bits.append(f"多了 {len(diff.domains_added)} 个域名")
        if diff.domains_removed:
            bits.append(f"少了 {len(diff.domains_removed)} 个域名")
        lines += ["新版" + "、".join(bits) + "。", ""]
        if diff.added:
            lines += [f"### 新增 SDK（{len(diff.added)}）", ""]
            lines += _diff_sdk_table(diff.added) + [""]
            if any(m.confidence == "low" for m in diff.added):
                lines += ["> low 的是分不清具体产品的候选（共用 meta-key / 太宽的 keep 规则），不一定真装了，"
                          "别直接抄进申报表。", ""]
        if diff.removed:
            lines += [f"### 移除 SDK（{len(diff.removed)}）", ""]
            lines += _diff_sdk_table(diff.removed) + [""]
        if diff.changed:
            lines += [f"### 置信度/版本变化（{len(diff.changed)}）", ""]
            for old_m, new_m in diff.changed:
                bits = []
                if old_m.confidence != new_m.confidence:
                    bits.append(f"{old_m.confidence} -> {new_m.confidence}")
                if old_m.version and new_m.version \
                        and old_m.version != new_m.version:
                    bits.append(f"{old_m.version} -> {new_m.version}")
                lines.append(
                    f"- {_esc(new_m.sdk['name_zh'])} "
                    f"({_esc(new_m.sdk['name_en'])}): "
                    f"{_esc('，'.join(bits))}"
                    f"（新版证据：{_esc(', '.join(new_m.evidence))}）")
            lines.append("")
        if diff.new_data_types:
            types = "、".join(
                f"{t}（{DATA_TYPE_ZH[t]}）" if t in DATA_TYPE_ZH else t
                for t in diff.new_data_types)
            lines += [f"### 新增数据类型", "",
                      f"新版确认的 SDK 多收集了：{_esc(types)}。"
                      "申报表记得跟着改。", ""]
        if diff.gone_data_types:
            types = "、".join(
                f"{t}（{DATA_TYPE_ZH[t]}）" if t in DATA_TYPE_ZH else t
                for t in diff.gone_data_types)
            lines += ["### 不再收集的数据类型", "",
                      f"旧版有、新版确认 SDK 里没了：{_esc(types)}。", ""]
        lines += _diff_list_section("新增权限", diff.permissions_added)
        lines += _diff_list_section("移除权限", diff.permissions_removed)
        lines += _diff_list_section("新增域名", diff.domains_added)
        lines += _diff_list_section("移除域名", diff.domains_removed)
        lines += _unknown_section(diff.unknown_added)
    if not diff.permissions_known:
        lines += ["> ⚠️ 权限清单不完整（Manifest 没解析出来，或比的是 "
                  "依赖清单、根本没有权限信息），权限 diff "
                  "可能漏报，别当结论。", ""]
    if not diff.domains_known:
        lines += ["> ⚠️ 有一边是没记域名的快照，域名 diff "
                  "跳过了，没报不等于域名没变。重新生成带 "
                  "--permissions 的快照能比全。", ""]
    lines += ["> 域名来自 dex 字符串里写死的 URL（Android）或 "
              "PrivacyInfo.xcprivacy 声明的追踪域名（iOS），不是"
              "抓包结果；动态下发、拼接、加密的域名看不见。SDK 是"
              "指纹匹配，申报前人工核对。", ""]
    for w in diff.warnings:
        lines.append(f"> ⚠️ {_esc(w)}")
    lines.append("")
    return "\n".join(lines)


def _match_dict(m: Match) -> dict:
    return {
        "id": m.sdk["id"],
        "name_zh": m.sdk["name_zh"],
        "name_en": m.sdk["name_en"],
        "vendor": m.sdk["vendor"],
        "category": m.sdk["category"],
        "confidence": m.confidence,
        **({"version": m.version} if m.version else {}),
        "evidence": m.evidence,
        "data_types": m.sdk.get("data_types", []),
    }


def diff_to_json(diff: DiffResult) -> str:
    out = {
        "old": diff.old_name,
        "new": diff.new_name,
        "has_changes": diff.has_changes,
        "added_sdks": [_match_dict(m) for m in diff.added],
        "removed_sdks": [_match_dict(m) for m in diff.removed],
        "confidence_changed": [
            {"id": new_m.sdk["id"],
             "from": old_m.confidence, "to": new_m.confidence,
             **({"version_from": old_m.version,
                 "version_to": new_m.version}
                if old_m.version and new_m.version
                and old_m.version != new_m.version else {})}
            for old_m, new_m in diff.changed],
        "permissions_added": diff.permissions_added,
        "permissions_removed": diff.permissions_removed,
        "permissions_known": diff.permissions_known,
        "sensitive_permissions_added": [
            p for p in diff.permissions_added
            if p in SENSITIVE_PERMISSIONS],
        "domains_added": diff.domains_added,
        "domains_removed": diff.domains_removed,
        "domains_known": diff.domains_known,
        "new_data_types": diff.new_data_types,
        "gone_data_types": diff.gone_data_types,
        "unknown_prefixes_added": diff.unknown_added,
        "warnings": diff.warnings,
    }
    return json.dumps(_clean(out), ensure_ascii=False, indent=2)
