# cn-sdk-atlas

app 上架又被拒了。

理由很熟：第三方 SDK 清单没填对。哪个 SDK、哪家公司、收集什么数据、隐私政策链接，一列一列填。填错一个，打回来。重填。又打回来。

最烦的是我自己都不知道包里到底塞了什么。友盟？极光？穿山甲？以前接的、别人接的、某个 aar 偷偷带进来的，全靠翻文档猜。猜错就继续被拒，666。

所以写了这个。把 apk / aab 丢给它（xapk/apks 这种套娃也行，它会钻进内层 split 扫），它扫一遍，告诉你里面大概率有哪些国产 SDK，顺便直接生成那张要交的申报表。改一改就能交。别直接交，下面会说为什么。iOS 那边没有包可扫，就扫依赖清单，`Podfile.lock`、`Package.resolved`、`Cartfile.resolved` 都行，锁文件还没生成的 `Podfile`、`Package.swift`、`Cartfile` 声明版也行，Xcode 工程的 `project.pbxproj` 也行。Android 工程还没打包也能扫，`gradle.lockfile`、`build.gradle`、`settings.gradle`、`libs.versions.toml`、`pom.xml` 都行，神策/GrowingIO/华为/Mob 那种插件声明也认，源码 `AndroidManifest.xml` 也行。清单里只有文件名的本地 `.aar`/`.jar`（厂商官网下载丢进 `libs/` 那种）也能打开本体扫。iOS 打好的 `.ipa`、手动拖进工程的 `.xcframework`/`.framework` 一样能扫。Flutter / React Native 工程扫 `pubspec.lock`、`package.json` 那套。混合 app 和 H5 页扫 `index.html` 里的脚本地址，百度统计、CNZZ、神策、GrowingIO、微信 JS-SDK、高德 JS API、极验那批贴一段 script 的也能认。鸿蒙扫 `oh-package.json5` 和 `.hap` 本体。Unity 工程扫 `Packages/manifest.json` 和 EDM4U 的 `*Dependencies.xml`。桌面工程扫 `.csproj`、`packages.lock.json`、`vcpkg.json`、`conanfile.txt`。混淆过的 Android 包别硬扫 dex，扫同一次构建的 R8 `mapping.txt`，原始类名都在里面；还没打包的扫 `proguard-rules.pro`，厂商让贴的 keep 规则里包名写得明明白白。申报表填完还能拿 `check` 跟扫出来的对一遍账，名字对完还逐栏对字段，`--fix` 能直接把修好的表写出来，隐私政策正文也能拿来对。上 App Store / Google Play 的，`privacy` 能把检出结果翻成 Apple 隐私标签和 Data safety 的草稿。渠道包/flavor 一堆的，`matrix` 一次摆成表对。单包的权限清单也能一起出，敏感的标出来，还能给 CI 设门禁，扫完存成基线 json 之后 diff/check/privacy/matrix/sbom 都不用留旧包。都有专门一节。

还有个更阴的场景：app 更新了，更新日志写「修复已知问题」，结果新版偷偷多了一个广告 SDK、多申请了个定位权限。把旧版和新版一起丢给它 `diff`，多了哪个 SDK、多了什么权限、多了哪个写死域名，一条条列出来。自己发版前对一遍也行，申报表忘了跟着改就是这么被拒的。

不想装东西的话浏览器版在这，文件不上传，本地扫：

https://nocoe-ohayo.github.io/cn-sdk-atlas/

![浏览器版扫一个示例 apk](https://raw.githubusercontent.com/nocoe-ohayo/cn-sdk-atlas/main/assets/screenshot.png)

拖进去就行。只想查某个 SDK 是哪家的、收集什么、隐私链接在哪，不用扫包，
[搜索页](https://nocoe-ohayo.github.io/cn-sdk-atlas/search.html) 按名称/厂商/类别/
收集的数据类型/隐私链接筛，64 个全在。结果能导出申报表，Markdown 下载，或者复制 TSV 粘到 Excel / 在线表格里。低置信度的候选单独放一区，不跟正式清单混。跟 CLI 用同一套规则、同一份数据，测试盯着两边别跑偏。

## 先跑个演示

不想拿自己的包试，仓库里有个合成工程，一条命令从扫到对账全流程跑完：

```bash
git clone https://github.com/nocoe-ohayo/cn-sdk-atlas
cd cn-sdk-atlas
python3 examples/run_demo.py
```

`examples/sample-app/` 是假工程，Android `build.gradle` + iOS `Podfile.lock`，极光、友盟统计、Bugly 三家，坐标和 pod 名是真的。`declared.csv` 是故意填错的申报表，漏了 Bugly、友盟隐私链接空着。演示六步：扫工程、生成申报表、拿错表对账（这步该红，exit 1)、`--fix` 修表、拿修好的表再对（该绿）、出隐私标签草稿。每步真命令真输出，exit code 对不上脚本自己先报错，不演假的。真输出节选：

```markdown
=== 第 1 步：扫工程目录，Android+iOS 清单合并 ===
$ python3 -m cn_sdk_atlas scan examples/sample-app
## SDK scan: sample-app

Detected 3 SDK(s). / 共检测到 3 个 SDK。

| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |
|---|---|---|---|---|---|
| 友盟统计 (Umeng Analytics) | 友盟同欣（北京）科技有限公司（友盟+） | analytics | high | pod-shared:UMCommon@7.5.2, pod:UMAnalytics@7.5.0 (direct), gradle:com.umeng.umsdk:analytics@9.6.0 | device_id, app_usage, network |
| Bugly 崩溃 (Tencent Bugly) | 深圳市腾讯计算机系统有限公司（腾讯） | crash | high | pod:Bugly@2.6.1 (direct), gradle:com.tencent.bugly:crashreport@4.1.0 | device_id, crash_log, device_model |
| 极光推送 (JPush) | 深圳市和讯华谷信息技术有限公司（极光） | push | high | pod:JPush@5.2.0 (direct), gradle:cn.jiguang.sdk:jpush@5.2.0 | device_id, push_token, network |

=== 第 3 步：拿故意填错的表对账，这步就该红 ===
$ python3 -m cn_sdk_atlas check examples/sample-app examples/sample-app/declared.csv
## 申报对账：sample-app

⚠️ 检出但未申报 1 个，交上去大概率被打回来：
...
- ⚠️ 友盟统计（privacy_url）：隐私政策链接没填（或还是「待补充」占位符）
[exit 1]
```

## 怎么跑

没依赖。纯 python，3.10+ 就行。

```bash
pip install cn-sdk-atlas
cn-sdk-atlas scan your-app.apk
cn-sdk-atlas scan your-app.aab   # aab 直接扫，不用先转 universal apk
cn-sdk-atlas scan Podfile.lock   # iOS 依赖清单，Package.resolved/Cartfile.resolved 也行，Podfile/Package.swift/Cartfile 声明版也行
cn-sdk-atlas scan MyApp.xcodeproj/  # Xcode 工程，SPM 引用和手动拖的 framework 引用
cn-sdk-atlas scan gradle.lockfile  # Android 依赖，build.gradle/libs.versions.toml/pom.xml 也行
cn-sdk-atlas scan maven_install.json  # Bazel 钉版，MODULE.bazel/WORKSPACE 声明版也行
cn-sdk-atlas scan MyApp.csproj        # 桌面 .NET，packages.lock.json/vcpkg.json/conanfile.txt 也行
cn-sdk-atlas scan app/src/main/AndroidManifest.xml  # 源码 manifest，组件/meta-key/权限
cn-sdk-atlas scan app/libs/jpush.aar  # 本地 aar/jar 本体，改过名靠内容认
cn-sdk-atlas scan app.ipa        # iOS 包，embedded framework 逐个认
cn-sdk-atlas scan Vendor/Bugly.xcframework  # 手动拖的库本体也行
cn-sdk-atlas scan pubspec.lock   # Flutter 依赖，package.json/yarn.lock/pnpm-lock.yaml 也行
cn-sdk-atlas scan index.html     # H5/网页 SDK 脚本，入口 js/ts 的 npm import 也认
cn-sdk-atlas scan entry.hap      # 鸿蒙包，oh-package.json5/.app/.har 也行
cn-sdk-atlas scan Packages/manifest.json  # Unity，packages-lock.json/EDM4U 的 *Dependencies.xml 也行
cn-sdk-atlas scan build/outputs/mapping/release/mapping.txt  # R8 mapping，混淆包靠原始类名认，seeds.txt 也行
cn-sdk-atlas scan app/proguard-rules.pro  # keep 规则也行，consumer-rules.pro 同理
cn-sdk-atlas scan my-app/        # 丢目录，清单和本地库合并扫，跨端工程一次扫完
cn-sdk-atlas --version
```

装不上（你那边 pypi 抽风之类的）就 clone 下来直接跑，一样：

```bash
git clone https://github.com/nocoe-ohayo/cn-sdk-atlas
cd cn-sdk-atlas
python3 -m cn_sdk_atlas scan your-app.apk
```

扫出来长这样。真输出，拿一个塞了几个 SDK 的测试包跑的：

```markdown
## SDK scan: your-app.apk

Detected 5 SDK(s). / 共检测到 5 个 SDK。

| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |
|---|---|---|---|---|---|
| 穿山甲 (Pangle / CSJ Ads) | 字节跳动 | ads | high | package:com.bytedance.sdk.openadsdk, so:libpanglearmor.so | device_id, ad_id, location, app_list |
| 友盟统计 (Umeng Analytics) | 友盟同欣（北京）科技有限公司（友盟+） | analytics | high | package:com.umeng.analytics, meta:UMENG_APPKEY | device_id, app_usage, network |
| Bugly 崩溃 (Tencent Bugly) | 深圳市腾讯计算机系统有限公司（腾讯） | crash | high | package:com.tencent.bugly, so:libBugly.so | device_id, crash_log, device_model |
| 高德定位 (AMap Location SDK) | 高德软件有限公司（高德） | map | high | package:com.amap.api.location | location, device_id, wifi_info, cell_info |
| 极光推送 (JPush) | 深圳市和讯华谷信息技术有限公司（极光） | push | high | package:cn.jpush.android, meta:JPUSH_APPKEY | device_id, push_token, network |

> Fingerprint match only — verify before filing store privacy declarations. 指纹匹配仅供参考，申报前请人工核对。
```

交表的时候用这个格式，五列就是商店要的那五列（SDK 名称 / 服务商 / 使用目的 / 收集的个人信息类型 / 隐私政策链接），多一列 confidence 给你自己看：

```bash
python3 -m cn_sdk_atlas scan app.apk --format declaration
python3 -m cn_sdk_atlas scan app.aab --format declaration   # aab 一样
python3 -m cn_sdk_atlas scan app.apk --format csv -o 申报.csv  # 同一张表，粘 Excel 用
python3 -m cn_sdk_atlas scan app.apk --format tsv           # 或者 tsv 直接粘，和浏览器版逐字一致
python3 -m cn_sdk_atlas scan app.apk --format docx -o 申报.docx  # 交材料用的 Word 版，横向 A4 表头跨页重复
python3 -m cn_sdk_atlas scan app.apk --format xlsx -o 申报.xlsx  # Excel 版，正式表/低置信/说明分 sheet
python3 -m cn_sdk_atlas scan app.apk --format html -o 申报.html  # 单文件 html，浏览器打印就是 PDF
python3 -m cn_sdk_atlas scan app.apk --format json          # 给程序吃的
python3 -m cn_sdk_atlas scan app.apk -o report.md           # 写文件，不会覆盖 apk 和数据集本身
python3 -m cn_sdk_atlas scan app.apk --fail-on medium       # CI 用，medium 以上直接 exit 1
python3 -m cn_sdk_atlas scan app.apk --no-unknown           # 不看未知包名前缀候选
python3 -m cn_sdk_atlas list                               # 数据集里都有啥
python3 -m cn_sdk_atlas show jpush                         # 一个 SDK 各平台叫啥、哪些面认不出
python3 -m cn_sdk_atlas list --category ads --data-type location  # 按类别/数据类型筛
```

csv/tsv 就是申报表那六栏。低置信候选空一行隔离在后面，重复一遍表头。确认完哪行是真的，整行剪上去。格子以 `= + - @` 开头的会加单引号掐掉，不然粘进 Excel 被当公式算，厂商名里塞个 `=2+2` 就能坑你。

docx/xlsx/html 是交材料那一档：商店和工信部经常要 Word 文档、Excel 表或者 PDF。docx/xlsx 都手写 zip+XML 不引依赖，Word/WPS/Excel/LibreOffice 都能开（LibreOffice 实测能开能转 PDF)，docx 横向 A4、表头跨页重复；xlsx 正式表、低置信候选、说明分三个 sheet，表头冻结带筛选，格子类型写死成文本，厂商名以 `=` 开头也不会被 Excel 当公式算；html 单文件内联样式，浏览器打开打印就是 PDF。口径跟 Markdown 版一模一样，低置信候选单独一节、表尾丑话一条不少，不会因为格式正式就把警告藏起来。`check --fix 申报.xlsx` 修好的表也能直接出这三种。

CI 里还有个烦人的事。已知 SDK 天天让 `--fail-on` 红，红久了就没人看了。放行它：

```bash
python3 -m cn_sdk_atlas scan app.apk --fail-on high --allow jpush,umeng-analytics
python3 -m cn_sdk_atlas scan app.apk --fail-on high --allow-file allow.txt  # 一行一个 id，# 是注释
python3 -m cn_sdk_atlas diff old.apk new.apk --fail-on-change --allow jpush
```

放行只是不触发门禁。报告里照样有它，申报表里还标着「allowlisted，仍需申报」。藏起来才是坑，申报漏了商店照样打回来。id 写错直接报错 exit 2，不静默忽略，拼错一个字母以为放行了、其实没有，这种事别发生。diff 里放行一个 SDK，它顺手带进来的新权限、新域名照样红。放行 SDK 不等于放行权限。

权限这块以前藏着。解析早做完了，只在 diff 里露面，扫一个包想看它到底申请了啥还得自己翻 Manifest。现在直接出：

```bash
python3 -m cn_sdk_atlas scan app.apk --permissions
python3 -m cn_sdk_atlas scan app.ipa --permissions --format declaration
python3 -m cn_sdk_atlas scan app.apk --format json --permissions -o baseline.json
python3 -m cn_sdk_atlas scan app.apk --forbid-permission android.permission.CAMERA
python3 -m cn_sdk_atlas scan app.apk --fail-on-sensitive-permission
```

敏感的（定位、相机、录音、通讯录、ATT 那种，iOS 用途串和鸿蒙 `ohos.permission.*` 也算）排前面标出来。`--forbid-permission` 写全名、逗号分隔、能重复，声明了就 exit 1；`--fail-on-sensitive-permission` 是有敏感权限就红。跟 `--allow` 无关，放行一个 SDK 不等于放行它带进来的相机权限。csv/tsv/sarif 的格式是死的，塞不进权限，要了直接报错，不把表弄坏。

丑话：权限是整个包合并后的声明，分不清哪个是哪个 SDK 申请的、哪个是你自己申请的，别硬往某个 SDK 头上安，申报权限用途时自己对。扫的是依赖清单这种根本没权限信息的，清单那节会明说看不见，空着不等于没申请；这时候设权限门禁直接 exit 2——看不见还让门禁过，等于没设。json 版带 `permissions`/`sensitive_permissions`/`permissions_known`，存下来就是一份基线快照。

exit code：0 正常，1 是 `--fail-on` 或权限门禁触发了，2 是参数/文件/数据集出错。

也能当库用：

```python
from cn_sdk_atlas import load_dataset, scan_apk, to_markdown

matches = scan_apk("app.apk", load_dataset())  # .aab 也行，scan_aab 是别名
print(to_markdown(matches, "app.apk"))
```

## 两个版本对着看：diff

```bash
cn-sdk-atlas diff app-v1.apk app-v2.apk
cn-sdk-atlas diff app-v1.apk app-v2.apk --format json
cn-sdk-atlas diff old.aab new.apk --fail-on-change   # CI 用，有变化 exit 1
```

apk/aab 可以混着比。比四样：SDK 新增/移除/置信度变化、权限新增/移除（定位、相机、录音这种敏感权限会标出来）、dex 字符串里写死的 URL 域名新增/移除、还有新版 SDK 多收集了哪几类数据。数据集里没有但新版成片出现的包前缀也会报。真输出，拿两个测试包跑的（旧版只有友盟统计，新版塞了穿山甲）：

```markdown
## SDK diff: app-v1.apk -> app-v2.apk

新版多了 1 个 SDK、多了 1 个权限、多了 1 个写死域名。

### 新增 SDK（1）

| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |
|---|---|---|---|---|---|
| 穿山甲 (Pangle / CSJ Ads) | 字节跳动 | ads | high | package:com.bytedance.sdk.openadsdk | device_id, ad_id, location, app_list |

### 新增数据类型

新版确认的 SDK 多收集了：ad_id（广告标识信息）、app_list（应用列表信息）、location（位置信息）。申报表记得跟着改。

### 新增权限（1）

- `android.permission.ACCESS_FINE_LOCATION` ⚠️敏感权限

### 新增域名（1）

- `ads.example.cn`
```

旧包不用留着。上一版扫完把结果存成基线 json，之后拿它当旧版 diff 就行，CI 里存一份进仓库，发版前对新包：

```bash
cn-sdk-atlas scan app-v1.apk --format json --permissions -o baseline.json
cn-sdk-atlas diff baseline.json app-v2.apk --fail-on-change
cn-sdk-atlas diff baseline-v1.json baseline-v2.json   # 两份快照也能对
cn-sdk-atlas check baseline.json declared.csv         # 快照不只是 diff 能吃
cn-sdk-atlas privacy baseline.json                    # 隐私标签、matrix、sbom、scan 全认
cn-sdk-atlas matrix baseline.json app-v2.apk
cn-sdk-atlas sbom baseline.json
```

基线里有 SDK、置信度、确切版本、权限、写死域名、未知包前缀，所以 SDK 新增/移除/升版本、权限和域名增减都比得出来，`--allow` 照样能用。置信度以快照当时记录的为准，规则后来改了也不会凭空 diff 出变化。数据集后来删掉的 SDK，快照里留着名字，移除了照样报得出是谁。快照当输入时输出会明说这是旧记录不是现扫的包——快照多旧结果就多旧，拿它对账前确认它对应的是要交的那个版本。`scan baseline.json --format json --permissions` 再导出一份也行，当初扫的类型和域名都保留，不越导越残。

老格式也认。以前 `scan --format json` 的裸数组只有 SDK 列表，拿它当基线就只比 SDK，权限和域名明说没记、不比——拿「没记」当「没有」，新版每个权限都会报成新增，全是假变化。`package.json` 不是快照，还是 RN 依赖清单那条路。快照格式坏了直接 exit 2，不拿一份空基线吓你。生成基线时 `--no-unknown` 不许带，藏了未知前缀还写基线等于宣称当时没有。

丑话一样说前面：域名只是 dex 里写死的字符串，不是抓包。动态下发、拼出来、加密的域名它看不见。权限只认 Manifest 里正经挂在根元素底下的 `uses-permission`，manifest 解析不了的时候它会明说权限清单不完整，不会把「看不见」报成「删了」。两个包扫出来没区别，它也只敢说没扫出区别——混淆和动态加载的它本来就瞎，见下面。

## 导出 SBOM：sbom

申报表是给商店看的。工具链不吃 Markdown，它吃 SBOM。所以扫完能直接导出：

```bash
cn-sdk-atlas sbom app.apk                        # CycloneDX 1.5 JSON，默认
cn-sdk-atlas sbom app.aab --format spdx          # SPDX 2.3 JSON，aab 一样
cn-sdk-atlas sbom app.apk -o sbom.json           # 写文件
```

每个检出的 SDK 是一个 component / package：名称、厂商、purl（`pkg:generic/cn-sdk-atlas/<id>` 这种自家标识，不冒充 Maven 坐标）、置信度和证据（CycloneDX 放 properties，SPDX 放 annotations）。low 候选也进，但标着 low。数据集里没有的未知包前缀不进 components，连是谁都不知道，造一个出来是撒谎，只记在 metadata 里。没检出就输出合法的空 SBOM，exit 0，不报错，CI 里存档不用特判。

版本字段看来源。apk 指纹扫不出确切版本，就不写，编一个进去下游拿假版本对 CVE，比没有更糟。依赖清单扫的带真版本（锁文件里解析到的、build.gradle 里声明的），aar/jar 本体里 `pom.properties` 坐标和 `MANIFEST.MF` 写明的版本、framework 的 Info.plist 里 `CFBundleShortVersionString` 也算，SBOM 里就正经写上。Dependency-Track 那类工具吃这份 SBOM 没问题，但它本质还是指纹匹配的结果，不是构建系统给的依赖清单，别当实锤用。当库用就是 `to_cyclonedx(matches, "app.apk")` / `to_spdx(...)`。

## 喂给 code scanning：sarif

`--fail-on` 只能让 CI 红一下。红完还得翻日志找是哪个 SDK。SARIF 喂给 GitHub code scanning 之后，每条检出是一条 alert，PR 里直接看：

```bash
cn-sdk-atlas scan app.apk --format sarif -o results.sarif
```

level 按置信度分。high 是 error，medium 是 warning，low 候选只是 note。共用 meta-key 的候选不配吓人。未知包前缀也进，note 级、单独一条规则，意思是「去看看这是啥」，不是结论。扫描警告进 notifications，半个包没扫到不能在 code scanning 上装一片绿。allowlist 的 SDK 带 suppressions 标记，alert 还在，只是标了已确认接受。当库用是 `to_sarif(matches, "app.apk")`。

## iOS 那边：扫依赖清单

iOS 申报第三方 SDK 一样要填清单，但没有 apk 给你扫。工程里现成的是三份锁文件，丢给它就行：

```bash
cn-sdk-atlas scan Podfile.lock                    # CocoaPods
cn-sdk-atlas scan Package.resolved                # SPM，v1/v2/v3 都认
cn-sdk-atlas scan Cartfile.resolved               # Carthage
cn-sdk-atlas scan Podfile                         # 声明版也行，Package.swift/Cartfile 同理
cn-sdk-atlas scan ios-app/                        # 目录：三份清单合并扫，xcworkspace 里埋着的 Package.resolved 也找得到
cn-sdk-atlas scan Podfile.lock --format declaration   # 申报表照样出
cn-sdk-atlas scan Podfile.lock --format sarif -o results.sarif
cn-sdk-atlas scan Podfile.lock --fail-on high --allow jpush   # 门禁和放行跟 apk 一套
cn-sdk-atlas diff old/Podfile.lock new/Podfile.lock   # 清单也能 diff，版本升了也报
```

输出跟 apk 扫的长得一样，证据换成 `pod:Ads-Global@6.2.0.6 (direct)` 这种，带确切版本，`(direct)` 是 Podfile 里直接写的、没标的是被别人带进来的传递依赖。置信度 high——锁文件是构建系统解析出来的，构建图里真有它。

锁文件还没生成也能扫。Podfile 里 `pod 'JPush', '~> 5.0'` 那行、Package.swift 里 `.package(url:...)` 那行、Cartfile 里 `github "owner/repo" ~> 1.0` 那行，声明版三份都认。证据长这样：`podfile:JPush@~>5.0`。约束不是确切版本，照实写约束，version 字段留空；只有精确 pin（`pod 'X', '1.0.0'`、`.exact`、Cartfile `==`）才填 version，不拿约束冒充解析结果。test target 里的 pod 只给 medium 并标出来，它不进上架包。本地 `:path` pod 名字写在声明里，照样认——这正是锁文件扫不到、声明反而写得明明白白的那种。git 依赖的 URL 不进证据，只留 owner/repo，URL 里塞 token 的事见过太多了。传递依赖声明里没有，锁文件才有；两份都在扫工程目录会自动合并，确切版本以锁文件为准。64 个 SDK 里 50 个有 iOS 别名（pod 名 / SPM identity / 仓库名，手攒的，在 `cn_sdk_atlas/ios.py` 里），剩下的要么没 iOS 版（厂商推送、加固那批），要么我没把握它 pod 叫啥，宁可不写，写错了别人工程里同名的无辜库就被报成国产 SDK。

丑话三句。第一，清单证明解析到了这个版本，不证明它链进了上架的 target，测试 target、macOS target 的依赖也在里面，申报前确认它真在出货的包里。第二，手动拖进工程的 `.xcframework`、本地路径依赖，清单里没有，单扫清单扫不到——本体能扫，见下面 iOS 本体一节，扫工程目录时会自动合并。第三，mediation adapter 是套娃，`AnyThinkSDK` 在只能报 TopOn，它带进来的 GDT adapter 里那份优量汇不会跟着报出来。还有 `UMCommon` 这种共用基础库，接推送也会带进来，单独出现只报 medium 候选，不实锤友盟统计；`JCore`、`AMapFoundation` 这种分不清接的是哪个的，干脆不映射。普通开源库（Alamofire 那种）不进未知候选，不然全是噪音。清单坏了、或者根本不是清单，直接报错 exit 2，不静默给你一份空结果。

Xcode 界面里加的 SPM 依赖，声明只写在工程文件里，锁文件埋在 xcworkspace 深处或者压根没生成。这份也能扫：

```bash
cn-sdk-atlas scan MyApp.xcodeproj/
cn-sdk-atlas scan MyApp.xcodeproj/project.pbxproj
cn-sdk-atlas scan ios-app/   # 目录里 pbxproj 跟锁文件合并，确切版本以锁文件为准
```

证据长这样：`pbxproj-spm:SensorsData/sa-sdk-ios@upToNextMajorVersion:4.9.0`。约束照实写，精确 pin 才填 version，URL 只留 owner/repo 不进证据。手动拖进工程的 `Bugly.framework`、`JPush.xcframework`、`.a` 文件引用也认，但只有名字没见真二进制，只给 medium；本体在手边扫目录时会自动合并本体证据。只挂在 test target 里的、或者引用留着但 build phase 里没挂的，证据里标出来，申报前自己对。系统 framework（UIKit 那种）不算。Pods 底下 CocoaPods 生成的工程跳过，那是 Podfile.lock 的影子。

当库用是 `scan_lockfile("Podfile.lock", load_dataset())`，pbxproj 是 `scan_pbxproj("MyApp.xcodeproj", load_dataset())`，或者 `scan_any_detailed(path, sdks)` 不管丢的是 apk、清单还是目录都行。

## Android 工程那边：扫 Gradle/Maven 依赖

apk 是打完包才有。依赖声明在工程里躺着，CI 里打包前就能查，新塞了个 SDK 当场红，不用等包打出来再扫。这几份文件都认：

```bash
cn-sdk-atlas scan gradle.lockfile        # 解析完的确切版本，最硬
cn-sdk-atlas scan app/build.gradle       # build.gradle.kts 也行
cn-sdk-atlas scan gradle/libs.versions.toml  # version catalog，[plugins] 段也扫
cn-sdk-atlas scan settings.gradle        # settings.gradle.kts 也行，自定义 catalog 顺着扫
cn-sdk-atlas scan pom.xml                # Maven 的也认
cn-sdk-atlas scan my-app/                # 目录：模块的 build.gradle、catalog、iOS 清单合并扫
cn-sdk-atlas scan gradle.lockfile --format declaration
cn-sdk-atlas scan app/build.gradle --fail-on high --allow jpush
cn-sdk-atlas diff old/gradle.lockfile new/gradle.lockfile  # 版本升了也报
```

证据长这样：`gradle:cn.jiguang.sdk:jpush@5.2.0`，带版本，申报表/SARIF/SBOM/allow 全走同一套。坐标怎么认 SDK 两条路。一条是手攒的精确坐标表，50 个坐标、22 个 SDK，照各家公开接入文档写的（友盟 `com.umeng.umsdk:push`、穿山甲 `com.pangle.cn:ads-sdk-pro`、高德合包 `3dmap-location-search` 一个坐标报地图+定位两个，这种坐标和包名对不上的只能靠它，在 `cn_sdk_atlas/gradle.py` 里）。另一条是 groupId 本身就是 SDK 的包名前缀、或在它底下，`com.tencent.bugly:crashreport`、`com.huawei.hms:push` 这种，厂商自己的命名空间，不用另攒。没把握的坐标宁可不写，写错了别人工程里同名的无辜库就被报成国产 SDK。

还有几家插件就是接入的一半。神策、GrowingIO 的无埋点插件，华为的 AGConnect，Mob 的 MobSDK，`plugins {}` 里 `id 'com.sensorsdata.analytics.android'`、老写法 `apply plugin: 'com.mob.sdk'`、catalog 的 `[plugins]` 段，三处声明都认，证据长这样：`gradle-plugin:com.huawei.agconnect@1.9.1.301`。Mob 的依赖干脆是插件按 `MobSDK {}` 里的配置块塞进去的，清单里根本没有坐标，以前扫工程它整个隐身。现在配置块写了 `ShareSDK {}` 就报 ShareSDK、写了 `SecVerify {}` 就报秒验，两个都没写就两个都只给 low 候选，不替人猜。插件单独出现只给 medium——它在构建期跑，`apply false` 还只是给子模块备着，证据里的版本是插件的不是 SDK 的，version 字段不填。`settings.gradle` 里 `dependencyResolutionManagement` 声明的自定义 version catalog（不叫 `libs.versions.toml` 的那种）顺着 `from(files(...))` 一起扫，文件没找到会警告，不静默漏。

丑话照样说。第一，`build.gradle` 和 catalog、pom 是声明不是解析结果，版本可能被冲突解决、`resolutionStrategy` 改掉，证据里写的是声明的那个；要确切版本扫 `gradle.lockfile`，动态版本（`+`、`latest.release`、区间）它会明说没确切版本号，不编。第二，构建期用的不算集成：`buildscript` 的 classpath、kapt/ksp、compileOnly（不打包）、BOM，全跳过，注释掉的依赖和插件声明也不算。插件声明是唯一的例外，上面说了，只给 medium。`testImplementation`/`debugImplementation` 里声明的照样报，但只给 medium 并标着 test/debug——它不进上架包，申报时剔掉，藏起来反而容易漏看。第三，本地 aar/jar（`implementation files('libs/xxx.aar')`、flatDir）清单里只有文件名，光扫清单认不出来——但本体能扫，下一节。扫整个工程目录时 `libs/` 里的 aar/jar 会自动跟清单合并。iOS 手动拖的 xcframework 本体能扫，下一节之后那节。还有共用基础库：`JCore`、个推 `gtc`、友盟 `asms`/`utdid` 分不清接的是哪个，不映射；友盟 `common` 本身带统计，单独出现只报 medium 候选，跟 iOS 的 `UMCommon` 一个待遇。mediation adapter（`mediation-gdt-adapter` 那种）只是适配层，没配对应 SDK 不算装了，不报。`libs.xxx` 这种 catalog 引用单扫一个 `build.gradle` 解析不出来，它会警告；扫整个工程目录，catalog 会一起带上。清单坏了直接报错 exit 2，不静默给你空结果。

当库用是 `scan_dep_file("gradle.lockfile", load_dataset())`。

## 源码 AndroidManifest.xml：打包前先看声明

依赖清单之外，工程里还躺着一份现成的：`app/src/main/AndroidManifest.xml`。不少 SDK 的集成痕迹就写在它里面，service/receiver 的类名是 SDK 的包名，meta-data 里是 `JPUSH_APPKEY` 这种 key，权限也列着。只拿到源码、CI 里还没构建，先丢它对一遍：

```bash
cn-sdk-atlas scan app/src/main/AndroidManifest.xml
cn-sdk-atlas scan app/src/main/AndroidManifest.xml --permissions
cn-sdk-atlas scan my-app/   # 各模块/flavor 的 manifest 跟依赖清单合并扫
cn-sdk-atlas diff old/AndroidManifest.xml new/AndroidManifest.xml  # 权限增减也比
```

证据长这样：`manifest-src-class:cn.jpush.android`。组件类名单独出现只给 medium——没见过 dex，声明留着、依赖早删了的残留条目长一个样。跟 meta-key 双证据才 high，共用 key 的兄弟照样 low 候选。`tools:node="remove"` 的条目是明确要删的，不计证据；`<queries>` 里查别人 app 在不在的包名不是集成，不认；注释里的、instrumentation 测试入口也不算。`android:enabled="false"` 的组件证据里会标出来。权限是这份文件里声明的，`--forbid-permission` 门禁能直接用。

丑话一句：这是源码 manifest，不是构建合并完的那份。依赖库 aar 带进来的组件和权限不在里面，没扫到不等于没接，申报前跟依赖清单一起看。扫目录时 `build/` 里的合并产物和 androidTest 的 manifest 会跳过，flavor 的几份并起来看，某个 flavor 删掉的组件在 main 里还留着就会照样报，出货的是哪份自己对。

当库用是 `scan_manifest("AndroidManifest.xml", load_dataset())`。

## Bazel 工程：maven_install 那套

用 Bazel 构建的工程依赖不在 Gradle 里，在 `MODULE.bazel`/`WORKSPACE` 的 `maven_install` 声明里，解析完的钉版结果在 `maven_install.json`。三份都认，坐标口径跟 Gradle 一样（精确坐标表 + groupId 是包名前缀那条）：

```bash
cn-sdk-atlas scan maven_install.json   # 钉版结果，确切版本，最硬
cn-sdk-atlas scan MODULE.bazel         # WORKSPACE.bazel/WORKSPACE 也行
cn-sdk-atlas scan my-app/              # 目录里跟其它清单合并
```

证据长这样：`bazel:cn.jiguang.sdk:jpush@5.2.0`。`maven.artifact(group=..., artifact=..., version=...)` 写法也认。`excluded_artifacts` 里明确排除的不算，注释掉的不算，artifacts 列表里拼变量拼别的列表的静态解析不出来，会警告计数。

丑话一句：`maven_install` 是整个仓库共用的依赖池，testonly 目标、别的平台用的都在里面，钉版文件里还有传递依赖，分不清哪个进了上架包，申报前自己对。BUILD 文件里 `@maven//:cn_jiguang_sdk_jpush` 这种 label 不认，下划线拼的坐标拆不回去，猜错就是误报；`http_archive` 直接拉的 aar 也不认。

当库用是 `scan_bazel("maven_install.json", load_dataset())`。


## 桌面那边：NuGet / vcpkg / Conan

Windows/macOS 桌面 app 接国产 SDK 不走 Gradle 和 CocoaPods。.NET 的依赖在 `.csproj` 的 `PackageReference` 里，锁文件是 `packages.lock.json`，老工程还有 `packages.config`；C++ 那边是 `vcpkg.json` 和 `conanfile.txt`/`.py`。这几份都认：

```bash
cn-sdk-atlas scan MyApp.csproj        # PackageReference，.fsproj/.vbproj 也行
cn-sdk-atlas scan packages.lock.json  # NuGet 锁文件，确切版本，最硬
cn-sdk-atlas scan vcpkg.json          # C++ vcpkg，conanfile.txt/.py 也行
cn-sdk-atlas scan my-app/             # 目录里跟其它清单合并
```

真输出节选，拿一个合成 csproj 跑的（版本是它往上找到 `Directory.Packages.props` 补的）：

```markdown
## SDK scan: App.csproj

Detected 2 SDK(s). / 共检测到 2 个 SDK。

| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |
|---|---|---|---|---|---|
| Bugly 崩溃 (Tencent Bugly) | 深圳市腾讯计算机系统有限公司（腾讯） | crash | high | nuget:Tencent.Bugly@2.6.1, nuget:MyBuglyWrapper@0.1.0 | device_id, crash_log, device_model |
| 微信开放平台 (WeChat Open SDK) | 深圳市腾讯计算机系统有限公司（腾讯） | social | high | nuget:WeChatSDK@1.0.0 | social_account, payment |
```

丑话三句。第一，没有核实过的桌面精确别名表，跟 Unity/鸿蒙一个口径按包名品牌词认：带独立品牌词段（`Tencent.Bugly`、`WeChatSDK` 这种驼峰也拆）报 high，只是子串沾边（`mybuglywrapper`）只给 medium，第三方封装包也会被报，申报前看一眼它到底是啥。第二，桌面包管理器里躺着不少服务端 API 客户端，极光/个推那种在服务器上调推送接口的库，名字跟客户端 SDK 一样，但不进客户端、不收集设备数据，申报时分清是哪种，工具分不出来，警告里每次都提醒。第三，测试工程（`IsTestProject`/引用了测试 SDK）、`packages.config` 的 `developmentDependency`、vcpkg 的 host 依赖、Conan 的 build/tool/test_requires 都不进上架包，只给 medium。

`Directory.Packages.props` 是 .NET 集中版本管理，只有版本号没有引用，单独扫它不报 SDK——版本目录里写了不等于真引用了；扫工程目录时它给没写版本的 `PackageReference` 补版本，单扫 csproj 也会往上找。NuGet 版本区间 `[1.0,2.0)`、浮动版本照实写进证据，version 留空。Conan 引用里的 `@user/channel` 是私有仓库名，不进证据。

当库用是 `scan_desktop("MyApp.csproj", load_dataset())`。


## 本地 aar/jar：打开本体扫

厂商官网下载 SDK，解压，aar 丢进 `app/libs/`，`implementation files(...)` 一行。这条路清单里只有文件名，上一节扫不到，申报时最容易漏的也是它们。所以本体直接打开扫：

```bash
cn-sdk-atlas scan app/libs/jpush-5.2.0.aar
cn-sdk-atlas scan app/libs/bugly.jar
cn-sdk-atlas scan app/libs/              # 目录里全是 aar/jar 也行
cn-sdk-atlas scan my-app/                # 工程目录：清单 + libs 里的 aar/jar 合并
cn-sdk-atlas scan app/libs/jpush.aar --format declaration
cn-sdk-atlas diff libs/old.aar libs/new.aar   # 换版本前对一遍，权限变化也报
```

认法跟 apk 一套口径。`.class` 条目路径就是包名，jar 里真躺着 `cn/jpush/android/` 底下的类文件，跟 dex 里定义了类一个硬度，high。但验 class 文件魔数和版本号，空文件改个名塞进去不算。aar 的 `classes.jar`、`libs/*.jar` 钻进去扫，jar 套 jar 也钻一层。aar 的 manifest 是明文 XML，meta-data、组件类名、权限照读；`jni/<abi>/*.so` 验 ELF 头，假 .so 不算。`META-INF/maven/**/pom.properties` 是 Maven 打包留的坐标，照 Gradle 那张坐标表认，带确切版本——类名被 relocate 过的 jar，这可能是唯一线索。`MANIFEST.MF` 的 `Implementation-Version` 只在全包只确认一个 SDK 时才当它的版本，两个 SDK 共用一个 aar 时版本是谁的说不清，留空不编。

真输出节选，拿一个塞了极光的测试 aar 跑的：

```markdown
## SDK scan: jpush-5.2.0.aar

Detected 3 SDK(s). / 共检测到 3 个 SDK。

| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |
|---|---|---|---|---|---|
| 极光推送 (JPush) | 深圳市和讯华谷信息技术有限公司（极光） | push | high | package:cn.jpush.android, so:libjpush.so, meta:JPUSH_APPKEY | device_id, push_token, network |
```

另外两行是共用 `JPUSH_APPKEY` 的极光统计/认证，low 候选，单独隔离，跟 apk 扫的一个待遇。

丑话。第一，扫本体证明这个库文件里有这些 SDK，不证明你的 app 真引用了它、或引用的是这一份——`libs/` 里躺着没人用的旧 aar 一样会被报，申报前确认它真在出货的包里。第二，类名混淆/relocate 过的 jar，包名指纹整片瞎，只剩坐标和 .so 能救，工具会警告短类名占比，不装没事。第三，assets 里藏的插件 jar/dex/.so 不钻，警告了事，动态加载的就藏那儿。`build/` 里的是构建产物，扫目录时跳过，不然同一份 SDK 报两遍。浏览器版只扫 apk/aab，这个是 CLI 的。

当库用是 `scan_archive("libs/jpush.aar", load_dataset())`。

## 混淆过的包：扫 R8 的 mapping.txt

丑话里那句「类名混淆了包名指纹整片瞎」，以前是真没招。现在有招了，招在构建产物里躺着。

release 构建的 `build/outputs/mapping/release/mapping.txt` 写着原始类名到混淆名的对照。混淆前叫什么，一清二楚。丢给它扫，包名前缀指纹直接对原始类名，那批只有包名指纹的 SDK 又能认了：

```bash
cn-sdk-atlas scan build/outputs/mapping/release/mapping.txt
cn-sdk-atlas scan build/outputs/mapping/release/seeds.txt   # keep 住的入口类清单也行
cn-sdk-atlas scan mapping.txt --format declaration
cn-sdk-atlas diff old/mapping.txt new/mapping.txt   # 两版 mapping 对，新增 SDK 现形
cn-sdk-atlas scan my-app/   # 扫工程目录时 mapping 也合并进来，证据标 flavor 目录
```

证据长这样：`mapping:cn.jpush.android`，high。成员行不认——成员签名里引用了某个 SDK 的类，不等于装了它，类行才算。数据集没收录但成片出现的包前缀照样报未知候选，原始名没被搅，这时候的未知候选比混淆包里可信多了。

丑话三句。第一，mapping 里只有被改名的类。`-keep` 保住原名的不在里面，它没被改，mapping 没必要记。所以扫到的算实锤，没扫到的不等于没接。seeds 更窄，只有入口类。第二，mapping 必须跟要申报的包同一次构建。拿上个版本的、别的 flavor 的 mapping 对账，对出来的是假账，工具分不出来。扫工程目录时它会提醒你目录里那几份可能是旧构建剩下的，自己对。第三，`usage.txt` 不扫，直接报错。那是被 shrink 删掉的类清单，里面的 SDK 恰恰没进包，扫它结论整个是反的。

打包前还有一份现成的：`proguard-rules.pro` / `consumer-rules.pro`。厂商接入文档第一步往往就是贴 keep 规则，规则里 SDK 包名写得明明白白，还没打包、mapping 还没生成时扫它先有个底，扫工程目录自动合并（`build/` 里的合并产物跳过，那是旧构建的）：

```bash
cn-sdk-atlas scan app/proguard-rules.pro
cn-sdk-atlas scan my-app/   # gradle 清单 + keep 规则一起扫，双证据才 high
```

丑话比 mapping 多一句：规则是人手贴的。SDK 删了规则没删、模板自带的、照文档预先贴了还没接的，都会报，所以单独一条 keep 只给 medium，`-dontwarn` 那种压警告的更弱、不帮别人凑 high。`com.umeng.**` 这种太宽的规则分不清统计/推送/分享哪个产品，三个都只给 low 候选，不替人猜；底下只有一个产品的宽规则才报它。注释掉的、成员块里引用的类型、否定模式都不算集成。没写规则的 SDK 这里看不见，没扫到不等于没接。

当库用是 `scan_mapping("mapping.txt", load_dataset())`，keep 规则是 `scan_keep_rules("proguard-rules.pro", load_dataset())`。

## H5 / 混合 app：扫 index.html 里的脚本

还有一批 SDK 不走依赖清单，是一段 `<script>` 贴进页面的：百度统计 `hm.js`、友盟 CNZZ 的 `z_stat.php`、神策 `sensorsdata.min.js`、GrowingIO 的 `gio.js`、微信 `jweixin`、高德 JS API、极验 `gt.js`。混合 app 的 WebView 页、活动 H5 页里塞的都是这批，原生清单扫得再全也瞎。数据集里为此多了一条百度统计——它跟百度移动统计是两个产品，别混着报。

```bash
cn-sdk-atlas scan index.html
cn-sdk-atlas scan src/main.ts   # sa-sdk-javascript / weixin-js-sdk / @amap/amap-jsapi-loader 的 import 也认
cn-sdk-atlas scan my-hybrid-app/   # 目录里 html/js 跟原生清单一起合并，docs/examples/测试目录跳过
```

证据只留 host+path，长这样：`web:hm.baidu.com/hm.js`。query 一律不进证据，百度统计的站点 id、高德的 key、神策 `server_url` 里的 token 全在 query 里，抄进报告就是泄漏，这个口径写死了。脚本域名照各家公开 Web 接入文档，没把握的不写。注释掉的脚本不算；本地下载的 `sensorsdata.min.js` 只有文件名、神策数据接收地址单独出现，都只给 medium，两样弱证据不凑 high。丑话：页面里写了脚本地址不等于线上真加载了，模板占位符和文档示例分不出来；动态拼地址、服务端注入的看不见，没扫到不等于没接。

## 跨端工程：Flutter / React Native 扫依赖清单

现在一半 app 是 Flutter / RN 写的，SDK 是以 pub 包 / npm 包的形式接进来的。以前丢个 Flutter 工程目录进来，只能扫到 `android/`、`ios/` 子目录里那两份原生清单，`pubspec.yaml` 里明明写着 `jpush_flutter` 反而看不见。现在这几份都认：

```bash
cn-sdk-atlas scan pubspec.lock        # Flutter，解析完的确切版本
cn-sdk-atlas scan pubspec.yaml        # 声明也行，^ 约束照实写
cn-sdk-atlas scan package.json        # RN / uni-app，package-lock.json 也行
cn-sdk-atlas scan yarn.lock           # v1 和 berry 都认，pnpm-lock.yaml 也行
cn-sdk-atlas scan my-flutter-app/     # 目录：pubspec 跟 android/ 的 gradle、ios/ 的 Podfile 一起合并扫
cn-sdk-atlas diff old/pubspec.lock new/pubspec.lock   # 版本升了也报
```

证据长这样：`pub:jpush_flutter@3.3.5 (direct)`、`npm:jpush-react-native@2.8.3`。别名表手攒的（`fluwx` 是微信、`tobias` 是支付宝、`amap_flutter_location` 是高德定位这种，照各家公开接入文档写的，在 `cn_sdk_atlas/crossplat.py` 里），没把握的包名宁可不写。申报表、SARIF、SBOM、`--allow`、CI 门禁全走同一套。

丑话照旧。第一，`pubspec.yaml` / `package.json` 里写的是版本约束（`^4.0.0`），不是确切版本，证据里照实写约束、version 字段留空，要确切版本扫 lock 文件。第二，`dev_dependencies` 里声明的照样报，但只给 medium 并标 dev——它不进出货包，申报时剔掉。`yarn.lock` / `pnpm-lock.yaml` 里分不出 dev 和 main，那两份扫的全报，自己对。第三，本地 path 依赖、git 依赖清单里只有路径，认不出来；扫目录时 `node_modules/` 和 `example/` 跳过，示例工程里接的 SDK 不是你 app 接的。`umeng_common_sdk` 是友盟 common 件、本身带统计，单独出现只给 medium，跟 iOS 的 `UMCommon` 一个待遇。清单坏了直接报错 exit 2，不静默报空。

## Unity 工程：UPM 和 EDM4U

游戏那边一半是 Unity。国产 SDK 在 Unity 里两条路：UPM 包写在 `Packages/manifest.json`，或者 C# 插件配一份 EDM4U 的 `*Dependencies.xml`，打包时才去拉原生 SDK。以前丢个 Unity 工程进来，这两份都不认，只能扫到 `Assets/Plugins` 里躺着的本体，靠 EDM4U 拉的那批全瞎。现在都认：

```bash
cn-sdk-atlas scan Packages/manifest.json     # UPM 声明
cn-sdk-atlas scan Packages/packages-lock.json  # 解析完的确切版本，传递依赖标出来
cn-sdk-atlas scan Assets/JPush/Editor/JPushDependencies.xml  # EDM4U，坐标/pod 名照 Gradle/iOS 两张表认
cn-sdk-atlas scan my-unity-game/             # 目录：UPM + EDM4U + Assets/Plugins 本体合并扫
cn-sdk-atlas diff old/Packages/packages-lock.json new/Packages/packages-lock.json
```

EDM4U 那边是真坐标真 pod 名，`edm4u:cn.jiguang.sdk:jpush@5.2.0` 这种，硬度跟 Gradle 清单一样。UPM 包名没有核实过的精确别名表，跟鸿蒙一个口径按名字认：包名是厂商命名空间（`com.tencent.bugly`）或带独立品牌词段报 high，`umeng`+`push`、`amap`+`location` 这种组合会分到对应产品，只是子串沾边（`myjpushwrapper`）只给 medium，第三方封装包也会被报，看一眼它到底是啥。`Packages/` 底下的 embedded 包也认，它自己声明的依赖标传递。

丑话两句。git/file 依赖的原始字符串不进证据，只标 `(git)`/`(file)`——git URL 里经常塞着 token，原样抄进申报表等于帮人泄密。扫工程目录时 `Library/`、`Temp/` 跳过，那是 Unity 生成缓存，里面的 PackageCache 副本跟 manifest 重复报只会添乱；`Assets/Plugins` 里的 aar/xcframework 本体照样合并。

## iOS 本体：ipa 和手动拖的 xcframework

锁文件那节的丑话第二句：手动拖进工程的 `.xcframework` 不在任何清单里。厂商官网下载 SDK、解压、拖进 Xcode，这条路 iOS 这边申报时最容易漏，跟 Android 的 `libs/` 一个性质。所以本体直接打开扫，打好的包也一样：

```bash
cn-sdk-atlas scan app.ipa                          # 打好的包，embedded framework 逐个认
cn-sdk-atlas scan Vendor/Bugly.xcframework         # 手动拖的库，slice 合并
cn-sdk-atlas scan Frameworks/GTSDK.framework       # 单个 framework 也行
cn-sdk-atlas scan my-app/                          # 工程目录：锁文件 + 手动拖的库合并扫
cn-sdk-atlas scan app.ipa --format declaration     # 申报表照样出
cn-sdk-atlas diff old.ipa new.ipa --fail-on-change # 新版多了哪个 SDK/用途串/追踪域名
cn-sdk-atlas sbom app.ipa                          # SBOM 里带 framework 的版本号
```

认法不新编表。framework 名字照 iOS 清单那张别名表认（`Bugly`、`UMCommon`、`GTSDK` 那批），但光有目录名不算，要验里面那个可执行文件是不是真 Mach-O，空目录改个名叫 `Bugly.framework` 只能给 medium 并警告，跟假 `.so` 一个口径。目录改过名时看 Info.plist 的 `CFBundleExecutable`，bundle id 是厂商命名空间的（`com.tencent.bugly` 那种）也算实锤。`UMCommon` 这种共用基础库还是 medium，分不清接的是统计还是推送。版本读 framework Info.plist 的 `CFBundleShortVersionString`，有就带进证据和 SBOM——有些厂商那儿写的是占位 `1.0`，那是它 plist 里写的，申报前瞄一眼。单独的 `.a` 静态库、`.dylib` 也能扫，验 ar/Mach-O 头，名字对别名表。

真输出节选，拿一个塞了 Bugly 和 UMCommon 的测试 ipa 跑的：

```markdown
## SDK scan: app.ipa

Detected 2 SDK(s). / 共检测到 2 个 SDK。

| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |
|---|---|---|---|---|---|
| 友盟统计 (Umeng Analytics) | 友盟同欣（北京）科技有限公司（友盟+） | analytics | medium | framework-shared:UMCommon | device_id, app_usage, network |
| Bugly 崩溃 (Tencent Bugly) | 深圳市腾讯计算机系统有限公司（腾讯） | crash | high | framework:Bugly@2.5.9 (PrivacyInfo.xcprivacy) | device_id, crash_log, device_model |
```

diff 两个 ipa 时多比两样。主 app（和 appex/Watch app）Info.plist 里那堆 `NS*UsageDescription` 就是 iOS 版权限声明，新版偷偷多了个 `NSUserTrackingUsageDescription`（ATT）或定位用途串，会标敏感权限报出来。framework 带的 `PrivacyInfo.xcprivacy` 里声明的 `NSPrivacyTrackingDomains` 收进域名 diff，新版多声明了哪个追踪域名能看出来。Info.plist 里有 `SKAdNetworkItems` 也会提醒一句：接了广告 SDK 的旁证，但对不上具体哪家，不单独报。`NSAllowsArbitraryLoads=true` 同样警告。

丑话。第一，静态链接进主二进制的 SDK 这里看不见——没有 framework 目录，名字只剩二进制符号字符串，拿那个当指纹误报太多，不做。ipa 扫出来没有，不等于没接，锁文件还得对；反过来锁文件里有、ipa 里没报的，可能是静态链接，也可能是没链进上架 target，自己确认。第二，没匹配上的 embedded framework 会列出来警告，可能是你的自有代码、开源库，也可能是数据集没收录的 SDK，申报前自己认一遍，别当没看见。第三，`Pods/`、`.build/`、DerivedData 里的是 CocoaPods/SPM 生成物，扫工程目录时跳过，锁文件那边已经报了，不然同一份 SDK 报两遍。浏览器版只扫 apk/aab，这个是 CLI 的。

当库用是 `scan_ios_binary("app.ipa", load_dataset())`，xcframework/framework/app 路径都行。

## 鸿蒙那边：oh-package 和 hap 本体

鸿蒙上架一样要填第三方 SDK 申报清单，各家 SDK 这两年都在出鸿蒙版。工程里现成的是 `oh-package.json5`，打好的包是 `.hap` / `.app`，本地库是 `.har`，都认：

```bash
cn-sdk-atlas scan oh-package.json5        # 依赖声明，JSON5 的注释/尾逗号都认
cn-sdk-atlas scan oh-package-lock.json5   # 解析完的确切版本
cn-sdk-atlas scan entry.hap               # 打好的模块，.app 上架包也行（钻进内层 hap）
cn-sdk-atlas scan libs/jpush.har          # 本地库本体，tgz 和 zip 两种都认
cn-sdk-atlas scan my-harmony-app/         # 目录：oh-package 跟本地 .har 合并扫
cn-sdk-atlas diff old.hap new.hap         # SDK 和 ohos.permission.* 权限增减一起比
```

清单这边丑话说前面：ohpm 上的包名各家起得五花八门，我没有一份核实过的精确别名表，所以是按品牌词认的——包名里有独立的 `jpush` / `umeng` / `bugly` 词段才报 high，只是子串沾边（`myjpushwrapper` 那种）只给 medium，第三方封装包也会被报，申报前自己看一眼它到底是啥。`devDependencies` 只给 medium 并标 dev。扫目录时 `oh_modules/` 跳过，那里面全是装好的传递依赖。

本体这边认两样：`libs/<abi>/*.so` 文件名对数据集的 so 指纹（验 ELF 头，假 .so 不算），和 `ets/modules.abc` 字符串里出现的包名前缀（`cn.jpush` 这种）。abc 里只有字符串、没有类定义表可查，单独命中只给 medium，跟 .so 凑双证据才 high。纯 ArkTS 实现、字符串被混淆的 SDK 会漏报，没报出来不等于没接。`module.json` 里的 `requestPermissions` 会读出来，diff 两个 hap 能比权限增减，偷偷多申请个定位权限当场现形。

## 申报对账：check

被打回来最常见的原因就是申报表跟包里实际有的对不上。新版偷偷多了一个广告 SDK、表忘了跟着改，或者表里还留着早就删掉的。`check` 就是拿扫出来的结果跟你要交的那张表对一遍：

```bash
cn-sdk-atlas check app.apk declared.csv        # 漏报直接 exit 1，CI 发版前跑
cn-sdk-atlas check app.apk 商店模板.xlsx       # Excel/Word 表格直接对，不用另存
cn-sdk-atlas check app.ipa declared.tsv        # 输入跟 scan 一套，清单/目录都行
cn-sdk-atlas check app.apk declared.md --allow wechat   # 已知的放行，照样列出来
cn-sdk-atlas check app.apk declared.txt --format json   # 给程序吃
```

申报文件认这些长相：自己导出的申报表 csv/tsv、申报表 markdown、商店给的 Excel 模板 `.xlsx`、Word 里改完的 `.docx`、scan 的 json 输出、一行一个 SDK 名字/id 的纯文本。xlsx/docx 直接读表格不用先另存 csv，说明 sheet、标题行、超链接里藏的真链接都认；老 `.xls` 读不了，另存成 xlsx。自己导出表里的低置信区整区不算已申报，确认完哪行是真的、整行剪到正式区才算——以前候选行会被读成申报行，拿自己的表对账永远不红，这个坑堵上了。名字对法宽松，数据集 id、中文名、英文名都认，「极光推送 (JPush)」和「极光推送」是一回事。对账结果三堆：检出了但没申报的（这堆交上去大概率被打回来，exit 1 就是它触发的）、已申报且检出的、申报了但没检出的（可能早就删了，也可能名字写错了对不上数据集，单独列出来自己确认）。low 候选不算未申报，单独提醒一句。`--allow` 放行的照样列、只是不触发 exit 1，跟 scan 一个口径；只想看报告不想红就 `--no-fail`。

不光对名字。申报表带了提供方/使用目的/收集个人信息类型/隐私政策链接这几栏的（自己导出的 csv/tsv/markdown、scan 的 json 都有），逐栏也对：栏空着、链接还是「待补充」占位符、链接不是 https，这种交上去必被打回来的算 error，同样 exit 1。厂商跟数据集对不上（填品牌简称算对）、数据类型少报多报、链接跟数据集登记的不一样、填的只是厂商门户页、同一行重复申报，这些只提醒不红 CI——数据集是照公开文档攒的、没逐个实测，链接可能更新了、可选功能可能真没开，你填的可能才是对的，看一眼再决定。纯文本清单没有栏，就只对名字。

对完账还得人肉改表，烦。`--fix` 直接把修好的表写出来：

```bash
cn-sdk-atlas check app.apk declared.csv --fix declared-fixed.csv
cn-sdk-atlas check app.apk declared.csv --fix declared-fixed.tsv
cn-sdk-atlas check app.apk declared.txt --fix declared-fixed.md
```

漏报的 SDK 补上行，空栏和「待补充」占位符拿数据集填，重复行删掉，原来行序不动，补的行在后面，版本控制里 diff 一眼能看完。你手填的非空字段一字不动——链接你填的可能比数据集新，数据类型少报可能是可选功能真没开，工具只补空缺，不覆盖。申报了但没检出的、名字对不上数据集的，原样保留并标着：扫不到不等于没接，静态链接和混淆都可能，删不删你决定。low 候选不补行，它连是哪个都没确认。纯文本清单也能修，写出来就是整张六栏表。

退出码看修完还剩什么。漏报补上了、空栏填上了就不红；数据集也没链接可填的那种（有 3 条还没核实到链接）修完还空着，照样 exit 1 并列出来，自己补。`--fix` 不许写回原申报表，先写新文件，你对完再替换，手填的版本别被冲掉。

申报表之外还有一份要同步的：隐私政策正文。商店要求政策里列第三方 SDK 清单，包里多了一个、政策忘了改，一样被打回来。政策文本直接拿来对：

```bash
cn-sdk-atlas check app.apk 隐私政策.md --policy
cn-sdk-atlas check app.apk policy.html          # html 自动按政策认，script 里的不算正文
cn-sdk-atlas check app.apk policy.txt --policy --format json
```

口径分三档。政策里精确提到具体 SDK（「极光推送」「Bugly」、英文名、包名前缀、数据集登记的隐私链接都算）才算申报，提及处带原文片段，自己核对它是不是真在 SDK 清单那一节。只提品牌不算：「统计方面使用友盟提供的服务」分不清是统计还是推送，单独列出来照样 exit 1，商店要的是具体产品名。否定句不算：「我们不使用穿山甲」里的穿山甲不会被当成已申报，单独提醒你确认是不是真没接。政策提了但包里没检出的也列，可能是删了 SDK 政策没改。GBK 编码的 txt 能读。丑话：提及只证明政策里写了这个名字，收集什么、给谁、怎么关写没写清，还得自己看那一节；`--fix` 不改政策正文，跟 `--policy` 不能一起用。

## 上架海外的：privacy 隐私标签草稿

国内商店那张表是五列。App Store 要填 App Privacy 隐私标签，Google Play 要填 Data safety，分类体系完全是另一套，手工把 device_id、location 翻过去又烦又漏。`privacy` 直接按两家的分类聚合检出的 SDK：

```bash
cn-sdk-atlas privacy app.ipa                    # 两家都出
cn-sdk-atlas privacy app.apk --platform google  # 只出 Data safety
cn-sdk-atlas privacy app.ipa --format json      # 给程序吃
```

每条写清数据类别、类型、用途、是哪个 SDK 带进来的。广告标识会标追踪，定位分不清精确粗略的先按精确报并注明，Google 那边没有对应项的（IP/网络信息）单独列出来不丢。low 候选不进草稿，medium 来源标着请确认。

丑话：这是草稿不是结论。数据类型来自数据集登记、指纹来自公开文档，都没逐个 SDK 实测验证过；是否与用户身份关联、是否共享、是否必需、能否删除，包里看不出来，输出里一律列成「必须自己确认」，不替你填。你自己代码收集的数据也不在里面，标签填的是整个 app。

## 一堆包一起对：matrix

diff 是两个版本。实际发版经常是一堆：免费版/付费版、几个渠道包、Android 和 iOS、鸿蒙再来一份。挨个 scan 再人肉对表，漏看一个渠道包里多塞的广告 SDK 就是申报事故。一次摆成表：

```bash
cn-sdk-atlas matrix free.apk paid.apk app.ipa entry.hap
cn-sdk-atlas matrix *.apk --only-diff            # 只看不一样的行
cn-sdk-atlas matrix free.apk paid.apk --forbid alipay   # 哪个包都不许有，CI 门禁
cn-sdk-atlas matrix a.apk b.apk --expect bugly   # 每个包都必须有，丢了 exit 1
cn-sdk-atlas matrix a.apk b.ipa --format csv     # 粘 Excel，json 也行
```

输入跟 scan 一套，包、清单、目录混着来都行。格子里是置信度，有确切版本带 `@版本`，`—` 是没检出。表下面还有每个输入收集的数据类型并集——哪个渠道包多收了位置，一眼能看出来。同名文件（两个目录各一份 `Podfile.lock`）自动带父目录区分。一个输入扫不了整份报错 exit 2，不给你缺一列的矩阵装干净。

门禁口径：low 候选不算「有」，满足不了 `--expect`，也不触发 `--forbid`，但格子里照样标着。`--only-diff` 藏起来的行门禁照样算，藏了不等于没有。id 写错 exit 2，不静默忽略。

## 查一个 SDK：show 和 list 筛选

别名表散在五个模块里。想确认极光在 iOS 清单里叫啥、Flutter 包名是啥、鸿蒙靠哪个品牌词认、哪些面压根认不出它，以前得翻源码。现在一次看全：

```bash
cn-sdk-atlas show jpush            # id 查
cn-sdk-atlas show Bugly            # 别名也能查，极光推送/com.umeng.analytics/libjpush.so 都行
cn-sdk-atlas show jpush --format json
cn-sdk-atlas list --search 友盟     # 按名字/厂商/别名/包名前缀/.so/meta-key 找
cn-sdk-atlas list --category ads --data-type location
cn-sdk-atlas list --format json
```

`show` 出厂商、用途、数据类型、隐私链接（专属页还是门户页标清）、包名前缀/.so/meta-key 指纹（meta-key 跟谁共用也标）、还有每个扫描面的覆盖：iOS 清单、Gradle 坐标、pub、npm、鸿蒙品牌词、Unity。没登记别名的面明说认不出——小米推送在 iOS 清单里就是认不出，扫不到不等于没接。弱证据别名（`UMCommon`、友盟 common 那种共用基础库）单独标。查「友盟」这种一对三的，列候选让你挑 id，不替你猜是哪个，exit 2。类别/数据类型写错也 exit 2 并列合法值，不静默给你空表。

## 先把丑话说前面

指纹是我从各家公开接入文档里一条条抠的。文档会过期，包名会改版。所以扫到 = 大概率在里面，不是证据。没扫到也不等于没接。

交表之前自己核一遍，bro。真的。商店因为链接填错打回来的人多了去了，不差你一个。

隐私政策链接这块我也不装。64 条里，33 条是真能对上那个 SDK 的开发者平台政策页（友盟、个推、极光、高德那种，写了每个 SDK 收集啥字段的；同厂商几条共用一页很正常），28 条只是厂商的隐私门户或者公司级政策（比如 `privacy.qq.com` 根路径，腾讯系 12 个 SDK 共用），剩下 3 条还没核实，干脆留空。每条都带 `privacy_url_scope`（`sdk` / `portal` / `none`）标明是哪种，申报表里门户链接会写「厂商隐私门户，非 SDK 专属页，请核实」，没核实的写「待补充」。拿门户根路径冒充 SDK 专属页骗你没意思，链接填错被拒得更快。

aab 也是。支持是真支持，`base/` 和 dynamic feature module 都扫，藏在 feature module 里的 SDK 一样要申报，这个没躲。但说实话，aab 的测试包是我照着文档布局和 aapt2 proto schema 自己构造的，没拿真实上架 Play 的 bundle 验过。你的真 `.aab` 扫出怪结果，开 issue 告诉我里面长啥样。

还有混淆。64 个里有 26 个只有包名前缀指纹，dex 类名被混淆搅烂了，扫包这批基本就瞎了。工具会明说警告，不会装没事。补救是扫同一次构建的 `mapping.txt`，原始类名在里面；但 `-keep` 保住原名的类不在 mapping 里，那批还是得靠清单和本体对，见上面 mapping 一节。

## 它到底怎么认的

apk 本质是个 zip，不用反编译。

dex 看 header 里的 `class_defs` 和 `type_ids`。`class_defs` 里真定义了的类才算装了；`type_ids` 里只是被引用、类本身不在包里的（compileOnly 依赖、mediation adapter 引用了没装的广告 SDK），只给 medium，引用了不等于装了，以前这块报 high，误报过。字符串常量里写了个类名不算证据。以前扫过全 dex 的原始字符串，真实 dex 的长度前缀会粘到类名上，漏报，学乖了。dex 编号还得从 `classes.dex` 开始连续，缺号后面的 ART 根本不加载，认了是误报。

`lib/<abi>/` 看 `.so` 文件名，还验 ELF header。0 字节空文件、塞在 assets 里的假 .so，不算。

manifest 读 meta-data 和组件（activity/service/receiver/provider）的 `android:name`。字符串池里躺着一个带点的字符串不算。组件名一般混淆后还活着，但光声明个组件、dex 里没有任何这个包的类，只能给 medium——手写一条假 service 就能凑证据，这事不能装没看见。

aab 不一样。靠内容认格式，不看扩展名。根目录 apk 结构和模块结构同时在的话两套都扫——往 aab 根目录塞个干净的 `classes.dex`、或者往 apk 里塞 `BundleConfig.pb` + `base/`，只扫一套另一套正好藏 SDK。没 `BundleConfig.pb` 但只有模块结构的也照扫，删个文件不该让整包瞎掉。它的 manifest 不是 binary XML，是 aapt2 的 protobuf `XmlNode`，所以手写了个小的 wire parser，还是零依赖。`assets/`、`BUNDLE-METADATA/` 里的 dex/.so 不算证据，Android 不从那儿加载；但模块 `root/` 例外，官方格式说 root 里的文件会原样搬到生成 apk 的根目录，`root/classes2.dex` 是真能加载的，以前不认，漏过。assets 里藏的插件 dex/apk 不算证据，但会警告，动态加载的 SDK 就藏那儿。重复条目两份都扫，塞十万个垃圾条目把 dex 挤到后面也照扫，藏匿手法这块我跟自己较上劲了。

解压全程流式带上限（单个 dex 64MiB，总共 256MiB），zip bomb 跳过加警告，不把你 CI 炸了。

confidence 分三档。high 是包名命中（类真定义在 dex 里）。medium 是只有 .so / meta-key / 类型引用 / 组件声明这类弱证据，申报表里标「请人工确认」，别跟 high 一样直接抄。low 是共用 meta-key 分不清的候选，单独一区，不进正式清单。标签里还会写清证据来源，.so+meta 双证据凑出来的 high 不会冒充包名实锤。

共用 key 这事很坑。友盟统计和友盟推送共用 `UMENG_APPKEY`，极光三兄弟共用 `JPUSH_APPKEY`，百度/高德的地图和定位也共用。处理办法：一旦某个兄弟被独有 key（比如 `JPUSH_CHANNEL`）或者包名确认了，只靠共用 key 撑着的兄弟降到 low 候选。不删，因为它可能真跟兄弟一起装了、只是 dex 被混淆了。

数据集里没有、但在 dex 里成群出现（3 个类以上）的包名前缀，会报成未知候选，带一个预填好的 GitHub issue 链接。注意那也可能是你自己的代码或者开源库，先确认是啥再报。

Exodus Privacy 有 tracker 数据库，但基本是西方的。友盟、个推、穿山甲这些里面很少。所以指纹只能自己攒，就是这么回事。

## 数据在哪

[`data/sdks.json`](https://github.com/nocoe-ohayo/cn-sdk-atlas/blob/main/data/sdks.json)，现在 64 条。统计、推送、广告、地图定位、支付、IM、RTC、崩溃、加固，都有。一条长这样：

```json
{
  "id": "jpush",
  "name_zh": "极光推送",
  "name_en": "JPush",
  "vendor": "深圳市和讯华谷信息技术有限公司（极光）",
  "category": "push",
  "package_prefixes": ["cn.jpush.android"],
  "so_files": ["libjpush.so"],
  "meta_data_keys": ["JPUSH_APPKEY", "JPUSH_CHANNEL"],
  "data_types": ["device_id", "push_token", "network"],
  "purpose": "消息推送（极光推送）：向用户发送通知消息",
  "privacy_url": "https://www.jiguang.cn/license/privacy",
  "privacy_url_scope": "sdk"
}
```

`vendor` 是核实过的公司全称，括号里品牌名。没核实到的就留品牌名，交表前自己确认主体。`purpose` / `data_types` 是我照各家公开文档一条条写的，是申报的起点，不是结论。比如 IM/RTC 里的聊天内容和音视频是用户内容、经 SDK 传输，没写成「收集」。你到底开了哪些可选功能（广告的位置/应用列表、接了哪几个 HMS Kit），按你自己的接入改。

测试 460 个，`python3 -m unittest discover -s tests` 自己跑。

## 缺了哪个，或者指纹错了

改 `data/sdks.json` 开 PR 就行。细节在 [CONTRIBUTING.md](https://github.com/nocoe-ohayo/cn-sdk-atlas/blob/main/CONTRIBUTING.md)，改完跑一遍 `python3 scripts/build_search.py`，三份数据集副本和搜索页数据它自动同步，还有指纹得给我个来源链接，不然我不敢合。

这就是个静态指纹匹配，不是合规审计，不保证过审。MIT，随便用。

我别的几个：
[metaxray](https://github.com/nocoe-ohayo/metaxray) ·
[apkhawk](https://github.com/nocoe-ohayo/apkhawk) ·
[android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) ·
[vulntriage-mcp](https://github.com/nocoe-ohayo/vulntriage-mcp)
