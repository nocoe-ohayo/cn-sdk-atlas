# cn-sdk-atlas

简体中文就是主 README，在 [README.md](README.md)。这个仓库
本来就是中文写的，所以不复制一份，免得两边改着改着对不上。

0.36.0 新加的在主 README 里：Gradle 插件声明能扫了，build.gradle/settings.gradle 的 plugins {}、apply plugin、libs.versions.toml 的 [plugins] 段认神策/GrowingIO 无埋点插件、华为 AGConnect、MobSDK，单独出现只给 medium（插件在构建期跑、版本是插件的不是 SDK 的），Mob 看 MobSDK {} 配置块分 ShareSDK/秒验、都没写两个都只给 low 候选，classpath 坐标和注释掉的照旧不算；settings.gradle 能直接扫，里面声明的自定义 version catalog 顺着 from(files(...)) 一起扫、没找到警告，扫目录合并。
0.35.0 新加的在主 README 里：H5/网页 SDK 能扫了，index.html 和入口 js/ts 里的脚本地址认百度统计（数据集新增一条，跟百度移动统计分开）、友盟 CNZZ、神策、GrowingIO、微信 JS-SDK、高德 JS API、极验，证据只留 host+path、query 里的站点 id/key/token 不进报告，注释掉的不算、本地脚本文件名和神策接收地址单独只给 medium，扫目录跟原生清单合并、docs/examples 跳过；数据集 64 条。
0.34.0 新加的在主 README 里：ProGuard/R8 keep 规则能扫了，`proguard-rules.pro`/`consumer-rules.pro` 靠包名模式认 SDK、扫目录跟依赖清单合并（build 里的合并产物跳过），单独一条只给 medium（规则可能是删 SDK 后剩的）、-dontwarn 更弱不凑 high，com.umeng.** 这种太宽的规则分不清产品只给 low 候选，注释/成员块引用/否定模式不算集成。
0.33.0 新加的在主 README 里：申报表能出 xlsx 了（正式表/低置信/说明分 sheet，表头冻结带筛选，格子写死文本不当公式），check 能直接拿商店的 .xlsx 模板和 Word 里改完的 .docx 对账不用另存 csv，说明 sheet/标题行/超链接真链接都认，老 .xls 明确报错；自己导出表里的低置信区整区不算已申报，剪到正式区才算。
0.32.0 新加的在主 README 里：申报表能出 docx/html 了，`scan --format docx -o 申报.docx`（Word/WPS/LibreOffice 能开，横向 A4 表头跨页重复）、`--format html` 浏览器打印成 PDF，`check --fix 申报.docx` 修好的表也能直接出这两种；口径跟 Markdown 版一致，低置信单独一节、表尾丑话一条不少。docs/launch.md 是推广文案草稿，还没发。
0.31.0 新加的在主 README 里：桌面工程能扫了，`.csproj`（.fsproj/.vbproj 也行）/`packages.lock.json`/`packages.config`/`vcpkg.json`/`conanfile.txt`/`.py` 按包名品牌词认（词段 high、子串沾边 medium，驼峰拆段），测试工程/host/build 依赖只给 medium，Directory.Packages.props 只是版本目录不报 SDK、扫目录时给 csproj 补版本，服务端 API 客户端也会命中的丑话写进警告，show 多了桌面覆盖一行。
0.30.0 新加的在主 README 里：一键演示 `python3 examples/run_demo.py`，合成工程（Android build.gradle + iOS Podfile.lock，极光/友盟/Bugly）从扫、生成申报表、故意填错的表对账红、--fix 修表、再对绿到隐私标签草稿六步真跑，exit code 对不上脚本自己报错；没装包也能跑。
0.29.0 新加的在主 README 里：Bazel 工程能扫了，`maven_install.json` 钉版（新旧两种格式）和 `MODULE.bazel`/`WORKSPACE` 的 `maven_install` 声明都认，坐标口径跟 Gradle 一样，`excluded_artifacts` 和注释掉的不算、拼变量的警告计数；依赖池是全仓共用的、含 testonly 和传递依赖，分不清哪个进上架包明说，BUILD 里的 @maven label 不猜。
0.28.0 新加的在主 README 里：Xcode 工程 `project.pbxproj` 能扫了，界面里加的 SPM 依赖靠 product 名/仓库名认、约束照实写精确 pin 才填 version，手动拖的 framework/xcframework/.a 引用只有名字只给 medium，test target 独占和没挂 build phase 的引用标出来，repositoryURL 只留 owner/repo 防 token 泄漏，Pods 生成的工程跳过，扫目录跟锁文件合并。
0.27.0 新加的在主 README 里：源码 `AndroidManifest.xml` 能扫了，组件类名/meta-key/权限认 SDK，组件单独出现只给 medium、跟 meta-key 双证据才 high，`tools:node="remove"` 和 `<queries>` 查别人包名不算集成，扫目录跟依赖清单合并、跳过 build 合并产物和 androidTest；源码这份不是合并后的，依赖库带进来的不在里面明说。
0.26.0 新加的在主 README 里：基线快照当通用输入，`check baseline.json declared.csv`、`privacy`/`matrix`/`sbom`/`scan` 全认，不只是 diff，旧包不用留着也能对账；输出明说是旧记录不是现扫，快照再导出保留当初扫的类型和域名。
0.25.0 新加的在主 README 里：iOS 声明清单也能扫，`Podfile`/`Package.swift`/`Cartfile` 锁文件还没生成时靠声明认，约束照实写进证据、精确 pin 才填 version，test target 里的 pod 只给 medium，本地 path pod 照样认，git URL 不进证据防 token 泄漏，扫目录跟锁文件合并。
0.24.0 新加的在主 README 里：R8/ProGuard 的 `mapping.txt`/`seeds.txt` 能扫了，混淆包靠原始类名认 SDK，扫工程目录自动合并 build 里的 mapping 并提醒可能是旧构建；`-keep` 保住原名的类不在 mapping 里，没扫到不等于没接；`usage.txt` 是被删掉的类，直接拒绝扫。
0.23.0 新加的在主 README 里：`show jpush` 查一个 SDK 的厂商/数据类型/隐私链接/指纹和各平台登记名，哪些扫描面没登记别名认不出明说；别名/包名前缀/.so 也能查，一对多的列候选。`list` 能按 `--search`/`--category`/`--data-type` 筛，还能出 json。
0.22.0 新加的在主 README 里：`check app.apk 隐私政策.md --policy` 拿隐私政策正文跟检出对账，精确提到具体 SDK 才算申报、只提品牌（友盟/腾讯）单独列照样 exit 1、否定句里的提及不算，html 自动认、GBK 能读，提及处带原文片段。
0.21.0 新加的在主 README 里：Unity 工程扫描，`Packages/manifest.json`/`packages-lock.json` 按品牌词认 UPM 包（组合词段分产品、子串沾边只给 medium），EDM4U 的 `*Dependencies.xml` 照 Gradle 坐标和 iOS pod 名认，embedded 包也认，git 依赖 URL 不进证据防 token 泄漏，扫目录跳过 `Library/` 缓存跟 `Assets/Plugins` 本体合并。
0.20.0 新加的在主 README 里：`check --fix declared-fixed.csv` 直接写出修好的申报表，补漏报行、填空栏、删重复，你手填的非空字段不覆盖，没检出的行保留不偷删，修完还空着的字段才 exit 1。
0.19.0 新加的在主 README 里：基线快照，`scan --format json --permissions -o baseline.json` 存下来，`diff baseline.json new.apk` 直接当旧版比，旧包不用留；老裸数组 json 只比 SDK，权限/域名没记就明说不比。
0.18.0 新加的在主 README 里：单包 `scan --permissions` 出权限清单，敏感权限（Android/iOS 用途串/鸿蒙）标出来，`--forbid-permission`/`--fail-on-sensitive-permission` 给 CI 当门禁，权限看不见时门禁 exit 2 不假装过。
0.17.0 新加的在主 README 里：`check` 深化到字段级，申报表的提供方/用途/数据类型/隐私链接逐栏对，空栏和占位符 exit 1，对不上数据集的只提醒不判死。
0.16.0 的在主 README 里：`matrix` 多包矩阵，渠道包/flavor/Android+iOS+鸿蒙一起扫摆成表，`--only-diff` 只看不一样的行，`--expect`/`--forbid` 给 CI 当门禁。
0.15.0 的在主 README 里：`privacy` 把检出的 SDK 翻成 Apple App Privacy 隐私标签和 Google Play Data safety 草稿，映射拿不准的、包里判断不了的（是否关联用户/共享）明说需确认，不替你填。
0.14.0 的在主 README 里：申报对账 `check`，扫出来的 SDK 跟你要交的申报清单（csv/tsv/markdown/json/纯文本）对一遍，漏报 exit 1，申报了没检出的也列出来。
0.13.0 的：鸿蒙扫描，`oh-package.json5`/`oh-package-lock.json5` 按品牌词认依赖，`.hap`/`.app`/`.har` 本体认 .so 指纹和 abc 字符串里的包名前缀，diff 能比 ohos 权限增减。
0.12.0 的：跨端依赖清单扫描，Flutter 的 `pubspec.lock`/`pubspec.yaml`、RN 的 `package.json`/`package-lock.json`/`yarn.lock`/`pnpm-lock.yaml` 丢给 `scan` 就行，扫工程目录跟原生清单合并，dev 依赖只给 medium。
0.11.0 的：iOS 本体扫描，`.ipa` 和手动
拖的 `.xcframework`/`.framework` 打开认 embedded framework、
验 Mach-O、读隐私清单追踪域名，diff 两个 ipa 还比用途串。
0.10.0 的本地 `.aar`/`.jar` 本体扫描，
厂商官网下载丢进 `libs/` 的那种打开看类包名/manifest/.so/
坐标，扫工程目录时跟依赖清单合并。0.9.0 的
`gradle.lockfile` / `build.gradle(.kts)` /
`libs.versions.toml` / `pom.xml` 丢给 `scan` 就行，
目录合并扫（跨端工程连 iOS 清单一起），申报表、SARIF、
`--allow`、CI 门禁全走同一套，证据带版本。0.8.0 的
iOS 依赖清单扫描、0.7.0 的申报表 `--format csv` / `tsv`、
SARIF、`--allow` 也都在主 README。
