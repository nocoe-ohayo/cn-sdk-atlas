# cn-sdk-atlas

[English](README.md)

这个 APK（或 AAB）里到底塞了哪些国产 SDK？这个仓库试着回答这个问题，
顺便把结果吐成应用商店要的那张申报表。

demo 在浏览器里跑，文件不出你的机器：
https://nocoe-ohayo.github.io/cn-sdk-atlas/

![cn-sdk-atlas 浏览器 demo 扫描示例 APK](assets/screenshot.png)

## 为什么做这个

SDK 申报表真的很折磨人。应用被驳回，去翻每个 SDK 的接入文档，
搞清楚哪个包名前缀是谁家的，填完表，又因为隐私链接填错被打回来。
手动搞了几次，烦了，就自己把指纹攒起来了：包名前缀、.so 文件名、
Manifest meta-data key。目前 63 个 SDK，都在 `data/sdks.json` 里。
扫描器是零依赖的 Python，丢个 APK 进去吐一张 Markdown 表，
贴进申报材料改改就行。

Exodus Privacy 的追踪器库做得很好，但主要覆盖西方 SDK，
友盟、个推、穿山甲这些基本查不到，所以才有这份。

说实话的毛边：指纹是从公开文档里整理的，有些可能过期甚至就是错的。
匹配上只代表"大概率装了"，不是实锤。申报前自己核对一遍，
商店因为更小的事驳回过人。

## 快速开始

```bash
git clone https://github.com/nocoe-ohayo/cn-sdk-atlas
cd cn-sdk-atlas
python3 -m cn_sdk_atlas scan your-app.apk
python3 -m cn_sdk_atlas scan your-app.aab   # AAB 也能直接扫，不用先转 universal APK
```

输出长这样（真跑原文，拿一个塞了几个 SDK 的测试 APK 跑的）：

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

其他用法：

```bash
python3 -m cn_sdk_atlas scan app.aab --format declaration  # 一样，拿 bundle 直接出申报表
python3 -m cn_sdk_atlas scan app.apk --format declaration  # 工信部/商店申报清单（五栏+置信度）
python3 -m cn_sdk_atlas scan app.apk --format json   # 给程序吃的
python3 -m cn_sdk_atlas scan app.apk -o report.md    # 写到文件（拒绝覆盖 APK/数据集本身）
python3 -m cn_sdk_atlas scan app.apk --fail-on medium  # CI 门禁：检出 medium+ 退出码 1
python3 -m cn_sdk_atlas scan app.apk --no-unknown     # 不输出未知包前缀候选
python3 -m cn_sdk_atlas list                          # 数据集里都有啥
```

不想装 Python 的话有浏览器版：
**[nocoe-ohayo.github.io/cn-sdk-atlas](https://nocoe-ohayo.github.io/cn-sdk-atlas/)**
（源码在 [`docs/index.html`](docs/index.html)），拖拽 APK 或 AAB 进去本地扫，
零上传。扫完可以直接导出工信部五栏申报表：下载 Markdown，或复制 TSV
粘进 Excel/在线表格，低置信候选单独隔离一节，和 CLI 的
`--format declaration` 输出一致。和 CLI 同一套规则、同一份数据集，
测试保证两边一致。

退出码：`0` 正常 / 没触发 `--fail-on`，`1` 触发 `--fail-on`，
`2` 参数、文件或数据集错误。

`--format declaration` 直接吐申报表那五栏：SDK 名称 / 提供方 /
使用目的 / 收集个人信息类型 / 隐私政策链接，外加一栏检测置信度，
贴进申报材料改改就能交。置信度分三档：`high` 是包名命中，`medium`
只有 `.so`/meta-key 证据（行里会标「请人工确认」，别和 high 行一样
直接抄），低置信候选（共用 meta-key 分不清的）单独一节，不混进正式清单。

隐私政策链接这块说实话：63 条里 33 条是明确覆盖该 SDK 的开发者
平台政策页（友盟、个推、极光、高德那种逐个列 SDK 采集字段的页面，
同厂商几条共用一页），27 条只是厂商通用隐私门户或公司级政策
（比如 `privacy.qq.com` 根路径，12 条腾讯系 SDK 共用），
剩下 3 条还没核实到官方页、留空（诸葛IO、梆梆加固、荣耀推送）。每条数据带 `privacy_url_scope` 字段
（`sdk` / `portal` / `none`）标清是哪种；申报表里门户链接会标注
「厂商隐私门户，非 SDK 专属页，请核对」，没核实的标「待补充」，
不会拿门户根路径冒充专属页糊弄你——贴错链接比不给更容易被商店打回。

也可以当库用：

```python
from cn_sdk_atlas import load_dataset, scan_apk, to_markdown

matches = scan_apk("app.apk", load_dataset())  # .aab 也行（scan_aab 是别名）
print(to_markdown(matches, "app.apk"))
```

## 原理

APK 本质是个 zip，不需要反编译：

- `classes*.dex` 解析 header 的 `string_ids`/`type_ids`，只认类型表里
  的类描述符匹配包名前缀。字符串常量里写个类名不算证据——以前全 dex
  扫字符串，真实 dex 的长度前缀还会把标志性类名粘连漏报。
- `lib/<abi>/` 下看 `.so` 文件名，并验 ELF 头（0 字节空文件、
  assets 里塞的假 .so 不算）。
- `AndroidManifest.xml` 只认 meta-data 和组件元素（activity/service/
  receiver/provider）的 `android:name` 属性，字符串池里躺着的点分
  字符串不算证据。组件名混淆后通常保留，是 dex 包名全灭时的兜底。

AAB 也能直接扫，不用先用 bundletool 转 universal APK。格式靠内容认
（zip 里有 `BundleConfig.pb` 就是 AAB），不看扩展名；每个模块都扫，
`base/` 加动态功能模块——SDK 藏在功能模块里一样得申报。bundle 的
manifest 不是二进制 XML，是 aapt2 的 protobuf `XmlNode`，所以手写了
个 wire 解析器读它（还是零依赖）。证据口径和 APK 一致：`assets/`、
`root/`、`BUNDLE-METADATA/` 里的不算，Android 不从那儿加载代码。
说句实话：AAB 的测试样本是我按官方布局和 aapt2 proto schema 构造的，
没拿真实上传 Play 的 bundle 验过——你的真 `.aab` 扫出怪结果，
开个 issue 告诉我它里面长啥样。

解压全程流式带上限（单 dex 64MiB、总计 256MiB），zip bomb 跳过并
警告，不会把 CI 撑爆。每条结果带 evidence 和 confidence，置信度
标签写清证据来源（包名命中 / Manifest 组件类名 / .so+meta-key
双证据 / 仅 .so / 仅 meta-key / 共用 key 候选），不拿双证据凑的
high 冒充包名实锤。同厂商共用 meta-key（友盟统计/推送共用
`UMENG_APPKEY`、极光三兄弟共用 `JPUSH_APPKEY`、百度/高德地图定位
共用 key）做了消歧：独有 key（如 `JPUSH_CHANNEL`）或包名实锤后，
只靠共用 key 的兄弟降为低置信候选（不直接删，真实共存时它 dex
被混淆就只剩 key），不进申报正式清单。dex 类名大面积混淆时会明确警告——26/63 个 SDK
只有包名指纹，混淆后整片漏报，「未检测到」不等于没集成。

dex 里成片出现（≥3 个类）但数据集里没有、也不是平台/通用库或混淆
短名的包前缀，会列为「未知包前缀候选」，附一键打开预填 GitHub
issue 的链接（`--no-unknown` 可关）。候选也可能是自有代码/开源库，
确认是什么再申报或反馈。

## 数据集

[`data/sdks.json`](data/sdks.json)，目前 63 个，覆盖统计、推送、广告、
地图定位、支付、IM、RTC、崩溃、加固等类别。每条长这样：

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

`privacy_url_scope` 三档：`sdk` 是明确覆盖该 SDK 的开发者平台政策页
（33 条），`portal` 是厂商通用隐私门户/公司级政策、不是 SDK 专属页
（27 条），`none` 是还没核实到、链接留空（3 条）。
`vendor` 是确认过的公司全称（括号里是品牌名），没确认的保留品牌名，
申报前请核对提供方主体。`purpose` / `data_types` 按各 SDK 公开功能
逐条写的，是申报的起点不是结论——比如 IM/RTC 的聊天内容、音视频是
经 SDK 传输的用户内容，就没写成「收集」；实际开了哪些扩展功能
（广告的位置/应用列表、HMS 接了哪些 Kit 等）要按自己的集成情况改。

指纹是从各 SDK 公开接入文档里整理的，版本更新后前缀可能会变。
匹配上只代表"大概率装了"，申报前请人工核对——被商店驳回别来找我 😅

## 参与贡献

缺了你用的 SDK，或者指纹错了？改 `data/sdks.json` 提 PR 就行，
[CONTRIBUTING.md](CONTRIBUTING.md) 里写了要注意的——主要是数据集有
三份要同步，还有合指纹之前我想要个出处链接。

## 备注

只做静态指纹匹配，不是合规审计，也不保证准。MIT，随便用。

我做的其他东西：
[metaxray](https://github.com/nocoe-ohayo/metaxray) ·
[apkhawk](https://github.com/nocoe-ohayo/apkhawk) ·
[android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) ·
[vulntriage-mcp](https://github.com/nocoe-ohayo/vulntriage-mcp)
