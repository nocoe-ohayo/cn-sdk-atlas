# cn-sdk-atlas

[English](README.md) | **简体中文**

国产 Android SDK 指纹数据库 + APK 扫描小工具。
An open fingerprint dataset of Chinese Android SDKs, plus a tiny APK scanner.

[![tests](https://github.com/nocoe-ohayo/cn-sdk-atlas/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/cn-sdk-atlas/actions/workflows/test.yml)
![license](https://img.shields.io/badge/license-MIT-green)

**▶ [在线 demo](https://nocoe-ohayo.github.io/cn-sdk-atlas/)** —
拖个 APK 进去浏览器本地扫，零上传，扫完直接导出申报表
（下载 Markdown / 复制 TSV 粘进表格）。

![cn-sdk-atlas 浏览器 demo 扫描示例 APK](assets/screenshot.png)

## 为什么做这个 / Why

在国内应用商店上架，隐私合规审核要申报第三方 SDK 清单。每次被驳回，
就得去翻博客、翻各个 SDK 的接入文档，手动凑包名前缀。搜了一圈发现：
这些知识全散落在文章的表格里，没有一份能被程序直接引用的开放数据。
Exodus Privacy 的追踪器库做得很好，但它主要覆盖西方 SDK，
国产的友盟、个推、穿山甲这些覆盖很差。

所以就有了这个仓库：一份 JSON 数据集（包名前缀、`.so` 文件名、
Manifest meta-data key、厂商、类别、收集的数据类型），
外加一个零依赖的 Python CLI，丢个 APK 进去，吐一张 Markdown 表格，
可以直接贴进申报材料里改。

Filing a Chinese app-store privacy declaration means listing every
third-party SDK you embed. That knowledge lives in blog posts and
integration docs, not in any machine-readable dataset — and Western
tracker databases barely cover Chinese SDKs. This repo is that dataset,
plus a zero-dependency scanner that turns an APK into a Markdown table.

## 快速开始 / Quick start

```bash
git clone https://github.com/nocoe-ohayo/cn-sdk-atlas
cd cn-sdk-atlas
python3 -m cn_sdk_atlas scan your-app.apk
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
python3 -m cn_sdk_atlas scan app.apk --format declaration  # 工信部/商店申报清单（五栏+置信度）
python3 -m cn_sdk_atlas scan app.apk --format json   # 给程序吃的
python3 -m cn_sdk_atlas scan app.apk -o report.md    # 写到文件（拒绝覆盖 APK/数据集本身）
python3 -m cn_sdk_atlas scan app.apk --fail-on medium  # CI 门禁：检出 medium+ 退出码 1
python3 -m cn_sdk_atlas scan app.apk --no-unknown     # 不输出未知包前缀候选
python3 -m cn_sdk_atlas list                          # 数据集里都有啥
```

不想装 Python 的话有浏览器版：
**[nocoe-ohayo.github.io/cn-sdk-atlas](https://nocoe-ohayo.github.io/cn-sdk-atlas/)**
（源码在 [`docs/index.html`](docs/index.html)），拖拽 APK 进去本地扫，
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

matches = scan_apk("app.apk", load_dataset())
print(to_markdown(matches, "app.apk"))
```

## 原理 / How it works

APK 本质是个 zip，不需要反编译：

- `classes*.dex` 解析 header 的 `string_ids`/`type_ids`，只认类型表里
  的类描述符匹配包名前缀。字符串常量里写个类名不算证据——以前全 dex
  扫字符串，真实 dex 的长度前缀还会把标志性类名粘连漏报。
- `lib/<abi>/` 下看 `.so` 文件名，并验 ELF 头（0 字节空文件、
  assets 里塞的假 .so 不算）。
- `AndroidManifest.xml` 只认 meta-data 和组件元素（activity/service/
  receiver/provider）的 `android:name` 属性，字符串池里躺着的点分
  字符串不算证据。组件名混淆后通常保留，是 dex 包名全灭时的兜底。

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

No decompilation: the scanner parses dex type tables (not raw strings),
validates native library ELF headers, and reads manifest component
class names plus meta-data keys, all with decompression caps. Every
hit carries its evidence so you can judge for yourself.

## 数据集 / Dataset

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

## 参与贡献 / Contributing

缺了你用的 SDK？指纹错了？直接改 `data/sdks.json` 提 PR 就行，
格式照着现有的抄。最好在 PR 里附上出处（接入文档链接或者
`aapt dump` / jadx 截图），方便核对。详见 [CONTRIBUTING.md](CONTRIBUTING.md)。

Missing an SDK, or a fingerprint is wrong? Edit `data/sdks.json` and
open a PR — a source link (integration docs, jadx screenshot) helps a lot.

## 免责声明 / Disclaimer

本项目只做静态指纹匹配，不保证检测结果完整或准确，
不能替代人工审计和各 SDK 官方的隐私合规说明。

Fingerprint matching only. Not a substitute for a manual audit or the
SDK vendors' own privacy documentation.

## License

MIT

## nocoe 的 Android 安全工具箱

- [MetaXray](https://github.com/nocoe-ohayo/metaxray) — 零上传图片元数据审计/清洗，浏览器本地跑，复查 100→0
- **cn-sdk-atlas**（本仓库）— 国产 Android SDK 指纹库 + 检测 CLI，63 个 SDK
- [APKHawk](https://github.com/nocoe-ohayo/apkhawk) — 零依赖 APK 安全扫描 CLI，34 条规则，SARIF 输出
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 16 个 Agent Skills，让 AI 像 Android 安全研究员一样审计 APK
- [VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp) — 确定性漏洞分级 MCP 工具：评分/CVSS/查重/Jira 草稿
