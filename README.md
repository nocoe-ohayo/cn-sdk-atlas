# cn-sdk-atlas

国产 Android SDK 指纹数据库 + APK 扫描小工具。
An open fingerprint dataset of Chinese Android SDKs, plus a tiny APK scanner.

[![tests](https://github.com/nocoe-ohayo/cn-sdk-atlas/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/cn-sdk-atlas/actions/workflows/test.yml)
![license](https://img.shields.io/badge/license-MIT-green)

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

输出长这样（拿一个塞了几个 SDK 的测试 APK 跑的）：

| SDK | Vendor / 厂商 | Category / 类别 | Confidence | Evidence / 证据 | Data types / 数据类型 |
|---|---|---|---|---|---|
| 穿山甲 (Pangle / CSJ Ads) | 字节跳动 | ads | high | package:com.bytedance.sdk.openadsdk, so:libpanglearmor.so | device_id, ad_id, location, app_list |
| 友盟统计 (Umeng Analytics) | 友盟+ (Alibaba) | analytics | high | package:com.umeng.analytics, meta:UMENG_APPKEY | device_id, app_usage, network |
| Bugly 崩溃 (Tencent Bugly) | 腾讯 | crash | high | package:com.tencent.bugly, so:libBugly.so | device_id, crash_log, device_model |
| 高德定位 (AMap Location SDK) | 高德 (Alibaba) | map | high | package:com.amap.api.location | location, wifi_info, cell_info |
| 极光推送 (JPush) | 极光 (Aurora Mobile) | push | high | package:cn.jpush.android, meta:JPUSH_APPKEY | device_id, push_token, network |

其他用法：

```bash
python3 -m cn_sdk_atlas scan app.apk --format declaration  # 工信部/商店申报清单（五栏表）
python3 -m cn_sdk_atlas scan app.apk --format json   # 给程序吃的
python3 -m cn_sdk_atlas scan app.apk -o report.md    # 写到文件
python3 -m cn_sdk_atlas list                          # 数据集里都有啥
```

`--format declaration` 直接吐申报表那五栏：SDK 名称 / 提供方 /
使用目的 / 收集个人信息类型 / 隐私政策链接，贴进申报材料改改就能交。
隐私政策链接只填了核实过的官方页（目前 31/56），没核实的标「待补充」，
不会编一个假链接糊弄你——给错链接比不给更容易被商店打回。
低置信候选（共用 meta-key 分不清的）单独一节，不混进正式清单。

也可以当库用：

```python
from cn_sdk_atlas import load_dataset, scan_apk, to_markdown

matches = scan_apk("app.apk", load_dataset())
print(to_markdown(matches, "app.apk"))
```

## 原理 / How it works

APK 本质是个 zip，不需要反编译：

- `classes*.dex` 里扫类名字符串，匹配包名前缀（`Lcom/umeng/...` 这种）
- `lib/` 下面看 `.so` 文件名
- `AndroidManifest.xml` 字符串池里找 meta-data key（utf-8 / utf-16 都扫）

没做完整的二进制 AXML 解析——各家打包工具生成的 manifest 奇形怪状，
解析器容易崩，扫字符串反而稳。代价是可能误报，所以每条结果都带
evidence 和 confidence：包名命中是 `high`，只有 `.so` 或 meta-key
是 `medium`。同厂商共用 meta-key 的情况（比如友盟统计和推送都用
`UMENG_APPKEY`）做了过滤，不会因为装了统计就把推送也报出来。

No decompilation: the scanner reads dex class-name strings, native
library filenames, and manifest meta-data keys straight out of the zip,
then matches them against the dataset. Every hit carries its evidence
so you can judge for yourself.

## 数据集 / Dataset

[`data/sdks.json`](data/sdks.json)，目前 56 个，覆盖统计、推送、广告、
地图定位、支付、IM、RTC、崩溃、加固等类别。每条长这样：

```json
{
  "id": "jpush",
  "name_zh": "极光推送",
  "name_en": "JPush",
  "vendor": "极光 (Aurora Mobile)",
  "category": "push",
  "package_prefixes": ["cn.jpush.android"],
  "so_files": ["libjpush.so"],
  "meta_data_keys": ["JPUSH_APPKEY", "JPUSH_CHANNEL"],
  "data_types": ["device_id", "push_token", "network"],
  "purpose": "消息推送：向用户发送通知消息",
  "privacy_url": "https://www.jiguang.cn/license/privacy"
}
```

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
- **cn-sdk-atlas**（本仓库）— 国产 Android SDK 指纹库 + 检测 CLI，56 个 SDK
- [APKHawk](https://github.com/nocoe-ohayo/apkhawk) — 零依赖 APK 安全扫描 CLI，30 条规则，SARIF 输出
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 13 个 Agent Skills，让 AI 像 Android 安全研究员一样审计 APK
- [VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp) — 确定性漏洞分级 MCP 工具：评分/CVSS/查重/Jira 草稿
