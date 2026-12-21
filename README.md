# cn-sdk-atlas

**English** | [Simplified Chinese](README.zh-CN.md)

An open fingerprint dataset of Chinese Android SDKs, plus a tiny APK scanner.

[![tests](https://github.com/nocoe-ohayo/cn-sdk-atlas/actions/workflows/test.yml/badge.svg)](https://github.com/nocoe-ohayo/cn-sdk-atlas/actions/workflows/test.yml)
![license](https://img.shields.io/badge/license-MIT-green)

**▶ [Try the live demo](https://nocoe-ohayo.github.io/cn-sdk-atlas/)** —
drag an APK in and scan it locally in your browser, zero upload, then
export the declaration form (Markdown download / TSV copy-paste).

![cn-sdk-atlas browser demo (Chinese UI) scanning a sample APK](assets/screenshot.png)

## Why

Filing a Chinese app-store privacy declaration means listing every
third-party SDK you embed. Every time a submission gets rejected, you
end up digging through blog posts and each SDK's integration docs,
piecing together package-name prefixes by hand. I looked around and
found that this knowledge is scattered across tables in articles —
there is no open dataset a program can reference directly. Exodus
Privacy's tracker database is great, but it mostly covers Western
SDKs; Chinese ones like Umeng, Getui and Pangle are poorly covered.

So this repo exists: a JSON dataset (package-name prefixes, `.so`
file names, Manifest meta-data keys, vendor, category, and the types
of data collected), plus a zero-dependency Python CLI. Feed it an APK
and it spits out a Markdown table you can paste into your declaration
materials and edit from there.

## Quick start

```bash
git clone https://github.com/nocoe-ohayo/cn-sdk-atlas
cd cn-sdk-atlas
python3 -m cn_sdk_atlas scan your-app.apk
```

The output looks like this (actual output, run against a test APK
stuffed with a few SDKs — SDK names and vendors come from the dataset,
so they're in Chinese):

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

Other ways to use it:

```bash
python3 -m cn_sdk_atlas scan app.apk --format declaration  # MIIT/app-store declaration list (five columns + confidence)
python3 -m cn_sdk_atlas scan app.apk --format json   # for programs to consume
python3 -m cn_sdk_atlas scan app.apk -o report.md    # write to a file (refuses to overwrite the APK/dataset itself)
python3 -m cn_sdk_atlas scan app.apk --fail-on medium  # CI gate: exit code 1 if medium+ is detected
python3 -m cn_sdk_atlas scan app.apk --no-unknown     # hide unknown-prefix candidates
python3 -m cn_sdk_atlas list                          # what's in the dataset
```

Don't want to install Python? There's a browser version:
**[nocoe-ohayo.github.io/cn-sdk-atlas](https://nocoe-ohayo.github.io/cn-sdk-atlas/)**
(source in [`docs/index.html`](docs/index.html)) — drag an APK in and
scan it locally, zero upload. The scan result can be exported as the
five-column declaration form right there: download it as Markdown, or
copy TSV and paste it into Excel / an online sheet, with
low-confidence candidates kept in their own section — same output as
the CLI's `--format declaration`. Same rules and same dataset as the
CLI; tests keep the two in sync.

Exit codes: `0` normal / `--fail-on` not triggered, `1` `--fail-on`
triggered, `2` argument, file or dataset error.

`--format declaration` outputs exactly the five columns of the
declaration form — SDK name / provider / purpose of use / types of
personal information collected / privacy policy link — plus one extra
column for detection confidence. Paste it into your declaration
materials, tweak it, and submit. Confidence has three levels: `high`
means a package-name hit, `medium` means only `.so`/meta-key evidence
(the row is marked "please confirm manually" — don't copy it over the
way you would a high row), and low-confidence candidates (ones that
can't be told apart because of a shared meta-key) get their own
section instead of being mixed into the official list.

Being honest about the privacy policy links: of the 63 entries,
33 point to a developer-platform policy page that explicitly covers
that SDK (the kind of page Umeng, Getui, Jiguang and AMap have, listing
the fields each SDK collects; several entries from the same vendor
share one page), 27 point only to a vendor's general privacy portal or
a company-level policy (for example the `privacy.qq.com` root path,
shared by 12 Tencent-family SDKs), and the remaining 3 haven't been
verified yet and are left blank. Every entry carries a
`privacy_url_scope` field (`sdk` / `portal` / `none`) saying which
kind it is; in the declaration table, portal links are marked "vendor
privacy portal, not an SDK-specific page, please verify" and
unverified ones are marked "to be added". No passing off a portal root
path as an SDK-specific page to fool you — pasting in the wrong link
gets you rejected by the store more easily than giving none at all.

You can also use it as a library:

```python
from cn_sdk_atlas import load_dataset, scan_apk, to_markdown

matches = scan_apk("app.apk", load_dataset())
print(to_markdown(matches, "app.apk"))
```

## How it works

An APK is just a zip; no decompilation needed:

- `classes*.dex`: parses the header's `string_ids`/`type_ids` and only
  matches package-name prefixes against class descriptors in the type
  table. A class name written in a string constant doesn't count as
  evidence — the old approach scanned raw strings across the whole
  dex, and the length prefixes in real dex files would glue onto
  signature class names and cause misses.
- `lib/<abi>/`: looks at `.so` file names and validates the ELF header
  (a 0-byte empty file, or a fake .so stuffed into assets, doesn't
  count).
- `AndroidManifest.xml`: reads the `android:name` attributes of
  meta-data and component elements (activity/service/receiver/provider)
  — a dotted string just lying in the string pool doesn't count.
  Component names usually survive obfuscation, so they're the fallback
  when dex package names are wiped out entirely.

Decompression is streamed with caps the whole way (64MiB per dex,
256MiB total); zip bombs are skipped with a warning instead of blowing
up your CI. Every result carries evidence and confidence, and the
confidence label spells out where the evidence came from (package-name
hit / Manifest component class name / .so+meta-key double evidence /
.so only / meta-key only / shared-key candidate) — a high cobbled
together from double evidence is not passed off as a package-name
slam dunk. Shared meta-keys within the same vendor (Umeng Analytics
and Umeng Push share `UMENG_APPKEY`, the three Jiguang siblings share
`JPUSH_APPKEY`, Baidu/AMap maps and location share keys) are
disambiguated: once a unique key (such as `JPUSH_CHANNEL`) or a
package-name hit confirms one sibling, siblings supported only by the
shared key are demoted to low-confidence candidates (not deleted —
they may really be co-installed with their dex obfuscated) and kept
out of the official declaration list. When dex class names are heavily obfuscated, you get
an explicit warning — 26 of the 63 SDKs have package-name fingerprints
only, so obfuscation makes whole swaths of them undetectable, and "not
detected" does not mean "not integrated".

Package prefixes that show up in force in the dex (3+ classes) but
aren't in the dataset — and aren't platform/common-library or
obfuscated names — are reported as unknown-prefix candidates, with a
one-click link that opens a prefilled GitHub issue. Candidates can
also be your own code or an open-source library, so confirm what
they are before filing or reporting them.

## Dataset

[`data/sdks.json`](data/sdks.json) — currently 63 entries, covering
analytics, push, ads, maps/location, payments, IM, RTC, crash
reporting, app hardening and more. Each entry looks like this (the
`name_zh`, `vendor` and `purpose` values are in Chinese in the actual
dataset; translated here for readability):

```json
{
  "id": "jpush",
  "name_zh": "Jiguang Push",
  "name_en": "JPush",
  "vendor": "Shenzhen Hexun Huagu Information Technology Co., Ltd. (Jiguang)",
  "category": "push",
  "package_prefixes": ["cn.jpush.android"],
  "so_files": ["libjpush.so"],
  "meta_data_keys": ["JPUSH_APPKEY", "JPUSH_CHANNEL"],
  "data_types": ["device_id", "push_token", "network"],
  "purpose": "Push messaging (JPush): sends notification messages to users",
  "privacy_url": "https://www.jiguang.cn/license/privacy",
  "privacy_url_scope": "sdk"
}
```

`privacy_url_scope` has three levels: `sdk` is a developer-platform
policy page that explicitly covers that SDK (33 entries), `portal` is a
vendor's general privacy portal / company-level policy, not an
SDK-specific page (27 entries), and `none` means not verified yet, link
left blank (3 entries). `vendor` is the confirmed full company name
(brand name in parentheses); where it hasn't been confirmed, the brand
name is kept, so check the provider entity before filing. `purpose` /
`data_types` were written entry by entry from each SDK's publicly
documented functionality — they're a starting point for your
declaration, not a conclusion. For example, chat content and audio/video
in IM/RTC SDKs are user content transmitted through the SDK, so they
aren't written up as "collected"; which optional features you've
actually enabled (location/app list for ads, which HMS Kits you've
integrated, and so on) is something to adjust for your own integration.

The fingerprints were compiled from each SDK's public integration
docs, and prefixes may change as versions update. A match only means
"probably installed" — verify by hand before filing, and don't come
looking for me if the store rejects you 😅

## Contributing

Missing an SDK you use? A fingerprint is wrong? Just edit
`data/sdks.json` and open a PR, copying the format of the existing
entries. Ideally include a source in the PR (an integration-docs link,
or an `aapt dump` / jadx screenshot) to make verification easy. See
[CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Disclaimer

This project only does static fingerprint matching. It does not
guarantee that detection results are complete or accurate, and it is
not a substitute for a manual audit or the SDK vendors' own privacy
compliance documentation.

## License

MIT

## nocoe's Android security toolbox

- [MetaXray](https://github.com/nocoe-ohayo/metaxray) — zero-upload image metadata audit/cleaning, runs locally in your browser, recheck 100→0
- **cn-sdk-atlas** (this repo) — Chinese Android SDK fingerprint dataset + detection CLI, 63 SDKs
- [APKHawk](https://github.com/nocoe-ohayo/apkhawk) — zero-dependency APK security scanning CLI, 34 rules, SARIF output
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 16 Agent Skills that let an AI audit APKs like an Android security researcher
- [VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp) — deterministic vulnerability triage MCP tools: scoring / CVSS / deduplication / Jira drafts
