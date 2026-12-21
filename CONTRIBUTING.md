# Contributing / 参与贡献

最有价值的贡献是补数据：新 SDK、修正指纹、补 `.so` / meta-key。

The most valuable contributions are data: new SDKs, corrected
fingerprints, extra `.so` names or meta-data keys.

## 加一个 SDK / Adding an SDK

1. 在 `data/sdks.json` 的 `sdks` 数组里加一条，字段照现有条目抄：
   `id`（小写连字符）、`name_zh`、`name_en`、`vendor`、`category`、
   `package_prefixes`、`so_files`、`meta_data_keys`、`data_types`、
   `purpose`（申报表使用目的）、`privacy_url`、`privacy_url_scope`
   （`sdk`/`portal`/`none`，门户根路径不许标 `sdk`）。
   改完把 `data/sdks.json` 同步复制到 `cn_sdk_atlas/data/sdks.json`
   （pip 包内副本）和 `docs/sdks.json`（浏览器 demo 用），
   测试会查三份一致。
2. 至少给一个能匹配的指纹（包名前缀优先，最可靠）。
3. PR 描述里附出处：官方接入文档链接，或 jadx / `aapt dump xmltree`
   的截图。没有出处的指纹我不敢合，怕误报害人申报出错。
4. 跑一下测试：`python3 -m unittest discover -s tests`

## 注意事项 / Notes

- 包名前缀别太宽。`com.tencent` 这种会把一堆腾讯 SDK 全报出来，
  要具体到 SDK 自己的包。
- 同一个前缀不要挂在两个 SDK 上，测试会拦。
- `data_types` 写这个 SDK 官方隐私说明里声明收集的类型，
  不确定的宁可少写。
