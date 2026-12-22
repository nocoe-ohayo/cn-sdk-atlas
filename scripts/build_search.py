#!/usr/bin/env python3
"""从 data/sdks.json 生成搜索页要用的 JSON，顺手把另外两份副本同步了。

以前三份 sdks.json 全靠手拷，拷漏一份网页和 pip 包用的数据就不一样，
还没人发现。现在只改 data/sdks.json，跑一遍这个脚本：

    python3 scripts/build_search.py          # 生成/同步
    python3 scripts/build_search.py --check  # 只查有没有漂移，CI 用

生成的东西：
  cn_sdk_atlas/data/sdks.json  pip 包里带的那份
  docs/sdks.json               浏览器扫描页 fetch 的那份
  docs/search-data.json        搜索页的，字段裁过、带分类计数

搜索页本身（docs/search.html + search.js）是手写的静态文件，
数据不写死在里面，免得加个 SDK 还得改网页。
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "data" / "sdks.json"

# 搜索页要展示/能搜的字段。指纹也带上，搜包名、.so、meta key 都能中。
SEARCH_FIELDS = ["id", "name_zh", "name_en", "vendor", "category",
                 "data_types", "purpose", "privacy_url",
                 "privacy_url_scope", "package_prefixes", "so_files",
                 "meta_data_keys", "web_hosts"]


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def search_payload(data):
    sdks = [{k: s.get(k, []) for k in SEARCH_FIELDS}
            for s in data["sdks"]]
    return {
        # 别手改这个文件，改 data/sdks.json 然后跑 scripts/build_search.py
        "generated_from": "data/sdks.json",
        "count": len(sdks),
        "categories": dict(sorted(Counter(s["category"] for s in sdks).items())),
        "vendors": sorted({s["vendor"] for s in sdks}),
        "data_types": dict(sorted(
            Counter(t for s in sdks for t in s["data_types"]).items())),
        "privacy_scopes": dict(sorted(
            Counter(s["privacy_url_scope"] for s in sdks).items())),
        "sdks": sdks,
    }


def outputs(data):
    """{路径: 应该长什么样}，生成和 --check 共用这一份定义。"""
    full = dump(data)
    return {
        ROOT / "cn_sdk_atlas" / "data" / "sdks.json": full,
        ROOT / "docs" / "sdks.json": full,
        ROOT / "docs" / "search-data.json": dump(search_payload(data)),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="只检查生成文件和 data/sdks.json 对不对得上，不写文件")
    args = ap.parse_args(argv)

    data = json.loads(SOURCE.read_text(encoding="utf-8"))
    stale = []
    for path, want in outputs(data).items():
        have = path.read_text(encoding="utf-8") if path.exists() else None
        if have == want:
            continue
        if args.check:
            stale.append(path.relative_to(ROOT))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(want, encoding="utf-8")
            print("wrote", path.relative_to(ROOT))
    if stale:
        print("生成文件和 data/sdks.json 对不上了，跑一遍 "
              "python3 scripts/build_search.py 再提交：", file=sys.stderr)
        for p in stale:
            print(" ", p, file=sys.stderr)
        return 1
    if args.check:
        print(f"ok: {len(data['sdks'])} 个 SDK，三份副本和搜索数据都没漂移")
    return 0


if __name__ == "__main__":
    sys.exit(main())
