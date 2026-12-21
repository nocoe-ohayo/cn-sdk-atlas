"""cn-sdk-atlas CLI.

用法:
    python -m cn_sdk_atlas scan app.apk
    python -m cn_sdk_atlas scan app.aab          # AAB 也行，靠内容认
    python -m cn_sdk_atlas scan app.apk --format json
    python -m cn_sdk_atlas scan app.apk --fail-on medium   # CI 门禁
    python -m cn_sdk_atlas list          # 看看数据集里都有啥

退出码: 0 正常（或没触发 --fail-on）; 1 触发 --fail-on;
2 参数/文件/数据集错误。
"""

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .detector import (
    _esc, default_dataset_path, load_dataset, scan_apk_detailed,
    to_declaration, to_json, to_markdown,
)

_CONF_RANK = {"low": 1, "medium": 2, "high": 3}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cn-sdk-atlas",
        description="Detect Chinese third-party SDKs inside an APK or AAB. "
        "检测 APK/AAB 里集成的国产第三方 SDK。",
    )
    parser.add_argument("--version", action="version",
                        version=f"cn-sdk-atlas {__version__}")
    # --data 放子命令前后都行，之前只能放前面，放错位置直接报错还不提示
    parser.add_argument("--data", help="path to sdks.json (default: bundled dataset)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="scan an APK/AAB and print a Markdown table")
    p_scan.add_argument("apk", help="path to .apk or .aab file")
    p_scan.add_argument("--format", choices=["markdown", "json", "declaration"], default="markdown")
    p_scan.add_argument("-o", "--output", help="write result to file instead of stdout")
    p_scan.add_argument(
        "--fail-on", choices=["low", "medium", "high"], default=None,
        help="exit 1 if any SDK is detected at or above this confidence "
             "(CI gate; 检测到该置信度及以上的 SDK 时退出码 1)")
    p_scan.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")
    p_scan.add_argument("--no-unknown", action="store_true",
                        help="hide unknown package-prefix candidates "
                             "(不输出未知包前缀候选)")

    p_list = sub.add_parser("list", help="list all SDKs in the dataset")
    p_list.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

    args = parser.parse_args(argv)
    try:
        sdks = load_dataset(args.data)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: failed to load dataset: {_esc(str(e))}", file=sys.stderr)
        return 2

    if args.cmd == "list":
        for s in sorted(sdks, key=lambda x: (x["category"], x["id"])):
            print(f"{_esc(s['id']):<24} {_esc(s['name_zh'])}  "
                  f"[{_esc(s['category'])}]  {_esc(s['vendor'])}")
        print(f"\n{len(sdks)} SDKs in dataset.")
        return 0

    apk = Path(args.apk)
    if not apk.exists():
        print(f"error: {_esc(str(apk))} not found", file=sys.stderr)
        return 2
    if args.output:
        # -o 写回输入 APK / 数据集等于自毁。光比 resolve 后的路径
        # 不够：硬链接是另一个路径、同一个 inode，照样把 APK 冲掉；
        # 默认数据集没传 --data 时以前也不在保护名单里。
        protected = [apk, Path(args.data) if args.data
                     else default_dataset_path()]
        for prot in protected:
            if prot is None:
                continue
            same = Path(args.output).resolve() == Path(prot).resolve()
            if not same:
                try:
                    same = os.path.samefile(args.output, prot)
                except OSError:
                    same = False  # 输出还不存在，那就不是硬链接
            if same:
                print(f"error: refusing to overwrite input file {_esc(args.output)}",
                      file=sys.stderr)
                return 2
    try:
        result = scan_apk_detailed(apk, sdks)
    except Exception as e:  # zip 坏了之类的，别甩 traceback 给用户
        print(f"error: failed to read {_esc(str(apk))}: {_esc(str(e))}", file=sys.stderr)
        return 2
    matches, warnings = result.matches, result.warnings
    unknown = [] if args.no_unknown else result.unknown_prefixes
    for w in warnings:
        print(f"warning: {_esc(w)}", file=sys.stderr)

    out = {
        "json": lambda: to_json(matches, warnings, unknown),
        "declaration": lambda: to_declaration(matches, apk.name, warnings, unknown),
    }.get(args.format, lambda: to_markdown(matches, apk.name, warnings, unknown))()
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.output)}: {_esc(str(e))}", file=sys.stderr)
            return 2
        print(f"wrote {_esc(args.output)} ({len(matches)} SDKs)")
    else:
        print(out)
    if args.fail_on and any(
            _CONF_RANK[m.confidence] >= _CONF_RANK[args.fail_on] for m in matches):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
