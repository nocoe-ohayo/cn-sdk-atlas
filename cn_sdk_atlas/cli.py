"""cn-sdk-atlas CLI.

用法:
    python -m cn_sdk_atlas scan app.apk
    python -m cn_sdk_atlas scan app.apk --format json
    python -m cn_sdk_atlas list          # 看看数据集里都有啥
"""

import argparse
import sys
from pathlib import Path

from .detector import load_dataset, scan_apk, to_declaration, to_json, to_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cn-sdk-atlas",
        description="Detect Chinese third-party SDKs inside an APK. "
        "检测 APK 里集成的国产第三方 SDK。",
    )
    # --data 放子命令前后都行，之前只能放前面，放错位置直接报错还不提示
    parser.add_argument("--data", help="path to sdks.json (default: bundled dataset)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="scan an APK and print a Markdown table")
    p_scan.add_argument("apk", help="path to .apk file")
    p_scan.add_argument("--format", choices=["markdown", "json", "declaration"], default="markdown")
    p_scan.add_argument("-o", "--output", help="write result to file instead of stdout")
    p_scan.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

    p_list = sub.add_parser("list", help="list all SDKs in the dataset")
    p_list.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

    args = parser.parse_args(argv)
    try:
        sdks = load_dataset(args.data)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: failed to load dataset: {e}", file=sys.stderr)
        return 2

    if args.cmd == "list":
        for s in sorted(sdks, key=lambda x: (x["category"], x["id"])):
            print(f"{s['id']:<24} {s['name_zh']}  [{s['category']}]  {s['vendor']}")
        print(f"\n{len(sdks)} SDKs in dataset.")
        return 0

    apk = Path(args.apk)
    if not apk.exists():
        print(f"error: {apk} not found", file=sys.stderr)
        return 2
    try:
        matches = scan_apk(apk, sdks)
    except Exception as e:  # zip 坏了之类的，别甩 traceback 给用户
        print(f"error: failed to read {apk}: {e}", file=sys.stderr)
        return 2

    out = {"json": to_json, "declaration": lambda m: to_declaration(m, apk.name)}.get(
        args.format, lambda m: to_markdown(m, apk.name))(matches)
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {args.output}: {e}", file=sys.stderr)
            return 2
        print(f"wrote {args.output} ({len(matches)} SDKs)")
    else:
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
