"""cn-sdk-atlas CLI.

用法:
    python -m cn_sdk_atlas scan app.apk
    python -m cn_sdk_atlas scan app.aab          # AAB 也行，靠内容认
    python -m cn_sdk_atlas scan app.apk --format json
    python -m cn_sdk_atlas scan app.apk --fail-on medium   # CI 门禁
    python -m cn_sdk_atlas diff old.apk new.apk   # 新版多了什么 SDK/权限/域名
    python -m cn_sdk_atlas sbom app.apk          # 导出 CycloneDX SBOM
    python -m cn_sdk_atlas sbom app.apk --format spdx -o sbom.json
    python -m cn_sdk_atlas list          # 看看数据集里都有啥

退出码: 0 正常（或没触发 --fail-on/--fail-on-change）;
1 触发 --fail-on 或 --fail-on-change; 2 参数/文件/数据集错误。
"""

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .detector import (
    _esc, default_dataset_path, diff_apks, diff_to_json,
    diff_to_markdown, load_dataset, scan_apk_detailed,
    to_declaration, to_json, to_markdown,
)
from .sbom import to_cyclonedx, to_spdx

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

    p_diff = sub.add_parser(
        "diff", help="compare two APK/AAB versions: SDK/permission/domain changes "
                     "(比两个版本多了什么 SDK、权限、写死域名)")
    p_diff.add_argument("old", help="path to old .apk or .aab file")
    p_diff.add_argument("new", help="path to new .apk or .aab file")
    p_diff.add_argument("--format", choices=["markdown", "json"],
                        default="markdown")
    p_diff.add_argument("-o", "--output",
                        help="write result to file instead of stdout")
    p_diff.add_argument(
        "--fail-on-change", action="store_true",
        help="exit 1 if anything changed (CI gate; 有变化时退出码 1)")
    p_diff.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

    p_sbom = sub.add_parser(
        "sbom", help="export detected SDKs as an SBOM "
                     "(CycloneDX 1.5 / SPDX 2.3 JSON; 导出 SBOM)")
    p_sbom.add_argument("apk", help="path to .apk or .aab file")
    p_sbom.add_argument("--format", choices=["cyclonedx", "spdx"],
                        default="cyclonedx")
    p_sbom.add_argument("-o", "--output",
                        help="write SBOM to file instead of stdout")
    p_sbom.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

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

    if args.cmd == "diff":
        return _diff(args, sdks)
    if args.cmd == "sbom":
        return _sbom(args, sdks)

    apk = Path(args.apk)
    if not apk.exists():
        print(f"error: {_esc(str(apk))} not found", file=sys.stderr)
        return 2
    if args.output and _would_overwrite(args.output, [apk], args.data):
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


def _would_overwrite(output, inputs, data) -> bool:
    """-o 写回输入 APK / 数据集等于自毁。光比 resolve 后的路径
    不够：硬链接是另一个路径、同一个 inode，照样把 APK 冲掉；
    默认数据集没传 --data 时以前也不在保护名单里。"""
    protected = list(inputs) + [Path(data) if data
                                else default_dataset_path()]
    for prot in protected:
        if prot is None:
            continue
        if Path(output).resolve() == Path(prot).resolve():
            return True
        try:
            if os.path.samefile(output, prot):
                return True
        except OSError:
            pass  # 输出还不存在，那就不是硬链接
    return False


def _diff(args, sdks) -> int:
    old, new = Path(args.old), Path(args.new)
    for f in (old, new):
        if not f.exists():
            print(f"error: {_esc(str(f))} not found", file=sys.stderr)
            return 2
    if args.output and _would_overwrite(args.output, [old, new], args.data):
        print(f"error: refusing to overwrite input file {_esc(args.output)}",
              file=sys.stderr)
        return 2
    try:
        diff = diff_apks(old, new, sdks)
    except Exception as e:  # zip 坏了之类的，别甩 traceback 给用户
        print(f"error: failed to diff: {_esc(str(e))}", file=sys.stderr)
        return 2
    out = diff_to_json(diff) if args.format == "json" \
        else diff_to_markdown(diff)
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.output)}: {_esc(str(e))}",
                  file=sys.stderr)
            return 2
        print(f"wrote {_esc(args.output)} "
              f"({len(diff.added)} added, {len(diff.removed)} removed SDKs)")
    else:
        print(out)
    if args.fail_on_change and diff.has_changes:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


def _sbom(args, sdks) -> int:
    apk = Path(args.apk)
    if not apk.exists():
        print(f"error: {_esc(str(apk))} not found", file=sys.stderr)
        return 2
    if args.output and _would_overwrite(args.output, [apk], args.data):
        print(f"error: refusing to overwrite input file {_esc(args.output)}",
              file=sys.stderr)
        return 2
    try:
        result = scan_apk_detailed(apk, sdks)
    except Exception as e:  # 和 scan 一样，别甩 traceback
        print(f"error: failed to read {_esc(str(apk))}: {_esc(str(e))}",
              file=sys.stderr)
        return 2
    for w in result.warnings:
        print(f"warning: {_esc(w)}", file=sys.stderr)
    # 没检出也照样输出合法的空 SBOM，exit 0——CI 里拿它当
    # 产物存档，没 SDK 是正常结果不是错误
    out = to_spdx(result.matches, apk.name, result.warnings,
                  result.unknown_prefixes) if args.format == "spdx" \
        else to_cyclonedx(result.matches, apk.name, result.warnings,
                          result.unknown_prefixes)
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.output)}: {_esc(str(e))}",
                  file=sys.stderr)
            return 2
        print(f"wrote {_esc(args.output)} ({len(result.matches)} SDKs)")
    else:
        print(out)
    return 0
