"""cn-sdk-atlas CLI.

用法:
    python -m cn_sdk_atlas scan app.apk
    python -m cn_sdk_atlas scan app.aab          # AAB 也行，靠内容认
    python -m cn_sdk_atlas scan app.apk --format json
    python -m cn_sdk_atlas scan app.apk --format csv    # 申报表粘 Excel
    python -m cn_sdk_atlas scan app.apk --format docx -o 申报.docx  # 交材料用的 Word 版，xlsx 版给 Excel，html 版打印成 PDF
    python -m cn_sdk_atlas check app.apk 商店模板.xlsx  # 申报表 xlsx/docx 也能直接对账，不用另存 csv
    python -m cn_sdk_atlas scan app.apk --format sarif  # GitHub code scanning
    python -m cn_sdk_atlas scan Podfile.lock        # iOS 依赖清单也行，Podfile/Package.swift/Cartfile 声明版也行
    python -m cn_sdk_atlas scan gradle.lockfile     # Android 依赖也行
    python -m cn_sdk_atlas scan app/build.gradle    # build.gradle(.kts)/settings.gradle/libs.versions.toml/pom.xml 都行
    python -m cn_sdk_atlas scan libs/jpush.aar      # 本地 aar/jar 本体也行
    python -m cn_sdk_atlas scan app.ipa             # iOS 包也行，xcframework/framework 也行
    python -m cn_sdk_atlas scan pubspec.lock        # Flutter 依赖也行，package.json/yarn.lock/pnpm-lock.yaml 也行
    python -m cn_sdk_atlas scan oh-package.json5    # 鸿蒙依赖也行，.hap/.app/.har 本体也行
    python -m cn_sdk_atlas scan Packages/manifest.json  # Unity 工程也行，EDM4U 的 *Dependencies.xml 也认
    python -m cn_sdk_atlas scan build/outputs/mapping/release/mapping.txt  # R8 mapping，混淆包靠它认原始类名，seeds.txt 也行
    python -m cn_sdk_atlas scan app/proguard-rules.pro  # keep 规则，打包前靠包名模式认，单独只给 medium
    python -m cn_sdk_atlas scan index.html        # H5/网页 SDK 脚本地址，证据不带 query 里的 id/key
    python -m cn_sdk_atlas scan app/src/main/AndroidManifest.xml  # 源码 manifest 也行，组件/meta-key/权限
    python -m cn_sdk_atlas scan MyApp.xcodeproj/  # Xcode 工程也行，SPM 引用和 framework 引用
    python -m cn_sdk_atlas scan maven_install.json  # Bazel 也行，MODULE.bazel/WORKSPACE 声明版也行
    python -m cn_sdk_atlas scan MyApp.csproj        # 桌面也行，packages.lock.json/vcpkg.json/conanfile.txt 都行
    python -m cn_sdk_atlas scan my-app/             # 目录：清单+本地库合并扫
    python -m cn_sdk_atlas scan app.apk --fail-on medium   # CI 门禁
    python -m cn_sdk_atlas scan app.apk --fail-on high --allow jpush  # 已知的放行
    python -m cn_sdk_atlas scan app.apk --permissions   # 权限清单一起出，敏感的标出来
    python -m cn_sdk_atlas scan app.apk --forbid-permission android.permission.CAMERA  # 有就 exit 1
    python -m cn_sdk_atlas diff old.apk new.apk   # 新版多了什么 SDK/权限/域名
    python -m cn_sdk_atlas scan app.apk --format json --permissions -o baseline.json  # 存基线快照
    python -m cn_sdk_atlas diff baseline.json new.apk --fail-on-change  # 旧包不用留着
    python -m cn_sdk_atlas check app.apk declared.csv  # 申报表对账，漏报 exit 1
    python -m cn_sdk_atlas check baseline.json declared.csv  # 基线快照也能当输入，check/privacy/matrix/sbom 都行，旧包不用留
    python -m cn_sdk_atlas check app.apk declared.csv --fix declared-fixed.csv  # 修好的表直接写出来
    python -m cn_sdk_atlas check app.apk 隐私政策.html --policy  # 政策正文跟检出对一遍，只提品牌不算
    python -m cn_sdk_atlas sbom app.apk          # 导出 CycloneDX SBOM
    python -m cn_sdk_atlas privacy app.ipa       # Apple 隐私标签/Google Data safety 草稿
    python -m cn_sdk_atlas matrix free.apk paid.apk app.ipa  # 多包矩阵，哪个 SDK 在哪个包
    python -m cn_sdk_atlas sbom app.apk --format spdx -o sbom.json
    python -m cn_sdk_atlas list          # 看看数据集里都有啥
    python -m cn_sdk_atlas show jpush    # 一个 SDK 各平台叫啥、靠什么指纹认、哪些面认不出
    python -m cn_sdk_atlas list --category push --data-type location  # 按类别/数据类型筛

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
    diff_to_markdown, is_sensitive_permission, load_dataset,
    to_declaration, to_declaration_csv, to_declaration_tsv,
    to_json, to_markdown,
)
from .archive import find_archives
from .ipa import find_ios_binaries, ios_binary_kind
from .gradle import find_dep_files
from .crossplat import find_cross_files
from .harmony import find_harmony_files
from .unity import find_unity_files
from .r8mapping import find_keep_files, find_mapping_files
from .websdk import find_web_files
from .srcmanifest import find_manifest_files
from .xcodeproj import find_pbxproj_files
from .bazel import find_bazel_files
from .desktop import find_desktop_files
from .ios import find_lockfiles, scan_any_detailed
from .declared import (build_fixed_declaration, check_declared,
                       check_policy, check_to_json,
                       check_to_markdown, fixed_to_csv,
                       fixed_to_markdown, fixed_to_tsv,
                       policy_to_json, policy_to_markdown,
                       read_declared_rows, read_policy_text)
from .matrix import (build_matrix, check_expectations,
                     matrix_to_csv, matrix_to_json,
                     matrix_to_markdown)
from .privacy import privacy_to_json, privacy_to_markdown
from .catalog import find_sdks, show_to_json, show_to_markdown
from .office import (fixed_to_docx, fixed_to_html,
                     fixed_to_xlsx, to_declaration_docx,
                     to_declaration_html, to_declaration_xlsx)
from .sarif import to_sarif
from .sbom import to_cyclonedx, to_spdx

_CONF_RANK = {"low": 1, "medium": 2, "high": 3}


def _add_allow_args(p):
    p.add_argument(
        "--allow", action="append", default=[], metavar="ID[,ID...]",
        help="SDK id(s) already known/declared: still reported, but "
             "don't trip --fail-on/--fail-on-change; repeatable "
             "(已知 SDK 放行：照样报，只是不触发 CI 门禁，可重复)")
    p.add_argument(
        "--allow-file", metavar="PATH",
        help="file with one allowed SDK id per line (# comments ok)")


def _parse_allow(args, sdks) -> set[str] | None:
    """解析 --allow/--allow-file。id 写错直接报错（返回 None）：
    静默忽略的话，CI 该红还是红，你还以为放行了；反过来拼错
    一个字母把真问题放过去更糟。"""
    ids = []
    for chunk in getattr(args, "allow", []) or []:
        ids += [x.strip() for x in chunk.split(",") if x.strip()]
    allow_file = getattr(args, "allow_file", None)
    if allow_file:
        try:
            text = Path(allow_file).read_text(encoding="utf-8")
        except OSError as e:
            print(f"error: failed to read allow file: {_esc(str(e))}",
                  file=sys.stderr)
            return None
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            ids += [x.strip() for x in line.split(",") if x.strip()]
    known = {s["id"] for s in sdks}
    bad = sorted(set(ids) - known)
    if bad:
        print(f"error: unknown SDK id in --allow: {_esc(', '.join(bad))} "
              f"(run 'cn-sdk-atlas list' to see valid ids)",
              file=sys.stderr)
        return None
    return set(ids)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cn-sdk-atlas",
        description="Detect Chinese third-party SDKs inside an APK/AAB, "
        "an IPA/xcframework, a dependency file (iOS lockfiles, "
        "Gradle/Maven, Flutter pubspec, npm/yarn/pnpm) or a "
        "local .aar/.jar. 检测 APK/AAB、IPA、"
        "依赖清单或本地库里集成的国产第三方 SDK。",
    )
    parser.add_argument("--version", action="version",
                        version=f"cn-sdk-atlas {__version__}")
    # --data 放子命令前后都行，之前只能放前面，放错位置直接报错还不提示
    parser.add_argument("--data", help="path to sdks.json (default: bundled dataset)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser(
        "scan", help="scan an APK/AAB/IPA, dependency file "
                     "(Podfile.lock/Package.resolved/Cartfile.resolved, "
                     "Podfile/Package.swift/Cartfile, "
                     "gradle.lockfile/build.gradle/settings.gradle/"
                     "libs.versions.toml/"
                     "pom.xml, pubspec.lock/pubspec.yaml, "
                     "package.json/package-lock.json/yarn.lock/"
                     "pnpm-lock.yaml, oh-package.json5/"
                     "oh-package-lock.json5, Unity Packages/"
                     "manifest.json/packages-lock.json, EDM4U "
                     "*Dependencies.xml), .hap/.app/.har, "
                     "local .aar/.jar/.xcframework/.framework, "
                     "R8 mapping.txt/seeds.txt, source "
                     "AndroidManifest.xml, "
                     "*.xcodeproj/project.pbxproj, Bazel "
                     "maven_install.json/MODULE.bazel/WORKSPACE, "
                     "ProGuard/R8 *.pro keep rules, "
                     "web index.html/*.js script hosts, "
                     "desktop *.csproj/packages.lock.json/"
                     "packages.config/vcpkg.json/conanfile.txt/.py, "
                     "a baseline "
                     "snapshot .json from scan --format json "
                     "--permissions, or a directory "
                     "containing them")
    p_scan.add_argument("apk", help="path to .apk/.aab/.ipa, dependency "
                                    "file, .aar/.jar/.xcframework/"
                                    ".framework, or directory with "
                                    "dependency files / local libraries")
    p_scan.add_argument("--format",
                        choices=["markdown", "json", "declaration",
                                 "csv", "tsv", "sarif",
                                 "docx", "xlsx", "html"],
                        default="markdown",
                        help="csv/tsv: declaration table for spreadsheets; "
                             "docx/xlsx/html: declaration table as Word "
                             "document / Excel workbook / printable HTML "
                             "(docx/xlsx need -o); "
                             "sarif: SARIF 2.1.0 for code scanning")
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
    p_scan.add_argument(
        "--permissions", action="store_true",
        help="also list declared permissions / iOS usage "
             "keys, sensitive ones flagged (markdown/"
             "declaration/json only; 权限清单一起出)")
    p_scan.add_argument(
        "--forbid-permission", action="append", default=[],
        metavar="PERM[,PERM...]",
        help="exit 1 if this exact permission is declared; "
             "repeatable (声明了这个权限就红，写全名)")
    p_scan.add_argument(
        "--fail-on-sensitive-permission",
        action="store_true",
        help="exit 1 if any sensitive permission "
             "(location/camera/mic/...) is declared "
             "(有敏感权限就红)")
    _add_allow_args(p_scan)

    p_diff = sub.add_parser(
        "diff", help="compare two APK/AAB/IPA/archive versions "
                     "(or a baseline snapshot .json from scan "
                     "--format json --permissions): "
                     "SDK/permission/domain changes "
                     "(比两个版本多了什么 SDK、权限、域名，"
                     "旧版可以是基线快照 json)")
    p_diff.add_argument("old", help="path to old .apk/.aab, dependency file/dir, or baseline snapshot .json")
    p_diff.add_argument("new", help="path to new .apk/.aab, dependency file/dir, or baseline snapshot .json")
    p_diff.add_argument("--format", choices=["markdown", "json"],
                        default="markdown")
    p_diff.add_argument("-o", "--output",
                        help="write result to file instead of stdout")
    p_diff.add_argument(
        "--fail-on-change", action="store_true",
        help="exit 1 if anything changed (CI gate; 有变化时退出码 1)")
    p_diff.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")
    _add_allow_args(p_diff)

    p_sbom = sub.add_parser(
        "sbom", help="export detected SDKs as an SBOM "
                     "(CycloneDX 1.5 / SPDX 2.3 JSON; 导出 SBOM)")
    p_sbom.add_argument("apk", help="path to .apk/.aab/.ipa, dependency "
                                    "file, .aar/.jar/.xcframework, or "
                                    "directory with dependency files / "
                                    "local libraries")
    p_sbom.add_argument("--format", choices=["cyclonedx", "spdx"],
                        default="cyclonedx")
    p_sbom.add_argument("-o", "--output",
                        help="write SBOM to file instead of stdout")
    p_sbom.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

    p_check = sub.add_parser(
        "check", help="compare detected SDKs against your "
                      "declared list, field by field "
                      "(申报对账：漏报/字段空缺 exit 1)")
    p_check.add_argument("apk", help="path to scan (same inputs "
                                     "as scan)")
    p_check.add_argument("declared", help="declared SDK list: "
                                          "declaration csv/tsv/"
                                          "markdown/xlsx/docx, scan json, "
                                          "one name/id per line, "
                                          "or (with --policy) "
                                          "privacy policy text")
    p_check.add_argument(
        "--policy", action="store_true",
        help="second file is privacy policy prose "
             "(txt/md/html): detected SDKs must be named "
             "in it, brand-only mentions don't count "
             "(隐私政策正文对账，只提品牌不算)")
    p_check.add_argument("--format", choices=["markdown", "json"],
                         default="markdown")
    p_check.add_argument("-o", "--output",
                         help="write result to file instead of stdout")
    p_check.add_argument("--no-fail", action="store_true",
                         help="report only, exit 0 even if "
                              "undeclared SDKs are found")
    p_check.add_argument(
        "--fix", metavar="PATH",
        help="write a fixed declaration table "
             "(.csv/.tsv/.md/.docx/.xlsx/.html): "
             "undeclared SDKs added, blank fields filled, "
             "your filled fields untouched "
             "(修好的申报表写到这个文件)")
    p_check.add_argument("--data", default=argparse.SUPPRESS,
                         help="path to sdks.json (default: bundled dataset)")
    _add_allow_args(p_check)

    p_privacy = sub.add_parser(
        "privacy", help="draft Apple App Privacy / Google Play "
                        "Data safety labels from detected SDKs "
                        "(隐私标签草稿，映射需人工确认)")
    p_privacy.add_argument("apk", help="path to scan (same inputs "
                                       "as scan)")
    p_privacy.add_argument("--platform",
                           choices=["apple", "google", "both"],
                           default="both")
    p_privacy.add_argument("--format",
                           choices=["markdown", "json"],
                           default="markdown")
    p_privacy.add_argument("-o", "--output",
                           help="write result to file instead of stdout")
    p_privacy.add_argument("--data", default=argparse.SUPPRESS,
                           help="path to sdks.json (default: bundled dataset)")

    p_matrix = sub.add_parser(
        "matrix", help="scan several inputs at once and table "
                       "which SDK is in which (多包矩阵：渠道包/"
                       "flavor 一起对)")
    p_matrix.add_argument("inputs", nargs="+",
                          help="two or more paths (same inputs "
                               "as scan)")
    p_matrix.add_argument("--format",
                          choices=["markdown", "json", "csv"],
                          default="markdown")
    p_matrix.add_argument("--only-diff", action="store_true",
                          help="hide SDKs present identically "
                               "in every input")
    p_matrix.add_argument("--expect", action="append", default=[],
                          metavar="ID[,ID...]",
                          help="SDK id(s) every input must "
                               "contain; exit 1 if missing "
                               "anywhere (每个包都必须有)")
    p_matrix.add_argument("--forbid", action="append", default=[],
                          metavar="ID[,ID...]",
                          help="SDK id(s) no input may contain; "
                               "exit 1 if found (哪个包都不许有)")
    p_matrix.add_argument("-o", "--output",
                          help="write result to file instead of stdout")
    p_matrix.add_argument("--data", default=argparse.SUPPRESS,
                          help="path to sdks.json (default: bundled dataset)")

    p_list = sub.add_parser(
        "list", help="list SDKs in the dataset, optionally "
                     "filtered (数据集里都有啥，可筛)")
    p_list.add_argument("--search", metavar="QUERY",
                        help="match id/name/vendor/alias/"
                             "package prefix/.so/meta-key")
    p_list.add_argument("--category",
                        help="only this category (push/ads/"
                             "analytics/...)")
    p_list.add_argument("--data-type", dest="data_type",
                        help="only SDKs collecting this "
                             "data type (location/device_id/"
                             "...)")
    p_list.add_argument("--format", choices=["text", "json"],
                        default="text")
    p_list.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

    p_show = sub.add_parser(
        "show", help="one SDK in detail: vendor, data types, "
                     "fingerprints, per-platform aliases and "
                     "which scan surfaces can't see it "
                     "(一个 SDK 各平台叫啥、哪些面认不出)")
    p_show.add_argument("query", help="sdk id, Chinese/English "
                                      "name, or an alias "
                                      "(Bugly, jpush, 极光推送)")
    p_show.add_argument("--format",
                        choices=["markdown", "json"],
                        default="markdown")
    p_show.add_argument("--data", default=argparse.SUPPRESS,
                        help="path to sdks.json (default: bundled dataset)")

    args = parser.parse_args(argv)
    try:
        sdks = load_dataset(args.data)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: failed to load dataset: {_esc(str(e))}", file=sys.stderr)
        return 2

    if args.cmd == "list":
        return _list(args, sdks)
    if args.cmd == "show":
        return _show(args, sdks)

    if args.cmd == "diff":
        return _diff(args, sdks)
    if args.cmd == "check":
        return _check(args, sdks)
    if args.cmd == "sbom":
        return _sbom(args, sdks)
    if args.cmd == "privacy":
        return _privacy(args, sdks)
    if args.cmd == "matrix":
        return _matrix(args, sdks)

    allowed = _parse_allow(args, sdks)
    if allowed is None:
        return 2
    apk = Path(args.apk)
    if not apk.exists():
        print(f"error: {_esc(str(apk))} not found", file=sys.stderr)
        return 2
    inputs = _input_files(apk) \
        + ([Path(args.allow_file)] if args.allow_file else [])
    if args.output and _would_overwrite(args.output, inputs, args.data):
        print(f"error: refusing to overwrite input file {_esc(args.output)}",
              file=sys.stderr)
        return 2
    # json+permissions 是基线快照模式，域名也一起扫进去，
    # 不然存下来的基线天生缺一块，之后 diff 域名全是假新增
    snapshot_mode = args.permissions and args.format == "json"
    if snapshot_mode and args.no_unknown:
        print("error: --no-unknown with --format json "
              "--permissions would write a baseline that "
              "claims no unknown prefixes; drop one",
              file=sys.stderr)
        return 2
    try:
        result = scan_any_detailed(
            apk, sdks, collect_domains=snapshot_mode)
    except Exception as e:  # zip 坏了之类的，别甩 traceback 给用户
        print(f"error: failed to read {_esc(str(apk))}: {_esc(str(e))}", file=sys.stderr)
        return 2
    matches, warnings = result.matches, result.warnings
    unknown = [] if args.no_unknown else result.unknown_prefixes
    for w in warnings:
        print(f"warning: {_esc(w)}", file=sys.stderr)

    forbidden = [x.strip() for chunk in args.forbid_permission
                 for x in chunk.split(",") if x.strip()]
    if args.forbid_permission and not forbidden:
        print("error: --forbid-permission needs a permission "
              "name (写全名，比如 android.permission.CAMERA)",
              file=sys.stderr)
        return 2
    if args.permissions and args.format in ("csv", "tsv",
                                            "sarif"):
        # 这三种格式 schema 是死的，塞权限进去就把表/
        # SARIF 弄坏了。要权限用 markdown/declaration/json
        print(f"error: --permissions doesn't fit --format "
              f"{args.format}; use markdown, declaration "
              "or json", file=sys.stderr)
        return 2
    perm_gate = bool(forbidden) or \
        args.fail_on_sensitive_permission
    if perm_gate and not result.permissions_known:
        # 权限看不见还让门禁过，等于没设。清单里没有
        # 权限信息、Manifest 没解析出来，都不许假装干净
        print("error: permission gate needs a package with "
              "readable permissions (this input has none "
              "or they could not be parsed); scan the "
              "built .apk/.ipa/.hap instead of a lockfile",
              file=sys.stderr)
        return 2
    perms = result.permissions if args.permissions else None
    if args.format in ("docx", "xlsx") and not args.output:
        # 二进制往终端里倒没意义，还可能把终端弄乱
        print(f"error: --format {args.format} needs "
              f"-o FILE.{args.format} (二进制不往终端倒)",
              file=sys.stderr)
        return 2
    out = {
        "json": lambda: to_json(
            matches, warnings, unknown, allowed,
            permissions=perms,
            permissions_known=result.permissions_known,
            # 快照再导出保留当初扫的类型，不然 source_kind
            # 变成 snapshot，之后 diff 权限那块就比不了了
            source_kind=(result.snapshot_source_kind
                         if result.kind == "snapshot"
                         and result.snapshot_source_kind
                         else result.kind),
            domains=result.domains if snapshot_mode else None),
        "declaration": lambda: to_declaration(
            matches, apk.name, warnings, unknown, allowed,
            source_kind=result.kind, permissions=perms,
            permissions_known=result.permissions_known),
        "csv": lambda: to_declaration_csv(matches, allowed),
        "tsv": lambda: to_declaration_tsv(matches, allowed),
        "sarif": lambda: to_sarif(matches, apk.name, warnings, unknown,
                                  allowed),
        "html": lambda: to_declaration_html(
            matches, apk.name, warnings, unknown, allowed,
            source_kind=result.kind, permissions=perms,
            permissions_known=result.permissions_known),
        "docx": lambda: to_declaration_docx(
            matches, apk.name, warnings, unknown, allowed,
            source_kind=result.kind, permissions=perms,
            permissions_known=result.permissions_known),
        "xlsx": lambda: to_declaration_xlsx(
            matches, apk.name, warnings, unknown, allowed,
            source_kind=result.kind, permissions=perms,
            permissions_known=result.permissions_known),
    }.get(args.format, lambda: to_markdown(
        matches, apk.name, warnings, unknown, allowed,
        source_kind=result.kind, permissions=perms,
        permissions_known=result.permissions_known))()
    if args.output:
        try:
            if isinstance(out, bytes):
                Path(args.output).write_bytes(out)
            else:
                Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.output)}: {_esc(str(e))}", file=sys.stderr)
            return 2
        print(f"wrote {_esc(args.output)} ({len(matches)} SDKs)")
    else:
        # csv/tsv 自带结尾换行，print 再加一个粘进表格多一空行
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    if args.fail_on and any(
            _CONF_RANK[m.confidence] >= _CONF_RANK[args.fail_on]
            for m in matches if m.sdk["id"] not in allowed):
        return 1
    # 权限门禁跟 --allow 无关：放行一个 SDK 不等于放行
    # 它带进来的相机权限，跟 diff 那边一个口径
    hit = [p for p in forbidden if p in result.permissions]
    if args.fail_on_sensitive_permission:
        hit += [p for p in result.permissions
                if is_sensitive_permission(p) and p not in hit]
    if hit:
        print("forbidden/sensitive permission declared: "
              + _esc(", ".join(sorted(hit))), file=sys.stderr)
        return 1
    return 0


def _input_files(path: Path) -> list[Path]:
    """输入是目录时，真正被读的是里面的清单文件，-o 保护
    名单得把它们展开，不然 -o 写回 Podfile.lock 没人拦。"""
    if path.is_dir():
        if ios_binary_kind(path) in ("xcframework", "framework",
                                     "app"):
            # -o 写进 bundle 里等于把库改了，里面的文件都保护
            inner = [f for f in path.rglob("*") if f.is_file()]
            return [path] + inner[:5000]
        return [path] + find_lockfiles(path) + find_dep_files(path) \
            + find_cross_files(path) + find_harmony_files(path) \
            + find_unity_files(path) \
            + find_archives(path) + find_ios_binaries(path) \
            + find_mapping_files(path) \
            + find_manifest_files(path) \
            + find_pbxproj_files(path) \
            + find_bazel_files(path) \
            + find_desktop_files(path) \
            + find_keep_files(path) \
            + find_web_files(path)
    return [path]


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
    allowed = _parse_allow(args, sdks)
    if allowed is None:
        return 2
    old, new = Path(args.old), Path(args.new)
    for f in (old, new):
        if not f.exists():
            print(f"error: {_esc(str(f))} not found", file=sys.stderr)
            return 2
    inputs = _input_files(old) + _input_files(new) \
        + ([Path(args.allow_file)] if args.allow_file else [])
    if args.output and _would_overwrite(args.output, inputs, args.data):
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
    if args.fail_on_change and _diff_gated(diff, allowed):
        return 1
    return 0


def _diff_gated(diff, allowed: set[str]) -> bool:
    """--fail-on-change 还红不红。allow 的 SDK 新增/移除/置信变化
    不算，但权限、域名、未知前缀照样算——放行一个 SDK 不等于
    放行它顺手带进来的定位权限。"""
    return bool(
        [m for m in diff.added if m.sdk["id"] not in allowed]
        or [m for m in diff.removed if m.sdk["id"] not in allowed]
        or [(o, n) for o, n in diff.changed
            if n.sdk["id"] not in allowed]
        or diff.permissions_added or diff.permissions_removed
        or diff.domains_added or diff.domains_removed
        or diff.unknown_added)


if __name__ == "__main__":
    raise SystemExit(main())


def _check(args, sdks) -> int:
    allowed = _parse_allow(args, sdks)
    if allowed is None:
        return 2
    apk, declared_path = Path(args.apk), Path(args.declared)
    for f in (apk, declared_path):
        if not f.exists():
            print(f"error: {_esc(str(f))} not found", file=sys.stderr)
            return 2
    inputs = _input_files(apk) + [declared_path] \
        + ([Path(args.allow_file)] if args.allow_file else [])
    if args.output and _would_overwrite(args.output, inputs,
                                        args.data):
        print(f"error: refusing to overwrite input file "
              f"{_esc(args.output)}", file=sys.stderr)
        return 2
    fix_suffix = Path(args.fix).suffix.lower() if args.fix else ""
    if args.fix and fix_suffix not in (".csv", ".tsv", ".md",
                                       ".markdown", ".docx",
                                       ".xlsx", ".html", ".htm"):
        print("error: --fix path must end in .csv, .tsv, "
              ".md, .docx, .xlsx or .html (格式看后缀)",
              file=sys.stderr)
        return 2
    if args.fix and _would_overwrite(args.fix, inputs,
                                     args.data):
        # 修好的表写回原申报表等于把你手填的版本冲掉，
        # 先写新文件，自己对完再替换
        print(f"error: refusing to overwrite input file "
              f"{_esc(args.fix)} with --fix; write a new "
              "file and replace it yourself after review",
              file=sys.stderr)
        return 2
    if args.fix and args.output and \
            Path(args.fix).resolve() == Path(args.output).resolve():
        print("error: --fix and -o point at the same file",
              file=sys.stderr)
        return 2
    # .html/.htm 基本只会是存下来的政策页，不用再加 --policy
    policy_mode = args.policy or declared_path.suffix.lower() \
        in (".html", ".htm")
    if args.policy and declared_path.suffix.lower() in (
            ".xlsx", ".docx"):
        print("error: --policy reads policy prose; "
              ".xlsx/.docx here is a declaration table, "
              "drop --policy to check it as a table "
              "(表格直接对账，不用 --policy)",
              file=sys.stderr)
        return 2
    if policy_mode and args.fix:
        print("error: --fix writes a declaration table, "
              "it doesn't rewrite your privacy policy; "
              "drop one", file=sys.stderr)
        return 2
    rows = []
    try:
        if policy_mode:
            policy_text = read_policy_text(declared_path)
        else:
            rows = read_declared_rows(declared_path)
        result = scan_any_detailed(apk, sdks)
    except Exception as e:
        print(f"error: failed to check: {_esc(str(e))}",
              file=sys.stderr)
        return 2
    if policy_mode:
        check = check_policy(result.matches, policy_text, sdks)
    else:
        check = check_declared(result.matches,
                               [r.name for r in rows], sdks,
                               rows=rows)
    check.warnings = list(result.warnings)
    fixed = None
    if args.fix:
        fixed = build_fixed_declaration(result.matches, rows,
                                        sdks, allowed)
        text = fixed_to_tsv(fixed) if fix_suffix == ".tsv" \
            else fixed_to_markdown(fixed) \
            if fix_suffix in (".md", ".markdown") \
            else fixed_to_docx(fixed) \
            if fix_suffix == ".docx" \
            else fixed_to_xlsx(fixed) \
            if fix_suffix == ".xlsx" \
            else fixed_to_html(fixed) \
            if fix_suffix in (".html", ".htm") \
            else fixed_to_csv(fixed)
        try:
            if isinstance(text, bytes):
                Path(args.fix).write_bytes(text)
            else:
                Path(args.fix).write_text(text, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.fix)}: "
                  f"{_esc(str(e))}", file=sys.stderr)
            return 2
        print(f"wrote fixed declaration {_esc(args.fix)} "
              f"(added {len(fixed.added)}, filled "
              f"{len(fixed.filled)}, kept "
              f"{len(fixed.kept_missing) + len(fixed.kept_unresolved)} "
              "unconfirmed rows)", file=sys.stderr)
    if policy_mode:
        out = policy_to_json(check, allowed) \
            if args.format == "json" \
            else policy_to_markdown(check, apk.name, allowed)
    else:
        out = check_to_json(check, allowed, fixed) \
            if args.format == "json" \
            else check_to_markdown(check, apk.name, allowed,
                                   fixed)
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.output)}: "
                  f"{_esc(str(e))}", file=sys.stderr)
            return 2
        print(f"wrote {_esc(args.output)} "
              f"({len(check.undeclared)} undeclared SDKs)")
    else:
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    if fixed is not None:
        # 修过了就看修完还剩什么：漏报行补上了、空栏
        # 填上了，不该再红；数据集也没得填的字段还空着，
        # 那才 exit 1。申报了没检出的保留行不红，跟
        # 普通 check 一个口径
        remaining = [i for i in fixed.remaining_errors
                     if i.sdk_id not in allowed]
        return 1 if remaining and not args.no_fail else 0
    gated = [m for m in check.undeclared
             if m.sdk["id"] not in allowed]
    # 字段 error（厂商/用途/链接空着这种）交上去一样被
    # 打回来，同样触发 exit 1；warn 只是提醒，不红 CI
    field_errors = [i for i in check.field_issues
                    if i.severity == "error"
                    and i.sdk_id not in allowed]
    if (gated or field_errors) and not args.no_fail:
        return 1
    return 0


def _sbom(args, sdks) -> int:
    apk = Path(args.apk)
    if not apk.exists():
        print(f"error: {_esc(str(apk))} not found", file=sys.stderr)
        return 2
    if args.output and _would_overwrite(
            args.output, _input_files(apk), args.data):
        print(f"error: refusing to overwrite input file {_esc(args.output)}",
              file=sys.stderr)
        return 2
    try:
        result = scan_any_detailed(apk, sdks)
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


def _privacy(args, sdks) -> int:
    apk = Path(args.apk)
    if not apk.exists():
        print(f"error: {_esc(str(apk))} not found", file=sys.stderr)
        return 2
    if args.output and _would_overwrite(
            args.output, _input_files(apk), args.data):
        print(f"error: refusing to overwrite input file "
              f"{_esc(args.output)}", file=sys.stderr)
        return 2
    try:
        result = scan_any_detailed(apk, sdks)
    except Exception as e:  # 和 scan 一样，别甩 traceback
        print(f"error: failed to read {_esc(str(apk))}: "
              f"{_esc(str(e))}", file=sys.stderr)
        return 2
    for w in result.warnings:
        print(f"warning: {_esc(w)}", file=sys.stderr)
    out = privacy_to_json(result.matches, args.platform) \
        if args.format == "json" else privacy_to_markdown(
            result.matches, apk.name, args.platform,
            result.warnings)
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.output)}: "
                  f"{_esc(str(e))}", file=sys.stderr)
            return 2
        print(f"wrote {_esc(args.output)} "
              f"({len(result.matches)} SDKs)")
    else:
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    return 0


def _parse_id_list(chunks, sdks, flag) -> set[str] | None:
    """--expect/--forbid 的 id 列表，和 --allow 一个口径：
    写错直接报错，不静默忽略。"""
    ids = []
    for chunk in chunks or []:
        ids += [x.strip() for x in chunk.split(",") if x.strip()]
    bad = sorted(set(ids) - {s["id"] for s in sdks})
    if bad:
        print(f"error: unknown SDK id in {flag}: "
              f"{_esc(', '.join(bad))} "
              f"(run 'cn-sdk-atlas list' to see valid ids)",
              file=sys.stderr)
        return None
    return set(ids)


def _matrix_labels(paths) -> list[str]:
    """矩阵列名。同名文件（两个目录各一份 Podfile.lock）
    光写文件名分不清，带上父目录；还撞就编号。"""
    names = [p.name or str(p) for p in paths]
    labels = []
    for p, name in zip(paths, names):
        if names.count(name) > 1 and p.parent.name:
            labels.append(f"{p.parent.name}/{name}")
        else:
            labels.append(name)
    seen: dict[str, int] = {}
    out = []
    for label in labels:
        seen[label] = seen.get(label, 0) + 1
        out.append(label if seen[label] == 1
                   else f"{label}#{seen[label]}")
    return out


def _matrix(args, sdks) -> int:
    if len(args.inputs) < 2:
        print("error: matrix needs at least two inputs "
              "(一个输入用 scan 就行)", file=sys.stderr)
        return 2
    expect = _parse_id_list(args.expect, sdks, "--expect")
    forbid = _parse_id_list(args.forbid, sdks, "--forbid")
    if expect is None or forbid is None:
        return 2
    paths = [Path(x) for x in args.inputs]
    for f in paths:
        if not f.exists():
            print(f"error: {_esc(str(f))} not found",
                  file=sys.stderr)
            return 2
    inputs = [f for p in paths for f in _input_files(p)]
    if args.output and _would_overwrite(args.output, inputs,
                                        args.data):
        print(f"error: refusing to overwrite input file "
              f"{_esc(args.output)}", file=sys.stderr)
        return 2
    named = []
    for label, path in zip(_matrix_labels(paths), paths):
        try:
            named.append((label, scan_any_detailed(path, sdks)))
        except Exception as e:
            # 一个输入扫不了就整份报错：缺一列的矩阵摆出来，
            # 看的人会以为那个包是干净的
            print(f"error: failed to read {_esc(str(path))}: "
                  f"{_esc(str(e))}", file=sys.stderr)
            return 2
    result = build_matrix(named, only_diff=args.only_diff)
    violations = check_expectations(result, expect, forbid)
    out = {"json": lambda: matrix_to_json(result, violations),
           "csv": lambda: matrix_to_csv(result)}.get(
        args.format,
        lambda: matrix_to_markdown(result, violations))()
    if args.output:
        try:
            Path(args.output).write_text(out, encoding="utf-8")
        except OSError as e:
            print(f"error: failed to write {_esc(args.output)}: "
                  f"{_esc(str(e))}", file=sys.stderr)
            return 2
        print(f"wrote {_esc(args.output)} "
              f"({len(result.rows)} SDK rows)")
    else:
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    return 1 if violations else 0


def _list(args, sdks) -> int:
    rows = list(sdks)
    if args.category:
        known = sorted({s["category"] for s in sdks})
        if args.category not in known:
            print(f"error: unknown category "
                  f"{_esc(args.category)} (valid: "
                  f"{', '.join(known)})", file=sys.stderr)
            return 2
        rows = [s for s in rows
                if s["category"] == args.category]
    if args.data_type:
        known = sorted({t for s in sdks
                        for t in s["data_types"]})
        if args.data_type not in known:
            print(f"error: unknown data type "
                  f"{_esc(args.data_type)} (valid: "
                  f"{', '.join(known)})", file=sys.stderr)
            return 2
        rows = [s for s in rows
                if args.data_type in s["data_types"]]
    if args.search:
        hit_ids = {s["id"] for s in find_sdks(sdks, args.search)}
        rows = [s for s in rows if s["id"] in hit_ids]
    rows.sort(key=lambda x: (x["category"], x["id"]))
    if args.format == "json":
        import json as _json
        print(_json.dumps(rows, ensure_ascii=False, indent=2))
        return 0
    for s in rows:
        print(f"{_esc(s['id']):<24} {_esc(s['name_zh'])}  "
              f"[{_esc(s['category'])}]  {_esc(s['vendor'])}")
    filtered = args.category or args.data_type or args.search
    print(f"\n{len(rows)} SDKs "
          + ("matched." if filtered else "in dataset."))
    return 0


def _show(args, sdks) -> int:
    hits = find_sdks(sdks, args.query)
    if not hits:
        print(f"error: no SDK matches {_esc(args.query)} "
              "(try 'cn-sdk-atlas list --search "
              f"{_esc(args.query)}')", file=sys.stderr)
        return 2
    # 精确命中只有一个才出详情；友盟这种一查三个的，
    # 列候选让人挑，不替人猜是哪个
    exact = [s for s in hits
             if args.query.strip().lower()
             in (s["id"], s["name_zh"].lower(),
                 s["name_en"].lower())]
    if len(exact) == 1:
        hits = exact
    if len(hits) > 1:
        print(f"{len(hits)} SDKs match "
              f"{_esc(args.query)}, pick one by id:")
        for s in hits:
            print(f"  {_esc(s['id']):<24} "
                  f"{_esc(s['name_zh'])}  "
                  f"[{_esc(s['category'])}]  "
                  f"{_esc(s['vendor'])}")
        return 2
    sdk = hits[0]
    out = show_to_json(sdk, sdks) if args.format == "json" \
        else show_to_markdown(sdk, sdks)
    sys.stdout.write(out if out.endswith("\n") else out + "\n")
    return 0
