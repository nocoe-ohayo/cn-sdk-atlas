"""cn-sdk-atlas: an open fingerprint dataset of Chinese SDKs
(Android APK/AAB + iOS/Android dependency files + local
aar/jar + iOS ipa/xcframework/framework)."""

from .detector import (
    DiffResult, Match, ScanResult, diff_apks, diff_to_json,
    diff_to_markdown, load_dataset, scan_aab, scan_aab_detailed,
    scan_apk, scan_apk_detailed,
    to_declaration, to_declaration_csv, to_declaration_tsv,
    is_sensitive_permission, permissions_to_markdown,
    to_json, to_markdown, unknown_issue_body,
    unknown_issue_url,
)
from .archive import (
    archive_kind, find_archives, scan_archive,
    scan_archive_detailed,
)
from .gradle import (
    dep_file_kind, find_dep_files, scan_dep_file,
    scan_dep_file_detailed,
)
from .ios import (
    find_lockfiles, lockfile_kind, scan_any_detailed,
    scan_lockfile, scan_lockfile_detailed,
)
from .ipa import (
    find_ios_binaries, ios_binary_kind, scan_ios_binary,
    scan_ios_binary_detailed,
)
from .crossplat import (
    cross_file_kind, find_cross_files, scan_cross_file,
    scan_cross_file_detailed,
)
from .harmony import (
    find_harmony_files, harmony_file_kind, scan_harmony,
    scan_harmony_detailed,
)
from .unity import (
    find_unity_files, scan_unity, scan_unity_detailed,
    unity_file_kind,
)
from .declared import (
    CheckResult, DeclaredRow, FieldIssue, FixedDeclaration,
    PolicyMention, check_policy, policy_to_json,
    policy_to_markdown, read_policy_text,
    build_fixed_declaration, check_declared,
    check_to_json, check_to_markdown, fixed_to_csv,
    fixed_to_markdown, fixed_to_tsv, parse_declared,
    parse_declared_rows, read_declared, read_declared_rows,
)
from .matrix import (MatrixResult, MatrixRow, build_matrix,
                     check_expectations, matrix_to_csv,
                     matrix_to_json, matrix_to_markdown)
from .privacy import (build_privacy_report, privacy_to_json,
                      privacy_to_markdown)
from .catalog import (coverage, find_sdks, sdk_aliases,
                      show_to_json, show_to_markdown)
from .r8mapping import (find_keep_files, find_mapping_files,
                        keep_kind, mapping_kind,
                        scan_keep_rules,
                        scan_keep_rules_detailed,
                        scan_mapping, scan_mapping_detailed)
from .srcmanifest import (find_manifest_files, manifest_kind,
                          scan_manifest, scan_manifest_detailed)
from .xcodeproj import (find_pbxproj_files, pbxproj_kind,
                        scan_pbxproj, scan_pbxproj_detailed)
from .bazel import (bazel_kind, find_bazel_files, scan_bazel,
                    scan_bazel_detailed)
from .desktop import (desktop_kind, find_desktop_files,
                      scan_desktop, scan_desktop_detailed)
from .office import (fixed_to_docx, fixed_to_html,
                     fixed_to_xlsx, read_office_rows,
                     to_declaration_docx, to_declaration_html,
                     to_declaration_xlsx)
from .websdk import (find_web_files, scan_web,
                     scan_web_detailed, web_kind)
from .sarif import to_sarif
from .snapshot import (is_snapshot_path, load_snapshot,
                       looks_like_snapshot)
from .sbom import to_cyclonedx, to_spdx

__version__ = "0.36.0"
__all__ = ["Match", "ScanResult", "DiffResult", "load_dataset",
           "scan_apk", "scan_apk_detailed", "scan_aab",
           "scan_aab_detailed", "scan_lockfile",
           "scan_lockfile_detailed", "scan_any_detailed",
           "find_lockfiles", "lockfile_kind",
           "scan_dep_file", "scan_dep_file_detailed",
           "find_dep_files", "dep_file_kind",
           "scan_archive", "scan_archive_detailed",
           "find_archives", "archive_kind",
           "scan_ios_binary", "scan_ios_binary_detailed",
           "find_ios_binaries", "ios_binary_kind",
           "scan_cross_file", "scan_cross_file_detailed",
           "find_cross_files", "cross_file_kind",
           "scan_harmony", "scan_harmony_detailed",
           "CheckResult", "DeclaredRow", "FieldIssue",
           "FixedDeclaration", "build_fixed_declaration",
           "fixed_to_csv", "fixed_to_tsv",
           "fixed_to_markdown",
           "check_declared", "check_policy",
           "PolicyMention", "read_policy_text",
           "policy_to_markdown", "policy_to_json",
           "parse_declared",
           "parse_declared_rows", "read_declared_rows",
           "read_declared", "check_to_markdown", "check_to_json",
           "find_harmony_files", "harmony_file_kind",
           "scan_unity", "scan_unity_detailed",
           "find_unity_files", "unity_file_kind",
           "diff_apks", "diff_to_markdown",
           "diff_to_json", "to_markdown", "to_json",
           "to_declaration", "to_declaration_csv",
           "to_declaration_tsv", "to_declaration_docx",
           "to_declaration_html", "to_declaration_xlsx",
           "fixed_to_docx", "fixed_to_html",
           "fixed_to_xlsx", "read_office_rows", "to_sarif",
           "is_sensitive_permission",
           "permissions_to_markdown",
           "to_cyclonedx", "to_spdx", "build_privacy_report",
           "privacy_to_markdown", "privacy_to_json",
           "MatrixResult", "MatrixRow", "build_matrix",
           "check_expectations", "matrix_to_markdown",
           "matrix_to_json", "matrix_to_csv",
           "unknown_issue_body", "unknown_issue_url",
           "is_snapshot_path", "load_snapshot",
           "looks_like_snapshot",
           "find_sdks", "sdk_aliases", "coverage",
           "show_to_markdown", "show_to_json",
           "scan_mapping", "scan_mapping_detailed",
           "find_mapping_files", "mapping_kind",
           "scan_keep_rules", "scan_keep_rules_detailed",
           "find_keep_files", "keep_kind",
           "scan_web", "scan_web_detailed",
           "find_web_files", "web_kind",
           "scan_manifest", "scan_manifest_detailed",
           "find_manifest_files", "manifest_kind",
           "scan_pbxproj", "scan_pbxproj_detailed",
           "find_pbxproj_files", "pbxproj_kind",
           "scan_bazel", "scan_bazel_detailed",
           "find_bazel_files", "bazel_kind",
           "scan_desktop", "scan_desktop_detailed",
           "find_desktop_files", "desktop_kind",
           "__version__"]
