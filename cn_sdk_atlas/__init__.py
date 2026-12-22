"""cn-sdk-atlas: an open fingerprint dataset of Chinese SDKs
(Android APK/AAB + iOS dependency lockfiles)."""

from .detector import (
    DiffResult, Match, ScanResult, diff_apks, diff_to_json,
    diff_to_markdown, load_dataset, scan_aab, scan_aab_detailed,
    scan_apk, scan_apk_detailed,
    to_declaration, to_declaration_csv, to_declaration_tsv,
    to_json, to_markdown, unknown_issue_body,
    unknown_issue_url,
)
from .ios import (
    find_lockfiles, lockfile_kind, scan_any_detailed,
    scan_lockfile, scan_lockfile_detailed,
)
from .sarif import to_sarif
from .sbom import to_cyclonedx, to_spdx

__version__ = "0.8.0"
__all__ = ["Match", "ScanResult", "DiffResult", "load_dataset",
           "scan_apk", "scan_apk_detailed", "scan_aab",
           "scan_aab_detailed", "scan_lockfile",
           "scan_lockfile_detailed", "scan_any_detailed",
           "find_lockfiles", "lockfile_kind",
           "diff_apks", "diff_to_markdown",
           "diff_to_json", "to_markdown", "to_json",
           "to_declaration", "to_declaration_csv",
           "to_declaration_tsv", "to_sarif",
           "to_cyclonedx", "to_spdx",
           "unknown_issue_body", "unknown_issue_url",
           "__version__"]
