"""cn-sdk-atlas: an open fingerprint dataset of Chinese Android SDKs."""

from .detector import (
    DiffResult, Match, ScanResult, diff_apks, diff_to_json,
    diff_to_markdown, load_dataset, scan_aab, scan_aab_detailed,
    scan_apk, scan_apk_detailed,
    to_declaration, to_json, to_markdown, unknown_issue_body,
    unknown_issue_url,
)

__version__ = "0.5.0"
__all__ = ["Match", "ScanResult", "DiffResult", "load_dataset",
           "scan_apk", "scan_apk_detailed", "scan_aab",
           "scan_aab_detailed", "diff_apks", "diff_to_markdown",
           "diff_to_json", "to_markdown", "to_json",
           "to_declaration", "unknown_issue_body", "unknown_issue_url",
           "__version__"]
