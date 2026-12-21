"""cn-sdk-atlas: an open fingerprint dataset of Chinese Android SDKs."""

from .detector import Match, load_dataset, scan_apk, to_declaration, to_json, to_markdown

__version__ = "0.1.0"
__all__ = ["Match", "load_dataset", "scan_apk", "to_json", "to_markdown", "to_declaration", "__version__"]
