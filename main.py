#!/usr/bin/env python3
"""Local DMARC Aggregate Report Parser and Analyser.

A self-contained, standard-library Python utility for parsing, validating,
evaluating, and analysing DMARC aggregate reports (RFC 7489 / DMARCbis).

Generates ONE consolidated CSV output file:
  <output_dir>/dmarc_analysis_report.csv

Each CSV row represents one original <record> element from the parsed DMARC
XML report(s), preserving every record and every SPF/DKIM authentication result
(using valid JSON strings inside CSV cells where multiple values exist).

Supported input formats:
  - .xml  (uncompressed DMARC aggregate XML report)
  - .zip  (archive containing one or more XML reports)
  - .gz   (GZIP-compressed XML report)

Core library functions are decoupled from the CLI for future automation
workflows (for example, n8n integrations):
  - parse_dmarc_report(file_path)
  - parse_dmarc_reports(file_path)
  - parse_dmarc_report_bytes(data, filename)
  - analyse_dmarc_report(parsed_report, customer=None, customer_id=None)
  - analyse_dmarc_reports(parsed_reports, customer=None, customer_id=None)
  - generate_output(analysis_result, output_directory="output")

No network requests are made, no DNS records are modified, and no external
services or databases are required.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import logging
import re
import sys
import zipfile
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from xml.etree import ElementTree as ET

# Optional safer XML parser if installed; stdlib fallback performs explicit
# DOCTYPE / ENTITY rejection and size checks before parsing.
try:
    from defusedxml import ElementTree as SafeET  # type: ignore[import-not-found]

    HAS_DEFUSEDXML = True
except ImportError:
    SafeET = ET
    HAS_DEFUSEDXML = False

LOGGER = logging.getLogger("dmarc_analyser")

# ---------------------------------------------------------------------------
# Constants, limits, and consolidated CSV schema
# ---------------------------------------------------------------------------
CONSOLIDATED_CSV_FILENAME = "dmarc_analysis_report.csv"

MAX_INPUT_FILE_BYTES = 50 * 1024 * 1024        # 50 MiB raw input file
MAX_DECOMPRESSED_XML_BYTES = 50 * 1024 * 1024  # 50 MiB per XML document
MAX_TOTAL_EXTRACTED_BYTES = 100 * 1024 * 1024  # 100 MiB total across a ZIP
MAX_ZIP_ENTRIES = 500
MAX_COMPRESSION_RATIO = 100.0
COMPRESSION_RATIO_EXEMPT_BYTES = 1 * 1024 * 1024  # Exempt payloads below 1 MiB

SUPPORTED_EXTENSIONS = {".xml", ".zip", ".gz"}

# Optional future customer-domain mapping:
#   {"example.com": {"customer_id": "CUST-001", "customer_name": "Example Corp"}}
# or {"example.com": "Example Corp"}
# Intentionally empty; populate when onboarding customers automatically.
CUSTOMER_DOMAIN_MAP: Dict[str, Any] = {}

_UNSAFE_XML_DECL_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_UNSAFE_XML_TEXT_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

_PASS_RESULT = "pass"
_SPF_FAILURE_RESULTS = {"fail", "softfail", "permerror", "temperror"}
_DKIM_FAILURE_RESULTS = {"fail", "permerror", "temperror"}
_DISPOSITION_VALUES = {"none", "quarantine", "reject"}
_ALIGNMENT_MODES = {"r", "s"}
_SEVERITY_RANK = {"None": 0, "Low": 1, "Medium": 2, "High": 3}

# Exact column order for the single consolidated CSV output.
CONSOLIDATED_CSV_COLUMNS: List[str] = [
    "issue_id",                # Stable SHA-256 ID (empty when no issue is detected)
    "email_date",              # Report date in UTC YYYY-MM-DD format (Excel/Sheets friendly)
    "ip",                      # Sending source IP address
    "domain",                  # Monitored customer domain (<policy_published>/<domain>)
    "reporting_organisation",  # Mail provider that sent the DMARC report (<org_name>)
    "emails_count",            # Number of messages represented by this record (<count>)
    "dmarc_policy",            # Published policy: none, quarantine, or reject
    "spf_result",              # Plain SPF auth status (e.g. pass, fail, softfail, none)
    "dkim_result",             # Plain DKIM auth status (e.g. pass, fail, none)
    "dmarc_result",            # Overall DMARC evaluation: pass, fail, or indeterminate
    "recommended_action",      # Neutral suggested investigation action(s)
    "severity",                # Issue priority: high, medium, low (empty if no issue)
]


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class DMARCError(Exception):
    """Base error raised for recoverable DMARC input or parsing problems."""


class UnsupportedFileError(DMARCError):
    """Raised when an input file format is not supported."""


class SecurityLimitError(DMARCError):
    """Raised when an input exceeds configured safety or size limits."""


class InvalidReportError(DMARCError):
    """Raised when a report file is corrupted, empty, or structurally invalid."""


# ---------------------------------------------------------------------------
# Offline Public Suffix List (PSL) resolver
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PSLResolver:
    """Offline Public Suffix List resolver with explicit availability state.

    Never makes network requests and never guesses organisational domains by
    assuming the last two domain labels are always registrable.
    """

    source: str
    available: bool
    _lookup: Optional[Callable[[str], Optional[str]]] = None

    def get_organisational_domain(self, domain: str) -> Optional[str]:
        """Return the registrable/organisational domain, or None if unavailable."""
        normalised = normalise_domain(domain)
        if not normalised or not self.available or self._lookup is None:
            return None
        return self._lookup(normalised)


def _load_psl_rules_from_file(psl_path: Path) -> Callable[[str], Optional[str]]:
    """Build an offline organisational-domain lookup from a local PSL file."""
    if not psl_path.is_file():
        raise FileNotFoundError(f"PSL file not found: {psl_path}")

    exact_rules: set[str] = set()
    wildcard_rules: set[str] = set()
    exception_rules: set[str] = set()

    with psl_path.open("r", encoding="utf-8") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0].lower().rstrip(".")
            if rule.startswith("!"):
                exception_rules.add(rule[1:])
            elif rule.startswith("*."):
                wildcard_rules.add(rule[2:])
            else:
                exact_rules.add(rule)

    def lookup(domain: str) -> Optional[str]:
        labels = domain.split(".")
        if len(labels) < 2:
            return None

        best_match_len = 0
        for idx in range(len(labels)):
            candidate = ".".join(labels[idx:])
            if candidate in exception_rules:
                suffix_len = len(labels) - idx - 1
                org_len = suffix_len + 1
                if org_len > len(labels):
                    return None
                return ".".join(labels[-org_len:])
            if candidate in exact_rules:
                best_match_len = max(best_match_len, len(labels) - idx)
            if idx + 1 < len(labels):
                parent = ".".join(labels[idx + 1 :])
                if parent in wildcard_rules:
                    best_match_len = max(best_match_len, len(labels) - idx)

        if best_match_len == 0:
            best_match_len = 1
        if len(labels) <= best_match_len:
            return None
        return ".".join(labels[-(best_match_len + 1) :])

    return lookup


def build_psl_resolver(psl_file: Optional[Path] = None) -> PSLResolver:
    """Create the best available offline PSL resolver without network access."""
    if psl_file is not None:
        try:
            lookup = _load_psl_rules_from_file(psl_file)
            return PSLResolver(source=f"file:{psl_file}", available=True, _lookup=lookup)
        except Exception as exc:
            LOGGER.warning("Could not load PSL file '%s': %s", psl_file, exc)

    try:
        import publicsuffixlist  # type: ignore[import-not-found]

        psl_obj = publicsuffixlist.PublicSuffixList()
        return PSLResolver(
            source="publicsuffixlist",
            available=True,
            _lookup=lambda d: psl_obj.privatesuffix(d) or None,
        )
    except Exception:
        pass

    try:
        import publicsuffix2  # type: ignore[import-not-found]

        psl_obj = publicsuffix2.PublicSuffixList()
        return PSLResolver(
            source="publicsuffix2",
            available=True,
            _lookup=lambda d: psl_obj.get_sld(d) or None,
        )
    except Exception:
        pass

    try:
        import tldextract  # type: ignore[import-not-found]

        extractor = tldextract.TLDExtract(suffix_list_urls=())

        def _tld_lookup(domain: str) -> Optional[str]:
            ext = extractor(domain)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}".lower()
            return None

        return PSLResolver(source="tldextract(offline)", available=True, _lookup=_tld_lookup)
    except Exception:
        pass

    return PSLResolver(source="unavailable", available=False, _lookup=None)


# ---------------------------------------------------------------------------
# General helpers
# ---------------------------------------------------------------------------
def normalise_domain(value: Optional[str]) -> str:
    """Lowercase, strip whitespace and trailing dot from a domain string."""
    if not value:
        return ""
    return value.strip().lower().rstrip(".")


def is_plausible_domain(value: str) -> bool:
    """Return True if value resembles a syntactically valid DNS domain name."""
    domain = normalise_domain(value)
    if not domain or len(domain) > 253 or "." not in domain:
        return False
    return all(_DOMAIN_LABEL_RE.match(label) for label in domain.split("."))


def strip_xml_namespace(tag: str) -> str:
    """Remove an XML Clark-notation namespace prefix from an element tag."""
    if tag.startswith("{"):
        _, _, local = tag.partition("}")
        return local
    return tag


def find_direct_child(element: ET.Element, name: str) -> Optional[ET.Element]:
    """Find the first direct child matching local tag name (namespace-agnostic)."""
    for child in element:
        if strip_xml_namespace(child.tag) == name:
            return child
    return None


def find_direct_children(element: ET.Element, name: str) -> List[ET.Element]:
    """Find all direct children matching local tag name (namespace-agnostic)."""
    return [child for child in element if strip_xml_namespace(child.tag) == name]


def get_child_text(element: Optional[ET.Element], name: str) -> Optional[str]:
    """Return stripped text of a direct child element, or None if absent/empty."""
    if element is None:
        return None
    child = find_direct_child(element, name)
    if child is None or child.text is None:
        return None
    text = child.text.strip()
    return text if text != "" else None


def parse_unix_timestamp(
    raw_value: Optional[str],
    field_name: str,
    warnings: List[str],
) -> Tuple[Optional[int], Optional[str]]:
    """Parse a Unix epoch timestamp into (epoch_int, UTC formatted string)."""
    if raw_value is None:
        warnings.append(f"Missing timestamp field '{field_name}'.")
        return None, None
    try:
        epoch = int(raw_value)
        dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
        return epoch, dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OverflowError, OSError):
        warnings.append(f"Invalid timestamp value for '{field_name}': '{raw_value}'.")
        return None, None


def format_reporting_period(
    begin_epoch: Optional[int],
    begin_utc: Optional[str],
    end_epoch: Optional[int],
    end_utc: Optional[str],
    warnings: List[str],
) -> str:
    """Create a human-readable reporting period string and validate ordering."""
    if begin_epoch is not None and end_epoch is not None and end_epoch < begin_epoch:
        warnings.append(
            f"Report end timestamp ({end_epoch}) is earlier than start timestamp ({begin_epoch})."
        )
    if begin_utc and end_utc:
        return f"{begin_utc} to {end_utc}"
    if begin_utc:
        return f"From {begin_utc} (end missing)"
    if end_utc:
        return f"Until {end_utc} (start missing)"
    return "unknown"


def format_report_date(
    begin_epoch: Optional[int],
    end_epoch: Optional[int],
) -> str:
    """Return the report's UTC date as YYYY-MM-DD for easy spreadsheet filtering.

    DMARC aggregate XML reports provide a time range (usually 24h) rather than
    per-email timestamps, so we prefer the start timestamp ('begin') and fall
    back to 'end' if 'begin' is missing.
    """
    chosen = begin_epoch if begin_epoch is not None else end_epoch
    if chosen is None:
        return "unknown"
    try:
        return datetime.fromtimestamp(chosen, tz=timezone.utc).strftime("%Y-%m-%d")
    except (ValueError, OverflowError, OSError):
        return "unknown"


def resolve_customer_identity(
    monitored_domain: str,
    explicit_customer_name: Optional[str] = None,
    explicit_customer_id: Optional[str] = None,
) -> Tuple[str, str]:
    """Return (customer_id, customer_name) from CLI args, mapping table, or domain."""
    norm_domain = normalise_domain(monitored_domain)
    mapped = CUSTOMER_DOMAIN_MAP.get(norm_domain) if norm_domain else None

    mapped_id = ""
    mapped_name = ""
    if isinstance(mapped, dict):
        mapped_id = str(mapped.get("customer_id") or "").strip()
        mapped_name = str(mapped.get("customer_name") or "").strip()
    elif isinstance(mapped, str):
        mapped_name = mapped.strip()

    customer_id = (explicit_customer_id or "").strip() or mapped_id
    customer_name = (
        (explicit_customer_name or "").strip()
        or mapped_name
        or norm_domain
        or "unknown"
    )
    return customer_id, customer_name


def format_percentage(numerator: int, denominator: int) -> float:
    """Return percentage rounded to 2 decimal places (0.0 when denominator is 0)."""
    if denominator <= 0:
        return 0.0
    return round((numerator / denominator) * 100.0, 2)


def format_pct_csv(value: float) -> Any:
    """Return int for whole percentages (e.g. 80) or rounded float (e.g. 80.5)."""
    if float(value).is_integer():
        return int(value)
    return round(value, 2)


def format_pct_display(value: float) -> str:
    """Format a percentage cleanly for terminal output (e.g. '80%' or '80.5%')."""
    if float(value).is_integer():
        return f"{int(value)}%"
    return f"{value:.2f}".rstrip("0").rstrip(".") + "%"


def make_report_key(
    org_name: Optional[str],
    domain: Optional[str],
    report_id: Optional[str],
) -> Tuple[str, str, str]:
    """Build the duplicate-detection key for an aggregate report."""
    return (
        (org_name or "").strip().lower(),
        normalise_domain(domain),
        (report_id or "").strip(),
    )


def generate_stable_issue_id(
    customer_key: str,
    domain: str,
    source_ip: str,
    issue_types: Sequence[str],
) -> str:
    """Create a deterministic, repeatable issue ID for the same underlying issue.

    Why this seed is used:
      - We hash (customer_key, domain, source_ip, sorted unique issue_types).
      - Report ID and date are intentionally excluded so that if the same
        ongoing issue reappears in tomorrow's report, it receives the exact
        same ID (helpful for deduplication in Sheets / n8n / ticketing).
      - 12 uppercase hex characters from SHA-256 provide ~2.8e14 unique IDs
        while keeping identifiers compact and readable.
    """
    if not issue_types:
        return ""
    canonical_types = "|".join(sorted({t.strip().lower() for t in issue_types if t.strip()}))
    seed = "|".join(
        [
            (customer_key or "").strip().lower(),
            normalise_domain(domain),
            (source_ip or "unknown").strip().lower(),
            canonical_types,
        ]
    )
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12].upper()
    return f"DMARC-{digest}"


def _format_auth_result_summary(values: Sequence[str], default: str = "none") -> str:
    """Format one or more SPF/DKIM authentication results as a plain string.

    Examples:
      - []                 -> 'none'
      - ['softfail']       -> 'softfail'
      - ['pass', 'pass']   -> 'pass'
      - ['pass', 'fail']   -> 'pass'   (DMARC/auth succeeds if any entry passes)
      - ['fail', 'neutral'] -> 'fail, neutral'
    """
    unique = list(dict.fromkeys(v.strip().lower() for v in values if v and v.strip()))
    if not unique:
        return default
    if _PASS_RESULT in unique:
        return _PASS_RESULT
    return ", ".join(unique)


def _compact_field_value(values: Sequence[str], default: str = "") -> str:
    """Return scalar when 1 entry, JSON array string when >1 entries, or default."""
    if not values:
        return default
    if len(values) == 1:
        return values[0]
    return json.dumps(list(values), ensure_ascii=False)


def _csv_safe_text(value: Any) -> Any:
    """Neutralise leading spreadsheet formula characters in untrusted free-text."""
    if not isinstance(value, str) or not value:
        return value
    if value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _check_compression_ratio(compressed_size: int, uncompressed_size: int, label: str) -> None:
    """Guard against ZIP/GZIP bomb expansion ratios."""
    if uncompressed_size > MAX_DECOMPRESSED_XML_BYTES:
        raise SecurityLimitError(
            f"Decompressed content '{label}' exceeds maximum allowed size "
            f"({MAX_DECOMPRESSED_XML_BYTES} bytes)."
        )
    if uncompressed_size > COMPRESSION_RATIO_EXEMPT_BYTES:
        if compressed_size <= 0:
            raise SecurityLimitError(f"Suspicious zero compressed size for '{label}'.")
        ratio = uncompressed_size / compressed_size
        if ratio > MAX_COMPRESSION_RATIO:
            raise SecurityLimitError(
                f"Compression ratio ({ratio:.1f}:1) for '{label}' exceeds safety limit "
                f"({MAX_COMPRESSION_RATIO:.0f}:1)."
            )


def _read_stream_with_limit(stream: io.BufferedIOBase, max_bytes: int, label: str) -> bytes:
    """Read a binary stream incrementally, aborting if max_bytes is exceeded."""
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = stream.read(64 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise SecurityLimitError(
                f"Decompressed content '{label}' exceeds maximum allowed size ({max_bytes} bytes)."
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _safe_parse_xml_bytes(xml_bytes: bytes, source_name: str) -> ET.Element:
    """Safely parse XML bytes with size and DOCTYPE/ENTITY protections."""
    if not xml_bytes or not xml_bytes.strip():
        raise InvalidReportError(f"XML content in '{source_name}' is empty.")

    if len(xml_bytes) > MAX_DECOMPRESSED_XML_BYTES:
        raise SecurityLimitError(
            f"XML content in '{source_name}' exceeds maximum allowed size "
            f"({MAX_DECOMPRESSED_XML_BYTES} bytes)."
        )

    # Guard against XXE / entity expansion including UTF-16 and UTF-32 encodings.
    if xml_bytes.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        probe_text = xml_bytes.decode("utf-32", errors="ignore")
    elif xml_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        probe_text = xml_bytes.decode("utf-16", errors="ignore")
    else:
        probe_text = xml_bytes.decode("latin-1", errors="ignore")

    if _UNSAFE_XML_TEXT_RE.search(probe_text) or _UNSAFE_XML_DECL_RE.search(xml_bytes):
        raise SecurityLimitError(
            f"Rejected '{source_name}': unsafe DOCTYPE or ENTITY declaration detected."
        )

    cleaned = xml_bytes.lstrip(b"\xef\xbb\xbf")
    try:
        return SafeET.fromstring(cleaned)
    except ET.ParseError as exc:
        raise InvalidReportError(f"Invalid XML in '{source_name}': {exc}") from exc
    except Exception as exc:
        raise InvalidReportError(f"Unsafe or malformed XML in '{source_name}': {exc}") from exc


# ---------------------------------------------------------------------------
# Input extraction (.xml, .zip, .gz)
# ---------------------------------------------------------------------------
def _detect_format(filename: str) -> str:
    """Validate and return lowercase file extension."""
    suffix = Path(filename).suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        allowed = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        raise UnsupportedFileError(
            f"Unsupported file extension '{suffix or '(none)'}' for '{filename}'. "
            f"Supported formats: {allowed}."
        )
    return suffix


def extract_xml_payloads_from_bytes(data: bytes, filename: str) -> Dict[str, Any]:
    """Extract XML report payloads from raw bytes (.xml, .zip, or .gz)."""
    input_format = _detect_format(filename)
    if len(data) > MAX_INPUT_FILE_BYTES:
        raise SecurityLimitError(
            f"Input file '{filename}' ({len(data)} bytes) exceeds limit ({MAX_INPUT_FILE_BYTES} bytes)."
        )
    if not data:
        raise InvalidReportError(f"Input file '{filename}' is empty.")

    xml_items: List[Dict[str, Any]] = []
    ignored_files: List[str] = []
    errors: List[str] = []

    if input_format == ".xml":
        xml_items.append({"name": filename, "content": data})

    elif input_format == ".gz":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz_handle:
                decompressed = _read_stream_with_limit(
                    gz_handle, MAX_DECOMPRESSED_XML_BYTES, filename
                )
        except (gzip.BadGzipFile, OSError, EOFError) as exc:
            raise InvalidReportError(f"Invalid or corrupted GZIP file '{filename}': {exc}") from exc

        _check_compression_ratio(len(data), len(decompressed), filename)
        if not decompressed.strip():
            raise InvalidReportError(f"GZIP file '{filename}' decompressed to empty content.")

        inner_name = Path(filename).name
        if inner_name.lower().endswith(".gz"):
            inner_name = inner_name[:-3]
        if not inner_name.lower().endswith(".xml"):
            inner_name = f"{inner_name}.xml"
        xml_items.append({"name": inner_name, "content": decompressed})

    elif input_format == ".zip":
        try:
            zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
        except (zipfile.BadZipFile, OSError) as exc:
            raise InvalidReportError(f"Invalid or corrupted ZIP file '{filename}': {exc}") from exc

        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise SecurityLimitError(
                    f"ZIP archive '{filename}' has {len(infos)} entries, exceeding limit ({MAX_ZIP_ENTRIES})."
                )

            total_extracted = 0
            for info in infos:
                entry_name = info.filename
                if info.is_dir():
                    continue
                if not entry_name.lower().endswith(".xml"):
                    ignored_files.append(entry_name)
                    LOGGER.info("Ignoring non-XML file in ZIP '%s': %s", filename, entry_name)
                    continue
                if info.flag_bits & 0x1:
                    msg = f"Skipped encrypted ZIP entry '{entry_name}' in '{filename}'."
                    LOGGER.warning(msg)
                    errors.append(msg)
                    continue
                if info.file_size > MAX_DECOMPRESSED_XML_BYTES:
                    msg = (
                        f"Skipped ZIP entry '{entry_name}': declared size ({info.file_size} bytes) "
                        f"exceeds limit ({MAX_DECOMPRESSED_XML_BYTES} bytes)."
                    )
                    LOGGER.warning(msg)
                    errors.append(msg)
                    continue

                try:
                    with zf.open(info, mode="r") as entry_handle:
                        remaining = MAX_TOTAL_EXTRACTED_BYTES - total_extracted
                        entry_limit = min(MAX_DECOMPRESSED_XML_BYTES, remaining)
                        content = _read_stream_with_limit(entry_handle, entry_limit, entry_name)
                    _check_compression_ratio(info.compress_size, len(content), entry_name)
                    total_extracted += len(content)
                except SecurityLimitError as exc:
                    msg = str(exc)
                    LOGGER.warning(msg)
                    errors.append(msg)
                    continue
                except (zipfile.BadZipFile, RuntimeError, OSError, EOFError) as exc:
                    msg = f"Failed to extract ZIP entry '{entry_name}' from '{filename}': {exc}"
                    LOGGER.warning(msg)
                    errors.append(msg)
                    continue

                xml_items.append({"name": entry_name, "content": content})

            LOGGER.info(
                "ZIP archive '%s': found %d XML file(s), ignored %d non-XML file(s).",
                filename,
                len(xml_items),
                len(ignored_files),
            )

    return {
        "input_format": input_format,
        "xml_items": xml_items,
        "ignored_files": ignored_files,
        "errors": errors,
    }


def _read_input_file(file_path: Path | str) -> Tuple[Path, bytes]:
    """Validate file existence, extension, and size before reading bytes."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")
    if not path.is_file():
        raise InvalidReportError(f"Input path is not a regular file: {path}")

    _detect_format(path.name)
    file_size = path.stat().st_size
    if file_size > MAX_INPUT_FILE_BYTES:
        raise SecurityLimitError(
            f"Input file '{path}' ({file_size} bytes) exceeds maximum allowed size "
            f"({MAX_INPUT_FILE_BYTES} bytes)."
        )
    if file_size == 0:
        raise InvalidReportError(f"Input file '{path}' is empty.")
    return path, path.read_bytes()


# ---------------------------------------------------------------------------
# XML Parsing
# ---------------------------------------------------------------------------
def _parse_metadata(root: ET.Element, warnings: List[str]) -> Dict[str, Any]:
    """Parse <report_metadata> and <policy_published> elements."""
    meta_el = find_direct_child(root, "report_metadata")
    if meta_el is None:
        warnings.append("Missing <report_metadata> section in XML report.")

    org_name = get_child_text(meta_el, "org_name")
    email = get_child_text(meta_el, "email")
    report_id = get_child_text(meta_el, "report_id")
    extra_contact_info = get_child_text(meta_el, "extra_contact_info")

    if not org_name:
        warnings.append("Missing reporting organisation (<org_name>).")
    if not report_id:
        warnings.append("Missing report ID (<report_id>).")

    date_range_el = find_direct_child(meta_el, "date_range") if meta_el is not None else None
    if date_range_el is None:
        warnings.append("Missing <date_range> in <report_metadata>.")
    begin_epoch, begin_utc = parse_unix_timestamp(
        get_child_text(date_range_el, "begin"), "date_range/begin", warnings
    )
    end_epoch, end_utc = parse_unix_timestamp(
        get_child_text(date_range_el, "end"), "date_range/end", warnings
    )
    reporting_period = format_reporting_period(
        begin_epoch, begin_utc, end_epoch, end_utc, warnings
    )

    reporter_errors = [
        err.text.strip()
        for err in (find_direct_children(meta_el, "error") if meta_el is not None else [])
        if err.text and err.text.strip()
    ]

    policy_el = find_direct_child(root, "policy_published")
    if policy_el is None:
        warnings.append("Missing <policy_published> section in XML report.")

    domain = normalise_domain(get_child_text(policy_el, "domain"))
    if not domain:
        warnings.append("Missing monitored domain (<policy_published>/<domain>).")

    p_val = (get_child_text(policy_el, "p") or "").lower() or None
    sp_val = (get_child_text(policy_el, "sp") or "").lower() or None
    np_val = (get_child_text(policy_el, "np") or "").lower() or None
    fo_val = get_child_text(policy_el, "fo")

    raw_pct = get_child_text(policy_el, "pct")
    pct_val: Optional[int] = None
    if raw_pct is not None:
        try:
            pct_val = int(raw_pct)
            if not (0 <= pct_val <= 100):
                warnings.append(f"Published policy percentage 'pct' out of range (0-100): {pct_val}.")
        except ValueError:
            warnings.append(f"Invalid published policy percentage 'pct': '{raw_pct}'.")

    raw_adkim = (get_child_text(policy_el, "adkim") or "").lower() or None
    raw_aspf = (get_child_text(policy_el, "aspf") or "").lower() or None

    if raw_adkim is not None and raw_adkim not in _ALIGNMENT_MODES:
        warnings.append(f"Unexpected adkim value '{raw_adkim}'; treating as 'r' for evaluation.")
        effective_adkim = "r"
    else:
        effective_adkim = raw_adkim or "r"

    if raw_aspf is not None and raw_aspf not in _ALIGNMENT_MODES:
        warnings.append(f"Unexpected aspf value '{raw_aspf}'; treating as 'r' for evaluation.")
        effective_aspf = "r"
    else:
        effective_aspf = raw_aspf or "r"

    return {
        "org_name": org_name,
        "email": email,
        "extra_contact_info": extra_contact_info,
        "report_id": report_id,
        "begin": begin_epoch,
        "begin_utc": begin_utc,
        "end": end_epoch,
        "end_utc": end_utc,
        "reporting_period": reporting_period,
        "reporter_errors": reporter_errors,
        "policy_published": {
            "domain": domain or None,
            "p": p_val,
            "sp": sp_val,
            "pct": pct_val,
            "adkim": raw_adkim,
            "aspf": raw_aspf,
            "adkim_effective": effective_adkim,
            "aspf_effective": effective_aspf,
            "fo": fo_val,
            "np": np_val,
        },
    }


def _parse_record(record_el: ET.Element, record_index: int) -> Dict[str, Any]:
    """Parse one <record> element, preserving all auth results and reasons."""
    warnings: List[str] = []

    row_el = find_direct_child(record_el, "row")
    if row_el is None:
        warnings.append(f"Record #{record_index}: missing <row> element.")

    source_ip = get_child_text(row_el, "source_ip")
    if not source_ip:
        warnings.append(f"Record #{record_index}: missing <source_ip>.")

    raw_count = get_child_text(row_el, "count")
    count = 0
    count_valid = False
    if raw_count is None:
        warnings.append(f"Record #{record_index}: missing <count>.")
    else:
        try:
            parsed_count = int(raw_count)
            if parsed_count < 0:
                warnings.append(f"Record #{record_index}: negative email count '{raw_count}'.")
            else:
                count = parsed_count
                count_valid = True
        except ValueError:
            warnings.append(f"Record #{record_index}: invalid email count '{raw_count}'.")

    policy_eval_el = find_direct_child(row_el, "policy_evaluated") if row_el is not None else None
    if policy_eval_el is None:
        warnings.append(f"Record #{record_index}: missing <policy_evaluated>.")

    disposition = (get_child_text(policy_eval_el, "disposition") or "").lower() or None
    if disposition is None:
        warnings.append(f"Record #{record_index}: missing <disposition>.")
    elif disposition not in _DISPOSITION_VALUES:
        warnings.append(f"Record #{record_index}: unexpected disposition '{disposition}'.")

    evaluated_dkim = (get_child_text(policy_eval_el, "dkim") or "").lower() or None
    evaluated_spf = (get_child_text(policy_eval_el, "spf") or "").lower() or None

    reasons: List[Dict[str, Optional[str]]] = []
    if policy_eval_el is not None:
        for reason_el in find_direct_children(policy_eval_el, "reason"):
            reasons.append(
                {
                    "type": get_child_text(reason_el, "type"),
                    "comment": get_child_text(reason_el, "comment"),
                }
            )

    identifiers_el = find_direct_child(record_el, "identifiers")
    if identifiers_el is None:
        warnings.append(f"Record #{record_index}: missing <identifiers>.")
    header_from = normalise_domain(get_child_text(identifiers_el, "header_from")) or None
    envelope_from = normalise_domain(get_child_text(identifiers_el, "envelope_from")) or None
    envelope_to = normalise_domain(get_child_text(identifiers_el, "envelope_to")) or None
    if not header_from:
        warnings.append(f"Record #{record_index}: missing <header_from>.")

    auth_el = find_direct_child(record_el, "auth_results")
    dkim_results: List[Dict[str, Optional[str]]] = []
    spf_results: List[Dict[str, Optional[str]]] = []

    if auth_el is None:
        warnings.append(f"Record #{record_index}: missing <auth_results>.")
    else:
        for dkim_el in find_direct_children(auth_el, "dkim"):
            dkim_results.append(
                {
                    "domain": normalise_domain(get_child_text(dkim_el, "domain")) or None,
                    "selector": get_child_text(dkim_el, "selector"),
                    "result": (get_child_text(dkim_el, "result") or "").lower() or None,
                    "human_result": get_child_text(dkim_el, "human_result"),
                }
            )

        for spf_el in find_direct_children(auth_el, "spf"):
            spf_results.append(
                {
                    "domain": normalise_domain(get_child_text(spf_el, "domain")) or None,
                    "scope": (get_child_text(spf_el, "scope") or "").lower() or None,
                    "result": (get_child_text(spf_el, "result") or "").lower() or None,
                }
            )

        if not dkim_results and not spf_results:
            warnings.append(
                f"Record #{record_index}: <auth_results> contains neither DKIM nor SPF entries."
            )

    return {
        "record_index": record_index,
        "source_ip": source_ip,
        "count": count if count_valid else 0,
        "count_valid": count_valid,
        "raw_count": raw_count,
        "header_from": header_from,
        "envelope_from": envelope_from,
        "envelope_to": envelope_to,
        "disposition": disposition,
        "policy_evaluated": {
            "disposition": disposition,
            "dkim": evaluated_dkim,
            "spf": evaluated_spf,
            "reasons": reasons,
        },
        "auth_results": {
            "dkim": dkim_results,
            "spf": spf_results,
        },
        "warnings": warnings,
    }


def parse_dmarc_xml_bytes(xml_bytes: bytes, source_name: str = "report.xml") -> Dict[str, Any]:
    """Parse a single DMARC aggregate report XML document from raw bytes."""
    root = _safe_parse_xml_bytes(xml_bytes, source_name)
    root_tag = strip_xml_namespace(root.tag)
    if root_tag != "feedback":
        raise InvalidReportError(
            f"Unexpected XML root element '<{root_tag}>' in '{source_name}'. "
            "Expected '<feedback>' for a DMARC aggregate report."
        )

    warnings: List[str] = []
    version = get_child_text(root, "version")
    metadata = _parse_metadata(root, warnings)

    record_elements = find_direct_children(root, "record")
    if not record_elements:
        warnings.append("Report contains no <record> entries.")

    records: List[Dict[str, Any]] = []
    for idx, rec_el in enumerate(record_elements, start=1):
        parsed_rec = _parse_record(rec_el, idx)
        records.append(parsed_rec)
        for rec_warn in parsed_rec["warnings"]:
            LOGGER.warning("[%s] %s", source_name, rec_warn)

    for warn in warnings:
        LOGGER.warning("[%s] %s", source_name, warn)

    return {
        "source_file": source_name,
        "xml_version": version,
        "metadata": metadata,
        "report_key": list(
            make_report_key(
                metadata.get("org_name"),
                metadata["policy_published"].get("domain"),
                metadata.get("report_id"),
            )
        ),
        "records": records,
        "warnings": warnings,
    }


def parse_dmarc_reports_bytes(data: bytes, filename: str) -> Dict[str, Any]:
    """Extract and parse one or more DMARC aggregate reports from raw bytes."""
    extracted = extract_xml_payloads_from_bytes(data, filename)
    reports: List[Dict[str, Any]] = []
    errors: List[str] = list(extracted["errors"])

    for item in extracted["xml_items"]:
        entry_name = item["name"]
        try:
            reports.append(parse_dmarc_xml_bytes(item["content"], source_name=entry_name))
        except DMARCError as exc:
            msg = f"Failed to parse '{entry_name}': {exc}"
            LOGGER.error(msg)
            errors.append(msg)

    return {
        "input_file": filename,
        "input_format": extracted["input_format"],
        "xml_files_found": len(extracted["xml_items"]),
        "valid_reports_parsed": len(reports),
        "ignored_files": extracted["ignored_files"],
        "errors": errors,
        "reports": reports,
    }


def parse_dmarc_report_bytes(data: bytes, filename: str) -> Dict[str, Any]:
    """Parse a single DMARC aggregate report from raw bytes."""
    bundle = parse_dmarc_reports_bytes(data, filename)
    if not bundle["reports"]:
        detail = "; ".join(bundle["errors"]) or "No valid XML report found."
        raise InvalidReportError(f"Failed to parse DMARC report from '{filename}': {detail}")
    return bundle["reports"][0]


def parse_dmarc_reports(file_path: Path | str) -> Dict[str, Any]:
    """Parse a DMARC report file (.xml, .gz, or multi-report .zip) from disk."""
    path, data = _read_input_file(file_path)
    return parse_dmarc_reports_bytes(data, str(path))


def parse_dmarc_report(file_path: Path | str) -> Dict[str, Any]:
    """Parse a single DMARC aggregate report file path into a structured dict."""
    path, data = _read_input_file(file_path)
    return parse_dmarc_report_bytes(data, str(path))


# ---------------------------------------------------------------------------
# Alignment and Independent DMARC Authentication Evaluation
# ---------------------------------------------------------------------------
def check_domain_alignment(
    auth_domain: Optional[str],
    header_from: Optional[str],
    mode: str,
    psl_resolver: PSLResolver,
) -> Dict[str, Any]:
    """Evaluate strict ('s') or relaxed ('r') identifier alignment.

    Comparison order:
      1. Validate both domains exist and look syntactically valid.
      2. Exact match -> 'aligned' (satisfies both strict and relaxed modes).
      3. Strict mode mismatch -> 'not_aligned'.
      4. Relaxed mode mismatch -> compare organisational domains via offline PSL
         if available; otherwise return 'indeterminate' instead of guessing
         the last two labels (which breaks on suffixes like .co.uk).
    """
    eff_mode = mode if mode in _ALIGNMENT_MODES else "r"
    a_dom = normalise_domain(auth_domain)
    h_dom = normalise_domain(header_from)

    if not a_dom or not h_dom:
        return {
            "status": "indeterminate",
            "mode": eff_mode,
            "reason": "Missing authenticated domain or Header From domain.",
            "psl_source": psl_resolver.source,
        }

    if not is_plausible_domain(a_dom) or not is_plausible_domain(h_dom):
        return {
            "status": "indeterminate",
            "mode": eff_mode,
            "reason": f"Invalid domain syntax for alignment check ('{a_dom}' vs '{h_dom}').",
            "psl_source": psl_resolver.source,
        }

    if a_dom == h_dom:
        return {
            "status": "aligned",
            "mode": eff_mode,
            "reason": f"Exact domain match ('{a_dom}').",
            "psl_source": psl_resolver.source,
        }

    if eff_mode == "s":
        return {
            "status": "not_aligned",
            "mode": eff_mode,
            "reason": f"Strict alignment mismatch ('{a_dom}' != '{h_dom}').",
            "psl_source": psl_resolver.source,
        }

    if not psl_resolver.available:
        return {
            "status": "indeterminate",
            "mode": eff_mode,
            "reason": (
                f"Cannot verify relaxed organisational-domain alignment between '{a_dom}' and "
                f"'{h_dom}' because no offline Public Suffix List is available."
            ),
            "psl_source": psl_resolver.source,
        }

    a_org = psl_resolver.get_organisational_domain(a_dom)
    h_org = psl_resolver.get_organisational_domain(h_dom)
    if not a_org or not h_org:
        return {
            "status": "indeterminate",
            "mode": eff_mode,
            "reason": (
                f"Could not determine organisational domain via PSL ({psl_resolver.source}) for "
                f"'{a_dom}' vs '{h_dom}'."
            ),
            "psl_source": psl_resolver.source,
        }

    if a_org == h_org:
        return {
            "status": "aligned",
            "mode": eff_mode,
            "reason": f"Relaxed organisational-domain match ('{a_org}').",
            "psl_source": psl_resolver.source,
        }

    return {
        "status": "not_aligned",
        "mode": eff_mode,
        "reason": f"Organisational domains differ ('{a_org}' != '{h_org}').",
        "psl_source": psl_resolver.source,
    }


def evaluate_record_authentication(
    record: Dict[str, Any],
    policy_published: Dict[str, Any],
    psl_resolver: PSLResolver,
) -> Dict[str, Any]:
    """Evaluate DMARC independently from auth_results and compare to policy_evaluated.

    DMARC passes when AT LEAST ONE SPF entry passes with alignment OR AT LEAST
    ONE DKIM entry passes with alignment. Both provider-reported and independent
    outcomes are preserved so discrepancies can be flagged without overwriting.
    """
    header_from = record.get("header_from")
    policy_eval = record.get("policy_evaluated", {})
    evaluated_spf = policy_eval.get("spf")
    evaluated_dkim = policy_eval.get("dkim")

    # Authoritative provider-reported DMARC result from <policy_evaluated>.
    if evaluated_spf == _PASS_RESULT or evaluated_dkim == _PASS_RESULT:
        reported_dmarc = "pass"
    elif evaluated_spf is not None and evaluated_dkim is not None:
        reported_dmarc = "fail"
    else:
        reported_dmarc = "unknown"

    adkim_mode = policy_published.get("adkim_effective", "r")
    aspf_mode = policy_published.get("aspf_effective", "r")

    spf_entries = record.get("auth_results", {}).get("spf", [])
    dkim_entries = record.get("auth_results", {}).get("dkim", [])

    spf_evaluations: List[Dict[str, Any]] = []
    spf_aligned_pass = False
    spf_indeterminate_pass = False
    spf_alignment_failures: List[Dict[str, Any]] = []
    spf_auth_failures: List[Dict[str, Any]] = []

    for entry in spf_entries:
        res = entry.get("result")
        dom = entry.get("domain")
        alignment = check_domain_alignment(dom, header_from, aspf_mode, psl_resolver)
        aligned_pass = res == _PASS_RESULT and alignment["status"] == "aligned"
        if aligned_pass:
            spf_aligned_pass = True
        elif res == _PASS_RESULT and alignment["status"] == "indeterminate":
            spf_indeterminate_pass = True
        elif res == _PASS_RESULT and alignment["status"] == "not_aligned":
            spf_alignment_failures.append({"domain": dom, "result": res, "alignment": alignment})
        elif res != _PASS_RESULT:
            spf_auth_failures.append(
                {"domain": dom, "result": res, "scope": entry.get("scope")}
            )

        spf_evaluations.append(
            {
                "domain": dom,
                "scope": entry.get("scope"),
                "result": res,
                "alignment": alignment["status"],
                "alignment_reason": alignment["reason"],
                "aligned_pass": aligned_pass,
            }
        )

    dkim_evaluations: List[Dict[str, Any]] = []
    dkim_aligned_pass = False
    dkim_indeterminate_pass = False
    dkim_alignment_failures: List[Dict[str, Any]] = []
    dkim_auth_failures: List[Dict[str, Any]] = []

    for entry in dkim_entries:
        res = entry.get("result")
        dom = entry.get("domain")
        alignment = check_domain_alignment(dom, header_from, adkim_mode, psl_resolver)
        aligned_pass = res == _PASS_RESULT and alignment["status"] == "aligned"
        if aligned_pass:
            dkim_aligned_pass = True
        elif res == _PASS_RESULT and alignment["status"] == "indeterminate":
            dkim_indeterminate_pass = True
        elif res == _PASS_RESULT and alignment["status"] == "not_aligned":
            dkim_alignment_failures.append(
                {
                    "domain": dom,
                    "selector": entry.get("selector"),
                    "result": res,
                    "alignment": alignment,
                }
            )
        elif res != _PASS_RESULT:
            dkim_auth_failures.append(
                {
                    "domain": dom,
                    "selector": entry.get("selector"),
                    "result": res,
                    "human_result": entry.get("human_result"),
                }
            )

        dkim_evaluations.append(
            {
                "domain": dom,
                "selector": entry.get("selector"),
                "result": res,
                "human_result": entry.get("human_result"),
                "alignment": alignment["status"],
                "alignment_reason": alignment["reason"],
                "aligned_pass": aligned_pass,
            }
        )

    auth_results_missing = not spf_entries and not dkim_entries
    if spf_aligned_pass or dkim_aligned_pass:
        independent_dmarc = "pass"
        mechanisms = [
            name
            for name, flag in (("aligned SPF", spf_aligned_pass), ("aligned DKIM", dkim_aligned_pass))
            if flag
        ]
        independent_reason = f"Independent evaluation: pass via {' and '.join(mechanisms)}."
    elif auth_results_missing or not header_from:
        independent_dmarc = "indeterminate"
        independent_reason = (
            "Independent evaluation incomplete: missing Header From or authentication results."
        )
    elif spf_indeterminate_pass or dkim_indeterminate_pass:
        independent_dmarc = "indeterminate"
        independent_reason = (
            "Independent evaluation indeterminate: authentication passed, but relaxed "
            "organisational-domain alignment could not be confirmed without a Public Suffix List."
        )
    else:
        independent_dmarc = "fail"
        independent_reason = "Independent evaluation: neither SPF nor DKIM passed with alignment."

    discrepancy = False
    discrepancy_reason = ""
    if reported_dmarc in {"pass", "fail"} and independent_dmarc in {"pass", "fail"}:
        if reported_dmarc != independent_dmarc:
            discrepancy = True
            discrepancy_reason = (
                f"Provider-reported DMARC is '{reported_dmarc}' "
                f"(spf={evaluated_spf}, dkim={evaluated_dkim}), but independent assessment "
                f"from auth_results is '{independent_dmarc}'."
            )
    elif reported_dmarc == "pass" and independent_dmarc == "indeterminate" and (
        spf_indeterminate_pass or dkim_indeterminate_pass
    ):
        discrepancy_reason = (
            "Provider reported DMARC pass; relaxed alignment for a passing non-exact domain "
            "could not be independently verified without an offline Public Suffix List."
        )

    # Check per-mechanism discrepancies where independently determinable.
    spf_eval_discrepancy = False
    dkim_eval_discrepancy = False
    if spf_entries and evaluated_spf in {"pass", "fail"} and not spf_indeterminate_pass:
        ind_spf = "pass" if spf_aligned_pass else "fail"
        if evaluated_spf != ind_spf:
            spf_eval_discrepancy = True
    if dkim_entries and evaluated_dkim in {"pass", "fail"} and not dkim_indeterminate_pass:
        ind_dkim = "pass" if dkim_aligned_pass else "fail"
        if evaluated_dkim != ind_dkim:
            dkim_eval_discrepancy = True

    if (spf_eval_discrepancy or dkim_eval_discrepancy) and not discrepancy:
        discrepancy = True
        parts = []
        if spf_eval_discrepancy:
            parts.append(
                f"SPF evaluated='{evaluated_spf}' vs independent='{'pass' if spf_aligned_pass else 'fail'}'"
            )
        if dkim_eval_discrepancy:
            parts.append(
                f"DKIM evaluated='{evaluated_dkim}' vs independent='{'pass' if dkim_aligned_pass else 'fail'}'"
            )
        discrepancy_reason = "Authentication evaluation discrepancy: " + "; ".join(parts) + "."

    return {
        "reported_dmarc": reported_dmarc,
        "independent_dmarc": independent_dmarc,
        "independent_reason": independent_reason,
        "spf_aligned_pass": spf_aligned_pass,
        "dkim_aligned_pass": dkim_aligned_pass,
        "spf_indeterminate_pass": spf_indeterminate_pass,
        "dkim_indeterminate_pass": dkim_indeterminate_pass,
        "spf_evaluations": spf_evaluations,
        "dkim_evaluations": dkim_evaluations,
        "spf_alignment_failures": spf_alignment_failures,
        "dkim_alignment_failures": dkim_alignment_failures,
        "spf_auth_failures": spf_auth_failures,
        "dkim_auth_failures": dkim_auth_failures,
        "discrepancy": discrepancy,
        "discrepancy_reason": discrepancy_reason,
        "psl_unavailable_note": bool(spf_indeterminate_pass or dkim_indeterminate_pass),
    }


# ---------------------------------------------------------------------------
# Issue identification
# ---------------------------------------------------------------------------
def _is_unexpected_domain(
    auth_domain: Optional[str],
    header_from: Optional[str],
    monitored_domain: Optional[str],
    psl_resolver: PSLResolver,
) -> Tuple[bool, str, bool]:
    """Check whether an authenticated domain differs unexpectedly from reference domains.

    Returns (is_unexpected, reason, only_limited_by_psl).
    """
    a_dom = normalise_domain(auth_domain)
    ref_dom = normalise_domain(monitored_domain) or normalise_domain(header_from)
    if not a_dom or not ref_dom or a_dom == ref_dom:
        return False, "", False
    if header_from and a_dom == normalise_domain(header_from):
        return False, "", False

    align = check_domain_alignment(a_dom, ref_dom, "r", psl_resolver)
    if align["status"] == "aligned":
        return False, "", False
    if align["status"] == "indeterminate":
        return (
            True,
            f"Authenticated domain '{a_dom}' differs from '{ref_dom}' "
            "(relaxed organisational-domain equivalence cannot be confirmed without a PSL).",
            True,
        )
    return True, f"Authenticated domain '{a_dom}' does not align with '{ref_dom}'.", False


def _detect_issues_for_record(
    customer_key: str,
    monitored_domain: str,
    record: Dict[str, Any],
    evaluation: Dict[str, Any],
    psl_resolver: PSLResolver,
) -> Dict[str, Any]:
    """Identify deduplicated issues for a single record and build stable metadata."""
    issues: List[Dict[str, str]] = []
    seen_types: set[str] = set()

    source_ip = record.get("source_ip") or "unknown"
    disposition = record.get("disposition") or "unknown"
    reported_dmarc = evaluation["reported_dmarc"]
    policy_eval = record.get("policy_evaluated", {})
    evaluated_spf = policy_eval.get("spf")
    evaluated_dkim = policy_eval.get("dkim")
    spf_entries = record.get("auth_results", {}).get("spf", [])
    dkim_entries = record.get("auth_results", {}).get("dkim", [])
    header_from = record.get("header_from")

    def add_issue(issue_type: str, severity: str, reason: str, action: str) -> None:
        if issue_type in seen_types:
            return
        seen_types.add(issue_type)
        issues.append(
            {
                "issue_type": issue_type,
                "severity": severity,
                "reason": reason,
                "action": action,
            }
        )

    # 1. Incomplete report data
    if record.get("warnings"):
        add_issue(
            "Incomplete Report Data",
            "Low",
            "; ".join(record["warnings"]),
            "Verify the original XML report for missing or malformed fields.",
        )

    # 2. Discrepancies between provider-reported and independent evaluation
    if evaluation["discrepancy"] and evaluation["discrepancy_reason"]:
        add_issue(
            "Evaluation Discrepancy",
            "Low",
            evaluation["discrepancy_reason"],
            "Compare raw auth_results against policy_evaluated and verify alignment rules.",
        )
    elif evaluation["psl_unavailable_note"] and evaluation["discrepancy_reason"]:
        add_issue(
            "Alignment Verification Limited",
            "Low",
            evaluation["discrepancy_reason"],
            "Provide an offline Public Suffix List (--psl-file) or PSL package to verify relaxed alignment.",
        )

    # 3. DMARC authentication failure
    if reported_dmarc == "fail":
        add_issue(
            "DMARC Authentication Failure",
            "High",
            "SPF and DKIM did not pass with alignment for this unrecognised or unverified sending source.",
            "Investigate the sending source to confirm whether it is an authorised service before changing any DNS or email policy.",
        )

    # 4. Quarantine / Reject disposition
    if disposition == "quarantine":
        sev = "High" if reported_dmarc != "pass" else "Medium"
        add_issue(
            "Quarantine Disposition",
            sev,
            "Emails from this source received a quarantine disposition.",
            "Investigate the sending source and review message logs to confirm legitimacy.",
        )
    elif disposition == "reject":
        add_issue(
            "Reject Disposition",
            "High",
            "Emails from this source received a reject disposition.",
            "Investigate the sending source immediately to confirm whether legitimate mail was affected.",
        )

    # 5. SPF authentication failure
    if evaluation["spf_auth_failures"]:
        fail_desc = ", ".join(
            f"{f['domain'] or 'unknown'}={f['result'] or 'unknown'}"
            for f in evaluation["spf_auth_failures"]
        )
        has_explicit_fail = any(
            (f.get("result") or "") in _SPF_FAILURE_RESULTS
            for f in evaluation["spf_auth_failures"]
        )
        if has_explicit_fail or evaluated_spf != _PASS_RESULT:
            add_issue(
                "SPF Authentication Failure",
                "Medium",
                f"SPF authentication did not pass ({fail_desc}).",
                "Investigate why the sending source failed SPF authentication; do not alter SPF records until verified.",
            )
    elif not spf_entries and evaluated_spf == "fail":
        add_issue(
            "SPF Authentication Failure",
            "Medium",
            "Provider reported SPF failure without detailed auth_results/spf entries.",
            "Investigate the sending source and check whether SPF authentication data was omitted.",
        )

    # 6. SPF alignment failure
    if evaluation["spf_alignment_failures"] and not evaluation["spf_aligned_pass"]:
        align_desc = ", ".join(
            f"{f['domain'] or 'unknown'} ({f['alignment']['reason']})"
            for f in evaluation["spf_alignment_failures"]
        )
        add_issue(
            "SPF Alignment Failure",
            "Medium",
            f"SPF passed authentication but did not align with Header From '{header_from}': {align_desc}",
            "Confirm whether the envelope domain is expected for this sender and review alignment configuration.",
        )

    # 7. DKIM authentication failure
    dkim_any_pass = any(e.get("result") == _PASS_RESULT for e in dkim_entries)
    if evaluation["dkim_auth_failures"] and (
        not dkim_any_pass
        or any((f.get("result") or "") in _DKIM_FAILURE_RESULTS for f in evaluation["dkim_auth_failures"])
    ):
        fail_desc = ", ".join(
            f"{f['domain'] or 'unknown'}"
            + (f"/{f['selector']}" if f.get("selector") else "")
            + f"={f['result'] or 'unknown'}"
            for f in evaluation["dkim_auth_failures"]
        )
        add_issue(
            "DKIM Authentication Failure",
            "Medium",
            f"DKIM authentication did not pass ({fail_desc}).",
            "Review DKIM signing status and selector configuration for this sending source.",
        )
    elif not dkim_entries and evaluated_dkim == "fail":
        add_issue(
            "DKIM Authentication Failure",
            "Medium" if reported_dmarc == "fail" else "Low",
            "No DKIM signature/authentication result was reported and evaluated DKIM result is fail.",
            "Confirm whether this sending source is expected to sign outbound mail with DKIM.",
        )

    # 8. DKIM alignment failure (only when no DKIM signature passed with alignment)
    if evaluation["dkim_alignment_failures"] and not evaluation["dkim_aligned_pass"]:
        align_desc = ", ".join(
            f"{f['domain'] or 'unknown'}"
            + (f"/{f['selector']}" if f.get("selector") else "")
            + f" ({f['alignment']['reason']})"
            for f in evaluation["dkim_alignment_failures"]
        )
        add_issue(
            "DKIM Alignment Failure",
            "Medium",
            f"DKIM passed authentication but did not align with Header From '{header_from}': {align_desc}",
            "Verify the signing domain (d=) used by this sender relative to the Header From domain.",
        )

    # 9. Unexpected / secondary non-aligned authenticated domains
    unexpected_reasons: List[str] = []
    all_psl_limited = True
    for spf_e in spf_entries:
        is_unexp, reason, psl_limited = _is_unexpected_domain(
            spf_e.get("domain"), header_from, monitored_domain, psl_resolver
        )
        if is_unexp:
            unexpected_reasons.append(f"SPF: {reason}")
            all_psl_limited = all_psl_limited and psl_limited
    for dkim_e in dkim_entries:
        is_unexp, reason, psl_limited = _is_unexpected_domain(
            dkim_e.get("domain"), header_from, monitored_domain, psl_resolver
        )
        if is_unexp:
            unexpected_reasons.append(f"DKIM: {reason}")
            all_psl_limited = all_psl_limited and psl_limited

    if unexpected_reasons:
        # On a passing record with aligned primary authentication (e.g. a secondary
        # relay/ESP signature), keep severity Low for verification.
        if reported_dmarc == "pass":
            unexp_sev = "Low"
            unexp_action = "Confirm this secondary authenticated domain belongs to an authorised mail service for this sender."
        elif all_psl_limited:
            unexp_sev = "Low"
            unexp_action = "Verify whether this authenticated domain is legitimately associated with this sender."
        else:
            unexp_sev = "Medium"
            unexp_action = "Verify whether these authenticated domains are legitimately associated with this sender."
        add_issue(
            "Unexpected Authenticated Domain",
            unexp_sev,
            " ".join(dict.fromkeys(unexpected_reasons)),
            unexp_action,
        )

    issue_types = [i["issue_type"] for i in issues]
    highest_severity = "None"
    for item in issues:
        if _SEVERITY_RANK.get(item["severity"], 0) > _SEVERITY_RANK.get(highest_severity, 0):
            highest_severity = item["severity"]

    is_unrecognised = reported_dmarc == "fail" or disposition in {"quarantine", "reject"}
    if highest_severity in {"High", "Medium"}:
        issue_status = "open"
    elif highest_severity == "Low":
        issue_status = "monitor"
    else:
        issue_status = "no_issue"

    issue_id = generate_stable_issue_id(customer_key, monitored_domain, source_ip, issue_types)

    # Build concise, deduplicated action and notes strings.
    actions = list(dict.fromkeys(i["action"] for i in issues if i["action"]))
    notes = list(dict.fromkeys(i["reason"] for i in issues if i["reason"]))
    if evaluation.get("discrepancy_reason") and evaluation["discrepancy_reason"] not in notes:
        notes.append(evaluation["discrepancy_reason"])

    # Populate failure_reason only when a failure/discrepancy actually occurred.
    failure_reasons: List[str] = []
    if reported_dmarc != "pass":
        failure_reasons.append(evaluation["independent_reason"])
    if evaluation.get("discrepancy") and evaluation.get("discrepancy_reason"):
        failure_reasons.append(evaluation["discrepancy_reason"])
    if reported_dmarc != "pass":
        for i in issues:
            if i["issue_type"] in {
                "SPF Authentication Failure",
                "SPF Alignment Failure",
                "DKIM Authentication Failure",
                "DKIM Alignment Failure",
            }:
                failure_reasons.append(i["reason"])

    return {
        "issue_id": issue_id,
        "issues": issues,
        "issue_types": issue_types,
        "severity": highest_severity,
        "issue_status": issue_status,
        "is_unrecognised_source": is_unrecognised,
        "recommended_action": " | ".join(actions),
        "investigation_notes": " | ".join(notes),
        "failure_reason": " | ".join(dict.fromkeys(failure_reasons)),
    }


# ---------------------------------------------------------------------------
# Report Analysis (one row per original XML <record>)
# ---------------------------------------------------------------------------
def analyse_dmarc_reports(
    parsed_reports: Sequence[Dict[str, Any]],
    customer: Optional[str] = None,
    customer_id: Optional[str] = None,
    psl_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Analyse one or more parsed DMARC reports into consolidated record rows.

    Duplicate reports sharing the same (org_name, domain, report_id) within the
    batch are excluded from rows and totals and listed in 'duplicate_reports'.
    """
    psl_resolver = build_psl_resolver(psl_file)
    processing_timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    seen_report_keys: Dict[Tuple[str, str, str], str] = {}
    duplicate_reports: List[Dict[str, Any]] = []
    analysed_reports: List[Dict[str, Any]] = []
    consolidated_rows: List[Dict[str, Any]] = []
    batch_warnings: List[str] = []

    batch_total_emails = 0
    batch_pass_emails = 0
    batch_fail_emails = 0
    batch_unknown_emails = 0
    batch_unique_ips: set[str] = set()
    batch_issue_records = 0

    for report in parsed_reports:
        metadata = report.get("metadata", {})
        policy = metadata.get("policy_published", {})
        org_name = metadata.get("org_name") or "unknown"
        org_email = metadata.get("email") or ""
        domain = normalise_domain(policy.get("domain"))
        report_id = metadata.get("report_id") or "unknown"
        source_file = report.get("source_file", "unknown")

        rep_key = make_report_key(metadata.get("org_name"), domain, metadata.get("report_id"))
        if all(rep_key):
            if rep_key in seen_report_keys:
                duplicate_reports.append(
                    {
                        "source_file": source_file,
                        "duplicate_of": seen_report_keys[rep_key],
                        "org_name": org_name,
                        "domain": domain,
                        "report_id": report_id,
                    }
                )
                LOGGER.warning(
                    "Skipping duplicate report '%s' (org=%s, domain=%s, report_id=%s); "
                    "already processed from '%s'.",
                    source_file,
                    org_name,
                    domain,
                    report_id,
                    seen_report_keys[rep_key],
                )
                continue
            seen_report_keys[rep_key] = source_file
        else:
            batch_warnings.append(
                f"Report '{source_file}' is missing key fields required for full duplicate detection."
            )

        resolved_cust_id, resolved_cust_name = resolve_customer_identity(
            domain,
            explicit_customer_name=customer,
            explicit_customer_id=customer_id,
        )
        stable_customer_key = resolved_cust_id or resolved_cust_name or domain or "unknown"
        batch_warnings.extend(f"[{source_file}] {w}" for w in report.get("warnings", []))

        records = report.get("records", [])

        # Pass 1: evaluate every record and compute report-level & per-IP stats
        # strictly from email <count> values.
        evaluated_items: List[Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]] = []
        rep_total_emails = 0
        rep_pass_emails = 0
        rep_fail_emails = 0
        rep_unknown_emails = 0
        rep_ips: set[str] = set()
        rep_source_stats: Dict[str, Dict[str, Any]] = defaultdict(
            lambda: {
                "total": 0,
                "passed": 0,
                "failed": 0,
                "unknown": 0,
                "has_pass": False,
                "has_fail": False,
            }
        )

        for rec in records:
            evaluation = evaluate_record_authentication(rec, policy, psl_resolver)
            issue_info = _detect_issues_for_record(
                customer_key=stable_customer_key,
                monitored_domain=domain or "unknown",
                record=rec,
                evaluation=evaluation,
                psl_resolver=psl_resolver,
            )
            evaluated_items.append((rec, evaluation, issue_info))

            count = rec.get("count", 0)
            source_ip = rec.get("source_ip") or "unknown"
            reported_dmarc = evaluation["reported_dmarc"]

            rep_total_emails += count
            rep_ips.add(source_ip)
            ip_st = rep_source_stats[source_ip]
            ip_st["total"] += count

            if reported_dmarc == "pass":
                rep_pass_emails += count
                ip_st["passed"] += count
                ip_st["has_pass"] = True
            elif reported_dmarc == "fail":
                rep_fail_emails += count
                ip_st["failed"] += count
                ip_st["has_fail"] = True
            else:
                rep_unknown_emails += count
                ip_st["unknown"] += count

        rep_pass_pct = format_percentage(rep_pass_emails, rep_total_emails)
        rep_fail_pct = format_percentage(rep_fail_emails, rep_total_emails)
        rep_xml_records = len(records)
        rep_unique_ips = len(rep_ips)

        batch_total_emails += rep_total_emails
        batch_pass_emails += rep_pass_emails
        batch_fail_emails += rep_fail_emails
        batch_unknown_emails += rep_unknown_emails
        batch_unique_ips.update(rep_ips)

        # Pass 2: assemble one consolidated CSV row per original <record>.
        for rec, evaluation, issue_info in evaluated_items:
            source_ip = rec.get("source_ip") or "unknown"
            ip_st = rep_source_stats[source_ip]
            src_pass_pct = format_percentage(ip_st["passed"], ip_st["total"])
            reported_dmarc = evaluation["reported_dmarc"]

            if ip_st["has_pass"] and ip_st["has_fail"]:
                source_status = "mixed"
            elif reported_dmarc == "pass":
                source_status = "passing"
            elif reported_dmarc == "fail":
                source_status = "failing_unrecognised"
            else:
                source_status = "unknown"

            spf_evals = evaluation["spf_evaluations"]
            dkim_evals = evaluation["dkim_evaluations"]

            spf_domains = [e["domain"] for e in spf_evals if e.get("domain")]
            spf_results = [e["result"] or "unknown" for e in spf_evals]
            spf_alignments = [e["alignment"] for e in spf_evals]
            spf_scopes = [e["scope"] or "" for e in spf_evals]

            dkim_domains = [e["domain"] for e in dkim_evals if e.get("domain")]
            dkim_selectors = [e["selector"] for e in dkim_evals if e.get("selector")]
            dkim_results = [e["result"] or "unknown" for e in dkim_evals]
            dkim_alignments = [e["alignment"] for e in dkim_evals]
            dkim_all_payload = [
                {
                    "domain": e["domain"],
                    "selector": e["selector"],
                    "result": e["result"],
                    "human_result": e["human_result"],
                    "alignment": e["alignment"],
                }
                for e in dkim_evals
            ]

            raw_reasons = rec.get("policy_evaluated", {}).get("reasons", [])
            disposition_reason_str = (
                json.dumps(raw_reasons, ensure_ascii=False) if raw_reasons else ""
            )

            # Include full reporter_errors context if the report carried any.
            inv_notes = issue_info["investigation_notes"]
            if metadata.get("reporter_errors"):
                rep_err_note = "Reporter errors: " + "; ".join(metadata["reporter_errors"])
                inv_notes = f"{inv_notes} | {rep_err_note}" if inv_notes else rep_err_note

            if issue_info["issue_types"]:
                batch_issue_records += 1

            issue_type_cell = (
                json.dumps(issue_info["issue_types"], ensure_ascii=False)
                if issue_info["issue_types"]
                else ""
            )

            # Prefer independent evaluation from auth_results when definitive;
            # fall back to provider-reported pass/fail if relaxed alignment could
            # not be independently verified without an offline Public Suffix List.
            if evaluation["independent_dmarc"] in {"pass", "fail"}:
                overall_dmarc_result = evaluation["independent_dmarc"]
            elif reported_dmarc in {"pass", "fail"}:
                overall_dmarc_result = reported_dmarc
            else:
                overall_dmarc_result = evaluation["independent_dmarc"]

            # Lowercase severity for consistent CSV filtering (blank when no issue).
            severity_value = (
                "" if issue_info["severity"] == "None" else issue_info["severity"].lower()
            )

            # Build the 12-column row matching CONSOLIDATED_CSV_COLUMNS.
            row: Dict[str, Any] = {
                "issue_id": issue_info["issue_id"],
                "email_date": format_report_date(metadata.get("begin"), metadata.get("end")),
                "ip": source_ip,
                "domain": domain or "unknown",
                "reporting_organisation": org_name,
                "emails_count": rec.get("count", 0),
                "dmarc_policy": policy.get("p") or "unknown",
                "spf_result": _format_auth_result_summary(spf_results, default="none"),
                "dkim_result": _format_auth_result_summary(dkim_results, default="none"),
                "dmarc_result": overall_dmarc_result,
                "recommended_action": _csv_safe_text(issue_info["recommended_action"]),
                "severity": severity_value,
            }
            consolidated_rows.append(row)

        analysed_reports.append(
            {
                "source_file": source_file,
                "customer_id": resolved_cust_id,
                "customer_name": resolved_cust_name,
                "domain": domain or "unknown",
                "org_name": org_name,
                "org_email": org_email,
                "report_id": report_id,
                "reporting_period": metadata.get("reporting_period") or "unknown",
                "total_email_count": rep_total_emails,
                "dmarc_pass_count": rep_pass_emails,
                "dmarc_fail_count": rep_fail_emails,
                "dmarc_unknown_count": rep_unknown_emails,
                "pass_percentage": rep_pass_pct,
                "fail_percentage": rep_fail_pct,
                "unique_source_ip_count": rep_unique_ips,
                "xml_record_count": rep_xml_records,
            }
        )

    batch_pass_pct = format_percentage(batch_pass_emails, batch_total_emails)
    batch_fail_pct = format_percentage(batch_fail_emails, batch_total_emails)

    if len(analysed_reports) == 1:
        single = analysed_reports[0]
        summary_cust_id = single["customer_id"]
        summary_cust_name = single["customer_name"]
        summary_domain = single["domain"]
        summary_org = single["org_name"]
        summary_report_id = single["report_id"]
        summary_period = single["reporting_period"]
    else:
        summary_cust_id = ", ".join(sorted({r["customer_id"] for r in analysed_reports if r["customer_id"]}))
        summary_cust_name = ", ".join(sorted({r["customer_name"] for r in analysed_reports}))
        summary_domain = ", ".join(sorted({r["domain"] for r in analysed_reports}))
        summary_org = ", ".join(sorted({r["org_name"] for r in analysed_reports}))
        summary_report_id = ", ".join(r["report_id"] for r in analysed_reports)
        summary_period = "; ".join(dict.fromkeys(r["reporting_period"] for r in analysed_reports))

    summary = {
        "customer_id": summary_cust_id,
        "customer_name": summary_cust_name,
        "monitored_domain": summary_domain,
        "reporting_organisation": summary_org,
        "report_id": summary_report_id,
        "reporting_period": summary_period,
        "total_email_count": batch_total_emails,
        "dmarc_pass_count": batch_pass_emails,
        "dmarc_fail_count": batch_fail_emails,
        "dmarc_unknown_count": batch_unknown_emails,
        "pass_percentage": batch_pass_pct,
        "fail_percentage": batch_fail_pct,
        "unique_source_ip_count": len(batch_unique_ips),
        "xml_record_count": len(consolidated_rows),
        "records_with_issues": batch_issue_records,
        "reports_processed": len(analysed_reports),
        "duplicate_reports_skipped": len(duplicate_reports),
        "psl_resolver_source": psl_resolver.source,
        "psl_available": psl_resolver.available,
        "safe_xml_backend": "defusedxml" if HAS_DEFUSEDXML else "stdlib-xml-with-dtd-guard",
        "processing_timestamp": processing_timestamp,
    }

    return {
        "summary": summary,
        "reports": analysed_reports,
        "duplicate_reports": duplicate_reports,
        "rows": consolidated_rows,
        "warnings": batch_warnings,
    }


def analyse_dmarc_report(
    parsed_report: Dict[str, Any],
    customer: Optional[str] = None,
    customer_id: Optional[str] = None,
    psl_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """Analyse a single parsed DMARC report dict into consolidated rows."""
    return analyse_dmarc_reports(
        [parsed_report],
        customer=customer,
        customer_id=customer_id,
        psl_file=psl_file,
    )


# ---------------------------------------------------------------------------
# Consolidated CSV Generation (single output file only)
# ---------------------------------------------------------------------------
def generate_output(
    analysis_result: Dict[str, Any],
    output_directory: Path | str = "output",
) -> str:
    """Write ONLY the consolidated dmarc_analysis_report.csv (UTF-8 with BOM).

    Uses 'utf-8-sig' so Microsoft Excel detects UTF-8 cleanly and
    csv.QUOTE_MINIMAL so commas, quotes, and JSON cells are escaped per RFC 4180.
    """
    out_dir = Path(output_directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / CONSOLIDATED_CSV_FILENAME

    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=CONSOLIDATED_CSV_COLUMNS,
            quoting=csv.QUOTE_MINIMAL,
            extrasaction="ignore",
        )
        writer.writeheader()
        for row in analysis_result["rows"]:
            writer.writerow(row)

    return str(csv_path)


# ---------------------------------------------------------------------------
# Console Output
# ---------------------------------------------------------------------------
def print_console_report(
    analysis_result: Dict[str, Any],
    output_csv_path: str,
    extraction_info: Optional[Dict[str, Any]] = None,
) -> None:
    """Print a readable summary of the consolidated DMARC analysis."""
    s = analysis_result["summary"]

    print("=" * 48)
    print("             DMARC REPORT ANALYSER")
    print("=" * 48)
    print()
    if s.get("customer_id"):
        print(f"Customer ID: {s['customer_id']}")
    print(f"Customer: {s['customer_name']}")
    print(f"Domain: {s['monitored_domain']}")
    print(f"Reporting Organisation: {s['reporting_organisation']}")
    print(f"Report ID: {s['report_id']}")
    print(f"Reporting Period: {s['reporting_period']}")
    if extraction_info and extraction_info.get("input_format") == ".zip":
        print(
            f"ZIP Contents: {extraction_info['xml_files_found']} XML file(s) found, "
            f"{extraction_info['valid_reports_parsed']} valid report(s) parsed, "
            f"{len(extraction_info['ignored_files'])} non-XML file(s) ignored"
        )
    if s.get("duplicate_reports_skipped", 0) > 0:
        print(f"Duplicate Reports Skipped: {s['duplicate_reports_skipped']}")
    if not s.get("psl_available", False):
        print(
            "Alignment Note: Offline Public Suffix List not available; "
            "relaxed matching only confirms exact domain matches without guessing."
        )
    print()

    print("REPORT SUMMARY")
    print("-" * 48)
    print(f"Total Emails: {s['total_email_count']}")
    print(f"DMARC Passed: {s['dmarc_pass_count']}")
    print(f"DMARC Failed: {s['dmarc_fail_count']}")
    if s.get("dmarc_unknown_count", 0) > 0:
        print(f"DMARC Unknown: {s['dmarc_unknown_count']}")
    print(f"Pass Rate: {format_pct_display(s['pass_percentage'])}")
    print(f"Fail Rate: {format_pct_display(s['fail_percentage'])}")
    print(f"Unique Sending IPs: {s['unique_source_ip_count']}")
    print(f"XML Records (CSV Rows): {s['xml_record_count']}")
    print(f"Records with Issues: {s['records_with_issues']}")
    print()

    print("XML RECORDS")
    print("-" * 48)
    print(f"{'IP Address':<20} {'Emails':<8} {'SPF':<14} {'DKIM':<18} {'DMARC':<10} {'Severity'}")
    for row in analysis_result["rows"]:
        print(
            f"{row['ip']:<20} {row['emails_count']:<8} {row['spf_result']:<14} "
            f"{row['dkim_result']:<18} {row['dmarc_result'].upper():<10} {row['severity'] or 'none'}"
        )
    print()

    issue_rows = [r for r in analysis_result["rows"] if r["issue_id"]]
    print("ISSUES IDENTIFIED")
    print("-" * 48)
    if not issue_rows:
        print("No issues identified.")
    else:
        for row in issue_rows:
            print(
                f"[{row['issue_id']}] IP: {row['ip']} | Emails: {row['emails_count']} "
                f"| DMARC: {row['dmarc_result']} | Severity: {row['severity']}"
            )
            print(f"Action: {row['recommended_action']}")
            print()

    if extraction_info and extraction_info.get("errors"):
        print("PROCESSING ERRORS / SKIPPED ITEMS")
        print("-" * 48)
        for err in extraction_info["errors"]:
            print(f"- {err}")
        print()

    print("OUTPUT FILE")
    print("-" * 48)
    print(output_csv_path)


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser with usage examples."""
    epilog = (
        "Examples:\n"
        "  python main.py reports/dmarcfile.xml\n"
        "  python main.py reports/sample.zip\n"
        "  python main.py reports/sample.xml.gz\n"
        '  python main.py reports/dmarcfile.xml --customer-id "CUST-001" --customer "GorillaHub"\n'
        "  python main.py reports/dmarcfile.xml --output output\n"
        "  python main.py reports/dmarcfile.xml --psl-file public_suffix_list.dat\n"
    )
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Local DMARC Aggregate Report Parser and Analyser (.xml, .zip, .gz).",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "input_file",
        help="Path to the DMARC aggregate report file (.xml, .zip, or .gz).",
    )
    parser.add_argument(
        "--customer",
        "--customer-name",
        dest="customer",
        default=None,
        help="Optional customer name override (defaults to the monitored domain).",
    )
    parser.add_argument(
        "--customer-id",
        dest="customer_id",
        default=None,
        help="Optional customer ID used for identification and stable issue IDs.",
    )
    parser.add_argument(
        "--output",
        default="output",
        help="Directory where dmarc_analysis_report.csv will be written (default: output).",
    )
    parser.add_argument(
        "--psl-file",
        default=None,
        help="Optional path to a local Public Suffix List file for offline relaxed alignment.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    return parser


def configure_logging(verbose: bool = False) -> None:
    """Configure standard logging to stderr."""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point. Returns process exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    configure_logging(verbose=args.verbose)

    try:
        parsed_bundle = parse_dmarc_reports(args.input_file)
    except (FileNotFoundError, UnsupportedFileError, SecurityLimitError, InvalidReportError, DMARCError) as exc:
        LOGGER.error("%s", exc)
        return 1
    except OSError as exc:
        LOGGER.error("Unable to read input file '%s': %s", args.input_file, exc)
        return 1

    if not parsed_bundle["reports"]:
        LOGGER.error(
            "No valid DMARC aggregate XML reports could be parsed from '%s'.",
            args.input_file,
        )
        for err in parsed_bundle["errors"]:
            LOGGER.error("  - %s", err)
        return 1

    psl_path = Path(args.psl_file) if args.psl_file else None
    analysis = analyse_dmarc_reports(
        parsed_bundle["reports"],
        customer=args.customer,
        customer_id=args.customer_id,
        psl_file=psl_path,
    )

    try:
        output_csv = generate_output(analysis, output_directory=args.output)
    except OSError as exc:
        LOGGER.error("Failed to write output CSV to '%s': %s", args.output, exc)
        return 1

    print_console_report(analysis, output_csv, extraction_info=parsed_bundle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
