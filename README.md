# GOS DMARC Report Parser & Analyser

A lightweight, self-contained **Python** utility that parses, validates, evaluates, and analyses DMARC aggregate reports locally — with **zero third-party dependencies** and **no internet access required**.

Built to run standalone today and structured for easy integration into future automation workflows (such as **n8n** IMAP ingestion + Google Sheets / ticketing).

---

## Features

- **Single-file architecture** — everything lives in `main.py` using only the Python standard library.
- **Multiple input formats** — supports `.xml`, `.zip` (multiple XML reports; safely ignores non-XML entries), and `.gz`.
- **Namespace-safe & resilient XML parsing** — handles XML namespaces, skips corrupted/encrypted ZIP entries without stopping valid reports, and logs every issue clearly.
- **Accurate DMARC evaluation** — keeps provider-reported (`policy_evaluated`) and independent (`auth_results`) outcomes distinct, enforces strict (`s`) and relaxed (`r`) alignment without guessing public suffixes, and supports offline Public Suffix List (PSL) lookup.
- **Duplicate report protection** — deduplicates reports within the same batch using `(org_name, domain, report_id)`.
- **Single consolidated CSV output** — generates `output/dmarc_analysis_report.csv` encoded in UTF-8 with BOM (`utf-8-sig`) for clean Microsoft Excel and Google Sheets import.
- **Stable Issue IDs** — deterministic `DMARC-XXXXXXXXXXXX` identifiers (SHA-256) keyed on customer, domain, source IP, and issue types so recurring issues stay consistent across reports.
- **Security hardening** — validates extensions/paths, enforces archive size and compression-ratio limits (ZIP-bomb protection), rejects `DOCTYPE`/`ENTITY` declarations (XXE protection, including UTF-16/UTF-32 BOM inputs), neutralises spreadsheet formula injection, and uses `defusedxml` automatically if installed.

---

## Requirements

- **Python 3.10+** (standard library only — no `pip install` needed).
- Optional (for enhanced offline functionality):
  - A local [Public Suffix List](https://publicsuffix.org/) file passed via `--psl-file`, or an offline PSL package (`publicsuffixlist`, `publicsuffix2`, or `tldextract`).
  - `defusedxml` (used automatically when present; built-in DTD/ENTITY guard is active otherwise).

---

## Quick Start

```bash
# Parse a single XML report
python main.py reports/sample.xml

# Parse a ZIP archive containing one or more XML reports
python main.py reports/reports.zip

# Parse a GZIP-compressed XML report
python main.py reports/sample.xml.gz

# Specify customer details and custom output directory
python main.py reports/sample.xml --customer-id "CUST-001" --customer "Example Corp" --output output

# Enable offline relaxed subdomain alignment with a local PSL file
python main.py reports/sample.xml --psl-file public_suffix_list.dat

# Enable verbose debug logging
python main.py reports/sample.xml --verbose
```

### CLI Options

| Flag | Description |
| :--- | :--- |
| `--customer` / `--customer-name` | Optional customer name override (defaults to the monitored domain). |
| `--customer-id` | Optional customer ID used for identification and stable `issue_id` generation. |
| `--output` | Output directory for `dmarc_analysis_report.csv` (default: `output`). |
| `--psl-file` | Path to a local Public Suffix List file for offline relaxed alignment. |
| `--verbose` | Enables verbose `DEBUG` logging to stderr. |

---

## Output Schema (`output/dmarc_analysis_report.csv`)

One row is written per original `<record>` element from the parsed DMARC XML report(s):

| # | Column | Description |
| :---: | :--- | :--- |
| 1 | `issue_id` | Deterministic `DMARC-XXXXXXXXXXXX` ID based on customer, domain, IP, and issue types (blank if no issue). |
| 2 | `email_date` | Report UTC date in `YYYY-MM-DD` format (derived from `date_range/begin`, falling back to `end`). |
| 3 | `ip` | Source IP address from `<row>/<source_ip>`. |
| 4 | `domain` | Monitored customer domain from `<policy_published>/<domain>`. |
| 5 | `reporting_organisation` | Mail provider that generated the report (`<report_metadata>/<org_name>`). |
| 6 | `emails_count` | Number of emails represented by this record (`<row>/<count>`). |
| 7 | `dmarc_policy` | Published DMARC policy: `none`, `quarantine`, or `reject`. |
| 8 | `spf_result` | Plain SPF auth status (`pass`, `fail`, `softfail`, `none`, etc.). |
| 9 | `dkim_result` | Plain DKIM auth status (`pass`, `fail`, `none`, etc.). |
| 10 | `dmarc_result` | Overall DMARC evaluation: `pass`, `fail` (or `indeterminate` if unverifiable). |
| 11 | `recommended_action` | Neutral investigation guidance (blank if no issue). |
| 12 | `severity` | Highest issue priority on the record: `high`, `medium`, `low` (blank if no issue). |

### Illustrative Example Output

```csv
issue_id,email_date,ip,domain,reporting_organisation,emails_count,dmarc_policy,spf_result,dkim_result,dmarc_result,recommended_action,severity
,2026-01-15,192.0.2.10,example.com,google.com,5,quarantine,pass,pass,pass,,
DMARC-A1B2C3D4E5F6,2026-01-15,198.51.100.77,example.com,google.com,2,quarantine,softfail,none,fail,Investigate the sending source to confirm whether it is an authorised service before changing any DNS or email policy. | ...,high
```

*(Example uses RFC 5737 documentation IPs and placeholder domain.)*

---

## How `dmarc_result` & Alignment Work

```mermaid
flowchart TD
    A["XML record: header_from, auth_results, policy_evaluated"] --> B["Check every SPF (aspf) & DKIM (adkim) entry"]
    B --> C{"Any SPF OR DKIM entry passed AND aligned?"}
    C -- Yes --> P["dmarc_result = pass"]
    C -- No --> D{"Missing data OR relaxed subdomain without PSL?"}
    D -- No --> F["dmarc_result = fail"]
    D -- Yes --> E{"Provider policy_evaluated definitive?"}
    E -- Yes --> R["Fallback to reported pass/fail"]
    E -- No --> I["dmarc_result = indeterminate"]
```

- **Exact match** (`auth_domain == header_from`) → `aligned` in both strict (`s`) and relaxed (`r`) modes.
- **Strict mode (`s`) mismatch** → `not_aligned`.
- **Relaxed mode (`r`) mismatch** → compares organisational domains via offline PSL when available; otherwise returns `indeterminate` (never guesses the last two labels).
- **Multiple signatures** → only **one** aligned passing SPF or DKIM entry is required to pass DMARC. Extra unaligned ESP co-signatures do not cause DMARC to fail.
- **Discrepancies** → if the independent calculation disagrees with the reporting provider's `policy_evaluated`, an `Evaluation Discrepancy` (`low` severity) is flagged without overwriting either result.

---

## Issue Severity Classification

- **`high`** — DMARC authentication failures, `reject` disposition, or `quarantine` disposition on a failing record.
- **`medium`** — SPF/DKIM authentication or alignment failures, or unaligned authenticated domains on failing records.
- **`low`** — Incomplete XML fields, reporting discrepancies, PSL-limited alignment verification, or secondary unaligned domains on passing records.

> Unrecognised source IPs are **never** automatically labelled as malicious, and the tool never recommends altering SPF/DNS records without investigation.

---

## Library API (for Future n8n / Automation Integration)

Core functions in `main.py` are decoupled from the CLI and return structured Python dictionaries:

```python
from main import (
    parse_dmarc_report,
    parse_dmarc_reports,
    parse_dmarc_report_bytes,
    analyse_dmarc_report,
    analyse_dmarc_reports,
    generate_output,
)
```

- `CUSTOMER_DOMAIN_MAP` in `main.py` provides an empty placeholder mapping for future automatic customer identification by domain.

---

## Safety & Scope

This is strictly a local, offline analysis tool:
- Makes **no** network requests.
- Does **not** modify DNS records or send emails.
- Does **not** store real report data in version control (`reports/` and `output/` are gitignored).
