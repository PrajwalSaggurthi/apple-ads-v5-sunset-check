#!/usr/bin/env python3
"""Read-only scanner for deprecated Apple Ads Campaign Management API v5 usage."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "dist",
    "build",
    "__pycache__",
})

MAX_FILE_BYTES = 2 * 1024 * 1024
BINARY_SNIFF_BYTES = 8192

DEADLINE_TEXT = "Apple sunsets the Campaign Management API on 26 January 2027."
FULL_KIT_URL = "https://payhip.com/b/e75Lf"
FULL_KIT_NOTICE = (
    "All 73 v5 endpoints mapped to the Platform API, plus Selector and report "
    "translators and a rate-limit-aware client: " + FULL_KIT_URL
)

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

CODE_EXTENSIONS = frozenset({
    ".py",
    ".js",
    ".ts",
    ".mjs",
    ".cjs",
    ".java",
    ".kt",
    ".swift",
    ".go",
    ".rb",
    ".php",
    ".cs",
})

FIELD_RENAMES: dict[str, str] = {
    "adamId": "promotedObjectId",
    "countriesOrRegions": "targeting.countryOrRegion",
    "dailyBudgetAmount": "dailyBudget.value",
    "servingStatus": "systemStatus",
    "servingStateReasons": "systemStatusReasons",
    "supplySources": "targeting.supplySource / targeting.supplyPlacement",
    "defaultBidAmount": "bidStrategy",
    "targetingDimensions": "targeting",
    "locInvoiceDetails": "invoiceDetail",
    "budgetOrders": "sharedBudgets",
    "biddingStrategy": "bidStrategy",
    "targetCpa": "bidStrategy",
    "cpaGoal": "deprecated cpaCap (use bidStrategy MAX_CONVERSIONS)",
    "bidAmount": "bid",
    "budgetAmount": "removed or changed: check docs",
    "adChannelType": "removed or changed: check docs",
}

_V5_BASE_URL_RE = re.compile(r"api\.searchads\.apple\.com(?:/api/v\d+)?", re.IGNORECASE)
_SELECTOR_KEY_RE = re.compile(r"\b(?:conditions|orderBy|sortOrder)\b")
_SELECTOR_QUOTED_ENUM_RE = re.compile(r"""["'](?:ASCENDING|DESCENDING|STARTSWITH|ENDSWITH)["']""")
_LEGACY_FIELD_RE = re.compile(
    r"\b(" + "|".join(re.escape(k) for k in FIELD_RENAMES) + r")\b"
)
_LEGACY_REPORT_RE = re.compile(
    r"\b(?:returnRowTotals|returnGrandTotals|returnRecordsWithNoMetrics|reportingDataResponse|grandTotals)\b"
    r"|/reports/campaigns"
)
_LEGACY_RESPONSE_RE = re.compile(
    r"""\["data"\]|\['data'\]|\.data\["pagination"\]|\.data\b|\b(?:totalResults|startIndex|itemsPerPage|messageCode)\b"""
)


def _safe(text: str) -> str:
    """Sanitize paths or strings for safe terminal output by escaping control chars."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code < 32 or code == 127:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _iter_regular_files(root: Path) -> list[Path]:
    """Walk root without following symlinks, skipping excluded directories."""
    files: list[Path] = []
    try:
        st = os.lstat(root)
    except OSError:
        return files

    if stat.S_ISLNK(st.st_mode):
        return files
    if stat.S_ISREG(st.st_mode):
        return [root]
    if not stat.S_ISDIR(st.st_mode):
        return files

    stack = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                sorted_entries = sorted(entries, key=lambda e: e.name)
        except OSError:
            continue

        for entry in sorted_entries:
            try:
                est = os.lstat(entry.path)
            except OSError:
                continue
            if stat.S_ISLNK(est.st_mode):
                continue
            if stat.S_ISDIR(est.st_mode):
                if entry.name not in SKIP_DIRS:
                    stack.append(Path(entry.path))
            elif stat.S_ISREG(est.st_mode):
                files.append(Path(entry.path))

    files.sort(key=lambda p: str(p))
    return files


def _read_text_file(path: Path) -> str | None:
    """Safely read a regular non-binary file up to MAX_FILE_BYTES."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    if st.st_size > MAX_FILE_BYTES:
        return None

    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None

    if len(raw) > MAX_FILE_BYTES:
        return None
    if b"\x00" in raw[:BINARY_SNIFF_BYTES]:
        return None

    return raw.decode("utf-8", errors="replace")


def scan_text(text: str, path_str: str, ext: str) -> list[dict[str, Any]]:
    """Scan decoded file contents and return finding dicts without matched line content."""
    lines = text.splitlines()
    v5_url_lines: set[int] = set()
    for idx, line in enumerate(lines, start=1):
        if _V5_BASE_URL_RE.search(line):
            v5_url_lines.add(idx)

    has_v5_url = bool(v5_url_lines)
    is_apple_file = has_v5_url or ("searchads" in text.lower())
    is_code_file = ext.lower() in CODE_EXTENSIONS

    findings: list[dict[str, Any]] = []
    safe_path = _safe(path_str)

    for idx, line in enumerate(lines, start=1):
        if idx in v5_url_lines:
            findings.append({
                "path": safe_path,
                "line": idx,
                "severity": "high",
                "rule": "ASA_V5_BASE_URL",
                "message": "Deprecated Search Ads Campaign Management API host (api.searchads.apple.com) referenced.",
                "fix": "Migrate endpoints to https://api.ads.apple.com/v1 using the Apple Ads Platform API.",
            })

        line_lower = line.lower()
        if ("x-ap-context" in line_lower and "orgId" in line) or (has_v5_url and "orgId=" in line):
            findings.append({
                "path": safe_path,
                "line": idx,
                "severity": "high",
                "rule": "ASA_ORGID_CONTEXT",
                "message": "Legacy X-AP-Context orgId header usage detected.",
                "fix": (
                    "Use X-AP-Context: adAccountId=<id> for ad-account-scoped calls "
                    "(discover adAccountId via GET /v1/acls; omit on /v1/me, /v1/acls, "
                    "/v1/orgs/{id}, /v1/advertiser-resources, POST /v1/ad-accounts)."
                ),
            })

        if not is_apple_file:
            continue

        if _SELECTOR_KEY_RE.search(line) or _SELECTOR_QUOTED_ENUM_RE.search(line):
            findings.append({
                "path": safe_path,
                "line": idx,
                "severity": "medium",
                "rule": "ASA_SELECTOR_BODY",
                "message": "Legacy v5 Selector construct (conditions/orderBy/sortOrder/operator enum) detected.",
                "fix": (
                    "Convert Selector to Platform QueryRequest: conditions -> filters (single value "
                    "for scalar operators, STARTS_WITH/ENDS_WITH), orderBy/sortOrder -> sorting/order (ASC/DESC)."
                ),
            })

        field_matches = list(dict.fromkeys(_LEGACY_FIELD_RE.findall(line)))
        if field_matches:
            if len(field_matches) == 1:
                field_name = field_matches[0]
                mapped = FIELD_RENAMES[field_name]
                msg = f"Legacy v5 field '{field_name}' (Platform equivalent: {mapped})."
            else:
                parts = [f"'{f}' -> {FIELD_RENAMES[f]}" for f in field_matches]
                msg = f"Legacy v5 fields detected: {', '.join(parts)}."
            findings.append({
                "path": safe_path,
                "line": idx,
                "severity": "medium",
                "rule": "ASA_LEGACY_FIELD",
                "message": msg,
                "fix": "Update field names and structures to match the Apple Ads Platform API v1 schema.",
            })

        if _LEGACY_REPORT_RE.search(line):
            findings.append({
                "path": safe_path,
                "line": idx,
                "severity": "medium",
                "rule": "ASA_LEGACY_REPORT",
                "message": "Legacy v5 reporting path or field detected.",
                "fix": (
                    "Migrate to POST /v1/reports/apps/{entity}/query using timeRange, "
                    "options.includeRows (GRAND_TOTAL, EMPTY_METRICS), result.rows, and result.summary.grandTotal."
                ),
            })

        if is_code_file and _LEGACY_RESPONSE_RE.search(line):
            findings.append({
                "path": safe_path,
                "line": idx,
                "severity": "low",
                "rule": "ASA_LEGACY_RESPONSE",
                "message": "Legacy v5 response/pagination/error field access detected.",
                "fix": (
                    "Update response parsing to Platform API fields: result, "
                    "pagination (offset, pageSize, totalCount), and error (code, message, details)."
                ),
            })

    return findings


def scan_path(target: Path) -> list[dict[str, Any]]:
    """Scan a file or directory recursively and return sorted findings."""
    findings: list[dict[str, Any]] = []
    for file_path in _iter_regular_files(target):
        content = _read_text_file(file_path)
        if content is None:
            continue
        findings.extend(scan_text(content, str(file_path), file_path.suffix))

    findings.sort(key=lambda f: (f["path"], f["line"], -SEVERITY_RANK[f["severity"]], f["rule"]))
    return findings


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Compute counts by severity and distinct affected files."""
    high = sum(1 for f in findings if f["severity"] == "high")
    medium = sum(1 for f in findings if f["severity"] == "medium")
    low = sum(1 for f in findings if f["severity"] == "low")
    files = len({f["path"] for f in findings})
    return {
        "total": len(findings),
        "high": high,
        "medium": medium,
        "low": low,
        "files": files,
    }


def should_fail(findings: list[dict[str, Any]], fail_on: str) -> bool:
    """Return True if any finding meets or exceeds the fail_on threshold."""
    if fail_on == "never":
        return False
    threshold = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK[f["severity"]] >= threshold for f in findings)


def format_text_report(findings: list[dict[str, Any]], summary: dict[str, int]) -> str:
    """Format findings, summary, and sunset deadline as human-readable text."""
    lines: list[str] = []
    for f in findings:
        lines.append(f"{f['path']}:{f['line']}  {f['severity'].upper()}  {f['rule']}  {f['message']}")
        lines.append(f"  fix: {f['fix']}")
    if lines:
        lines.append("")
    lines.append(
        f"Summary: {summary['total']} finding(s) "
        f"({summary['high']} high, {summary['medium']} medium, {summary['low']} low) "
        f"across {summary['files']} file(s)."
    )
    lines.append(f"Deadline: {DEADLINE_TEXT}")
    lines.append(FULL_KIT_NOTICE)
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan a file or repository for deprecated Apple Ads v5 API usage."
    )
    parser.add_argument("path", help="File or directory path to scan.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "low", "never"),
        default="high",
        help="Minimum severity that causes exit code 1 (default: high).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    target = Path(args.path)
    try:
        st = os.lstat(target)
    except OSError as exc:
        print(f"error: cannot access path '{_safe(args.path)}': {exc}", file=sys.stderr)
        return 2

    if stat.S_ISLNK(st.st_mode):
        print(f"error: target path '{_safe(args.path)}' is a symlink", file=sys.stderr)
        return 2
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        print(f"error: target path '{_safe(args.path)}' is not a file or directory", file=sys.stderr)
        return 2

    findings = scan_path(target)
    summary = summarize_findings(findings)

    if args.as_json:
        payload = {
            "findings": findings,
            "summary": summary,
            "deadline": DEADLINE_TEXT,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_text_report(findings, summary))

    return 1 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
