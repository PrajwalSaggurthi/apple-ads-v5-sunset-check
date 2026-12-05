"""Unit tests for asa_scan.py."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import asa_scan  # noqa: E402


class TestAsaScan(unittest.TestCase):
    def test_all_rules_fire_on_v5_file_and_no_line_content_printed(self) -> None:
        secret_marker = "SECRET_MARKER_DO_NOT_LEAK_9911"
        sample = "\n".join([
            f'BASE = "https://api.searchads.apple.com/api/v5"  # {secret_marker}',
            f'HEADERS = {{"X-AP-Context": "orgId=12345"}}  # {secret_marker}',
            f'BODY = {{"conditions": [{{"field": "adamId", "operator": "STARTSWITH", "values": ["1"]}}], "orderBy": [{{"field": "id", "sortOrder": "ASCENDING"}}]}}  # {secret_marker}',
            f'REPORT = {{"returnGrandTotals": True, "returnRowTotals": False}}  # {secret_marker}',
            f'ITEMS = resp["data"]["items"]  # totalResults {secret_marker}',
        ])

        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "legacy_client.py"
            file_path.write_text(sample, encoding="utf-8")

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = asa_scan.main([str(tmpdir), "--json"])

            self.assertEqual(rc, 1)
            raw_out = stdout.getvalue()
            self.assertNotIn(secret_marker, raw_out)

            data = json.loads(raw_out)
            rules = {f["rule"] for f in data["findings"]}
            self.assertEqual(
                rules,
                {
                    "ASA_V5_BASE_URL",
                    "ASA_ORGID_CONTEXT",
                    "ASA_SELECTOR_BODY",
                    "ASA_LEGACY_FIELD",
                    "ASA_LEGACY_REPORT",
                    "ASA_LEGACY_RESPONSE",
                },
            )
            self.assertEqual(data["deadline"], asa_scan.DEADLINE_TEXT)
            self.assertEqual(data["summary"]["files"], 1)

            # Verify text output also omits matched line content.
            text_out = io.StringIO()
            with contextlib.redirect_stdout(text_out):
                rc_text = asa_scan.main([str(file_path)])
            self.assertEqual(rc_text, 1)
            text = text_out.getvalue()
            self.assertNotIn(secret_marker, text)
            self.assertIn("Summary:", text)
            self.assertIn("Deadline:", text)

    def test_orgid_equals_flagged_when_file_has_v5_base_url(self) -> None:
        sample = "\n".join([
            'ctx = f"orgId={my_org}"',
            'url = "https://api.searchads.apple.com/api/v4/campaigns"',
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "client.py"
            p.write_text(sample, encoding="utf-8")
            findings = asa_scan.scan_path(p)
            rules = [f["rule"] for f in findings]
            self.assertIn("ASA_V5_BASE_URL", rules)
            self.assertIn("ASA_ORGID_CONTEXT", rules)

    def test_legacy_field_file_gated_for_non_apple_file(self) -> None:
        non_apple = "\n".join([
            'bidAmount = 12.50',
            'conditions = ["a", "b"]',
            'returnGrandTotals = True',
            'x = payload["data"]',
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "auction.py"
            p.write_text(non_apple, encoding="utf-8")
            findings = asa_scan.scan_path(p)
            self.assertEqual(findings, [])

    def test_legacy_field_message_includes_mapping_and_removed_fields(self) -> None:
        sample = "\n".join([
            "# searchads helper",
            "fields = ['bidAmount', 'adChannelType', 'budgetAmount']",
        ])
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "fields.py"
            p.write_text(sample, encoding="utf-8")
            findings = asa_scan.scan_path(p)
            field_findings = [f for f in findings if f["rule"] == "ASA_LEGACY_FIELD"]
            self.assertEqual(len(field_findings), 1)
            msg = field_findings[0]["message"]
            self.assertIn("bidAmount", msg)
            self.assertIn("bid", msg)
            self.assertIn("adChannelType", msg)
            self.assertIn("budgetAmount", msg)
            self.assertIn("removed or changed: check docs", msg)

    def test_legacy_response_restricted_to_code_extensions(self) -> None:
        sample = 'searchads note: resp["data"] and totalResults'
        with tempfile.TemporaryDirectory() as tmpdir:
            txt_file = Path(tmpdir) / "notes.md"
            txt_file.write_text(sample, encoding="utf-8")
            py_file = Path(tmpdir) / "notes.py"
            py_file.write_text(sample, encoding="utf-8")

            txt_rules = {f["rule"] for f in asa_scan.scan_path(txt_file)}
            py_rules = {f["rule"] for f in asa_scan.scan_path(py_file)}
            self.assertNotIn("ASA_LEGACY_RESPONSE", txt_rules)
            self.assertIn("ASA_LEGACY_RESPONSE", py_rules)

    def test_symlinks_binary_skip_dirs_and_oversized_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            real_target = root / "real.py"
            real_target.write_text('url = "https://api.searchads.apple.com/api/v5/me"\n', encoding="utf-8")

            # Symlink to a separate file outside skipped dir should not be scanned.
            hidden_v5 = root / "node_modules" / "pkg.py"
            hidden_v5.parent.mkdir()
            hidden_v5.write_text('url = "https://api.searchads.apple.com/api/v5/me"\n', encoding="utf-8")

            sym = root / "link.py"
            try:
                os.symlink(hidden_v5, sym)
            except OSError:
                self.skipTest("symlinks not supported in this environment")

            binary = root / "blob.py"
            binary.write_bytes(b"\x00\x01api.searchads.apple.com")

            oversized = root / "huge.py"
            oversized.write_bytes(b"api.searchads.apple.com\n" + (b"a" * (asa_scan.MAX_FILE_BYTES + 10)))

            findings = asa_scan.scan_path(root)
            paths = {f["path"] for f in findings}
            self.assertEqual(paths, {str(real_target)})

    def test_exit_codes_and_fail_on_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            med_only = root / "med.py"
            med_only.write_text('# searchads\npayload = {"conditions": []}\n', encoding="utf-8")

            with contextlib.redirect_stdout(io.StringIO()):
                # Default fail-on is high -> medium finding exits 0
                self.assertEqual(asa_scan.main([str(med_only)]), 0)
                # fail-on medium -> exits 1
                self.assertEqual(asa_scan.main([str(med_only), "--fail-on", "medium"]), 1)
                # fail-on low -> exits 1
                self.assertEqual(asa_scan.main([str(med_only), "--fail-on", "low"]), 1)
                # fail-on never -> exits 0
                self.assertEqual(asa_scan.main([str(med_only), "--fail-on", "never"]), 0)

            missing = root / "does_not_exist"
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(asa_scan.main([str(missing)]), 2)

    def test_path_sanitization_escapes_control_chars(self) -> None:
        safe = asa_scan._safe("dir/file\x1b[31m\n.py")
        self.assertNotIn("\x1b", safe)
        self.assertNotIn("\n", safe)
        self.assertIn("\\x1b", safe)


if __name__ == "__main__":
    unittest.main()
