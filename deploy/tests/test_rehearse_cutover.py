import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "rehearse_cutover", Path(__file__).resolve().parents[1] / "rehearse-cutover.py"
)
assert SPEC is not None and SPEC.loader is not None
rehearse = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rehearse)


class RehearseCutoverTests(unittest.TestCase):
    def make_web_repo(self, root: Path) -> Path:
        web = root / "web"
        migrations = web / "backend" / "internal" / "db" / "postgres_migrations"
        sql = web / "docs" / "sql"
        migrations.mkdir(parents=True)
        sql.mkdir(parents=True)
        (web / "backend" / "go.mod").write_text("module x\n")
        (web / "backend" / "cmd" / "server").mkdir(parents=True)
        (web / "backend" / "cmd" / "server" / "main.go").write_text("package main\n")
        (migrations / "0001.sql").write_text("select 1;\n")
        (sql / "mcp-catalog-report.sql").write_text("select 1;\n")
        (sql / "mcp-readonly-role.sql").write_text("select 1;\n")
        return web

    def test_require_environment_needs_database_url(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                rehearse.require_environment()

    def test_validate_web_repo(self):
        with tempfile.TemporaryDirectory() as directory:
            web = self.make_web_repo(Path(directory))
            self.assertEqual(rehearse.validate_web_repo(web), web.resolve())
            (web / "docs" / "sql" / "mcp-readonly-role.sql").unlink()
            with self.assertRaises(ValueError):
                rehearse.validate_web_repo(web)

    def test_generated_passwords_are_random_and_url_safe(self):
        first = rehearse.generate_role_password()
        second = rehearse.generate_role_password()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 32)
        self.assertTrue(all(ch.isalnum() or ch in "-_" for ch in first))

    def test_redact_text(self):
        admin = "postgresql://user:admin-secret@example.test/db"
        self.assertEqual(
            rehearse.redact_text(f"admin={admin} role=role-secret", [admin, "role-secret"]),
            "admin=<redacted> role=<redacted>",
        )


    def test_role_dsn(self):
        got = rehearse.role_dsn(
            "postgresql://admin:admin-secret@example.test:5432/otherdb?sslmode=disable",
            "role-secret",
        )
        self.assertIn("script_audit_mcp:role-secret@example.test:5432/master_control_functions", got)
        self.assertIn("sslmode=disable", got)
        self.assertNotIn("admin-secret", got)

    def test_catalog_info_required_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for name in rehearse.REQUIRED_ARTIFACTS:
                (output / name).write_text("{}")
            (output / "summary.json").write_text(json.dumps({"reference_matrix": {"certified": False}}))
            (output / "catalog-info.json").write_text(json.dumps({
                "contract": "mcp_v1",
                "revision": "sha256:abc",
                "revision_source": "content_hash",
                "server_version": "0.1.0",
                "counts": {},
            }))
            self.assertEqual(rehearse.validate_evidence_bundle(output), [])
            (output / "catalog-info.json").write_text(json.dumps({"revision": "wrong"}))
            self.assertTrue(rehearse.validate_evidence_bundle(output))

    def test_validate_evidence_rejects_certified_matrix(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "summary.json").write_text(json.dumps({
                "reference_matrix": {"certified": True}
            }))
            self.assertIn(
                "reference matrix must remain manual",
                rehearse.validate_evidence_bundle(output),
            )

    def test_summary_schema_and_manual_matrix_wording(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "catalog-report.json").write_text(json.dumps({str(index): [] for index in range(7)}))
            (output / "role-verification.json").write_text(json.dumps({"select_views": 10, "write_rejected": True}))
            (output / "catalog-info.json").write_text(json.dumps({
                "contract": "mcp_v1",
                "revision": "sha256:abc",
                "revision_source": "content_hash",
                "server_version": "0.1.0",
                "counts": {},
            }))
            rehearse.write_summary_and_checklist(output, 0, True)
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["status"], "pass")
            self.assertEqual(summary["database"], {"migrations_applied": True, "report_sections": 7})
            self.assertEqual(summary["role"], {"select_views": 10, "write_rejected": True})
            self.assertEqual(summary["catalog_info"]["revision"], "sha256:abc")
            self.assertEqual(summary["parity"], "pass")
            self.assertEqual(summary["reference_matrix"], {"status": "manual_required", "certified": False})
            checklist = (output / "operator-checklist.md").read_text()
            self.assertIn("22-case reference matrix", checklist)
            self.assertIn("manual", checklist.lower())

    def test_rehearsal_documentation_is_disposable_only(self):
        root = Path(__file__).resolve().parents[2]
        combined = (root / "README.md").read_text() + (root / "deploy" / "README.md").read_text()
        self.assertIn("rehearse-cutover.py", combined)
        self.assertIn("disposable", combined.lower())
        rehearsal_section = combined[combined.index("rehearse-cutover.py"):]
        self.assertIn("does not access production", rehearsal_section.lower())

    def test_clear_rehearsal_evidence_removes_stale_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            for name in rehearse.TRANSIENT_ARTIFACTS:
                (output / name).write_text("stale")
            rehearse.clear_rehearsal_evidence(output)
            self.assertEqual(list(output.iterdir()), [])

    def test_cargo_binary_path_honors_target_dir(self):
        root = Path("/tmp/repository")
        self.assertEqual(
            rehearse.cargo_binary_path(root, {}),
            root / "target" / "debug" / "script-audit-mcp",
        )
        self.assertEqual(
            rehearse.cargo_binary_path(root, {"CARGO_TARGET_DIR": "custom-target"}),
            root / "custom-target" / "debug" / "script-audit-mcp",
        )

    def test_summary_marks_failed_rehearsal(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            (output / "catalog-report.json").write_text(json.dumps([]))
            (output / "role-verification.json").write_text(json.dumps({"select_views": 10, "write_rejected": True}))
            (output / "catalog-info.json").write_text(json.dumps({"contract": "mcp_v1"}))
            rehearse.write_summary_and_checklist(output, 1, False)
            summary = json.loads((output / "summary.json").read_text())
            self.assertEqual(summary["status"], "fail")
            self.assertEqual(summary["parity"], "fail")


if __name__ == "__main__":
    unittest.main()
