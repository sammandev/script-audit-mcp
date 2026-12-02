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


if __name__ == "__main__":
    unittest.main()
