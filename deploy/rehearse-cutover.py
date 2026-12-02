#!/usr/bin/env python3
"""Rehearse the MCP production cutover against disposable PostgreSQL only."""

import argparse
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Sequence

REQUIRED_SQL = ("mcp-catalog-report.sql", "mcp-readonly-role.sql")
REQUIRED_ARTIFACTS = (
    "summary.json",
    "catalog-report.json",
    "role-verification.json",
    "catalog-info.json",
    "parity.log",
    "operator-checklist.md",
)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--web-repo", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    return parser.parse_args(argv)


def require_environment() -> dict[str, str]:
    dsn = os.environ.get("TEST_DATABASE_URL", "")
    if not dsn:
        raise ValueError("set TEST_DATABASE_URL to an authorized disposable test database")
    return {"TEST_DATABASE_URL": dsn}


def validate_web_repo(path: Path) -> Path:
    web_repo = path.expanduser().resolve()
    backend = web_repo / "backend"
    migrations = backend / "internal" / "db" / "postgres_migrations"
    sql_dir = web_repo / "docs" / "sql"
    if not (backend / "go.mod").is_file() or not (backend / "cmd" / "server" / "main.go").is_file():
        raise ValueError("--web-repo must contain backend/go.mod and backend/cmd/server/main.go")
    if not migrations.is_dir() or not list(migrations.glob("*.sql")):
        raise ValueError("--web-repo has no PostgreSQL migration SQL files")
    missing = [name for name in REQUIRED_SQL if not (sql_dir / name).is_file()]
    if missing:
        raise ValueError(f"--web-repo is missing SQL artifacts: {', '.join(missing)}")
    return web_repo


def generate_role_password() -> str:
    return secrets.token_urlsafe(32)


def redact_text(text: str, secrets_to_hide: Sequence[str]) -> str:
    for secret in secrets_to_hide:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def validate_evidence_bundle(output: Path) -> list[str]:
    errors = []
    for name in REQUIRED_ARTIFACTS:
        if not (output / name).is_file():
            errors.append(f"missing artifact {name}")
    summary_path = output / "summary.json"
    if summary_path.is_file():
        try:
            summary = json.loads(summary_path.read_text())
        except (OSError, json.JSONDecodeError) as error:
            errors.append(f"invalid summary.json: {error}")
        else:
            matrix = summary.get("reference_matrix", {})
            if matrix.get("certified") is not False:
                errors.append("reference matrix must remain manual")
    return errors


def run_command(command: list[str], cwd: Path, environment: dict[str, str], label: str) -> int:
    result = subprocess.run(command, cwd=cwd, env=environment, capture_output=True, text=True)
    output = redact_text(
        result.stdout + result.stderr,
        [environment.get("TEST_DATABASE_URL", ""), environment.get("REHEARSAL_ROLE_PASSWORD", "")],
    )
    if output:
        print(output, end="" if output.endswith("\n") else "\n")
    if result.returncode:
        print(f"ERROR: {label} failed with exit code {result.returncode}.", file=sys.stderr)
    return result.returncode


def main() -> int:
    options = parse_args()
    try:
        require_environment()
        validate_web_repo(options.web_repo)
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print("ERROR: rehearsal stages are not implemented yet.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
