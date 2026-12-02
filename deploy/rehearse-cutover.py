#!/usr/bin/env python3
"""Rehearse the MCP production cutover against disposable PostgreSQL only."""

import argparse
import http.client
import importlib.util
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import quote, urlsplit, urlunsplit

REQUIRED_SQL = ("mcp-catalog-report.sql", "mcp-readonly-role.sql")
REQUIRED_ARTIFACTS = (
    "summary.json",
    "catalog-report.json",
    "role-verification.json",
    "catalog-info.json",
    "parity.log",
    "operator-checklist.md",
)
TRANSIENT_ARTIFACTS = REQUIRED_ARTIFACTS + (
    "lifecycle.json",
    "database-rehearsal.log",
    "mcp-build.log",
    "mcp-server.log",
    "mcp-smoke.log",
    "cleanup.log",
)

REQUIRED_CATALOG_INFO_KEYS = {
    "contract",
    "revision",
    "revision_source",
    "server_version",
    "counts",
}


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


def role_dsn(admin_dsn: str, password: str) -> str:
    parts = urlsplit(admin_dsn)
    if not parts.hostname:
        raise ValueError("TEST_DATABASE_URL must be a PostgreSQL URL with a host")
    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    if parts.port is not None:
        host = f"{host}:{parts.port}"
    netloc = f"script_audit_mcp:{quote(password, safe='')}@{host}"
    return urlunsplit((parts.scheme, netloc, "/master_control_functions", parts.query, ""))


def clear_rehearsal_evidence(output: Path) -> None:
    for name in TRANSIENT_ARTIFACTS:
        (output / name).unlink(missing_ok=True)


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
    info_path = output / "catalog-info.json"
    if info_path.is_file():
        try:
            info = json.loads(info_path.read_text())
        except (OSError, json.JSONDecodeError) as error:
            errors.append(f"invalid catalog-info.json: {error}")
        else:
            missing = sorted(REQUIRED_CATALOG_INFO_KEYS - set(info))
            if missing:
                errors.append(f"catalog info missing keys: {', '.join(missing)}")
            elif not str(info.get("revision", "")).startswith("sha256:"):
                errors.append("catalog info revision must start with sha256:")
    return errors


def secret_scan(output: Path, secrets_to_hide: Sequence[str]) -> list[str]:
    errors = []
    for path in output.iterdir():
        if not path.is_file() or path.stat().st_size > 4_000_000:
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        for secret in secrets_to_hide:
            if secret and secret in text:
                errors.append(f"secret found in {path.name}")
    return errors


def run_capture(
    command: list[str], cwd: Path, environment: dict[str, str], output_path: Path, label: str
) -> int:
    result = subprocess.run(command, cwd=cwd, env=environment, capture_output=True, text=True)
    output = redact_text(
        result.stdout + result.stderr,
        [environment.get("TEST_DATABASE_URL", ""), environment.get("REHEARSAL_ROLE_PASSWORD", "")],
    )
    output_path.write_text(output)
    if output:
        print(output, end="" if output.endswith("\n") else "\n")
    if result.returncode:
        print(f"ERROR: {label} failed with exit code {result.returncode}.", file=sys.stderr)
    return result.returncode


class RehearsalProxyHandler(BaseHTTPRequestHandler):
    """Tiny loopback proxy that enforces the same untrusted Host/Origin boundary as deployment ingress."""

    upstream_port = 0
    proxy_port = 0
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _forward(self) -> None:
        expected_host = f"127.0.0.1:{self.proxy_port}"
        origin = self.headers.get("Origin")
        if self.headers.get("Host") != expected_host or (
            origin is not None and origin != f"http://{expected_host}"
        ):
            self.send_error(403, "Forbidden")
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else None
        headers = {
            key: value
            for key, value in self.headers.items()
            if key.lower() not in {"host", "content-length", "connection"}
        }
        connection = http.client.HTTPConnection("127.0.0.1", self.upstream_port, timeout=10)
        try:
            connection.request(self.command, self.path, body=body, headers=headers)
            response = connection.getresponse()
            response_body = response.read()
            self.send_response(response.status)
            for key, value in response.getheaders():
                if key.lower() not in {"connection", "transfer-encoding", "content-length"}:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            if response_body:
                self.wfile.write(response_body)
        finally:
            connection.close()

    def do_GET(self) -> None:
        self._forward()

    def do_POST(self) -> None:
        self._forward()

    def do_DELETE(self) -> None:
        self._forward()


def start_rehearsal_proxy(upstream_port: int) -> tuple[ThreadingHTTPServer, int]:
    proxy = ThreadingHTTPServer(("127.0.0.1", 0), RehearsalProxyHandler)
    proxy_port = int(proxy.server_address[1])
    proxy.RequestHandlerClass.upstream_port = upstream_port
    proxy.RequestHandlerClass.proxy_port = proxy_port
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    return proxy, proxy_port


def load_smoke_module():
    path = Path(__file__).resolve().with_name("mcp_smoke.py")
    spec = importlib.util.spec_from_file_location("mcp_smoke", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def capture_catalog_info(url: str) -> dict[str, Any]:
    smoke = load_smoke_module()
    client = smoke.Client(url)
    try:
        initialized = smoke.rpc_result(client.post({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": client.protocol, "capabilities": {},
                "clientInfo": {"name": "cutover-rehearsal", "version": "1"},
            },
        }, 200), 1)
        protocol = initialized.get("protocolVersion")
        if not isinstance(protocol, str):
            raise ValueError("MCP initialization did not negotiate a protocol")
        client.protocol = protocol
        client.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, 202)
        result = smoke.rpc_result(client.post({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "catalog_info", "arguments": {}},
        }, 200), 2)
        if result.get("isError") is True:
            raise ValueError("catalog_info returned an MCP tool error")
        structured = result.get("structuredContent")
        if not isinstance(structured, dict):
            raise ValueError("catalog_info did not return structuredContent")
        return structured
    finally:
        if client.session:
            client.request("DELETE")


def ephemeral_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def cargo_binary_path(repository: Path, environment: dict[str, str]) -> Path:
    configured = environment.get("CARGO_TARGET_DIR", "")
    target_dir = Path(configured) if configured else repository / "target"
    if not target_dir.is_absolute():
        target_dir = repository / target_dir
    return target_dir / "debug" / "script-audit-mcp"


def run_mcp_stage(
    repository: Path, output: Path, environment: dict[str, str], password: str
) -> int:
    build = run_capture(
        ["cargo", "build", "--bin", "script-audit-mcp"],
        repository,
        environment,
        output / "mcp-build.log",
        "MCP binary build",
    )
    if build:
        return build

    port = ephemeral_port()
    server_environment = environment.copy()
    server_environment["SCRIPT_AUDIT_DATABASE_URL"] = role_dsn(
        environment["TEST_DATABASE_URL"], password
    )
    binary = cargo_binary_path(repository, environment)
    process = subprocess.Popen(
        [str(binary), "--http", "--host", "127.0.0.1", "--port", str(port)],
        cwd=repository,
        env=server_environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    server_log = ""
    try:
        proxy, proxy_port = start_rehearsal_proxy(port)
        url = f"http://127.0.0.1:{proxy_port}/mcp"
        info = None
        last_error = "server did not become ready"
        for _ in range(50):
            if process.poll() is not None:
                last_error = f"server exited with status {process.returncode}"
                break
            try:
                info = capture_catalog_info(url)
                break
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                last_error = str(error)
                time.sleep(0.1)
        if info is None:
            print(f"ERROR: MCP did not become ready: {last_error}", file=sys.stderr)
            return 1
        (output / "catalog-info.json").write_text(json.dumps(info, indent=2) + "\n")

        smoke_env = environment.copy()
        smoke_status = run_capture(
            [
                sys.executable,
                "deploy/mcp_smoke.py",
                "--url",
                url,
                "--tool",
                "catalog_info",
                "--arguments",
                "{}",
            ],
            repository,
            smoke_env,
            output / "mcp-smoke.log",
            "MCP smoke",
        )
        return smoke_status
    finally:
        if "proxy" in locals():
            proxy.shutdown()
            proxy.server_close()
        process.terminate()
        try:
            server_log = process.communicate(timeout=5)[0] or ""
        except subprocess.TimeoutExpired:
            process.kill()
            server_log = process.communicate(timeout=5)[0] or ""
        (output / "mcp-server.log").write_text(redact_text(
            server_log, [environment.get("TEST_DATABASE_URL", ""), password]
        ))


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n")


def write_summary_and_checklist(
    output: Path, parity_status: int, rehearsal_passed: bool
) -> None:
    report = json.loads((output / "catalog-report.json").read_text())
    role = json.loads((output / "role-verification.json").read_text())
    info = json.loads((output / "catalog-info.json").read_text())
    summary = {
        "status": "pass" if rehearsal_passed else "fail",
        "database": {
            "migrations_applied": True,
            "report_sections": len(report),
        },
        "role": {
            "select_views": role.get("select_views"),
            "write_rejected": role.get("write_rejected"),
        },
        "catalog_info": {
            "contract": info.get("contract"),
            "revision": info.get("revision"),
            "revision_source": info.get("revision_source"),
            "server_version": info.get("server_version"),
        },
        "parity": "pass" if parity_status == 0 else "fail",
        "reference_matrix": {"status": "manual_required", "certified": False},
    }
    write_json(output / "summary.json", summary)
    (output / "operator-checklist.md").write_text(
        "# Production cutover operator checklist\n\n"
        "Disposable rehearsal evidence is attached in this directory. Production remains operator-run.\n\n"
        "- [ ] Apply the approved web migrations through the normal production process.\n"
        "- [ ] Run `docs/sql/mcp-catalog-report.sql` and triage every returned row.\n"
        "- [ ] Create the SELECT-only role with `docs/sql/mcp-readonly-role.sql` and a strong password.\n"
        "- [ ] Point `SCRIPT_AUDIT_DATABASE_URL` at the web catalog through that role.\n"
        "- [ ] Deploy/restart MCP and compare a fresh `catalog_info` response with this evidence.\n"
        "- [ ] Manually rerun the external 22-case reference matrix; this rehearsal does not certify it.\n"
    )


def main() -> int:
    options = parse_args()
    try:
        require_environment()
        web_repo = validate_web_repo(options.web_repo)
    except ValueError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    repository = Path(__file__).resolve().parents[1]
    output = options.output.expanduser().resolve()
    output.mkdir(parents=True, exist_ok=True)
    clear_rehearsal_evidence(output)
    password = generate_role_password()
    environment = os.environ.copy()
    environment["REHEARSAL_ROLE_PASSWORD"] = password
    environment["REHEARSAL_OUTPUT_DIR"] = str(output)
    environment["WEB_SQL_DIR"] = str(web_repo / "docs" / "sql")
    environment["WEB_POSTGRES_MIGRATIONS_DIR"] = str(
        web_repo / "backend" / "internal" / "db" / "postgres_migrations"
    )
    secrets_to_hide = [environment.get("TEST_DATABASE_URL", ""), password]

    database_status = 1
    mcp_status = 1
    parity_status = 1
    cleanup_status = 0
    try:
        database_status = run_capture(
            [
                "cargo",
                "test",
                "--lib",
                "postgres_cutover_rehearsal_exact_artifacts",
                "--",
                "--ignored",
                "--nocapture",
            ],
            repository,
            environment,
            output / "database-rehearsal.log",
            "database cutover rehearsal",
        )
        if database_status == 0:
            mcp_status = run_mcp_stage(repository, output, environment, password)
            parity_status = run_capture(
                [
                    sys.executable,
                    "deploy/mcp-parity.py",
                    "--web-repo",
                    str(web_repo),
                ],
                repository,
                environment,
                output / "parity.log",
                "MCP/web catalog parity",
            )
    finally:
        if (output / "lifecycle.json").is_file():
            cleanup_status = run_capture(
                [
                    "cargo",
                    "test",
                    "--lib",
                    "postgres_cutover_rehearsal_cleanup",
                    "--",
                    "--ignored",
                    "--nocapture",
                ],
                repository,
                environment,
                output / "cleanup.log",
                "cutover rehearsal cleanup",
            )

    artifacts_written = database_status == 0 and mcp_status == 0
    if artifacts_written:
        write_summary_and_checklist(
            output,
            parity_status,
            database_status == 0 and mcp_status == 0 and parity_status == 0 and cleanup_status == 0,
        )
    errors = validate_evidence_bundle(output) if artifacts_written else []
    errors.extend(secret_scan(output, secrets_to_hide))
    if errors and artifacts_written:
        write_summary_and_checklist(output, parity_status, False)
    for error in errors:
        print(f"ERROR: evidence validation: {error}", file=sys.stderr)
    if database_status or mcp_status or parity_status or cleanup_status or errors:
        return 1
    print(f"[ OK ] Cutover rehearsal evidence bundle: {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
