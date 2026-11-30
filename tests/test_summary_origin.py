"""Synthetic summary routes share real origin bounds without production targets."""

from __future__ import annotations

import http.client
import json
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE = ROOT / "deploy/nginx/smithguard-domain.conf.example"
API_HOSTS = ("api.smithguard.io", "guard.smithlabs.ai", "guard-staging.smithlabs.ai")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))


class SyntheticAPI(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, GET, HEAD, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers", "Accept, Content-Type, MCP-Protocol-Version"
        )
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def respond(self):
        size = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(size)
        result = json.dumps(
            {
                "host": self.headers.get("Host"),
                "forwarded_host": self.headers.get("X-Forwarded-Host"),
                "forwarded_for": self.headers.get("X-Forwarded-For"),
                "scheme": self.headers.get("X-Forwarded-Proto"),
                "method": self.command,
                "path": self.path,
                "body": body.decode("ascii"),
            }
        ).encode()
        status = (
            429
            if self.path.endswith("?synthetic=429")
            else 503
            if self.path.endswith("?synthetic=503")
            else 200
        )
        self.send_response(status)
        if status != 200:
            self.send_header("Vary", "Origin")
            if self.headers.get("Origin") == "https://smithguard.io":
                self.send_header("Access-Control-Allow-Origin", "https://smithguard.io")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result)


class UnixAPI(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


class Origin:
    def __init__(self, root, site):
        self.root = root
        self.site = site
        self.counter = 0

    def request(
        self,
        host,
        path="/",
        method="GET",
        body=None,
        client_ip=None,
        headers=None,
        raw_headers=False,
    ):
        self.counter += 1
        with closing(UnixHTTPConnection(self.root / "o.sock")) as conn:
            conn.request(
                method,
                path,
                body=body,
                headers={
                    "Host": host,
                    "CF-Connecting-IP": client_ip or f"192.0.2.{self.counter % 250 + 1}",
                    "X-Forwarded-Host": "untrusted.invalid",
                    "X-Forwarded-For": "untrusted.invalid",
                    **(headers or {}),
                },
            )
            response = conn.getresponse()
            return (
                response.status,
                response.getheaders() if raw_headers else dict(response.getheaders()),
                response.read(),
            )


@contextmanager
def origin(*, legacy=False, missing_site=False, slow_refill=False, unavailable_api=False):
    binary = shutil.which("nginx")
    assert binary, "Install Nginx for the synthetic origin tests; checks cannot be skipped"
    with tempfile.TemporaryDirectory(prefix="sg-origin-") as directory:
        root = Path(directory)
        release = root / "release"
        release.mkdir()
        if not missing_site:
            (release / "site").mkdir()
            (release / "site/index.html").write_text("Synthetic public origin fixture")
        (root / "current").symlink_to(release, target_is_directory=True)
        conf = (ROOT / "deploy/nginx/smithguard.conf" if legacy else CANDIDATE).read_text()
        conf = conf.replace("/run/smithguard-origin/nginx.sock", str(root / "o.sock"))
        conf = conf.replace(
            "/run/smithguard-api/api.sock",
            str(root / ("missing.sock" if unavailable_api else "a.sock")),
        )
        conf = conf.replace("/opt/SmithGuard/current", str(root / "current"))
        if slow_refill:
            # Pin production rates independently; slow only refill in burst/key experiments.
            assert conf.count("rate=100r/s;") == 1 and conf.count("rate=10r/s;") == 2
            conf = conf.replace("rate=100r/s;", "rate=1r/m;").replace("rate=10r/s;", "rate=1r/m;")
        config = root / "nginx.conf"
        config.write_text(
            "daemon off; master_process off;\n"
            f"pid {root}/pid; error_log {root}/error.log;\n"
            "events {}\nhttp {\n"
            f"client_body_temp_path {root}/body; proxy_temp_path {root}/proxy;\n"
            f"fastcgi_temp_path {root}/fastcgi; uwsgi_temp_path {root}/uwsgi;\n"
            f"scgi_temp_path {root}/scgi;\n{conf}\n}}\n"
        )
        api = UnixAPI(str(root / "a.sock"), SyntheticAPI)
        thread = threading.Thread(target=api.serve_forever, daemon=True)
        thread.start()
        process = subprocess.Popen([binary, "-e", "stderr", "-p", str(root), "-c", str(config)])
        try:
            deadline = time.monotonic() + 5
            while not (root / "o.sock").exists():
                log = root / "error.log"
                assert process.poll() is None, log.read_text() if log.exists() else "See stderr"
                assert time.monotonic() < deadline, "Nginx startup deadline"
                time.sleep(0.01)
            yield Origin(root, release / "site")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            api.shutdown()
            api.server_close()
            thread.join(timeout=5)


@pytest.mark.parametrize("path", ["/mcp", "/mcp/summaries", "/v1/artifacts/assessment-summary"])
def test_hosted_mcp_has_exact_post_route_and_trusted_origin_identity(path):
    with origin(legacy=True) as active:
        for host in API_HOSTS:
            status, _, body = active.request(host, path, "POST", b"{}")
            result = json.loads(body)
            assert status == 200 and result["path"] == path and result["method"] == "POST"
            assert result["host"] == "api.smithguard.io"
            assert result["forwarded_for"].startswith("192.0.2.")
            for method in ("GET", "HEAD", "DELETE", "PUT"):
                assert active.request(host, path, method)[0] == 405
            opt_status, opt_headers, _ = active.request(
                host, path, "OPTIONS", headers={"Origin": "https://chatgpt.com"}
            )
            assert opt_status == 204 and opt_headers.get("Access-Control-Allow-Origin") == "*"
        assert active.request(API_HOSTS[0], path, "POST", b"x" * 16385)[0] == 413


def test_mcp_and_assessment_share_the_same_global_fuse():
    with origin(slow_refill=True) as limited:
        paths = (
            "/mcp",
            "/v1/artifacts/assess",
            "/mcp/summaries",
            "/v1/artifacts/assessment-summary",
        )
        statuses = [
            limited.request(API_HOSTS[i % 3], paths[i % len(paths)], "POST", b"{}")[0]
            for i in range(250)
        ]
        assert statuses.count(200) == 201 and statuses.count(429) == 49


def test_mcp_and_assessment_share_the_same_per_address_fuse():
    with origin(slow_refill=True) as limited:
        paths = (
            "/mcp",
            "/v1/artifacts/assess",
            "/mcp/summaries",
            "/v1/artifacts/assessment-summary",
        )
        statuses = [
            limited.request(
                API_HOSTS[i % 3], paths[i % len(paths)], "POST", b"{}", client_ip="198.51.100.9"
            )[0]
            for i in range(50)
        ]
        assert statuses.count(200) == 21 and statuses.count(429) == 29


@pytest.mark.parametrize("legacy", [False, True])
def test_summary_and_mcp_browser_preflight_and_proxy_error_cors_in_both_nginx_configs(legacy):
    with origin(legacy=legacy) as running:
        for path, req_method in (
            ("/mcp", "POST"),
            ("/mcp/summaries", "POST"),
            ("/v1/artifacts/assessment-summary", "POST"),
            ("/v1/openapi-summary.json", "GET"),
        ):
            status, headers, _ = running.request(
                API_HOSTS[0],
                path,
                "OPTIONS",
                headers={
                    "Origin": "https://chatgpt.com",
                    "Access-Control-Request-Method": req_method,
                    "Access-Control-Request-Headers": "content-type, accept, mcp-protocol-version",
                },
            )
            assert status == 204
            assert headers.get("Access-Control-Allow-Origin") == "*"
            assert req_method in (headers.get("Access-Control-Allow-Methods") or "")
            assert (
                "mcp-protocol-version"
                in (headers.get("Access-Control-Allow-Headers") or "").lower()
            )
            assert headers.get("Cache-Control") == "no-store"
        for path in ("/mcp", "/mcp/summaries", "/v1/artifacts/assessment-summary"):
            for ok_origin in (
                "https://chatgpt.com",
                "https://[::1]:8443",
                "http://LOCALHOST:8443",
                "https://" + "a" * 244 + ".com",
                "https://example.com:1",
                "https://example.com:65535",
                "http://localhost:1",
                "http://localhost:65535",
            ):
                s_ok, h_ok, _ = running.request(
                    API_HOSTS[0], path, "POST", b"x" * 16385, headers={"Origin": ok_origin}
                )
                assert (
                    s_ok == 413
                    and h_ok.get("Access-Control-Allow-Origin") == "*"
                    and h_ok.get("Vary") == "Origin"
                    and h_ok.get("Cache-Control") == "no-store"
                )
            for bad_origin in (
                "http://evil.example",
                "https://example.com:",
                "http://localhost:",
                "https://bad_host.example",
                "https://bad!host.example",
                "https://[::::]",
                "https://[2001:db8:::1]",
                "https://" + "a" * 245 + ".com",
                "https://example.com:0",
                "https://example.com:65536",
                "https://example.com:99999",
                "http://localhost:0",
                "http://localhost:65536",
            ):
                s_bad, h_bad, _ = running.request(
                    API_HOSTS[0], path, "POST", b"x" * 16385, headers={"Origin": bad_origin}
                )
                assert (
                    s_bad == 413
                    and "Access-Control-Allow-Origin" not in h_bad
                    and h_bad.get("Vary") == "Origin"
                    and h_bad.get("Cache-Control") == "no-store"
                )
        for path in ("/mcp", "/mcp/summaries"):
            s_get, h_get, _ = running.request(
                API_HOSTS[0], path, "GET", headers={"Origin": "https://claude.ai"}
            )
            assert (
                s_get == 405
                and h_get.get("Access-Control-Allow-Origin") == "*"
                and h_get.get("Vary") == "Origin"
                and h_get.get("Cache-Control") == "no-store"
            )
            s_no_origin, h_no_origin, _ = running.request(API_HOSTS[0], path, "GET")
            assert (
                s_no_origin == 405
                and "Access-Control-Allow-Origin" not in h_no_origin
                and h_no_origin.get("Vary") == "Origin"
                and h_no_origin.get("Cache-Control") == "no-store"
            )
            s_bad, h_bad, _ = running.request(API_HOSTS[0], path, "GET", headers={"Origin": "null"})
            assert (
                s_bad == 405
                and "Access-Control-Allow-Origin" not in h_bad
                and h_bad.get("Vary") == "Origin"
                and h_bad.get("Cache-Control") == "no-store"
            )
            s_put, h_put, _ = running.request(
                API_HOSTS[0], path, "PUT", b"{}", headers={"Origin": "https://chatgpt.com"}
            )
            assert (
                s_put == 405
                and "Access-Control-Allow-Origin" not in h_put
                and h_put.get("Vary") == "Origin"
                and h_put.get("Cache-Control") == "no-store"
            )
    with origin(legacy=legacy, unavailable_api=True) as down:
        for path, method in (
            ("/mcp/summaries", "POST"),
            ("/v1/artifacts/assessment-summary", "POST"),
            ("/v1/openapi-summary.json", "GET"),
            ("/v1/openapi-summary.json", "HEAD"),
        ):
            s_down, h_down, _ = down.request(
                API_HOSTS[0],
                path,
                method,
                b"{}" if method == "POST" else None,
                headers={"Origin": "https://chatgpt.com"},
            )
            assert (
                s_down in {502, 503, 504}
                and h_down.get("Access-Control-Allow-Origin") == "*"
                and h_down.get("Vary") == "Origin"
                and h_down.get("Cache-Control") == "no-store"
            )
            s_bad, h_bad, _ = down.request(
                API_HOSTS[0],
                path,
                method,
                b"{}" if method == "POST" else None,
                headers={"Origin": "http://evil.example"},
            )
            assert (
                s_bad in {502, 503, 504}
                and "Access-Control-Allow-Origin" not in h_bad
                and h_bad.get("Vary") == "Origin"
                and h_bad.get("Cache-Control") == "no-store"
            )


@pytest.mark.parametrize("legacy", [False, True])
def test_real_app_behind_nginx_handles_route_specific_preflights_and_modern_2026_07_28_mcp(
    database, legacy
):
    import mcp_types as types
    import uvicorn

    from smithguard import summary_contract
    from tests.test_service_api import _public_client

    nginx_bin = shutil.which("nginx")
    assert nginx_bin, "Install Nginx for real-app origin tests"
    with tempfile.TemporaryDirectory(prefix="sg-real-origin-") as directory:
        root = Path(directory)
        release = root / "release"
        (release / "site").mkdir(parents=True)
        (release / "site/index.html").write_text("Synthetic public origin fixture")
        (root / "current").symlink_to(release, target_is_directory=True)
        conf = (ROOT / "deploy/nginx/smithguard.conf" if legacy else CANDIDATE).read_text()
        conf = conf.replace("/run/smithguard-origin/nginx.sock", str(root / "o.sock"))
        conf = conf.replace("/run/smithguard-api/api.sock", str(root / "a.sock"))
        conf = conf.replace("/opt/SmithGuard/current", str(root / "current"))
        config = root / "nginx.conf"
        config.write_text(
            "daemon off; master_process off;\n"
            f"pid {root}/pid; error_log {root}/error.log;\n"
            "events {}\nhttp {\n"
            f"client_body_temp_path {root}/body; proxy_temp_path {root}/proxy;\n"
            f"fastcgi_temp_path {root}/fastcgi; uwsgi_temp_path {root}/uwsgi;\n"
            f"scgi_temp_path {root}/scgi;\n{conf}\n}}\n"
        )
        app = _public_client(database).app
        uv_cfg = uvicorn.Config(app, uds=str(root / "a.sock"), log_level="error")
        server = uvicorn.Server(uv_cfg)
        uv_thread = threading.Thread(target=server.run, daemon=True)
        uv_thread.start()
        deadline = time.monotonic() + 10
        while not (root / "a.sock").exists() or not server.started:
            assert time.monotonic() < deadline, "uvicorn startup deadline"
            time.sleep(0.02)
        process = subprocess.Popen([nginx_bin, "-e", "stderr", "-p", str(root), "-c", str(config)])
        try:
            deadline = time.monotonic() + 5
            while not (root / "o.sock").exists():
                assert process.poll() is None, (root / "error.log").read_text()
                assert time.monotonic() < deadline, "Nginx startup deadline"
                time.sleep(0.02)
            client = Origin(root, release / "site")
            deadline = time.monotonic() + 5
            while client.request(API_HOSTS[0], "/v1/coverage.json", "GET")[0] != 200:
                assert time.monotonic() < deadline, "app coverage readiness deadline"
                time.sleep(0.05)
            for path, req_method, expect_headers in (
                (
                    summary_contract.MCP_PATH,
                    "POST",
                    {"accept", "content-type", "mcp-protocol-version", "mcp-method", "mcp-name"},
                ),
                (summary_contract.REST_PATH, "POST", {"accept", "content-type"}),
                (summary_contract.OPENAPI_PATH, "GET", {"accept"}),
            ):
                s, raw_h, _ = client.request(
                    API_HOSTS[0],
                    path,
                    "OPTIONS",
                    headers={
                        "Origin": "https://chatgpt.com",
                        "Access-Control-Request-Method": req_method,
                    },
                )
                h = {k.lower(): v for k, v in raw_h.items()}
                allowed = {x.strip().lower() for x in h["access-control-allow-headers"].split(",")}
                assert s == 204 and h["access-control-allow-origin"] == "*"
                assert allowed == expect_headers
            modern_meta = {
                types.PROTOCOL_VERSION_META_KEY: "2026-07-28",
                types.CLIENT_CAPABILITIES_META_KEY: {},
                types.CLIENT_INFO_META_KEY: {"name": "browser-test", "version": "1.0"},
            }
            mcp_headers = {
                "Origin": "https://chatgpt.com",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
            }
            s_disc, h_disc, b_disc = client.request(
                API_HOSTS[0],
                summary_contract.MCP_PATH,
                "POST",
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "server/discover",
                        "params": {"_meta": modern_meta},
                    }
                ).encode(),
                headers={**mcp_headers, "MCP-Method": "server/discover"},
            )
            assert (
                s_disc == 200
                and {k.lower(): v for k, v in h_disc.items()}["access-control-allow-origin"] == "*"
            ), b_disc
            assert "2026-07-28" in json.loads(b_disc)["result"]["supportedVersions"]
            s_list, h_list, b_list = client.request(
                API_HOSTS[0],
                summary_contract.MCP_PATH,
                "POST",
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list",
                        "params": {"_meta": modern_meta},
                    }
                ).encode(),
                headers={**mcp_headers, "MCP-Method": "tools/list"},
            )
            assert (
                s_list == 200
                and {k.lower(): v for k, v in h_list.items()}["access-control-allow-origin"] == "*"
            )
            assert [t["name"] for t in json.loads(b_list)["result"]["tools"]] == [
                summary_contract.TOOL_NAME
            ]
            s_call, h_call, b_call = client.request(
                API_HOSTS[0],
                summary_contract.MCP_PATH,
                "POST",
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": summary_contract.TOOL_NAME,
                            "arguments": {
                                "ecosystem": "pypi",
                                "name": "django",
                                "version": "2.2.17",
                            },
                            "_meta": modern_meta,
                        },
                    }
                ).encode(),
                headers={
                    **mcp_headers,
                    "MCP-Method": "tools/call",
                    "MCP-Name": summary_contract.TOOL_NAME,
                },
                client_ip="8.8.8.8",
            )
            assert (
                s_call == 200
                and {k.lower(): v for k, v in h_call.items()}["access-control-allow-origin"] == "*"
            )
            call_doc = json.loads(b_call)["result"]["structuredContent"]
            summary_contract.SUMMARY_VALIDATOR.validate(call_doc)
            assert call_doc["artifact"]["ecosystem"] == "pypi"
            assert call_doc["client_signature_verified"] is False
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            server.should_exit = True
            uv_thread.join(timeout=5)


@pytest.mark.parametrize("legacy", [False, True])
def test_nginx_accepts_rfc3986_https_ipv6_origins_and_rejects_invalid_ipv6(legacy):
    with origin(legacy=legacy) as running:
        for valid_origin in ("https://[2001:db8::1]", "https://[2001:db8::1]:8443"):
            status, headers, _ = running.request(
                API_HOSTS[0],
                "/mcp/summaries",
                "GET",
                headers={"Origin": valid_origin},
            )
            assert status == 405, valid_origin
            assert headers.get("Access-Control-Allow-Origin") == "*", valid_origin
            assert headers.get("Vary") == "Origin"
            assert headers.get("Cache-Control") == "no-store"
        for invalid_origin in (
            "http://[2001:db8::1]",
            "https://[::::]",
            "https://[2001:db8:::1]",
            "https://[2001:db8::1::2]",
            "https://[1:2:3:4:5:6:7:8:9]",
        ):
            status, headers, _ = running.request(
                API_HOSTS[0],
                "/mcp/summaries",
                "GET",
                headers={"Origin": invalid_origin},
            )
            assert status == 405, invalid_origin
            assert "Access-Control-Allow-Origin" not in headers, invalid_origin
