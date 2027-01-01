#!/usr/bin/env python3
"""Local documentation and two fixed demo health previews; no API credentials."""
import html
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl

PORT = 18780
VM = "10.20.55.12"
DOCUMENT = Path(__file__).resolve().parents[1] / "docs" / "control-api.md"
TARGETS = {"/php": "php.demo.test", "/node": "node.demo.test"}


class DemoConnection(http.client.HTTPSConnection):
    def connect(self):
        # The isolated development VM uses self-signed site certificates.
        # Connect only to its fixed IP, preserving the fixed site's TLS SNI.
        raw = socket.create_connection((VM, 443), timeout=5)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


class Preview(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Host") not in {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}:
            self.send_error(403)
            return
        if self.path == "/":
            self.page("Local CloudPanel preview", """
                <h1>Local CloudPanel preview</h1>
                <p><a href="/docs">Management API documentation</a></p>
                <p><a href="/php">PHP demo health</a> · <a href="/node">Node demo health</a></p>
                <p><a href="https://127.0.0.1:18443/">CloudPanel login (SSH tunnel)</a></p>
                <p>This page previews documentation and public demo health responses.
                The private management API has no browser interface.</p>""")
        elif self.path == "/docs":
            self.page("Management API documentation", "<p><a href='/'>Home</a></p><pre>" +
                      html.escape(DOCUMENT.read_text()) + "</pre>")
        elif self.path in TARGETS:
            connection = DemoConnection(TARGETS[self.path], timeout=5,
                                        context=ssl._create_unverified_context())
            try:
                connection.request("GET", "/health", headers={"Host": TARGETS[self.path]})
                response = connection.getresponse()
                body = response.read(65537)
                if len(body) > 65536:
                    raise ValueError("Upstream response too large")
                self.reply(response.status, "application/json; charset=utf-8", body)
            except (OSError, ValueError, http.client.HTTPException):
                self.send_error(502, "Demo VM is unavailable")
            finally:
                connection.close()
        else:
            self.send_error(404)

    def page(self, title, content):
        self.reply(200, "text/html; charset=utf-8", (
            "<!doctype html><html lang='en'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>{html.escape(title)}</title><style>"
            "body{max-width:960px;margin:40px auto;padding:0 20px;font:17px/1.6 system-ui}"
            "pre{white-space:pre-wrap;overflow-wrap:anywhere;font:14px/1.6 monospace}"
            f"</style><main>{content}</main></html>"
        ).encode())

    def reply(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print(f"Local preview: http://127.0.0.1:{PORT}/", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), Preview).serve_forever()
