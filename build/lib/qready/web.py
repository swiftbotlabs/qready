"""Local web page: paste a program id, get the readiness report. Program ids only (no source cloning)."""
import json
import threading
import time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from importlib import resources
from urllib.parse import urlparse, parse_qs

from .chain import ChainError
from .elf import ElfError
from .scan import scan_program
from .util import parse_pubkey

_lock = threading.Lock()
_last = [0.0]


def serve(host, port, rpc):
    page = resources.files("qready").joinpath("static/index.html").read_bytes()

    class H(BaseHTTPRequestHandler):
        server_version = "qready"

        def _send(self, code, body, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path in ("/", "/index.html"):
                return self._send(200, page, "text/html; charset=utf-8")
            if u.path == "/api/scan":
                pid = (parse_qs(u.query).get("id") or [""])[0].strip()
                try:
                    parse_pubkey(pid)
                except ValueError as e:
                    return self._send(400, json.dumps({"error": str(e)}).encode(), "application/json")
                with _lock:  # one scan at a time, gently spaced for public RPC limits
                    wait = 0.5 - (time.time() - _last[0])
                    if wait > 0:
                        time.sleep(wait)
                    try:
                        rep = scan_program(pid, rpc)
                    except (ChainError, ElfError) as e:
                        return self._send(422, json.dumps({"error": str(e)}).encode(), "application/json")
                    finally:
                        _last[0] = time.time()
                return self._send(200, json.dumps(rep).encode(), "application/json")
            return self._send(404, b"not found", "text/plain")

        def log_message(self, fmt, *args):
            pass

    httpd = ThreadingHTTPServer((host, port), H)
    print("qready: open http://%s:%d/  (Ctrl-C to stop)" % (host, port))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
