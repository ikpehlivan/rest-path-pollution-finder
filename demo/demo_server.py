#!/usr/bin/env python3
"""A deliberately vulnerable demo back end for trying the extension. Listens on loopback only.

Run it, send the requests below through Burp, then check them with the extension:

    curl -x http://127.0.0.1:8080 http://127.0.0.1:9009/forgot-password -d 'username=administrator'
    curl -x http://127.0.0.1:8080 'http://127.0.0.1:9009/lookup?username=administrator'
    curl -x http://127.0.0.1:8080 http://127.0.0.1:9009/api/reset \\
         -H 'Content-Type: application/json' -d '{"username":"administrator"}'
    curl -x http://127.0.0.1:8080 http://127.0.0.1:9009/safe/forgot-password -d 'username=administrator'

The first three are vulnerable. The last one is not.
"""
import json
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

USERS = {"administrator": "*****@example.net"}


def internal_call(value):
    """Mimics a front end that builds /api/v1/users/<value>/field/email without encoding the value."""
    url = "/api/v1/users/" + value + "/field/email"
    for mark in "#?":
        url = url.split(mark, 1)[0]
    parts = posixpath.normpath(url).split("/")[1:]
    if parts[:2] != ["api", "v1"]:
        return 404, {"error": "Not found"}
    if len(parts) == 6 and parts[2] == "users" and parts[4:] == ["field", "email"]:
        return lookup(parts[3])
    return 400, {"error": "Invalid route. Please refer to the API definition"}


def lookup(name):
    if name in USERS:
        return 200, {"result": USERS[name]}
    return 404, {"error": "Invalid username"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def handle_request(self):
        parts = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if "json" in self.headers.get("Content-Type", ""):
            try:
                params = json.loads(body)
            except ValueError:
                return self.reply(400, {"error": "Bad JSON"})
        else:
            source = body if self.command == "POST" else parts.query
            params = {key: values[0] for key, values in parse_qs(source, keep_blank_values=True).items()}
        call = lookup if parts.path.startswith("/safe/") else internal_call
        self.reply(*call(str(params.get("username", ""))))

    do_GET = do_POST = handle_request


if __name__ == "__main__":
    print("Demo server on http://127.0.0.1:9009")
    ThreadingHTTPServer(("127.0.0.1", 9009), Handler).serve_forever()
