"""Stands in for the Supervisor (GET) and for the user's phone (POST)."""
import http.server, json


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ok = self.path == "/services/mqtt" and self.headers["Authorization"] == "Bearer test-token"
        self.reply(json.dumps({"data": {"host": "mqtt", "port": 1883}} if ok else {}).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        print("SINK " + body.decode(), flush=True)
        self.reply(b"")

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 8000), Handler).serve_forever()
