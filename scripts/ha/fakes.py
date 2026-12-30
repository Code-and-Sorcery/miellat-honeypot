"""Stands in for the Supervisor (GET) and for the user's phone (POST)."""
import http.server, json


class Handler(http.server.BaseHTTPRequestHandler):
    def reply(self, body):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ok = self.path == "/services/mqtt" and self.headers["Authorization"] == "Bearer test-token"
        self.reply(json.dumps({"data": {"host": "mqtt", "port": 1883}} if ok else {}).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        print("SINK " + body.decode(), flush=True)
        # What the push service of the mobile app answers.
        self.reply(json.dumps({"rateLimits": {
            "successful": 1, "errors": 0, "maximum": 500, "resetsAt": "2099-01-01T00:00:00Z"}}).encode())

    def log_message(self, *args):
        pass


http.server.ThreadingHTTPServer(("", 8000), Handler).serve_forever()
