"""Start the offline PFA demo with `python -m demo`."""

import argparse
import json
import re
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .lab import Lab, RULES, SCENARIOS


STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    def send(self, body, content_type="application/json; charset=utf-8", status=200, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def json(self, data, status=200, filename=None):
        self.send(json.dumps(data, ensure_ascii=False, indent=2).encode(), status=status, filename=filename)

    def valid_host(self):
        return self.headers.get("Host") == self.server.origin.removeprefix("http://")

    def do_GET(self):
        if not self.valid_host():
            self.json({"error": "Adresse locale requise."}, 403)
            return
        if self.path in STATIC:
            name, content_type = STATIC[self.path]
            self.send(Path(__file__).with_name("static").joinpath(name).read_bytes(), content_type)
            return
        if self.path == "/api/dashboard":
            self.json({**self.server.lab.overview(), "scenarios": SCENARIOS, "rules": RULES})
            return
        match = re.fullmatch(r"/api/runs/([a-f0-9]{32})(/export)?", self.path)
        if match:
            run_id, export = match.groups()
            report = self.server.lab.report(run_id)
            if report is not None:
                self.json(report, filename=f"pfa-{run_id}.json" if export else None)
                return
        self.json({"error": "Élément introuvable."}, 404)

    def do_POST(self):
        if not self.valid_host() or self.headers.get("Origin") != self.server.origin:
            self.json({"error": "Origine locale requise."}, 403)
            return
        scenario = self.path.removeprefix("/api/replay/")
        if self.path.startswith("/api/replay/") and scenario in SCENARIOS:
            self.json({"id": self.server.lab.replay(scenario)}, 201)
            return
        verify = re.fullmatch(r"/api/tickets/(INC-[a-f0-9]{12})/verify", self.path)
        if verify and self.server.lab.verify(verify[1]):
            self.json({"verified": True})
            return
        self.json({"error": "Élément introuvable."}, 404)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", type=Path, default=Path(__file__).resolve().parent / "data" / "lab.sqlite3")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as error:
        parser.exit(1, f"Port indisponible. Choisissez un autre port avec --port. {error}\n")
    with server:
        server.lab = Lab(args.db)
        server.origin = f"http://127.0.0.1:{server.server_port}"
        print(server.origin, flush=True)
        if not args.no_browser:
            webbrowser.open(server.origin)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
