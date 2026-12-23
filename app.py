import argparse
import webbrowser
from threading import Thread
from urllib.request import urlopen
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore
from time import sleep
from urllib.parse import parse_qs, urlsplit

from detector import Detector, fit_models
from fixtures import LABELS, NODES, replay

STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
WEB = Path(__file__).with_name("web")
STREAM_SLOTS = BoundedSemaphore(8)
DEMO_SEED = 404
DEMO_SECONDS = 32
EXAMPLE = {"normal": "Normal activity", **LABELS}


def topology_node(entity):
    if entity in NODES:
        return entity
    return "internal-services" if entity.startswith("internal-") else "external"


class DashboardHandler(BaseHTTPRequestHandler):
    def respond(self, content, content_type, status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, value, status=200):
        self.respond(json.dumps(value).encode(), "application/json", status)

    def do_GET(self):
        request = urlsplit(self.path)
        if request.path in STATIC:
            name, content_type = STATIC[request.path]
            self.respond((WEB / name).read_bytes(), content_type)
        elif request.path == "/api/scenarios":
            self.send_json({"scenarios": EXAMPLE, "nodes": NODES, "duration": DEMO_SECONDS})
        elif request.path == "/api/health":
            self.send_json({"status": "ok"})
        elif request.path == "/api/replay":
            self.serve_replay(parse_qs(request.query))
        else:
            self.send_json({"error": "Route not found"}, 404)

    def send_event(self, name, data):
        event = f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"
        self.wfile.write(event.encode())
        self.wfile.flush()

    def serve_replay(self, query):
        scenario = query.get("scenario", ["recon"])[0]
        speed = query.get("speed", ["2"])[0]
        if scenario not in EXAMPLE or speed not in {"1", "2", "4"}:
            self.send_json({"error": "Choose a supported scenario and replay speed"}, 400)
            return
        if not STREAM_SLOTS.acquire(blocking=False):
            self.send_json({"error": "Replay capacity reached. Try again shortly."}, 503)
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            detector = Detector(self.server.models)
            for second, flows in replay(scenario, DEMO_SEED, DEMO_SECONDS):
                alerts = detector.update(second, flows)
                links = Counter((topology_node(row.source), topology_node(row.destination)) for row in flows)
                self.send_event("tick", {
                    "second": second, "flows": len(flows), "alerts": alerts,
                    "links": [[source, target, count] for (source, target), count in links.items()],
                })
                if second + 1 < DEMO_SECONDS:
                    sleep(1 / int(speed))
            self.send_event("complete", {"scenario": scenario})
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        finally:
            STREAM_SLOTS.release()


def open_dashboard(url):
    with urlopen(url + "/api/health", timeout=10) as response:
        if json.load(response).get("status") == "ok":
            webbrowser.open(url + "/")


def main():
    parser = argparse.ArgumentParser(description="Start the SentinelFlow replay dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--open", action="store_true", help="Open the dashboard after startup")
    args = parser.parse_args()
    models = fit_models()
    with ThreadingHTTPServer((args.host, args.port), DashboardHandler) as server:
        server.models = models
        print(f"SentinelFlow running at http://{args.host}:{server.server_port}", flush=True)
        if args.open:
            url = f"http://{args.host}:{server.server_port}"
            Thread(target=open_dashboard, args=(url,), daemon=True).start()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            return


if __name__ == "__main__":
    main()
