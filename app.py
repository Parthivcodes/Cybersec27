import argparse
import csv
import gzip
from functools import lru_cache
from metadata import inspect_metadata, sample
import io
import secrets
from history_store import analytics, history
import webbrowser
from threading import Thread
from urllib.request import urlopen
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from pathlib import Path
from tempfile import SpooledTemporaryFile
from threading import BoundedSemaphore
from time import sleep
from urllib.parse import parse_qs, urlsplit, unquote
from upload_replay import Snapshot, ENDPOINTS, playback

from detector import Detector, fit_models
from fixtures import LABELS, NODES, replay

STATIC = {
    "/lab": ("index.html", "text/html; charset=utf-8"),
    "/analyze": ("tools.html", "text/html; charset=utf-8"),
    "/history": ("tools.html", "text/html; charset=utf-8"),
    "/performance": ("tools.html", "text/html; charset=utf-8"),
    "/tools.js": ("tools.js", "text/javascript; charset=utf-8"),
    "/": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}
WEB = Path(__file__).with_name("web")
UPLOAD_SLOTS = BoundedSemaphore(2)
STREAM_SLOTS = BoundedSemaphore(8)
DEMO_SEED = 404
DEMO_SECONDS = 32
CSV_BYTES = 400_000_000
OTHER_UPLOAD_BYTES = 32_000_000
EXAMPLE = {"normal": "Normal activity", **LABELS}


def topology_node(entity):
    if entity in NODES:
        return entity
    return "internal-services" if entity.startswith("internal-") else "external"


@lru_cache(maxsize=20)
def asset(name, modified, compressed):
    data = (WEB / name).read_bytes()
    return gzip.compress(data, compresslevel=4) if compressed else data


class DashboardHandler(BaseHTTPRequestHandler):
    def respond(self, content, content_type, status=200, filename=None, compressed=False):
        self.send_response(status)
        if compressed:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Vary", "Accept-Encoding")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, value, status=200):
        self.respond(json.dumps(value).encode(), "application/json", status)

    def do_POST(self):
        if self.path != "/api/analyze":
            return self.send_json({"error": "Unknown route"}, 404)
        if self.headers.get_content_type() not in ("text/csv", "application/json", "application/vnd.tcpdump.pcap"):
            return self.send_json({"error": "Choose CSV, JSON or PCAP"}, 415)
        if not UPLOAD_SLOTS.acquire(blocking=False):
            return self.send_json({"error": "Analysis busy. Retry shortly."}, 503)
        try:
            self.connection.settimeout(30)
            try:
                return self.analyze_upload()
            except TimeoutError:
                return self.send_json({"error": "The upload timed out. Select the file and try again."}, 408)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return
        finally:
            UPLOAD_SLOTS.release()

    def analyze_csv_upload(self, size, snapshot):
        with SpooledTemporaryFile(max_size=4_000_000) as source:
            if size > 4_000_000:
                source.rollover()
            remaining = size
            while remaining:
                block = self.rfile.read(min(1024 * 1024, remaining))
                if not block:
                    raise ValueError("The file upload was incomplete.")
                source.write(block)
                remaining -= len(block)
            source.seek(0)
            reader_text = io.TextIOWrapper(source, encoding="utf-8-sig", newline="")
            try:
                reader = csv.DictReader(reader_text)
                fields = [key.strip() for key in reader.fieldnames or []]
                if not fields:
                    raise ValueError("The CSV is empty. Supply a header and flow rows.")
                if len(set(fields)) != len(fields):
                    raise ValueError("Duplicate CSV fields")
                if "second" in fields:
                    if size > OTHER_UPLOAD_BYTES:
                        raise ValueError("Passive metadata CSV limit is 32 MB.")
                    reader.fieldnames = fields
                    return inspect_metadata(list(islice(reader, 50001)), self.server.models, snapshot)
            finally:
                reader_text.detach()
            from analysis_engine import analyze_csv
            return analyze_csv(source, fields, snapshot)

    def analyze_upload(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            content_type = self.headers.get_content_type()
            is_csv = content_type == "text/csv"
            is_pcap = content_type == "application/vnd.tcpdump.pcap"
            limit = CSV_BYTES if is_csv else OTHER_UPLOAD_BYTES
            if size <= 0:
                raise ValueError("Choose a nonempty flow file.")
            if size > limit:
                return self.send_json({"error": f"File limit is {limit // 1_000_000} MB for this format."}, 413)
            snapshot = Snapshot()
            filename = unquote(self.headers.get("X-File-Name", "Uploaded flows"))
            filename = "".join(c for c in filename if c.isprintable())[:120]
            if is_csv:
                result = self.analyze_csv_upload(size, snapshot)
            else:
                body = self.rfile.read(size)
                if len(body) != size:
                    raise ValueError("The file upload was incomplete.")
                if is_pcap:
                    from capture import capture_rows
                    rows, skipped = capture_rows(body)
                    result = inspect_metadata(rows, self.server.models, snapshot)
                    result.update(scenario="Passive PCAP", skipped=skipped)
                else:
                    result = self.analyze_json_upload(body, snapshot)
        except (ImportError, FileNotFoundError):
            return self.send_json({"error": "Run the dataset setup in README.md first."}, 503)
        except (csv.Error, ValueError, TypeError, OverflowError, RecursionError) as error:
            return self.send_json({"error": str(error)[:300]}, 400)
        result["upload"] = filename
        result["run_id"] = history({"kind": "Dataset", **result}, snapshot=snapshot.build(filename))
        self.send_json(result)

    def analyze_json_upload(self, body, snapshot):
        rows = json.loads(body)
        if isinstance(rows, dict) and "rows" in rows and ({"counts", "alerts"} & rows.keys()):
            raise ValueError("This JSON is a saved investigation report. Open Investigations to view local reports, "
                             "or select the original CSV, JSON flow array, or PCAP to analyze it.")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError("Expected an array of flow objects")
        if len(rows) > 50000:
            raise ValueError("JSON flow limit is 50,000 rows.")
        if rows and "second" in rows[0]:
            return inspect_metadata(rows, self.server.models, snapshot)
        import pandas as pd
        from analysis_engine import EXTENDED, analyze, input_columns, upload_model
        if not rows:
            raise ValueError("Supply a nonempty JSON array of flow records.")
        columns = input_columns(rows[0])
        selected = {k: v for k, v in columns.items() if v in (*EXTENDED, *ENDPOINTS)}
        frame = pd.DataFrame([{v: row.get(k) for k, v in selected.items()} for row in rows])
        if any(isinstance(value, (bool, list, dict)) for row in rows for k, value in row.items() if k in selected):
            raise ValueError("CIC flow values must be numbers or numeric strings.")
        return analyze(frame, bundle=upload_model(frame.columns), snapshot=snapshot)

    def do_GET(self):
        request = urlsplit(self.path)
        if request.path == "/api/uploads":
            return self.send_json(history(replay=True))
        if request.path == "/api/metadata-sample":
            return self.respond(json.dumps(sample()).encode(), "application/json", filename="simulated-flows.json")
        if request.path == "/api/model":
            try:
                from analysis_engine import active_model, upload_model, EXTENDED
                bundle = active_model()
                extended = upload_model(EXTENDED)
            except (ImportError, FileNotFoundError):
                return self.send_json(dict(ready=False))
            return self.send_json(dict(ready=True, replay=len(bundle) > 4,
                                       extended=extended[3]["generation"] if extended is not bundle else None,
                                       generation=bundle[3]["generation"] if len(bundle)>3 else "legacy"))
        if request.path == "/api/analytics":
            return self.send_json(analytics())
        if request.path.startswith("/api/history/"):
            identifier = request.path.removeprefix("/api/history/")
            if not identifier.isascii() or not identifier.isdigit() or len(identifier) > 18:
                return self.send_json({"error": "Invalid investigation ID"}, 400)
            run = history(run_id=int(identifier))
            if run is None:
                return self.send_json({"error": "Investigation unavailable"}, 404)
            if parse_qs(request.query).get("download") == ["1"]:
                payload = json.dumps(run, indent=2).encode()
                return self.respond(payload, "application/json", filename=f"investigation-{identifier}.json")
            return self.send_json(run)
        if request.path == "/api/history":
            return self.send_json(history())
        if request.path == "/api/performance":
            return self.send_json(json.loads((WEB.parent / "evaluation.json").read_text()))
        if request.path in STATIC:
            name, content_type = STATIC[request.path]
            compressed = "gzip" in [v.strip() for v in self.headers.get("Accept-Encoding", "").split(",")]
            self.respond(asset(name, (WEB / name).stat().st_mtime_ns, compressed),
                         content_type, compressed=compressed)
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
        try:
            seed = int(query.get("seed", [secrets.randbelow(2**32)])[0])
            duration = int(query.get("duration", [DEMO_SECONDS])[0])
            devices = int(query.get("devices", [8])[0])
            volume = int(query.get("background", [14])[0])
            if not (0 <= seed < 2**32 and 24 <= duration <= 120 and 1 <= volume <= 100 and 4 <= devices <= 8):
                raise ValueError
        except ValueError:
            return self.send_json({"error": "Invalid replay settings"}, 400)
        if scenario not in (*EXAMPLE, "upload", "mixed", "blind", "cic2017") or speed not in {"1", "2", "4"}:
            self.send_json({"error": "Choose a supported scenario and replay speed"}, 400)
            return
        if not STREAM_SLOTS.acquire(blocking=False):
            self.send_json({"error": "Replay capacity reached. Try again shortly."}, 503)
            return
        try:
            if scenario == "upload":
                identifier = query.get("run", [""])[0]
                if not identifier.isascii() or not identifier.isdigit() or len(identifier) > 18:
                    return self.send_json({"error": "Choose an uploaded file"}, 400)
                saved = history(run_id=int(identifier), replay=True)
                if saved is None:
                    return self.send_json({"error": "File expired. Analyze the file again."}, 404)
                info, buckets = saved
                activity = query.get("activity", ["all"])[0]
                if activity != "all" and activity not in info["activities"]:
                    return self.send_json({"error": "Activity absent from upload"}, 400)
            if scenario == "cic2017":
                try:
                    from analysis_engine import active_model, dataset_ticks
                    bundle = active_model()
                    if len(bundle) < 5:
                        raise FileNotFoundError
                except (ImportError, FileNotFoundError):
                    return self.send_json({"error": "Train the latest model first"}, 503)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-transform")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            if scenario == "upload":
                total = flagged = shown = 0
                for tick in playback(buckets, activity):
                    self.send_event("tick", tick)
                    total += tick["flows"]
                    flagged += tick["alert_count"]
                    shown += len(tick["alerts"])
                    if tick["second"] + 1 < len(buckets):
                        sleep(1 / int(speed))
                self.send_event("complete", dict(rows=total, alert_count=flagged, shown=shown,
                                                 run_id=int(identifier), activity=activity))
                return
            if scenario == "cic2017":
                summary = dict(kind="Dataset replay", scenario="Friday holdout", rows=0, correct=0,
                               alerts=[], seed=seed, generation=bundle[3]["generation"])
                for tick in dataset_ticks(bundle, seed):
                    summary["rows"] += tick["flows"]
                    summary["correct"] += tick.pop("correct")
                    summary["alerts"].extend(tick["alerts"])
                    self.send_event("tick", tick)
                    if summary["rows"] < len(bundle[4]):
                        sleep(1 / int(speed))
                summary["alert_count"] = len(summary["alerts"])
                summary["alerts"] = summary["alerts"][:30]
                summary["run_id"] = history(summary)
                self.send_event("complete", summary)
                return
            detector = Detector(self.server.models)
            blind = scenario == "blind"
            actual = list(EXAMPLE)[seed % len(EXAMPLE)] if blind else scenario
            observed = []
            total = 0
            for second, flows in replay(actual, seed, duration, volume, devices):
                total += len(flows)
                alerts = detector.update(second, flows)
                observed.extend(alerts)
                links = Counter((topology_node(row.source), topology_node(row.destination)) for row in flows)
                self.send_event("tick", {
                    "second": second, "flows": len(flows), "alerts": alerts,
                    "links": [[source, target, count] for (source, target), count in links.items()],
                })
                if second + 1 < duration:
                    sleep(1 / int(speed))
            summary = dict(kind="Blind replay" if blind else "Replay", scenario="Combined anomalies" if actual == "mixed" else EXAMPLE[actual],
                           rows=total, alerts=observed, seed=seed, duration=duration, background=volume, devices=devices)
            summary["run_id"] = history(summary)
            self.send_event("complete", summary)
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
    try:
        listener = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    except OSError as error:
        if not args.open or (error.errno not in (48, 98, 10048) and getattr(error, 'winerror', None) != 10013):
            raise
        print("Port in use. Opening this version on a free local port.", flush=True)
        listener = ThreadingHTTPServer((args.host, 0), DashboardHandler)
    with listener as server:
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
