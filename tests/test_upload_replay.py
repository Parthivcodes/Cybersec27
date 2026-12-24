import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import app
from metadata import sample


class UploadedReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.DashboardHandler)
        cls.server.models = app.fit_models()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}/api/"
        cls.worker = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.worker.join()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch("history_store.__file__", str(Path(folder.name)/"storage.py")))
        self.enterContext(patch("app.sleep"))

    def upload(self, body, mime="application/json"):
        request = Request(self.base+"analyze", body, {"Content-Type": mime, "X-File-Name": "my%20flows.csv"})
        with urlopen(request, timeout=20) as response:
            return json.load(response)

    def play(self, identifier, activity="all"):
        url = self.base + f"replay?scenario=upload&run={identifier}&activity={activity}"
        with urlopen(url, timeout=10) as response:
            events = [json.loads(line[6:]) for line in response if line.startswith(b"data: ")]
        return events[:-1], events[-1]

    def test_pcap_upload(self):
        from test_capture import fixture
        upload = self.upload(fixture(), "application/vnd.tcpdump.pcap")
        ticks, result = self.play(upload["run_id"])
        self.assertEqual(result["rows"], 2)
        self.assertEqual(upload["scenario"], "Passive PCAP")
        self.assertEqual(len(ticks), 2)

    def test_sources_filters_persistence_and_expiry(self):
        data = sample()
        original = self.upload(json.dumps(data).encode())
        other = self.upload(json.dumps([dict(data[0], source="custom-node", second=451)]).encode())
        with urlopen(self.base+"uploads") as response:
            latest, older = json.load(response)
        self.assertEqual(latest["name"], "my flows.csv")
        self.assertIn("custom-node", latest["nodes"].values())
        self.assertNotIn("custom-node", older["nodes"].values())
        ticks, summary = self.play(original["run_id"])
        self.assertEqual(summary["alert_count"], 6)
        self.assertEqual(summary["rows"], len(data))
        self.assertEqual(sum(n for t in ticks for _, _, n in t["links"]), len(data))
        self.assertEqual(self.play(original["run_id"]), (ticks, summary))
        filtered, result = self.play(original["run_id"], "recon")
        self.assertEqual(result["alert_count"], 1)
        self.assertEqual([a["threat_class"] for t in filtered for a in t["alerts"]], ["recon"])
        self.assertEqual(self.play(other["run_id"])[0][0]["first"], 451)
        with self.assertRaises(HTTPError) as error:
            self.play(other["run_id"], "recon")
        self.assertEqual(error.exception.code, 400)
        for _ in range(99):
            app.history(dict(kind="Replay", rows=1))
        with self.assertRaises(HTTPError) as error:
            self.play(original["run_id"])
        self.assertEqual(error.exception.code, 404)

    @unittest.skipUnless((Path(__file__).resolve().parents[1]/"data/model.joblib").exists(), "Train CIC first")
    def test_csv_predictions_and_missing_ids(self):
        from analysis_engine import active_model
        frame = active_model()[4].copy()
        frame["Label"] = "ignored"
        a = self.upload(frame.to_csv(index=False).encode(), "text/csv")
        ticks, summary = self.play(a["run_id"])
        self.assertEqual(summary["rows"], a["rows"])
        self.assertEqual(summary["alert_count"], a["flagged"])
        self.assertFalse(any(t["links"] for t in ticks))
        self.assertEqual(self.play(a["run_id"], "PortScan")[1]["rows"], a["counts"]["PortScan"])
        frame["Source IP"], frame["Destination IP"] = "test-source", "test-target"
        b = self.upload(frame.iloc[:15].to_csv(index=False).encode(), "text/csv")
        ticks, summary = self.play(b["run_id"])
        self.assertEqual(sum(n for t in ticks for _, _, n in t["links"]), 15)
