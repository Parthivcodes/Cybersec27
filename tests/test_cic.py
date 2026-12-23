import unittest
from unittest.mock import patch
from pathlib import Path
import json
import threading
from urllib.request import urlopen, Request
from urllib.error import HTTPError

import app


@unittest.skipUnless((Path(__file__).resolve().parents[1] / "data/model.joblib").exists(),
                     "Train the CIC model before running integration tests")
class ModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from analysis_engine import active_model
        cls.bundle = active_model()
        cls.server = app.ThreadingHTTPServer(("127.0.0.1", 0), app.DashboardHandler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.worker = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.worker.join()

    def test_uploads_ignore_label_and_match(self):
        frame = self.bundle[4].iloc[:100].copy()
        with patch("app.history", return_value=1):
            csv = frame.to_csv(index=False).encode()
            frame["Label"] = "other"
            records = frame.to_json(orient="records", double_precision=15).encode()
            results = []
            for body, mime in [(csv, "text/csv"), (records, "application/json")]:
                request = Request(self.base + "/api/analyze", body,
                                  {"Content-Type": mime + "; charset=utf-8"})
                with urlopen(request, timeout=30) as response:
                    results.append(json.load(response))
            self.assertEqual(results[0]["counts"], results[1]["counts"])
            self.assertEqual(results[0]["rows"], 100)

    def test_classifier_explanations_reconstruct_score(self):
        from analysis_engine import analyze
        results = analyze(self.bundle[4].iloc[:100], self.bundle)
        self.assertTrue(results["examples"])
        for example in results["examples"]:
            total = example["baseline_score"] + sum(example["contributions"].values())
            self.assertAlmostEqual(total, example["score"], places=8)

    def test_replay(self):
        with patch("app.sleep"), patch("app.history", return_value=1) as save:
            with urlopen(self.base + "/api/replay?scenario=cic2017&seed=123", timeout=30) as response:
                events = [json.loads(line[6:]) for line in response if line.startswith(b"data: ")]
            summary = events.pop()
            self.assertEqual(len(events), 32)
            self.assertEqual(summary["rows"], 960)
            self.assertEqual(summary["alert_count"], sum(len(t["alerts"]) for t in events))
            self.assertEqual(summary["generation"], self.bundle[3]["generation"])
            self.assertNotIn("correct", events[0])
            save.assert_called_once()

    def test_invalid_parameters(self):
        for query in ("seed=-1", "background=0", "duration=200"):
            with self.assertRaises(HTTPError) as error:
                urlopen(self.base + "/api/replay?" + query)
            self.assertEqual(error.exception.code, 400)
