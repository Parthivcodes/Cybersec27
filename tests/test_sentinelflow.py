import contextlib
import io
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import urlopen
from unittest.mock import patch

import app
from detector import Detector, fit_models
from fixtures import FOCUS, LABELS, replay

HOLDOUT_SEEDS = range(400, 412)


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = fit_models()

    def test_held_out_replays(self):
        for scenario in ("normal", *LABELS):
            for seed in HOLDOUT_SEEDS:
                with self.subTest(scenario=scenario, seed=seed):
                    detector = Detector(self.models)
                    alerts = [
                        alert for second, flows in replay(scenario, seed)
                        for alert in detector.update(second, flows)
                    ]
                    if scenario == "normal":
                        self.assertEqual(alerts, [])
                        continue
                    self.assertEqual(len(alerts), 1)
                    alert = alerts[0]
                    self.assertEqual(alert["entity"], FOCUS[scenario])
                    self.assertEqual(alert["threat_class"], scenario)
                    self.assertTrue(0.65 <= alert["confidence"] <= 1)
                    self.assertTrue(alert["flow_id"].startswith("F"))
                    self.assertTrue(alert["evidence"])
                    onset = 8 + seed % 3
                    self.assertGreaterEqual(alert["timestamp"], onset)
                    self.assertLessEqual(alert["timestamp"] - onset, 6)


class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), app.DashboardHandler)
        cls.server.models = fit_models()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.worker = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.worker.join()

    def test_static_and_scenario_endpoints(self):
        with urlopen(self.base + "/", timeout=3) as response:
            self.assertIn(b"SentinelFlow", response.read())
        with urlopen(self.base + "/api/scenarios", timeout=3) as response:
            data = json.load(response)
        self.assertEqual(set(data["scenarios"]), {"normal", *LABELS})

    def test_rejects_invalid_query_and_unknown_path(self):
        for path, code in (("/api/replay?scenario=invalid", 400), ("/api/replay?speed=0", 400),
                           ("/detector.py", 404)):
            with self.subTest(path=path), self.assertRaises(HTTPError) as raised:
                urlopen(self.base + path, timeout=3)
            self.assertEqual(raised.exception.code, code)

    def test_complete_replay_stream(self):
        with patch("app.sleep"), contextlib.redirect_stderr(io.StringIO()):
            with urlopen(self.base + "/api/replay?scenario=recon&speed=4", timeout=5) as response:
                self.assertIn("text/event-stream", response.headers["Content-Type"])
                frames = response.read().decode().strip().split("\n\n")
        ticks = [json.loads(frame.split("data: ", 1)[1]) for frame in frames[:-1]]
        self.assertEqual([tick["second"] for tick in ticks], list(range(app.DEMO_SECONDS)))
        self.assertTrue(frames[-1].startswith("event: complete\n"))
        alerts = [alert for tick in ticks for alert in tick["alerts"]]
        self.assertEqual([alert["entity"] for alert in alerts], ["workstation-7"])


if __name__ == "__main__":
    unittest.main()
