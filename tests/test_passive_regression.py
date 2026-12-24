"""Regression checks for passive streaming, false alarms and schema validation."""
from dataclasses import asdict
from hashlib import md5
import json
import threading
import unittest
from pathlib import Path

from capture import ja3_profile
from detector import Detector, fit_models
from fixtures import Flow
from stream import consume


class PassiveRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = fit_models()

    def test_idle_flush_before_eof(self):
        released = threading.Event()

        def lines():
            flow = Flow("a", "a", "b", requests=800, syn_count=800)
            yield json.dumps(dict(second=0, **asdict(flow)))
            released.wait(3)

        try:
            iterator = consume(lines(), self.models, flush_seconds=.05)
            self.assertEqual(next(iterator)["threat_class"], "flood")
            self.assertFalse(released.is_set())
        finally:
            released.set()
        self.assertEqual(list(iterator), [])

    def test_cross_boundary(self):
        def lines():
            for t in range(0, 8, 2):
                yield json.dumps(dict(second=t, **asdict(Flow(str(t), "a", "b", bytes_out=125))))
                if t == 4:
                    for i in range(49998):
                        yield json.dumps(dict(second=t, **asdict(Flow("other"+str(i), "c", "d"))))
        self.assertIn("beacon", [a["threat_class"] for a in consume(lines(), self.models)])

    def test_udp_amplification(self):
        rows = [Flow(str(i), str(i), "receiver", protocol="udp", bytes_out=1350, bytes_in=25)
                for i in range(150)]
        alerts = Detector(self.models).update(0, rows)
        self.assertTrue(any("amplification" in str(a["evidence"]) for a in alerts))

    def test_regular_monitor_and_bulk_review(self):
        detector = Detector(self.models)
        for t in (0, 60, 120, 180):
            events = detector.update(t, [Flow(str(t), "a", "b", bytes_out=140)])
        self.assertEqual(events[0]["severity"], "review")
        backup = Flow("b", "c", "d", bytes_out=8000000)
        self.assertEqual(detector.update(181, [backup])[0]["severity"], "review")

    def test_passive_hello(self):
        body = bytes.fromhex("0303") + bytes(32) + bytes.fromhex("0000040a0a130101000000")
        hello = bytes([1]) + len(body).to_bytes(3, "big") + body
        record = bytes.fromhex("160301") + len(hello).to_bytes(2, "big") + hello
        expected = md5(b"771,4865,,,", usedforsecurity=False).hexdigest()
        self.assertEqual(ja3_profile(record), "JA3-" + expected)
        self.assertIsNone(ja3_profile(record[:-1]))

    @unittest.skipUnless((Path(__file__).resolve().parents[1]/"data/model.joblib").exists(), "Train CIC first")
    def test_inconsistent_lengths_and_alert_fields(self):
        import pandas as pd
        from analysis_engine import active_model, analyze, clean, FEATURES
        self.assertTrue(clean(pd.DataFrame([[1,.5,0,10,0,10,0,0],
                                           [1,1,0,100,0,50,0,0]], columns=FEATURES)).empty)
        sample = active_model()[4].head(40).assign(Timestamp="T", source="src", destination="dst")
        result = analyze(sample)
        self.assertTrue(result["examples"])
        for example in result["examples"]:
            self.assertEqual(example["timestamp"], "T")
            self.assertIn(example["entity"], ["src", "dst"])
            self.assertTrue(example["evidence"])
