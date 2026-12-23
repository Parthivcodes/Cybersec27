import unittest

from detector import Detector, fit_models
from fixtures import LABELS, replay
from metadata import inspect_metadata, sample


class MetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = fit_models()

    def test_concurrent_signals_and_background(self):
        for devices in range(4, 9):
            for scenario in ("normal", "mixed"):
                for seed in (751, 752, 753):
                    detector = Detector(self.models)
                    alerts = []
                    for second, flows in replay(scenario, seed, background=100, devices=devices):
                        for flow in flows:
                            if flow.source.startswith("workstation-"):
                                self.assertLessEqual(int(flow.source.split("-")[1]), devices)
                        alerts.extend(detector.update(second, flows))
                    self.assertCountEqual([a["threat_class"] for a in alerts],
                                          LABELS.keys() if scenario == "mixed" else [])

    def test_metadata_roundtrip(self):
        rows = sample()
        result = inspect_metadata(rows, self.models)
        self.assertCountEqual([a["threat_class"] for a in result["alerts"]], LABELS.keys())
        strings = [{k: str(v) for k, v in row.items()} for row in rows]
        self.assertEqual(result, inspect_metadata(strings, self.models))
        for bad in (rows[::-1], rows[:1]*2, [dict(rows[0], dns_entropy="nan")],
                    [dict(rows[0], rare_dns_type="bad")], [{}], []):
            with self.assertRaises(ValueError):
                inspect_metadata(bad, self.models)

    def test_gap_expires_evidence(self):
        detector = Detector(self.models)
        for second in (0, 2, 4, 8):
            detector.update(second, [])
        self.assertEqual([t for t, _ in detector.history], [2, 4, 8])
