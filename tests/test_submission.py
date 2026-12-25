import unittest
from detector import Detector, fit_models
from fixtures import Flow


class SubmissionRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = fit_models()

    def test_interleaved_retry_cycles(self):
        detector = Detector(self.models)
        events = []
        for t in (0,7,11,18,22,29):
            events.extend(detector.update(t,[Flow(str(t),"client","service",
                bytes_out=180 if t%11 == 0 else 60, destination_port=443)]))
        self.assertTrue(any(a["threat_class"]=="beacon" and a["severity"]=="review" for a in events))

    def test_responding_service(self):
        rows = [Flow(str(i), str(i%8), "site", bytes_in=2000) for i in range(999)]
        self.assertFalse(Detector(self.models).update(0, rows))

    def test_repeated_patterns_across_chunks(self):
        import pandas as pd
        from flow_analysis.repetition import Repetition
        from analysis_engine import FEATURES
        frame = pd.DataFrame([[10,2,1,20,10,10,10,5]]*60, columns=FEATURES)
        frame["Timestamp"] = "14/02/2018 08:00:13"
        frame["Dst Port"] = "443"
        frame["Protocol"] = "6"
        tracker = Repetition()
        tracker.update(frame, frame[FEATURES])
        self.assertEqual(tracker.report()["groups"], 0)
        tracker.update(frame, frame[FEATURES])
        self.assertEqual(tracker.report()["examples"][0]["count"], 120)
