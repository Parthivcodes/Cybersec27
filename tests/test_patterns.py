import unittest
from ipaddress import ip_address

from detector import Detector, fit_models
from fixtures import Flow, LABELS
from metadata import inspect_metadata, parse, sample


class PatternTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = fit_models()

    def test_busy_network(self):
        from fixtures import replay
        for scenario in ("normal", "mixed"):
            for seed in (824, 825, 826):
                detector = Detector(self.models)
                events = [a for t, batch in replay(scenario, seed, background=1000)
                          for a in detector.update(t, batch)]
                self.assertCountEqual([a["threat_class"] for a in events],
                                      LABELS.keys() if scenario == "mixed" else [])
                self.assertTrue(all(a["timestamp"] >= 8 + seed % 3 for a in events))

    def test_read_only_feed(self):
        import json
        from stream import consume
        found = list(consume(map(json.dumps, sample()), self.models))
        self.assertCountEqual([a["threat_class"] for a in found], LABELS.keys())

    def test_address_independence(self):
        for prefix in ("192.0.2.1", "2001:db8::1"):
            names = {}
            rows = sample()
            for row in rows:
                for key in ("source", "destination"):
                    row[key] = names.setdefault(row[key], str(ip_address(prefix) + len(names)))
            result = inspect_metadata(rows, self.models)
            self.assertCountEqual([a["threat_class"] for a in result["alerts"]], LABELS.keys())

    def test_slow_jittered_connections(self):
        d = Detector(self.models)
        alerts = []
        for t in (0, 59, 121, 180):
            alerts += d.update(t, [Flow(str(t), "device", "service", bytes_out=140)])
        self.assertEqual([a["threat_class"] for a in alerts], ["beacon"])

    def test_name_features_and_protocol_evidence(self):
        _, flow = parse(dict(sample()[0], dns_name="abcd", protocol="tcp", syn_count=1))
        self.assertEqual((flow.dns_length, flow.dns_entropy, flow.dns_bigrams), (4, 2, 3))
        rows = [Flow("syn", "sender", "receiver", protocol="tcp", syn_count=800, requests=800)]
        self.assertEqual(Detector(self.models).update(0, rows)[0]["threat_class"], "flood")

    def test_slow_fanout(self):
        d = Detector(self.models)
        found = []
        for i in range(14):
            found += d.update(i, [Flow(str(i), "client", "server", destination_port=100+i)])
        self.assertEqual([a["threat_class"] for a in found], ["recon"])

    def test_device_baseline(self):
        d = Detector(self.models)
        found = []
        for i in range(10):
            found += d.update(i, [Flow(str(i), "client", "server", bytes_out=90000 if i>=7 else 1000)])
        self.assertEqual([a["threat_class"] for a in found], ["exfil"])
