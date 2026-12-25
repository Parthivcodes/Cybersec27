"""Regression coverage for the optional full-flow model."""
import unittest

from flow_analysis.csv_analysis import Evaluation, field_name


class ScoringTests(unittest.TestCase):
    def test_wrong_attack_class_counts_only_for_binary_detection(self):
        evaluation = Evaluation()
        evaluation.update(["DDOS attack-HOIC", "Benign", "unknown"], ["DoS", "BENIGN", "DoS"])
        report = evaluation.report()
        self.assertEqual(report["accuracy"], .5)
        self.assertEqual(report["attack_recall"], 1)
        self.assertEqual(report["excluded"], 1)
        self.assertEqual(report["classes"]["DDoS"]["recall"], 0)

    def test_aliases(self):
        self.assertEqual(field_name(" Fwd Packet Length Min"), "Fwd Pkt Len Min")
        self.assertEqual(field_name(" Tot Fwd Pkts"), "Total Fwd Packets")
        self.assertEqual(field_name("Init_Win_bytes_backward"), "Init Bwd Win Byts")

    def test_extended_evidence_and_label_independence(self):
        from analysis_engine import MODEL, active_model, analyze
        from flow_analysis.flow_features import EXTRA
        if not MODEL.exists() or len(active_model()) < 6:
            self.skipTest("Optional extended model unavailable")
        bundle = active_model()
        frame = bundle[4].iloc[:100].copy()
        for key in EXTRA:
            frame[key] = 0
        first = analyze(frame, bundle)
        second = analyze(frame.assign(Label="BENIGN"), bundle)
        self.assertEqual(first["counts"], second["counts"])
        self.assertTrue(first["examples"])
        for example in first["examples"]:
            self.assertEqual(len(example["contributions"]), 29)
            self.assertAlmostEqual(example["baseline_score"] + sum(example["contributions"].values()),
                                   example["score"], places=7)
