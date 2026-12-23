import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from history_store import history, analytics


class HistoryTests(unittest.TestCase):
    def test_isolated_history(self):
        with tempfile.TemporaryDirectory() as folder, patch("history_store.__file__", str(Path(folder)/"store.py")):
            self.assertEqual(analytics()["trend"], [])
            for seed in range(100):
                history(dict(kind="Replay", seed=seed, rows=20, alerts=[]))
            run_id = history(dict(kind="Dataset", rows=42, flagged=3, counts={"Bot": 2, "BENIGN": 40}))
            self.assertIsNone(history(run_id=1))
            self.assertEqual(history(run_id=run_id)["rows"], 42)
            result = analytics()
            self.assertEqual(len(result["trend"]), 100)
            self.assertEqual(result["upload_predictions"]["Bot"], 2)
            self.assertEqual(result["by_kind"]["Replay"]["runs"], 99)
