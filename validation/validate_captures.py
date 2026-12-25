"""Evaluate passive captures locally. No endpoint lookups or traffic generation."""
from collections import Counter
from itertools import groupby
from pathlib import Path

from capture import capture_rows
from detector import Detector, fit_models
from fixtures import Flow
from metadata import inspect_metadata

ROOT = Path(__file__).resolve().parents[1] / "data"


def zeek(path, models):
    records = []
    labels = {}
    with path.open() as stream:
        for line in stream:
            if line.startswith("#") or not line.endswith("\n"):
                continue
            fields = line.split()
            if len(fields) < 23:
                continue
            timestamp, uid, src, _, dst, port, proto = fields[:7]
            row = Flow(uid, src, dst, protocol=proto, destination_port=int(port),
                       endpoint="dns" if fields[7] == "dns" else proto,
                       bytes_out=int(fields[17]), bytes_in=int(fields[19]))
            records.append((int(float(timestamp)), row))
            labels[uid] = fields[-1]
    records.sort(key=lambda item: item[0])
    detector = Detector(models)
    matches = Counter()
    for second, group in groupby(records, key=lambda item: item[0]):
        for event in detector.update(second, [row for _, row in group]):
            matches[event["threat_class"], labels[event["flow_id"]]] += 1
    print(path.name, len(records), Counter(labels.values()), matches, flush=True)


if __name__ == "__main__":
    models = fit_models()
    for name in ("Attack", "Normal3", "tls", "dns"):
        rows, skipped = capture_rows((ROOT / (name + ".pcap")).read_bytes())
        result = inspect_metadata(rows, models)
        print(name, len(rows), skipped, Counter(r["endpoint"] for r in rows),
              Counter(a["threat_class"] for a in result["alerts"]), flush=True)
    for number in (7, 17, 36):
        zeek(ROOT / f"iot{number}.log", models)
