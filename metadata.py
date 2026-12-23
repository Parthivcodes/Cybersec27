"""Read passive one-second records, without consulting labels or opening network connections."""
from dataclasses import asdict
from itertools import groupby
from math import isfinite

from detector import Detector
from fixtures import Flow, replay

FIELDS = {"second", *Flow.__annotations__}
FLAGS = {"rare_dns_type", "rare_tls_fingerprint", "repeated_tls_sizes"}


def sample():
    return [dict(second=t, **asdict(flow))
            for t, batch in replay("mixed", 824, background=2) for flow in batch]


def parse(row):
    if not isinstance(row, dict) or set(row) != FIELDS:
        raise ValueError("Use the metadata sample fields, including second, id, source and destination.")
    values = {}
    for key, value in row.items():
        if key in {"source", "destination", "endpoint", "id"}:
            if not isinstance(value, str) or not value.strip() or len(value) > 128 or not value.isprintable():
                raise ValueError(f"Invalid {key}")
            values[key] = value.strip()
        elif key in FLAGS:
            flag = str(value).lower()
            if flag not in ("true", "false", "1", "0"):
                raise ValueError(f"Invalid {key}")
            values[key] = flag in ("true", "1")
        elif key == "dns_entropy":
            entropy = float(value)
            if not isfinite(entropy) or not 0 <= entropy <= 8:
                raise ValueError("Invalid DNS entropy")
            values[key] = entropy
        else:
            number = int(str(value))
            if not 0 <= number < 2**53:
                raise ValueError(f"Invalid {key}")
            values[key] = number
    return values.pop("second"), Flow(**values)


def inspect_metadata(rows, models, snapshot=None):
    if not 1 <= len(rows) <= 50000:
        raise ValueError("Supply 1 to 50,000 metadata records")
    detector = Detector(models)
    alerts, ids = [], set()
    previous = -1
    count = 0
    for second, group in groupby(map(parse, rows), key=lambda pair: pair[0]):
        if second < previous:
            raise ValueError("Sort records by second")
        previous = second
        batch = []
        for _, flow in group:
            if flow.id in ids:
                raise ValueError("Duplicate flow ID")
            ids.add(flow.id)
            batch.append(flow)
        found = detector.update(second, batch)
        if snapshot is not None:
            snapshot.observe(second, batch, found)
        count += len(found)
        alerts.extend(found[:30-len(alerts)])
    return dict(kind="Metadata", scenario="Passive metadata", rows=len(rows), alerts=alerts, alert_count=count)
