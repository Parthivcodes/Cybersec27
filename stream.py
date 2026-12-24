"""Read ordered JSON Lines from stdin. Never open a network connection."""
import json
import sys
from detector import Detector, fit_models
from metadata import parse


def consume(lines, models):
    detector = Detector(models)
    previous = None
    batch = []
    count = 0
    for line in lines:
        if len(line) > 16384:
            raise ValueError("Record too long")
        second, flow = parse(json.loads(line))
        if previous is not None and second < previous:
            raise ValueError("Input must be ordered by second")
        if previous is not None and second != previous:
            yield from detector.update(previous, batch)
            count += len(batch)
            batch = []
            if count >= 50000:
                detector = Detector(models)
                count = 0
        if len(batch) >= 50000:
            raise ValueError("Too many records in one second")
        batch.append(flow)
        previous = second
    if batch:
        yield from detector.update(previous, batch)


if __name__ == "__main__":
    for alert in consume(sys.stdin, fit_models()):
        print(json.dumps(alert), flush=True)
