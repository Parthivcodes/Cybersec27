"""Paced end-to-end check of the JSON Lines consumer, including its input queue."""
from dataclasses import asdict
import json
from time import monotonic, sleep
from statistics import quantiles

from detector import fit_models
from fixtures import Flow
from stream import consume


def main(seconds=90, rate=1000):
    models = fit_models()
    started = monotonic()
    sent = {}
    delays = []
    unexpected = []
    received = set()
    fanout = 0

    def records():
        for second in range(seconds):
            for i in range(rate):
                if i % 50 == 0:
                    sleep(max(0, started + second + i / rate - monotonic()))
                row = Flow(f"{second}-{i}", f"client-{i%8}", "site", bytes_in=2000)
                if i == 0:
                    row = Flow(f"{second}-0", "sender", f"target-{second}", requests=800, syn_count=800)
                    sent[row.id] = monotonic()
                yield json.dumps(dict(second=second, **asdict(row)))

    for alert in consume(records(), models):
        json.dumps(alert, allow_nan=False)
        key = alert["flow_id"]
        if alert["threat_class"] == "recon" and alert["entity"] == "sender" and key in sent:
            fanout += 1
        elif key not in sent or alert["threat_class"] != "flood" or key in received:
            unexpected.append(key)
        else:
            received.add(key)
            delays.append(monotonic() - sent[key])
    elapsed = monotonic() - started
    print(dict(rows=seconds*rate, elapsed=elapsed, processed_per_second=seconds*rate/elapsed,
               fanout=fanout, detections=len(received), unexpected=len(unexpected),
               p95_seconds=quantiles(delays, n=100)[94] if len(delays)>1 else None,
               maximum_seconds=max(delays, default=None)))
    if fanout != 1 or len(received) != seconds or unexpected or max(delays) > 2 or elapsed > seconds + 2:
        raise SystemExit("Sustained check failed")


if __name__ == "__main__":
    main()
