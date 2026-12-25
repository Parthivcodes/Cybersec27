import argparse
import json
import platform
from statistics import quantiles
from collections import Counter
from fixtures import LABELS
from time import perf_counter

from detector import Detector, fit_models
from fixtures import replay


def main():
    parser = argparse.ArgumentParser(description="Measure the replay engine without playback delays")
    parser.add_argument("--target", type=int, default=1000, help="minimum average flow records per second")
    parser.add_argument("--background", type=int, choices=(100, 1000), default=100)
    args = parser.parse_args()
    models = fit_models()
    flows_processed = 0
    times = []
    missed = Counter()
    unexpected = Counter()
    delays = {name: [] for name in LABELS}
    normal_alerts = Counter()
    start = perf_counter()
    for seed in range(500, 550):
        scenario = "mixed" if seed % 2 else "normal"
        expected = Counter(LABELS.keys() if scenario == "mixed" else ())
        observed = Counter()
        detector = Detector(models)
        for second, flows in replay(scenario, seed, background=args.background, devices=4 + seed % 5):
            batch_start = perf_counter()
            alerts = detector.update(second, flows)
            json.dumps(alerts)
            times.append((perf_counter() - batch_start) * 1000)
            for alert in alerts:
                name = alert["threat_class"]
                delay = second - (8 + seed % 3)
                if scenario == "normal":
                    normal_alerts[name] += 1
                elif delay < 0:
                    unexpected[name] += 1
                    continue
                elif not observed[name]:
                    delays[name].append(delay)
                observed[name] += 1
            flows_processed += len(flows)
        missed.update(expected - observed)
        unexpected.update(observed - expected)
    elapsed = perf_counter() - start
    throughput = flows_processed / elapsed
    print(f"Flow records: {flows_processed:,} | Measured time: {elapsed:.3f}s")
    q = quantiles(times, n=100)
    print(platform.platform(), platform.processor(), platform.python_version())
    print(f"25 mixed + 25 normal simulated runs, 4-8 devices, {args.background} background flows/tick")
    print(f"Average: {throughput:,.0f} flows/s including generation")
    print(f"Detection + alert JSON ms p50={q[49]:.2f} p95={q[94]:.2f} p99={q[98]:.2f} max={max(times):.2f}")
    for name, samples in delays.items():
        maximum = max(samples, default=None)
        print(f"{name}: {len(samples)}/25 mixed runs, {normal_alerts[name]} normal alerts, "
              f"max first detection delay {maximum} simulated seconds")
    print("Missed", dict(missed), "Unexpected", dict(unexpected))
    print(f"Throughput target: {args.target:,} flows/s | {'PASS' if throughput >= args.target else 'FAIL'}")
    print("Detection check:", "FAIL" if missed or unexpected else "PASS")
    return int(throughput < args.target or bool(missed or unexpected))


if __name__ == "__main__":
    raise SystemExit(main())
