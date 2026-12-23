import argparse
import json
from time import perf_counter

from detector import Detector, fit_models
from fixtures import replay


def main():
    parser = argparse.ArgumentParser(description="Measure the replay engine without playback delays")
    parser.add_argument("--target", type=int, default=1000, help="minimum average flow records per second")
    args = parser.parse_args()
    models = fit_models()
    flows_processed = 0
    longest_batch = 0.0
    start = perf_counter()
    for seed in range(500, 510):
        detector = Detector(models)
        for second, flows in replay("recon", seed, background=100):
            batch_start = perf_counter()
            alerts = detector.update(second, flows)
            json.dumps(alerts)
            longest_batch = max(longest_batch, perf_counter() - batch_start)
            flows_processed += len(flows)
    elapsed = perf_counter() - start
    throughput = flows_processed / elapsed
    print(f"Flow records: {flows_processed:,} | Measured time: {elapsed:.3f}s")
    print(f"Average: {throughput:,.0f} flows/s | Longest batch: {longest_batch * 1000:.2f}ms")
    print(f"Target: {args.target:,} flows/s | {'PASS' if throughput >= args.target else 'FAIL'}")
    return int(throughput < args.target)


if __name__ == "__main__":
    raise SystemExit(main())
