from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from math import exp, log1p
from statistics import median, pstdev

from fixtures import FOCUS, LABELS, replay

WINDOW_SECONDS = 7
BASELINE_TRAINING_SEEDS = range(10, 34)
ALERT_THRESHOLD = 0.65
SEVERITY = {"flood": "high", "beacon": "medium", "dns": "medium",
            "encrypted": "medium", "recon": "high", "exfil": "high"}


@dataclass(frozen=True)
class Evidence:
    category: str
    entity: str
    flow_id: str
    value: float
    facts: tuple[str, ...]


def extract_features(current, history):
    by_source = defaultdict(list)
    by_destination = defaultdict(list)
    for flow in current:
        by_source[flow.source].append(flow)
        by_destination[flow.destination].append(flow)

    for destination, flows in by_destination.items():
        sources = len({flow.source for flow in flows})
        requests = sum(flow.requests for flow in flows)
        yield Evidence("flood", destination, flows[-1].id, requests * min(sources / 8, 1),
                       (f"{requests:,} requests recorded in 1 second", f"{sources} distinct sources"))

    for source, flows in by_source.items():
        endpoints = len({(flow.destination, flow.endpoint) for flow in flows})
        yield Evidence("recon", source, flows[-1].id, endpoints,
                       (f"{endpoints} distinct destination and service pairs in 1 second",))

        outbound = sum(flow.bytes_out for flow in flows)
        inbound = sum(flow.bytes_in for flow in flows)
        ratio = outbound / max(1, inbound)
        yield Evidence("exfil", source, flows[-1].id, outbound * min(ratio / 12, 1),
                       (f"{outbound:,} outbound bytes in 1 second", f"{ratio:.1f}× outbound to inbound ratio"))

        dns = [flow for flow in flows if flow.endpoint == "dns"]
        if dns:
            longest = max(flow.dns_length for flow in dns)
            entropy = max(flow.dns_entropy for flow in dns)
            rare_types = sum(flow.rare_dns_type for flow in dns)
            value = longest * entropy * (1 + rare_types / len(dns)) * len(dns)
            yield Evidence("dns", source, dns[-1].id, value,
                           (f"{len(dns)} DNS records in 1 second", f"Longest query name: {longest} characters",
                            f"Peak query entropy: {entropy:.1f}", f"Uncommon record types: {rare_types}"))

        tls = [flow for flow in flows if flow.endpoint == "tls"]
        if tls:
            unusual = [flow for flow in tls if flow.rare_tls_fingerprint and flow.repeated_tls_sizes]
            spread = median([flow.packet_size_spread for flow in unusual]) if unusual else 100
            yield Evidence("encrypted", source, tls[-1].id, len(unusual) * (100 / max(1, spread)),
                           (f"{len(unusual)} sessions with uncommon fingerprints and repeated packet sizes",
                            f"Median packet size spread: {spread:.0f} bytes"))

    appearances = defaultdict(dict)
    for time, batch in history:
        pairs = {(flow.source, flow.destination, flow.endpoint): flow.bytes_out for flow in batch if flow.destination == "external"}
        for pair, size in pairs.items():
            appearances[pair][time] = size
    for flow in current:
        if flow.destination != "external":
            continue
        sizes = appearances[(flow.source, flow.destination, flow.endpoint)]
        marks = list(sizes)
        if len(marks) < 4:
            continue
        gaps = [right - left for left, right in zip(marks, marks[1:])]
        cadence = median(gaps)
        if cadence < 2:
            continue
        variation = pstdev(gaps)
        size_median = median(sizes.values())
        size_variation = pstdev(sizes.values()) / max(1, size_median)
        value = len(marks) / (1 + variation * 5 + size_variation * 3 + size_median / 500)
        yield Evidence("beacon", flow.source, flow.id, value,
                       (f"{len(marks)} observations of the same connection in {WINDOW_SECONDS} seconds",
                        f"Median gap: {cadence:.1f} seconds", f"Gap deviation: {variation:.2f} seconds", f"Relative size deviation: {size_variation:.2f}", f"Median outbound bytes: {size_median:.0f}"))


@dataclass(frozen=True)
class FittedModel:
    baseline: float
    positive: float

    def confidence(self, value):
        position = (log1p(value) - self.baseline) / (self.positive - self.baseline)
        logit = max(-20, min(20, (position - 0.5) * 7))
        return 1 / (1 + exp(-logit))


def fit_models():
    """Fit a binary scoring model for each feature using fitted log-scale reference points."""
    negatives = defaultdict(list)
    positives = defaultdict(list)
    for scenario in ("normal", *LABELS):
        for seed in BASELINE_TRAINING_SEEDS:
            history = deque(maxlen=WINDOW_SECONDS)
            peak = 0
            for second, flows in replay(scenario, seed):
                history.append((second, flows))
                for evidence in extract_features(flows, history):
                    if evidence.category == scenario and evidence.entity == FOCUS[scenario]:
                        peak = max(peak, evidence.value)
                    elif scenario == "normal":
                        negatives[evidence.category].append(evidence.value)
            if scenario != "normal":
                positives[scenario].append(peak)

    models = {}
    for category in LABELS:
        normal = sorted(negatives[category])
        upper_background = normal[min(len(normal) - 1, int(len(normal) * 0.99))] if normal else 0
        baseline = log1p(upper_background)
        positive = log1p(median(positives[category]))
        if positive <= baseline:
            raise RuntimeError(f"Training samples for {category} are indistinguishable from baseline")
        models[category] = FittedModel(baseline, positive)
    return models


class Detector:
    def __init__(self, models):
        self.models = models
        self.history = deque(maxlen=WINDOW_SECONDS)
        self.seen = set()

    def update(self, second, flows):
        while self.history and second - self.history[0][0] >= WINDOW_SECONDS:
            self.history.popleft()
        self.history.append((second, flows))
        alerts = []
        for evidence in extract_features(flows, self.history):
            category, entity = evidence.category, evidence.entity
            confidence = self.models[category].confidence(evidence.value)
            if confidence < ALERT_THRESHOLD or (category, entity) in self.seen:
                continue
            self.seen.add((category, entity))
            alerts.append({
                "timestamp": second, "flow_id": evidence.flow_id,
                "threat_class": category, "label": LABELS[category], "entity": entity,
                "severity": SEVERITY[category], "confidence": round(confidence, 3),
                "evidence": list(evidence.facts),
            })
        return alerts
