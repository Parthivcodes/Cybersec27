from collections import Counter, defaultdict, deque, OrderedDict
from itertools import chain
from dataclasses import dataclass
from math import exp, log1p, log2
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
    review: str = ''
    scoring_model: str = ''


def entropy(items):
    counts = Counter(items)
    total = sum(counts.values())
    return sum(-n / total * log2(n / total) for n in counts.values())


def extract_features(current, history):
    by_source = defaultdict(list)
    by_destination = defaultdict(list)
    for flow in current:
        by_source[flow.source].append(flow)
        by_destination[flow.destination].append(flow)

    for destination, flows in by_destination.items():
        sources = len({flow.source for flow in flows})
        requests = sum(flow.requests for flow in flows)
        syn = sum(f.syn_count for f in flows)
        udp = sum(f.requests for f in flows if f.protocol.lower() == "udp")
        diversity = entropy(f.source for f in flows)
        rate = requests * min(sources / 8, 1)
        # Many one-off sources are consistent with spoofing, never proof of it.
        if diversity >= 4 and sources >= .8 * requests:
            rate *= 1.25
        udp_bytes = sum(f.bytes_out for f in flows if f.protocol.lower() == "udp")
        reverse = sum(f.bytes_in for f in flows if f.protocol.lower() == "udp")
        amplification = udp >= 50 and sources >= 4 and udp_bytes >= max(50000, 10 * reverse)
        if amplification:
            rate = max(rate, udp_bytes / 256)
        # A busy destination returning substantial responses to a small client
        # pool is weak flood evidence. Keep SYN pressure as a separate signal.
        responded = sum(f.requests for f in flows if f.bytes_in >= f.bytes_out and f.bytes_in > 0)
        if requests and responded / requests >= .7 and not amplification:
            # Sublinear weight for completed exchanges from a small client pool.
            rate = min(rate, requests ** .5 * min(1, sources / 32))
        # Do not infer a volumetric flood from a handful of short records.
        if requests < 100 and not amplification:
            rate = min(4, rate)
        if syn >= 100 and syn >= requests * .85:
            rate = max(rate, syn)
        yield Evidence("flood", destination, flows[-1].id, rate,
                       (f"{requests:,} requests recorded in 1 second", f"{sources} distinct sources",
                        f"Source entropy {diversity:.2f} bits across observed records",
                        f"{syn} initial SYNs and {udp} UDP records", f"{responded} requests with substantial responses",
                        *(("Possible UDP reflection or amplification: "
                           f"{udp_bytes} incoming bytes versus {reverse} observed reverse bytes",) if amplification else ()),
                        *(("High source churn; source authenticity unverified",) if diversity >= 4 and sources >= .8 * requests else ())))

    dns_window = defaultdict(list)
    for _, batch in history:
        for flow in batch:
            if (flow.endpoint == "dns" and flow.dns_length >= 36
                    and flow.dns_bigrams >= 24 and flow.dns_entropy >= 3.5):
                dns_window[flow.source].append(flow)

    for source, flows in by_source.items():
        endpoints = len({(flow.destination, flow.destination_port or flow.endpoint) for flow in flows if flow.endpoint != "dns-response"})
        yield Evidence("recon", source, flows[-1].id, endpoints,
                       (f"{endpoints} distinct destination and service pairs in 1 second",
                        f"{len({f.destination for f in flows})} hosts and {len({f.destination_port for f in flows if f.destination_port})} explicit ports",))

        outbound = sum(flow.bytes_out for flow in flows)
        inbound = sum(flow.bytes_in for flow in flows)
        ratio = outbound / max(1, inbound)
        yield Evidence("exfil", source, flows[-1].id, outbound * min(ratio / 12, 1),
                       (f"{outbound:,} outbound bytes in 1 second", f"{ratio:.1f}× outbound to inbound ratio"))

        # Preserve evidence for a large asymmetric transfer even if other
        # connections on the device simultaneously receive large downloads.
        transfers = [f for f in flows if f.bytes_out >= 50000 and f.bytes_out >= 12*max(1, f.bytes_in)]
        if transfers:
            sent = sum(f.bytes_out for f in transfers)
            yield Evidence("exfil", source, transfers[-1].id, sent,
                           (f"{sent:,} outbound bytes across {len(transfers)} large asymmetric records",
                            "Each record sent at least 12 times its received volume"))
        dns = [flow for flow in flows if flow.endpoint == "dns"]
        if dns:
            longest = max(flow.dns_length for flow in dns)
            peak_entropy = max(flow.dns_entropy for flow in dns)
            rare_types = sum(flow.rare_dns_type for flow in dns)
            value = longest * peak_entropy * (1 + rare_types / len(dns)) * len(dns)
            bigrams = max(f.dns_bigrams for f in dns)
            if bigrams >= 20 and peak_entropy >= 3.5:
                value *= 1 + min(1, bigrams / max(1, longest))
            pattern = "Possible DNS tunnel" if rare_types or longest >= 63 else "Possible generated domains"
            yield Evidence("dns", source, dns[-1].id, value,
                           (f"{len(dns)} DNS records in 1 second", f"Longest query name: {longest} characters",
                            f"Peak query entropy: {peak_entropy:.1f}", f"Uncommon record types: {rare_types}",
                            pattern, f"Peak distinct name bigrams: {bigrams}"))

        # Aggregate only high-information names, retaining no DNS text.
        if dns:
            candidates = dns_window[source]
            if len(candidates) >= 6 and sum(f.rare_dns_type for f in candidates) >= 2:
                characters = sum(f.dns_length for f in candidates)
                yield Evidence("exfil", source, candidates[-1].id, value,
                               (f"{len(candidates)} high-entropy DNS queries in up to 7 seconds",
                                f"{characters} query-name characters and multiple uncommon record types"),
                               "Possible DNS transfer. Query patterns alone cannot confirm data loss.", "dns")

        tls = [flow for flow in flows if flow.endpoint in ("tls", "quic")]
        if tls:
            unusual = [flow for flow in tls if flow.rare_tls_fingerprint and flow.repeated_tls_sizes]
            spread = median([flow.packet_size_spread for flow in unusual]) if unusual else 100
            gaps = [f.gap_ms for f in unusual if f.gap_ms]
            regular = len(gaps) >= 3 and pstdev(gaps) <= .15 * median(gaps)
            score = len(unusual) * (100 / max(1, spread)) * (1.5 if regular else 1)
            example = unusual[-1] if unusual else tls[-1]
            yield Evidence("encrypted", source, example.id, score,
                           (f"{len(unusual)} sessions with uncommon fingerprints and repeated packet sizes",
                            f"Median packet size spread: {spread:.0f} bytes",
                            f"Profile {example.tls_profile}, {len(gaps)} positive gaps, regular timing: {regular}"))

class Patterns:
    """Per-investigation summaries, keyed only by observed identities."""
    def __init__(self):
        self.connections = OrderedDict()
        self.devices = OrderedDict()

    def observe(self, second, flows):
        # Reinsert on access to keep oldest identities at the front.
        for table, lifetime in ((self.connections, 300), (self.devices, 60)):
            while table:
                oldest = next(iter(table))
                if len(table) <= 100000 and second - table[oldest][-1][0] <= lifetime:
                    break
                del table[oldest]
        by_source = defaultdict(list)
        pairs = {}
        for f in flows:
            by_source[f.source].append(f)
            if f.endpoint not in ("dns", "dns-response") and f.destination_port not in (53, 5353, 5355):
                pairs[f.source, f.destination, f.destination_port, f.endpoint] = f
        for key, f in pairs.items():
            window = self.connections.setdefault(key, deque(maxlen=16))
            self.connections.move_to_end(key)
            if window and window[-1][0] == second:
                window.pop()
            while window and second - window[0][0] > 300:
                window.popleft()
            window.append((second, f.bytes_out))
            if len(window) < 4:
                continue
            # Separate periodic retry cycles with interleaved packet sizes.
            if len(window) >= 6 and f.destination_port and 0 < f.bytes_out <= 512:
                matching = [t for t, size in window if size == f.bytes_out]
                if 3 <= len(matching) < len(window):
                    intervals = [b-a for a,b in zip(matching, matching[1:])]
                    period = median(intervals)
                    variation = pstdev(intervals) / period
                    if period >= 3 and variation <= .15:
                        yield Evidence("beacon", f.source, f.id, len(matching)/(1 + variation),
                                       (f"{len(matching)} recurring {f.bytes_out}-byte observations",
                                        f"Median period {period:g}s to {f.destination}, jitter {variation:.2f}"),
                                       "Interleaved retry cycle. Verify scheduled clients and failed connections.")
            times, sizes = zip(*list(window)[-8:])
            gaps = [b-a for a, b in zip(times, times[1:])]
            cadence = median(gaps)
            if cadence < 2 or min(gaps) < .5 * cadence:
                continue
            size = median(sizes)
            jitter = pstdev(gaps) / cadence
            spread = pstdev(sizes) / max(1, size)
            if jitter > .22 or spread > .20:
                continue
            value = min(len(window), 4) / (1 + jitter * 3 + spread * 3 + size / 500)
            yield Evidence("beacon", f.source, f.id, value,
                           (f"{len(window)} observations to {f.destination} in {second-times[0]} seconds",
                            f"Median gap {cadence:g}s, relative jitter {jitter:.2f}",
                            f"Median outbound {size:g} bytes, relative spread {spread:.2f}"),
                           "Exact recurring pattern. Check scheduled monitoring." if jitter == spread == 0 else "")
        for src, group in by_source.items():
            history = self.devices.setdefault(src, deque(maxlen=60))
            self.devices.move_to_end(src)
            if history and history[-1][0] == second:
                history.pop()
            while history and second - history[0][0] >= 60:
                history.popleft()
            endpoints = {(f.destination, f.destination_port or f.endpoint) for f in group if f.endpoint != "dns-response"}
            outbound = sum(f.bytes_out for f in group)
            inbound = sum(f.bytes_in for f in group)
            history.append((second, endpoints, outbound, inbound))
            if len(history) < 3:
                continue
            union = set().union(*(r[1] for r in history))
            if len(union) >= 12 and len(endpoints) < 10:
                hosts = len({x[0] for x in union})
                services = len({x[1] for x in union})
                kind = "Horizontal" if hosts > services else "Vertical" if services > hosts else "Mixed"
                yield Evidence("recon", src, group[-1].id, len(union),
                               (f"{kind} fan-out over {second-history[0][0]+1}s",
                                f"{hosts} hosts, {services} ports or services, {len(union)} pairs"))
            if len(history) >= 10:
                past = list(history)
                base = median(r[2] for r in past[:-3])
                recent = past[-3:]
                if all(r[2] > max(50000, 6*base, 12*r[3]) for r in recent):
                    total = sum(r[2] for r in recent)
                    weight = min(3, log1p(total / (3 * max(1, base))))
                    yield Evidence("exfil", src, group[-1].id, total * weight,
                                   (f"{total} bytes over 3 active seconds",
                                    f"Earlier device median {base:g} outbound bytes per active second"))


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
            patterns = Patterns()
            peak = 0
            for second, flows in replay(scenario, seed):
                history.append((second, flows))
                for evidence in chain(extract_features(flows, history), patterns.observe(second, flows)):
                    if evidence.scoring_model:
                        continue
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
        self.seen = OrderedDict()
        self.patterns = Patterns()

    def update(self, second, flows):
        while self.history and second - self.history[0][0] >= WINDOW_SECONDS:
            self.history.popleft()
        if self.history and self.history[-1][0] == second:
            flows = self.history.pop()[1] + flows
        self.history.append((second, flows))
        while self.seen and (len(self.seen) > 100000 or second - next(iter(self.seen.values())) >= 300):
            self.seen.popitem(last=False)
        alerts = []
        for evidence in chain(extract_features(flows, self.history), self.patterns.observe(second, flows)):
            category, entity = evidence.category, evidence.entity
            confidence = self.models[evidence.scoring_model or category].confidence(evidence.value)
            if confidence < ALERT_THRESHOLD or (category, entity) in self.seen:
                continue
            self.seen[category, entity] = second
            review = evidence.review
            if category == "exfil":
                transfers = [f for f in flows if f.source == entity and f.bytes_out >= 50000]
                if len(transfers) == 1 and transfers[0].bytes_in:
                    review = "Single bulk transfer. Verify the destination and scheduled backups."
            facts = list(evidence.facts)
            if review:
                facts.append(review)
            alerts.append({
                "timestamp": second, "flow_id": evidence.flow_id,
                "threat_class": category, "label": LABELS[category], "entity": entity,
                "severity": "review" if review else SEVERITY[category], "confidence": round(confidence, 3),
                "evidence": facts,
            })
        return alerts
