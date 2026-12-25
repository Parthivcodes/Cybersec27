"""Bounded replay snapshots. Only derived evidence and aggregated links are retained."""
from collections import Counter
from fixtures import LABELS, NODES

ENDPOINTS = {"Source IP", "Destination IP", "Src IP", "Dst IP", "source", "destination"}
CIC = {"BENIGN": "Benign", "Bot": "Bot", "PortScan": "Port scan",
       "DDoS": "DDoS", "DoS": "DoS", "outlier": "Baseline outlier"}
OTHER_ENDPOINT = object()


def frame_part(bucket, category, mark):
    part = bucket.get(category)
    if part is None:
        part = bucket[category] = dict(flows=0, links=Counter(), alerts=[],
                                       counts=Counter(), first=mark, last=mark)
    return part


class Snapshot:
    def __init__(self):
        self.groups = []
        self.endpoints = Counter()
        self.focus = Counter()
        self.activities = Counter()
        self.metadata = False
        self.prediction_total = 0
        self.prediction_seen = 0
        self.buckets = []
        self.endpoints_capped = False

    def connection(self, source, target):
        if not source or not target:
            return None
        if self.prediction_total > 50_000:
            # Bound edge storage even when a large capture contains mostly unique addresses.
            def retain(endpoint):
                if endpoint not in self.endpoints and len(self.endpoints) >= 64:
                    self.endpoints_capped = True
                    return OTHER_ENDPOINT
                self.endpoints[endpoint] += 1
                return endpoint

            return retain(source), retain(target)
        self.endpoints.update((source, target))
        return source, target

    def observe(self, second, flows, alerts):
        self.metadata = True
        edges = Counter(self.connection(f.source, f.destination) for f in flows)
        self.activities.update(a["threat_class"] for a in alerts)
        self.focus.update(a["entity"] for a in alerts)
        self.groups.append((second, len(flows), edges, alerts, "context"))

    def prepare_predictions(self, total):
        self.prediction_total = total
        self.buckets = [{} for _ in range(min(32, total))]

    def predictions(self, frame, values, labels, unusual, scores, examples, row_offset=0):
        if not self.prediction_total:
            self.prepare_predictions(len(values))
        frame = frame.reset_index(drop=True)
        frame.columns = frame.columns.str.strip()
        pair = next(((a, b) for a, b in [("Source IP", "Destination IP"), ("Src IP", "Dst IP"),
                                         ("source", "destination")] if a in frame and b in frame), None)
        if pair:
            endpoints = frame[list(pair)].fillna("").astype(str).to_numpy()
        reasons = {e["row"]: e["evidence"] for e in examples}
        for i, index in enumerate(values.index):
            row = row_offset + int(index) + 1
            edge = None
            if pair:
                a, b = (x.strip() for x in endpoints[index])
                if max(len(a), len(b)) <= 128 and a.isprintable() and b.isprintable():
                    edge = self.connection(a, b)
            label = str(labels[i])
            if label == "BENIGN" and unusual[i]:
                label = "outlier"
            self.activities[label] += 1
            tick = (self.prediction_seen + i) * len(self.buckets) // self.prediction_total
            part = frame_part(self.buckets[tick], label, row)
            part["flows"] += 1
            part["last"] = row
            if edge:
                part["links"][edge] += 1
            if label != "BENIGN":
                part["counts"][label] += 1
                entity = edge[int(label in {"DDoS", "DoS"})] if edge else None
                if entity and entity is not OTHER_ENDPOINT:
                    self.focus[entity] += 1
                if len(part["alerts"]) < 3:
                    evidence = reasons.get(row) or [f"Input row {row}, {values.iloc[i]['Flow Duration']:g} microseconds"]
                    part["alerts"].append(dict(label=CIC[label], threat_class=label, entity=entity,
                                               severity="review" if label == "outlier" else "high",
                                               confidence=None if label == "outlier" else float(scores[i]),
                                               flow_id=f"Row {row}", evidence=evidence, recorded=row))
        self.prediction_seen += len(values)

    def build(self, name):
        # Geometry slots are private keys. Labels always come from observed endpoints.
        keys = [k for k in NODES if k != "gateway"]
        ranking = sorted(self.endpoints, key=lambda x: (-self.focus[x], -self.endpoints[x]))
        grouped = self.endpoints_capped or len(ranking) > len(keys)
        direct = ranking[:len(keys)-int(grouped)]
        mapping = dict(zip(direct, keys))
        nodes = {slot: endpoint for endpoint, slot in mapping.items()}
        if self.endpoints_capped:
            nodes[keys[-1]] = "Other endpoints"
        elif grouped:
            nodes[keys[-1]] = f"Other endpoints ({len(ranking)-len(direct)})"

        def slot(endpoint):
            return mapping.get(endpoint, keys[-1]) if endpoint else None

        parts = self.buckets if not self.metadata else [{} for _ in range(min(32, len(self.groups)))]
        length = len(parts)
        for i, (mark, count, links, alerts, category) in enumerate(self.groups):
            tick = i * length // len(self.groups)
            part = frame_part(parts[tick], category, mark)
            part["last"] = mark
            part["flows"] += count
            for (source, target), n in links.items():
                part["links"][source, target] += n
            for alert in alerts:
                key = alert["threat_class"]
                part["counts"][key] += 1
                if sum(a["threat_class"] == key for a in part["alerts"]) >= 3:
                    continue
                part["alerts"].append(dict(alert, recorded=mark))
        buckets = []
        for tick, bucket in enumerate(parts):
            result = {}
            for category, part in bucket.items():
                links = Counter()
                for (source, target), n in part["links"].items():
                    links[slot(source), slot(target)] += n
                alerts = []
                for alert in part["alerts"]:
                    entity = alert["entity"]
                    alerts.append(dict(alert, timestamp=tick, node=slot(entity),
                                       entity="Other endpoints" if entity is OTHER_ENDPOINT else entity or "Endpoint unavailable"))
                result[category] = dict(part, links=[[a, b, n] for (a, b), n in links.items()], alerts=alerts)
            buckets.append(result)
        names = LABELS if self.metadata else CIC
        info = dict(name=name, metadata=self.metadata, nodes=nodes, grouped=grouped, duration=length,
                    activities={k: f"{names[k]} ({v})" for k, v in self.activities.items()})
        return info, buckets


def playback(buckets, activity):
    for second, bucket in enumerate(buckets):
        links, counts = Counter(), Counter()
        alerts = []
        flows = 0
        for category, part in bucket.items():
            if activity not in ("all", category) and category != "context":
                continue
            flows += part["flows"]
            for a, b, n in part["links"]:
                links[a, b] += n
            counts[category] += part["flows"]
            alerts.extend(a for a in part["alerts"] if activity in ("all", a["threat_class"]))
        total = sum(n for part in bucket.values() for key, n in part["counts"].items()
                    if activity in ("all", key))
        yield dict(second=second, flows=flows, alerts=alerts, alert_count=total, counts=counts,
                   first=min(p["first"] for p in bucket.values()), last=max(p["last"] for p in bucket.values()),
                   links=[[a, b, n] for (a, b), n in links.most_common()])
