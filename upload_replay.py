"""Bounded replay snapshots. Only derived evidence and aggregated links are retained."""
from collections import Counter
from fixtures import LABELS, NODES

ENDPOINTS = {"Source IP", "Destination IP", "Src IP", "Dst IP", "source", "destination"}
CIC = {"BENIGN": "Benign", "Bot": "Bot", "PortScan": "Port scan",
       "DDoS": "DDoS", "DoS": "DoS", "outlier": "Baseline outlier"}


class Snapshot:
    def __init__(self):
        self.groups = []
        self.endpoints = Counter()
        self.focus = Counter()
        self.activities = Counter()
        self.metadata = False

    def connection(self, source, target):
        if not source or not target:
            return None
        self.endpoints.update((source, target))
        return source, target

    def observe(self, second, flows, alerts):
        self.metadata = True
        edges = Counter(self.connection(f.source, f.destination) for f in flows)
        self.activities.update(a["threat_class"] for a in alerts)
        self.focus.update(a["entity"] for a in alerts)
        self.groups.append((second, len(flows), edges, alerts, "context"))

    def predictions(self, frame, values, labels, unusual, scores, examples):
        frame = frame.reset_index(drop=True)
        frame.columns = frame.columns.str.strip()
        pair = next(((a, b) for a, b in [("Source IP", "Destination IP"), ("Src IP", "Dst IP"),
                                         ("source", "destination")] if a in frame and b in frame), None)
        if pair:
            endpoints = frame[list(pair)].fillna("").astype(str).to_numpy()
        reasons = {e["row"]: e["evidence"] for e in examples}
        examples_per_frame = Counter()
        for i, index in enumerate(values.index):
            row = int(index) + 1
            edge = None
            if pair:
                a, b = (x.strip() for x in endpoints[index])
                if max(len(a), len(b)) <= 128 and a.isprintable() and b.isprintable():
                    edge = self.connection(a, b)
            label = str(labels[i])
            if label == "BENIGN" and unusual[i]:
                label = "outlier"
            self.activities[label] += 1
            alerts = []
            if label != "BENIGN":
                entity = edge[int(label in {"DDoS", "DoS"})] if edge else None
                if entity:
                    self.focus[entity] += 1
                tick = i * min(32, len(values)) // len(values)
                examples_per_frame[tick, label] += 1
                if examples_per_frame[tick, label] <= 3:
                    evidence = reasons.get(row) or [f"Input row {row}, {values.iloc[i]['Flow Duration']:g} microseconds"]
                    alerts.append(dict(label=CIC[label], threat_class=label, entity=entity,
                                       severity="review" if label == "outlier" else "high",
                                       confidence=None if label == "outlier" else float(scores[i]),
                                       flow_id=f"Row {row}", evidence=evidence))
            self.groups.append((row, 1, {edge: 1} if edge else {}, alerts, label))

    def build(self, name):
        # Geometry slots are private keys. Labels always come from observed endpoints.
        keys = [k for k in NODES if k != "gateway"]
        ranking = sorted(self.endpoints, key=lambda x: (-self.focus[x], -self.endpoints[x]))
        grouped = len(ranking) > len(keys)
        direct = ranking[:len(keys)-int(grouped)]
        mapping = dict(zip(direct, keys))
        nodes = {slot: endpoint for endpoint, slot in mapping.items()}
        if grouped:
            nodes[keys[-1]] = f"Other endpoints ({len(ranking)-len(direct)})"

        def slot(endpoint):
            return mapping.get(endpoint, keys[-1]) if endpoint else None

        length = min(32, len(self.groups))
        buckets = [{} for _ in range(length)]
        for i, (mark, count, links, alerts, category) in enumerate(self.groups):
            tick = i * length // len(self.groups)
            part = buckets[tick].setdefault(category, dict(flows=0, links=Counter(), alerts=[],
                                                           counts=Counter(), first=mark, last=mark))
            part["last"] = mark
            part["flows"] += count
            for (source, target), n in links.items():
                part["links"][slot(source), slot(target)] += n
            if not self.metadata and category != "BENIGN":
                part["counts"][category] += count
            for alert in alerts:
                key = alert["threat_class"]
                if self.metadata:
                    part["counts"][key] += 1
                if sum(a["threat_class"] == key for a in part["alerts"]) >= 3:
                    continue
                entity = alert["entity"]
                part["alerts"].append(dict(alert, timestamp=tick, node=slot(entity),
                                           entity=entity or "Endpoint unavailable", recorded=mark))
        for bucket in buckets:
            for part in bucket.values():
                part["links"] = [[a, b, n] for (a, b), n in part["links"].items()]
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
