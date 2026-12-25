"""Batch inference for CICFlowMeter CSV exports."""
import csv
import io
from collections import Counter
from itertools import islice

from flow_analysis.flow_features import EXTRA
from metadata import inspect_metadata
from upload_replay import CIC, ENDPOINTS, Snapshot

ALIASES = dict(zip(
    ["Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts",
     "Fwd Pkt Len Max", "Bwd Pkt Len Max"],
    ["Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets",
     "Total Length of Bwd Packets", "Fwd Packet Length Max", "Bwd Packet Length Max"]
))


def field_name(name):
    name = name.strip().replace("Flag Count", "Flag Cnt").replace("Header Length", "Header Len")
    name = name.replace("Packet Length Min", "Pkt Len Min")
    name = name.replace("Init_Win_bytes_forward", "Init Fwd Win Byts")
    name = name.replace("Init_Win_bytes_backward", "Init Bwd Win Byts")
    return ALIASES.get(name, name)


def canonical(label):
    name = str(label).strip().lower()
    if name.startswith(("dos attacks-", "dos attacks ", "dos ")):
        return "DoS"
    if name.startswith(("ddos attack", "ddos-")):
        return "DDoS"
    return {"benign": "BENIGN", "bot": "Bot", "portscan": "PortScan",
            "port scan": "PortScan", "dos": "DoS", "ddos": "DDoS"}.get(name)


class Evaluation:
    def __init__(self):
        self.matrix = Counter()
        self.excluded = 0

    def update(self, actual, predicted):
        for label, guess in zip(actual, predicted):
            truth = canonical(label)
            if truth:
                self.matrix[truth, str(guess)] += 1
            else:
                self.excluded += 1

    def report(self):
        total = sum(self.matrix.values())
        classes = {}
        correct = 0
        for name in sorted({name for pair in self.matrix for name in pair}):
            hits = self.matrix[name, name]
            correct += hits
            support = sum(n for (a, b), n in self.matrix.items() if a == name)
            guesses = sum(n for (a, b), n in self.matrix.items() if b == name)
            classes[name] = dict(support=support, missed=support-hits, false_positives=guesses-hits,
                                 precision=hits/guesses if guesses else None,
                                 recall=hits/support if support else None, f1=2*hits/(support+guesses))
        attacks = sum(n for (a,b),n in self.matrix.items() if a != "BENIGN")
        detected = sum(n for (a,b),n in self.matrix.items() if a != "BENIGN" and b != "BENIGN")
        return dict(attack_recall=detected/attacks if attacks else None, scored=total, excluded=self.excluded, accuracy=correct/total if total else None,
                    classes=classes, confusion=[dict(actual=a, predicted=b, rows=n)
                                               for (a,b), n in self.matrix.items()])


def inspect_csv(source, filename, models, progress):
    size = source.seek(0, 2)
    source.seek(0)
    text = io.TextIOWrapper(source, encoding="utf-8-sig", newline="")
    reader = csv.reader(text)
    fields = [name.strip() for name in next(reader, [])]
    # The original 2017 export repeats its forward header length column.
    if fields.count("Fwd Header Length") == 2:
        fields[len(fields)-1-fields[::-1].index("Fwd Header Length")] = "Duplicate header length"
    fields = [field_name(name) for name in fields]
    if len(set(fields)) != len(fields):
        raise ValueError("Duplicate CSV fields")
    snapshot = Snapshot()
    if "second" in fields:
        if size > 32_000_000:
            raise ValueError("Metadata CSV limit is 32 MB")
        rows = list(islice(csv.DictReader(text, fieldnames=fields), 50001))
        return inspect_metadata(rows, models, snapshot), snapshot.build(filename)

    import pandas as pd
    from analysis_engine import FEATURES, active_model, analyze, clean
    if missing := set(FEATURES) - set(fields):
        raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
    from flow_analysis.repetition import CONTEXT, Repetition
    repeated = Repetition() if set(CONTEXT).issubset(fields) else None
    bundle = active_model()
    evaluation = Evaluation() if "Label" in fields else None
    result = dict(rows=0, flagged=0, anomalies=0, counts=Counter(), examples=[])
    offset = 0
    summaries = []
    columns = [k for k in fields if k in (*FEATURES, *EXTRA, *CONTEXT, *ENDPOINTS, "Timestamp", "Flow ID", "Label")]
    text.seek(0)
    progress("Analyzing", 0)
    with pd.read_csv(text, names=fields, header=0, usecols=columns, chunksize=50000, dtype=str) as chunks:
        frame = next(chunks, None)
        while frame is not None:
            following = next(chunks, None)
            frame = frame.reset_index(drop=True)
            values = clean(frame)
            if not values.empty:
                if repeated:
                    repeated.update(frame, values)
                # Keep detailed endpoint geometry for single-batch uploads.
                small = offset == 0 and following is None
                part = analyze(frame, bundle, snapshot if small else None, offset=offset,
                               evaluation=evaluation, values=values)
                result["generation"] = part["generation"]
                for key in ("rows", "flagged", "anomalies"):
                    result[key] += part[key]
                result["counts"].update(part["counts"])
                result["examples"].extend(part["examples"][:30-len(result["examples"])])
                if not small:
                    summaries.append((offset, len(frame), part))
            offset += len(frame)
            progress("Analyzing", source.tell())
            frame = following
    if not result["rows"]:
        raise ValueError("No valid numeric flows")
    result["skipped"] = offset - result["rows"]
    result["classifier"] = "Extended · 29 features" if len(bundle) >= 6 and set(EXTRA).issubset(fields) else "Standard · 8 features"
    if result["classifier"].startswith("Extended"):
        result["training_scope"] = "Training includes " + bundle[3].get("training_days", "CIC-IDS2017 and February 15, 16 and 21, 2018") + ". Full training-day uploads include seen rows. See Model results for holdouts."
    if repeated:
        result["repetition"] = repeated.report()
    if evaluation:
        result["evaluation"] = evaluation.report()
    if not summaries:
        return result, snapshot.build(filename)
    return result, batch_replay(filename, summaries)


def batch_replay(filename, summaries):
    length = min(32, len(summaries))
    buckets = [{} for _ in range(length)]
    totals = Counter()
    for i, (offset, size, part) in enumerate(summaries):
        tick = i * length // len(summaries)
        counts = Counter(part["counts"])
        counts["outlier"] = part["flagged"] - (part["rows"] - counts["BENIGN"])
        counts["BENIGN"] -= counts["outlier"]
        for label, count in counts.items():
            if not count:
                continue
            totals[label] += count
            item = buckets[tick].setdefault(label, dict(first=offset+1, flows=0, links=[], alerts=[], counts={}))
            item["last"] = offset + size
            item["flows"] += count
            if label != "BENIGN":
                item["counts"][label] = item["flows"]
        for example in part["examples"]:
            label = example["threat_class"]
            alerts = buckets[tick][label]["alerts"]
            if len(alerts) < 3:
                alerts.append(dict(example, label=CIC[label], timestamp=tick, recorded=example["row"],
                                   node=None, entity=example["entity"] or "Endpoint unavailable"))
    return dict(name=filename, metadata=False, nodes={}, grouped=False, duration=length,
                activities={k: f"{CIC[k]} ({n})" for k,n in totals.items()}), buckets
