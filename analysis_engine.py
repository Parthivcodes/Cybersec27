from pathlib import Path
import json
from uuid import uuid4
from functools import lru_cache
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

FEATURES = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets",
            "Fwd Packet Length Max", "Bwd Packet Length Max", "Flow IAT Mean"]
CSV_ALIASES = {
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
    **{f"{flag} Flag Cnt": f"{flag} Flag Count" for flag in ("SYN", "RST", "ACK", "PSH")},
}
EXTENDED = FEATURES + ["Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Mean",
                       "Bwd IAT Mean", "Fwd Packet Length Min", "Bwd Packet Length Min",
                       "SYN Flag Count", "RST Flag Count", "ACK Flag Count", "PSH Flag Count",
                       "Fwd Header Length", "Bwd Header Length", "Init_Win_bytes_forward", "Init_Win_bytes_backward"]
CSV_ROW_LIMIT = 1_250_000
CSV_BATCH = 25_000
MODEL = Path(__file__).with_name("data") / "model.joblib"
EXTENDED_MODEL = MODEL.with_name("extended.joblib")


def clean(frame, features=FEATURES):
    frame = frame.rename(columns=lambda name: str(name).strip())
    if frame.columns.has_duplicates:
        raise ValueError("Duplicate columns after trimming whitespace")
    missing = set(features) - set(frame)
    if missing:
        raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
    values = frame[features].apply(pd.to_numeric, errors="coerce")
    for name in ("Init_Win_bytes_forward", "Init_Win_bytes_backward"):
        if name in values:
            # CICFlowMeter uses -1 for unavailable windows. Preserve it as a distinct category.
            values[name] = values[name].replace(-1, 65536)
    valid = np.isfinite(values).all(axis=1) & (values >= 0).all(axis=1) & (values < 1e18).all(axis=1)
    return values.loc[valid]


def validate_background(path, training, forest, isolation, comparator=None):
    known = pd.MultiIndex.from_frame(training)
    friday_only = 0
    rows = matches = classified = outliers = flagged = 0
    for chunk in pd.read_csv(path, encoding="latin1", chunksize=25000,
                             usecols=lambda c: c.strip() in FEATURES + ["Label"]):
        chunk.columns = chunk.columns.str.strip()
        if not chunk.Label.str.strip().eq("BENIGN").all():
            raise ValueError("Monday validation expects only benign flows")
        values = clean(chunk)
        overlap = pd.MultiIndex.from_frame(values).isin(known)
        matches += int(overlap.sum())
        values = values.loc[~overlap]
        if values.empty:
            continue
        if comparator is not None:
            friday_only += int((comparator.predict(values) != "BENIGN").sum())
        positive = forest.predict(values) != "BENIGN"
        unusual = isolation.predict(values) == -1
        rows += len(values)
        classified += int(positive.sum())
        outliers += int(unusual.sum())
        flagged += int((positive | unusual).sum())
    if not rows:
        raise ValueError("No new Monday rows")
    return dict(rows=rows, friday_only=friday_only, excluded_overlap=matches, classifier_false_positives=classified,
                outliers=outliers, flagged=flagged, false_positive_rate=classified / rows,
                review_rate=flagged / rows)


@lru_cache(maxsize=1)
def load_generation(modified_ns, size):
    return joblib.load(MODEL)


def active_model():
    stat = MODEL.stat()
    return load_generation(stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=1)
def load_extended(modified_ns, size):
    return joblib.load(EXTENDED_MODEL)


def upload_model(columns):
    baseline = active_model()
    if not set(EXTENDED).issubset(columns) or not EXTENDED_MODEL.is_file():
        return baseline
    stat = EXTENDED_MODEL.stat()
    forest, median, report = load_extended(stat.st_mtime_ns, stat.st_size)
    if report["baseline_generation"] != baseline[3]["generation"]:
        return baseline
    return forest, baseline[1], median, report


def upload_values(frame, features):
    values = clean(frame, features)
    packets = values["Total Fwd Packets"] + values["Total Backward Packets"]
    whole = values[FEATURES[:7]].mod(1).eq(0).all(axis=1)
    timing = np.isclose(values["Flow IAT Mean"] * (packets - 1),
                        values["Flow Duration"], rtol=.02, atol=1)
    return values.loc[whole & (packets > 0) & timing]


def input_columns(fields):
    columns = {}
    for field in fields:
        name = field.strip()
        columns[field] = CSV_ALIASES.get(name, name)
    if len(set(columns.values())) != len(fields):
        raise ValueError("Duplicate CSV fields or JSON keys after matching CICFlowMeter headers")
    missing = set(FEATURES) - set(columns.values())
    if missing:
        raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
    return columns


def validate_wednesday(path, friday, forest, isolation, comparator=None):
    """Measure review rates, not class accuracy, on unfamiliar Wednesday traffic."""
    known = pd.MultiIndex.from_frame(friday[FEATURES])
    counts = {}
    skipped = 0
    for chunk in pd.read_csv(path, encoding="latin1", chunksize=25000,
                             usecols=lambda c: c.strip() in FEATURES + ["Label"]):
        chunk.columns = chunk.columns.str.strip()
        values = clean(chunk)
        values = values.loc[~pd.MultiIndex.from_frame(values).isin(known)]
        skipped += len(chunk) - len(values)
        if values.empty:
            continue
        classified = forest.predict(values) != "BENIGN"
        unusual = isolation.predict(values) == -1
        previous = comparator.predict(values) != "BENIGN" if comparator is not None else classified
        truth = chunk.loc[values.index, "Label"].str.strip()
        for label in truth.unique():
            mask = truth.to_numpy() == label
            entry = counts.setdefault(label, dict(rows=0, classified=0, outliers=0, flagged=0))
            entry["rows"] += int(mask.sum())
            entry["friday_only"] = entry.get("friday_only", 0) + int(previous[mask].sum())
            entry["classified"] += int(classified[mask].sum())
            entry["outliers"] += int(unusual[mask].sum())
            entry["flagged"] += int((classified | unusual)[mask].sum())
    return dict(excluded=skipped, labels=counts, seen_families=["DoS Hulk", "DoS slowloris"])


def classifier():
    return RandomForestClassifier(n_estimators=64, max_depth=14, min_samples_leaf=3,
                                  class_weight="balanced", random_state=27)


def training_split():
    parts = []
    for path in sorted(MODEL.parent.glob("Friday*.csv")):
        raw = pd.read_csv(path, encoding="latin1", usecols=lambda c: c.strip() in FEATURES + ["Label"])
        raw.columns = raw.columns.str.strip()
        data = clean(raw)
        data["Label"] = raw.loc[data.index, "Label"].str.strip()
        parts.append(data)
    if not parts:
        raise ValueError("Run python download.py first.")
    data = pd.concat(parts, ignore_index=True)
    data = data.drop_duplicates(FEATURES + ["Label"]).drop_duplicates(FEATURES, keep=False)
    if set(data.Label) != {"BENIGN", "PortScan", "Bot", "DDoS"}:
        raise ValueError("Expected all three Friday captures. Run download.py first.")
    sample = pd.concat([group.sample(min(25000, len(group)), random_state=27)
                        for _, group in data.groupby("Label")])
    x, test, y, truth = train_test_split(sample[FEATURES], sample.Label, test_size=.25,
                                         random_state=27, stratify=sample.Label)
    return data, x, test, y, truth


def expand_training(data, x, y):
    """Reserve whole DoS families and all Monday traffic for evaluation."""
    path = MODEL.parent / "Wednesday-workingHours.pcap_ISCX.csv"
    raw = pd.read_csv(path, encoding="latin1", usecols=lambda c: c.strip() in FEATURES + ["Label"])
    raw.columns = raw.columns.str.strip()
    values = clean(raw)
    values["Label"] = raw.loc[values.index, "Label"].str.strip()
    values = values.drop_duplicates(FEATURES + ["Label"]).drop_duplicates(FEATURES, keep=False)
    values = values.loc[~pd.MultiIndex.from_frame(values[FEATURES]).isin(pd.MultiIndex.from_frame(data[FEATURES]))]
    parts = []
    for label, n in [("BENIGN", 25000), ("DoS Hulk", 12000), ("DoS slowloris", 2000)]:
        group = values.loc[values.Label == label]
        if group.empty:
            raise ValueError("Missing Wednesday group: " + label)
        parts.append(group.sample(n=min(n, len(group)), random_state=27))
    extra = pd.concat(parts)
    return (pd.concat([x, extra[FEATURES]], ignore_index=True),
            pd.concat([y, extra.Label.replace({"DoS Hulk": "DoS", "DoS slowloris": "DoS"})], ignore_index=True),
            pd.concat([data, extra], ignore_index=True))


def train():
    data, x, test, y, truth = training_split()
    comparator = classifier().fit(x, y)
    x, y, known = expand_training(data, x, y)
    forest = classifier().fit(x, y)
    baseline = x[y == "BENIGN"]
    isolation = IsolationForest(contamination=.02, random_state=27).fit(baseline)
    predicted = forest.predict(test)
    metrics = classification_report(truth, predicted, labels=forest.classes_, output_dict=True, zero_division=0)
    metrics["accuracy"] = float((truth == predicted).mean())
    supported = [metrics[label] for label in forest.classes_ if metrics[label]["support"]]
    for key in ("precision", "recall", "f1-score"):
        metrics["macro avg"][key] = float(np.mean([row[key] for row in supported]))
    matrix = confusion_matrix(truth, predicted, labels=forest.classes_)
    report = dict(labels=forest.classes_.tolist(), matrix=matrix.tolist(), metrics=metrics,
                  train=len(x), test=len(test), features=FEATURES,
                  anomaly_rate=float((isolation.predict(test[truth == "BENIGN"]) == -1).mean()))
    report["validation"] = "Friday holdout (four supported classes), seed 27"
    report["training_counts"] = y.value_counts().to_dict()
    report["friday_only_accuracy"] = float((comparator.predict(test) == truth).mean())
    report["generation"] = uuid4().hex
    monday = MODEL.parent / "Monday-WorkingHours.pcap_ISCX.csv"
    if monday.exists():
        report["monday"] = validate_background(monday, x, forest, isolation, comparator)
    wednesday = MODEL.parent / "Wednesday-workingHours.pcap_ISCX.csv"
    if wednesday.exists():
        report["wednesday"] = validate_wednesday(wednesday, known, forest, isolation, comparator)
    # Keep a small balanced replay sample separate from model training.
    replay_rows = test.assign(Label=truth).groupby("Label").sample(n=240, random_state=27)
    replay_rows = replay_rows.sample(frac=1, random_state=27).reset_index(drop=True)
    temp = MODEL.with_suffix("." + uuid4().hex + ".tmp")
    joblib.dump((forest, isolation, baseline.median(), report, replay_rows), temp)
    temp.replace(MODEL)
    export = MODEL.parent.parent / "evaluation.json"
    temporary_report = temp.with_suffix(".json")
    temporary_report.write_text(json.dumps(report, indent=2))
    temporary_report.replace(export)
    print(report.get("monday"))
    print(report["labels"], report["matrix"], metrics["accuracy"])


def score_contributions(forest, values, classes):
    """Average parent-to-child probability changes along each tree path."""
    features = values.to_numpy(dtype=np.float32)
    rows = np.arange(len(values))
    contributions = np.zeros(features.shape)
    baseline = np.zeros(len(values))
    for estimator in forest.estimators_:
        tree = estimator.tree_
        weights = tree.value[:, 0, :]
        probabilities = weights / weights.sum(axis=1, keepdims=True)
        baseline += probabilities[0, classes]
        nodes = np.zeros(len(values), dtype=int)
        active = rows if tree.children_left[0] >= 0 else rows[:0]
        while active.size:
            parents = nodes[active]
            columns = tree.feature[parents]
            left = features[active, columns] <= tree.threshold[parents]
            children = np.where(left, tree.children_left[parents], tree.children_right[parents])
            targets = classes[active]
            contributions[active, columns] += (probabilities[children, targets]
                                               - probabilities[parents, targets])
            nodes[active] = children
            active = active[tree.children_left[children] >= 0]
    return baseline / len(forest.estimators_), contributions / len(forest.estimators_)


def analyze(frame, bundle=None, snapshot=None, *, example_limit=30, row_offset=0, allow_empty=False):
    bundle = active_model() if bundle is None else bundle
    features = list(bundle[0].feature_names_in_)
    values = upload_values(frame.reset_index(drop=True), features)
    if len(frame) > 50000 or (values.empty and not allow_empty):
        raise ValueError("Supply valid CIC flows with whole packet and byte counts. Check duration and mean inter-arrival time in microseconds.")
    generation = bundle[3]["generation"] if len(bundle) > 3 else "legacy"
    if values.empty:
        return dict(generation=generation, rows=0, skipped=len(frame), flagged=0, counts={}, anomalies=0, examples=[])
    forest, isolation, reference = bundle[:3]
    probabilities = forest.predict_proba(values)
    labels = forest.classes_[probabilities.argmax(axis=1)]
    unusual = isolation.predict(values[FEATURES]) == -1
    flagged = np.flatnonzero((labels != "BENIGN") | unusual)
    examples = []
    selected = flagged[:example_limit]
    if selected.size:
        base, contributions = score_contributions(forest, values.iloc[selected],
                                                  probabilities[selected].argmax(axis=1))
    for position, index in enumerate(selected):
        row = values.iloc[index]
        delta = (np.log1p(row) - np.log1p(reference)).abs()
        evidence = [f"{name}: {row[name]:,.2f} (normal median {reference[name]:,.2f})"
                    for name in delta.nlargest(3).index]
        effects = contributions[position]
        strongest = np.argsort(-np.abs(effects))[:3]
        reasons = [f"{features[i]} {effects[i] * 100:+.1f} pp" for i in strongest
                   if abs(effects[i]) >= 0.0005]
        if reasons and labels[index] != "BENIGN":
            evidence.insert(0, f"{labels[index]} score drivers (percentage points): " + ", ".join(reasons))
        examples.append(dict(baseline_score=float(base[position]),
                             contributions=dict(zip(features, effects.tolist())),
                             row=row_offset+int(row.name)+1, label=str(labels[index]),
                             score=float(probabilities[index].max()), unusual=bool(unusual[index]),
                             evidence=evidence))
    if snapshot is not None:
        snapshot.predictions(frame, values, labels, unusual, probabilities.max(axis=1), examples, row_offset)
    return dict(generation=generation, feature_count=len(features), rows=len(values), skipped=len(frame)-len(values), flagged=len(flagged),
                counts=pd.Series(labels).value_counts().to_dict(), anomalies=int(unusual.sum()),
                examples=examples)


def analyze_csv(source, fields, snapshot):
    from collections import Counter
    from upload_replay import ENDPOINTS

    columns = input_columns(fields)
    bundle = upload_model(columns.values())
    features = list(bundle[0].feature_names_in_)
    selected = [field for field, name in columns.items() if name in (*features, *ENDPOINTS)]

    def batches():
        source.seek(0)
        with pd.read_csv(source, header=0, names=fields, usecols=selected, dtype=str,
                         encoding="utf-8-sig", chunksize=CSV_BATCH, index_col=False) as reader:
            for frame in reader:
                yield frame.rename(columns=columns)

    # Count valid rows first so replay frames keep their boundaries across inference batches.
    rows = valid = 0
    for frame in batches():
        rows += len(frame)
        if rows > CSV_ROW_LIMIT:
            raise ValueError(f"CIC CSV limit is {CSV_ROW_LIMIT:,} rows")
        valid += len(upload_values(frame, features))
    if not valid:
        raise ValueError("No valid CIC flows. Check whole packet and byte counts, duration and mean inter-arrival time in microseconds.")
    snapshot.prepare_predictions(valid)
    counts = Counter()
    examples = []
    offset = flagged = anomalies = 0
    for frame in batches():
        result = analyze(frame, bundle, snapshot, example_limit=30-len(examples),
                         row_offset=offset, allow_empty=True)
        offset += len(frame)
        counts.update(result["counts"])
        examples.extend(result["examples"])
        flagged += result["flagged"]
        anomalies += result["anomalies"]
    return dict(generation=result["generation"], feature_count=len(features), rows=valid, skipped=rows-valid, flagged=flagged,
                counts=dict(counts), anomalies=anomalies, examples=examples)


def dataset_ticks(bundle, seed):
    # Labels are available only for post-prediction evaluation.
    rows = bundle[4].sample(frac=1, random_state=seed)
    for second, start in enumerate(range(0, len(rows), 30)):
        chunk = rows.iloc[start:start + 30]
        result = analyze(chunk[FEATURES], bundle)
        alerts = []
        for item in result["examples"]:
            index = item["row"] - 1
            name = item["label"]
            anomaly_only = name == "BENIGN"
            alerts.append(dict(timestamp=second, flow_id=f"CIC-{chunk.index[index]}",
                               entity="CIC-IDS2017", label="Baseline outlier" if anomaly_only else name,
                               threat_class="outlier" if anomaly_only else name.lower(),
                               severity="review" if anomaly_only else "high",
                               confidence=None if anomaly_only else item["score"],
                               evidence=item["evidence"]))
        guesses = {item["row"] - 1: item["label"] for item in result["examples"]}
        correct = sum(guesses.get(i, "BENIGN") == label for i, label in enumerate(chunk.Label))
        yield dict(second=second, flows=len(chunk), alerts=alerts, links=[],
                   counts=result["counts"], correct=correct)


if __name__ == "__main__":
    train()
