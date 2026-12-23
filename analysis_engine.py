from pathlib import Path
import json
from uuid import uuid4
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

FEATURES = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets",
            "Total Length of Fwd Packets", "Total Length of Bwd Packets",
            "Fwd Packet Length Max", "Bwd Packet Length Max", "Flow IAT Mean"]
MODEL = Path(__file__).with_name("data") / "model.joblib"


def clean(frame):
    frame.columns = frame.columns.str.strip()
    missing = set(FEATURES) - set(frame)
    if missing:
        raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
    values = frame[FEATURES].apply(pd.to_numeric, errors="coerce")
    valid = np.isfinite(values).all(axis=1) & (values >= 0).all(axis=1) & (values < 1e18).all(axis=1)
    return values.loc[valid]


def train():
    parts = []
    for path in sorted(MODEL.parent.glob("Friday*.csv")):
        raw = pd.read_csv(path, encoding="latin1", usecols=lambda c: c.strip() in FEATURES + ["Label"])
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
    forest = RandomForestClassifier(n_estimators=64, max_depth=14, min_samples_leaf=3,
                                    class_weight="balanced", random_state=27).fit(x, y)
    baseline = x[y == "BENIGN"]
    isolation = IsolationForest(contamination=.02, random_state=27).fit(baseline)
    predicted = forest.predict(test)
    metrics = classification_report(truth, predicted, output_dict=True, zero_division=0)
    matrix = confusion_matrix(truth, predicted, labels=forest.classes_)
    report = dict(labels=forest.classes_.tolist(), matrix=matrix.tolist(), metrics=metrics,
                  train=len(x), test=len(test), features=FEATURES,
                  anomaly_rate=float((isolation.predict(test[truth == "BENIGN"]) == -1).mean()))
    temp = MODEL.with_suffix("." + uuid4().hex + ".tmp")
    joblib.dump((forest, isolation, baseline.median()), temp)
    temp.replace(MODEL)
    Path("evaluation.json").write_text(json.dumps(report, indent=2))
    print(report["labels"], report["matrix"], metrics["accuracy"])


def analyze(frame):
    values = clean(frame)
    if values.empty or len(frame) > 50000:
        raise ValueError("Supply 1–50,000 rows with valid numeric flow features.")
    forest, isolation, reference = joblib.load(MODEL)
    probabilities = forest.predict_proba(values)
    labels = forest.classes_[probabilities.argmax(axis=1)]
    unusual = isolation.predict(values) == -1
    flagged = np.flatnonzero((labels != "BENIGN") | unusual)
    examples = []
    for index in flagged[:30]:
        row = values.iloc[index]
        delta = (np.log1p(row) - np.log1p(reference)).abs()
        evidence = [f"{name}: {row[name]:,.2f} (normal median {reference[name]:,.2f})"
                    for name in delta.nlargest(3).index]
        examples.append(dict(row=int(row.name)+1, label=str(labels[index]),
                             score=float(probabilities[index].max()), unusual=bool(unusual[index]),
                             evidence=evidence))
    return dict(rows=len(values), skipped=len(frame)-len(values), flagged=len(flagged),
                counts=pd.Series(labels).value_counts().to_dict(), anomalies=int(unusual.sum()),
                examples=examples)


if __name__ == "__main__":
    train()


