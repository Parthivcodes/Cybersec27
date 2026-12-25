"""Fit a separate CIC model from local captures and compare on locked feature groups."""
import argparse
import json
from pathlib import Path
from uuid import uuid4

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

from analysis_engine import (MODEL, FEATURES, CSV_ALIASES, EXTENDED, EXTENDED_MODEL,
                             active_model, classifier, clean, training_split, expand_training)

LABELS = ["BENIGN", "Bot", "DDoS", "DoS", "PortScan"]
FAMILIES = {"Benign": "BENIGN", "BENIGN": "BENIGN", "Bot": "Bot", "DDoS": "DDoS",
            "PortScan": "PortScan", "DoS attacks-Hulk": "DoS", "DoS attacks-SlowHTTPTest": "DoS",
            "DoS Hulk": "DoS", "DoS slowloris": "DoS"}


def groups(frame):
    # Keep identical compact inputs together, even if extra fields or labels differ.
    values = frame[FEATURES].astype("float64").round(0)
    return pd.util.hash_pandas_object(values, index=False)


def read_capture(path):
    def canonical(name):
        return CSV_ALIASES.get(name.strip(), name.strip())

    chunks = []
    for raw in pd.read_csv(path, encoding="latin1", chunksize=50000,
                           dtype=None if path.parent == MODEL.parent else str,
                           usecols=lambda name: canonical(name) in EXTENDED + ["Label"]):
        raw = raw.rename(columns=canonical)
        values = clean(raw, EXTENDED).astype("float64")
        values["family"] = raw.loc[values.index, "Label"].str.strip()
        values["Label"] = values.family.map(FAMILIES)
        chunks.append(values)
    return pd.concat(chunks, ignore_index=True)


def metrics(frame, predicted):
    matrix = confusion_matrix(frame.Label, predicted, labels=LABELS)
    correct = matrix.diagonal()
    def rates(denom):
        return {label: float(n / d) if d else None for label, n, d in zip(LABELS, correct, denom)}
    return dict(rows=len(frame), matrix=matrix.tolist(), accuracy=float(correct.sum()/len(frame)),
                recall=rates(matrix.sum(axis=1)), precision=rates(matrix.sum(axis=0)),
                benign_false_positive_rate=float(1-correct[0]/matrix[0].sum()) if matrix[0].sum() else None,
                families=pd.crosstab(frame.family, predicted).to_dict(orient="index"))


def compare(frame, original, candidate):
    return dict(before=metrics(frame, original.predict(frame[FEATURES])),
                after=metrics(frame, candidate.predict(frame[EXTENDED])))


def main(folder):
    original = active_model()[0]
    pool, x, test, y, truth = training_split()
    x, y, _ = expand_training(pool, x, y)
    reference = x.assign(Label=y)
    training_keys = set(groups(reference))
    friday_keys = set(groups(test))
    captures = {}
    for path in sorted(MODEL.parent.glob("*.csv")):
        if path.name.startswith(("Friday-", "Wednesday-")):
            capture = read_capture(path)
            captures[path.stem] = capture.dropna(subset=["Label"])
    old = pd.concat(captures.values(), ignore_index=True)
    old = old.drop_duplicates(FEATURES + ["Label"])
    training = old.merge(reference, on=FEATURES + ["Label"], validate="one_to_one")
    friday = old.merge(test.assign(Label=truth), on=FEATURES + ["Label"], validate="one_to_one")
    print("2017 matched", len(training), len(friday), flush=True)
    if len(training) < .99*len(x) or len(friday) < .99*len(test):
        raise ValueError("Check the 2017 feature join")
    del old, captures, pool
    # Exclude overlaps with the fitted baseline from both 2018 evaluations.
    # Reserve Friday 2017 test keys from any new training.
    training = training[~groups(training).isin(friday_keys)]
    parts = [training]
    held = {"2017 Friday": friday}
    report = dict(labels=LABELS, features=EXTENDED, baseline_train=len(reference),
                  baseline_generation=active_model()[3]["generation"], sources={}, comparison={})
    for name in ("IDS2018-Friday-full.csv", "March-Bot-grouped.csv"):
        data = read_capture(folder/name)
        if data.Label.isna().any():
            raise ValueError("Unknown training label in " + name)
        key = groups(data)
        reserved = (key % 5 == 0) & ~key.isin(training_keys)
        held[name] = data.loc[reserved]
        development = data.loc[~reserved & ~key.isin(friday_keys)]
        unique = development.drop_duplicates(EXTENDED + ["Label"]).drop_duplicates(EXTENDED, keep=False)
        sampled = pd.concat([g.sample(min(len(g), 25000), random_state=27)
                             for _, g in unique.groupby("family")])
        parts.append(sampled)
        report["sources"][name] = dict(valid=len(data), development=len(development),
                                       held=len(held[name]), training=len(sampled),
                                       families=sampled.family.value_counts().to_dict())
        print(name, report["sources"][name], flush=True)
    train = pd.concat(parts, ignore_index=True)
    train = train.drop_duplicates(EXTENDED + ["Label"]).drop_duplicates(EXTENDED, keep=False)
    fitted_keys = set(groups(train))
    for sample in held.values():
        assert not groups(sample).isin(fitted_keys).any()
    report.update(training=len(train), training_counts=train.Label.value_counts().to_dict())
    candidate = classifier().fit(train[EXTENDED], train.Label)
    print("Fit complete", report["training_counts"], flush=True)
    report["comparison"] = {name: compare(frame, original, candidate) for name, frame in held.items()}
    monday = read_capture(MODEL.parent / "Monday-WorkingHours.pcap_ISCX.csv")
    monday = monday.loc[~groups(monday).isin(training_keys | fitted_keys)]
    report["comparison"]["2017 Monday"] = compare(monday, original, candidate)
    for name in ("IDS2018-Friday-full.csv", "March-Bot-grouped.csv", "SentinelFlow-Friday-2018-grouped.csv"):
        frame = read_capture(folder/name)
        report.setdefault("development_files", {})[name] = compare(frame, original, candidate)
        print(name, report["development_files"][name]["before"]["accuracy"], flush=True)
    report["generation"] = uuid4().hex
    median = train.loc[train.Label == "BENIGN", EXTENDED].median()
    temp = EXTENDED_MODEL.with_suffix("." + report["generation"] + ".tmp")
    joblib.dump((candidate, median, report), temp)
    temp.replace(EXTENDED_MODEL)
    Path(__file__).with_name("extended_evaluation.json").write_text(json.dumps(report, indent=2))
    print("Saved", EXTENDED_MODEL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    main(parser.parse_args().folder)
