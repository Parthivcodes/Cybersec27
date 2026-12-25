"""Train a candidate separately and compare frozen classifiers on disjoint profiles."""
import argparse
import json
from pathlib import Path
from uuid import uuid4

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from analysis_engine import FEATURES, MODEL, clean, training_split
from flow_analysis.csv_analysis import field_name, Evaluation, canonical
from flow_analysis.flow_features import EXTRA, extended_inputs


def profiles(frame):
    return pd.util.hash_pandas_object(frame[FEATURES].astype(float), index=False)


def read_capture(path):
    parts = []
    for frame in pd.read_csv(path, chunksize=50000, encoding="latin1", dtype=str,
                             usecols=lambda name: field_name(name) in FEATURES + EXTRA + ["Label"]):
        frame = frame.rename(columns=field_name)
        values = clean(frame)
        values = extended_inputs(frame, values)
        values["family"] = frame.loc[values.index, "Label"].str.strip()
        parts.append(values)
    data = pd.concat(parts, ignore_index=True)
    data["profile"] = profiles(data)
    return data


def compare(rows, baseline, candidate):
    features = rows[FEATURES]
    report = {}
    for name, model in [("baseline", baseline), ("candidate", candidate)]:
        predictions = model.predict(rows[list(model.feature_names_in_)] if name == "candidate" else features)
        evaluation = Evaluation()
        evaluation.update(rows.family, predictions)
        summary = evaluation.report()
        summary["families"] = pd.crosstab(rows.family, predictions).to_dict("index")
        report[name] = summary
        print(name, summary["accuracy"], summary["families"], flush=True)
    return report


def main(friday, thursday, wednesday, march):
    root = MODEL.parent
    original = joblib.load(root / "baseline.joblib")
    if len(original) != 5:
        raise ValueError("Use the original 2017 baseline bundle")
    _, _, test, _, _ = training_split()
    reserved = set(profiles(test))
    sampled_parts = []
    checks = {}
    paths = [(p.stem, p) for p in sorted(root.glob("Friday*.csv"))]
    paths.extend([("Wednesday2017", root / "Wednesday-workingHours.pcap_ISCX.csv"),
                  ("Monday2017", root / "Monday-WorkingHours.pcap_ISCX.csv"),
                  ("Friday2018", friday), ("Thursday2018", thursday), ("Wednesday2018", wednesday), ("March2018", march)])
    for name, path in paths:
        print("Reading", name, flush=True)
        rows = read_capture(path)
        holdout = rows.profile % 5 == 0
        checks[name] = rows.loc[holdout].copy()
        pool = rows.loc[~holdout & ~rows.profile.isin(reserved)]
        if name == "March2018":
            print("March grouped test labels", checks[name].family.value_counts().to_dict(), flush=True)
        pool = pool[pool.groupby(["profile", "family"]).cumcount() < 20]
        for family, group in pool.groupby("family"):
            if canonical(family) is None:
                continue
            limit = 45000 if canonical(family) == "BENIGN" else 25000
            sampled_parts.append(group.sample(min(len(group), limit), random_state=27))
    sampled = pd.concat(sampled_parts, ignore_index=True)
    x = sampled.drop(columns=["profile", "family"])
    y = sampled.family.map(canonical)
    forest = RandomForestClassifier(n_estimators=64, max_depth=22, min_samples_leaf=2,
                                    n_jobs=4, random_state=27).fit(x, y)
    known = set(sampled.profile)
    report = original[3].copy()
    report["training_days"] = "CIC-IDS2017 and February 15, 16, 21 and March 2, 2018"
    report.update(generation=uuid4().hex, extended_features=list(x), extended_counts=y.value_counts().to_dict())
    results = report["comparison"] = {}

    for name, rows in checks.items():
        unseen = rows.loc[~rows.profile.isin(known)]
        print(name, len(unseen), flush=True)
        results[name] = compare(unseen, original[0], forest)
        results[name]["excluded_training_overlap"] = len(rows)-len(unseen)
    forest.set_params(n_jobs=1)
    joblib.dump((*original[:3], report, original[4], forest), root / "candidate.joblib")
    (root / "candidate.json").write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("friday", "thursday", "wednesday", "march"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    main(**vars(args))
