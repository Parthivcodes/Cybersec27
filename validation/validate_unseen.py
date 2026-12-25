"""Measure review coverage for unseen families, keeping their labels outside inference."""
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

from analysis_engine import active_model, clean, FEATURES
from flow_analysis.csv_analysis import field_name
from flow_analysis.repetition import signatures, CONTEXT
from flow_analysis.flow_features import extended_inputs, EXTRA


def evaluate(path):
    bundle = active_model()
    totals = defaultdict(Counter)
    groups = Counter()
    for chunk in pd.read_csv(path, chunksize=25000, dtype=str,
                             usecols=lambda name: field_name(name) in FEATURES + EXTRA + CONTEXT + ["Label"]):
        frame = chunk.rename(columns=field_name)
        valid = clean(frame)
        if valid.empty:
            continue
        keys = signatures(frame, valid)
        groups.update(keys.assign(family=frame.loc[keys.index,"Label"]).value_counts().to_dict())
        predictions = bundle[5].predict(extended_inputs(frame, valid))
        unusual = bundle[1].predict(valid) == -1
        for family, guess, review in zip(frame.loc[valid.index, "Label"], predictions, unusual):
            category = "classified" if guess != "BENIGN" else "review" if review else "quiet"
            totals[family][category] += 1
    counts = Counter()
    for key, count in groups.items():
        counts[key[:-1]] += count
    for key, count in groups.items():
        if counts[key[:-1]] >= 120:
            totals[key[-1]]["in_repeated_groups"] += count
    return dict(totals)


if __name__ == "__main__":
    print(evaluate(Path("data/ids18-unseen.csv")))
