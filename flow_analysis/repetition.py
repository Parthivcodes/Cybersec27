"""Service-level repetition reviews for detailed time-stamped flow exports."""
from collections import Counter

import pandas as pd

from analysis_engine import FEATURES

CONTEXT = ["Timestamp", "Dst Port", "Protocol"]


def signatures(frame, valid):
    # CICFlowMeter daily CSVs include second-resolution timestamps.
    rows = frame.loc[valid.index, CONTEXT].copy()
    rows["Timestamp"] = rows["Timestamp"].str.extract(
        r"^(\d{1,2}/\d{1,2}/\d{4} \d{1,2}:\d{2}):\d{2}$", expand=False)
    rows = rows.loc[(rows.Protocol == "6") & rows.Timestamp.notna() &
                    rows["Dst Port"].str.fullmatch(r"\d{1,5}", na=False)]
    sizes = valid.loc[rows.index, FEATURES[1:5]]
    return rows.join(sizes).loc[sizes.iloc[:, 2] + sizes.iloc[:, 3] > 0]


class Repetition:
    """Bounded heavy-hitter counts across chunks. Counts are lower bounds after pruning."""
    def __init__(self):
        self.counts = Counter()
        self.pruned = False

    def update(self, frame, valid):
        groups = signatures(frame, valid)
        if not groups.empty:
            self.counts.update(groups.value_counts().to_dict())
        if len(self.counts) > 100000:
            self.counts = Counter(dict(self.counts.most_common(50000)))
            self.pruned = True

    def report(self):
        found = [(key, n) for key, n in self.counts.most_common() if n >= 120]
        examples = [dict(minute=key[0], port=key[1], count=count,
                         packets=list(key[3:5]), byte_totals=list(key[5:7]))
                    for key, count in found[:10]]
        return dict(groups=len(found), examples=examples, pruned=self.pruned)
