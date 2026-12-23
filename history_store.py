import json
from collections import Counter
import sqlite3
from contextlib import closing
from pathlib import Path


def history(entry=None, run_id=None):
    with closing(sqlite3.connect(Path(__file__).with_name("runs.sqlite"))) as db:
        db.execute("CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP, details TEXT)")
        if entry is not None:
            with db:
                cursor = db.execute("INSERT INTO runs(details) VALUES(?)", (json.dumps(entry),))
                db.execute("DELETE FROM runs WHERE id <= (SELECT MAX(id)-100 FROM runs)")
            return cursor.lastrowid
        if run_id is not None:
            row = db.execute("SELECT created, details FROM runs WHERE id=?", (run_id,)).fetchone()
            if row:
                return dict(id=run_id, created=row[0], **json.loads(row[1]))
            return None
        return [dict(id=i, created=t, **json.loads(d)) for i, t, d in
                db.execute("SELECT * FROM runs ORDER BY id DESC")]

def analytics():
    runs = history()
    totals = {}
    labels = Counter()
    for run in runs:
        group = totals.setdefault(run["kind"], dict(runs=0, rows=0, flagged=0))
        group["runs"] += 1
        group["rows"] += run["rows"]
        group["flagged"] += run.get("flagged", run.get("alert_count", len(run.get("alerts", []))))
        if run["kind"] == "Dataset":
            labels.update(run["counts"])
    trend = [dict(id=run["id"], created=run["created"], kind=run["kind"], rows=run["rows"],
                  flagged=run.get("flagged", run.get("alert_count", len(run.get("alerts", [])))))
             for run in reversed(runs)]
    return dict(by_kind=totals, upload_predictions=dict(labels), trend=trend)
