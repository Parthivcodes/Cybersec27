import json
import sqlite3
from contextlib import closing
from pathlib import Path


def history(entry=None):
    with closing(sqlite3.connect(Path(__file__).with_name("runs.sqlite"))) as db:
        db.execute("CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, created TEXT DEFAULT CURRENT_TIMESTAMP, details TEXT)")
        if entry is not None:
            with db:
                db.execute("INSERT INTO runs(details) VALUES(?)", (json.dumps(entry),))
                db.execute("DELETE FROM runs WHERE id <= (SELECT MAX(id)-100 FROM runs)")
            return
        return [dict(id=i, created=t, **json.loads(d)) for i, t, d in
                db.execute("SELECT * FROM runs ORDER BY id DESC")]
