"""Install or restore a locally trained SentinelFlow classifier atomically."""
import argparse
import shutil
from uuid import uuid4

from analysis_engine import MODEL
import joblib


def install(source):
    temporary = MODEL.with_suffix("." + uuid4().hex + ".tmp")
    try:
        shutil.copyfile(source, temporary)
        bundle = joblib.load(temporary)
        if len(bundle) != (6 if source.stem == "candidate" else 5) or not bundle[3].get("generation"):
            raise ValueError("Missing model generation or replay data")
        temporary.replace(MODEL)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("version", choices=["baseline", "candidate"])
    args = parser.parse_args()
    install(MODEL.with_name(args.version + ".joblib"))
