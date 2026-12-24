"""Passive ordered JSON Lines input. No network access."""
import json
from queue import Empty, Queue
import sys
from threading import Event, Thread
from time import monotonic

from detector import Detector, fit_models
from metadata import parse


def timed_lines(lines, timeout):
    """Bound waiting for a time bucket even when stdin stays open and idle."""
    pending = Queue(maxsize=1024)
    done = Event()

    def read():
        try:
            for line in lines:
                if done.is_set():
                    return
                pending.put(line)
        except Exception as error:
            pending.put(error)
        finally:
            pending.put(None)

    Thread(target=read, daemon=True).start()
    try:
        while True:
            try:
                line = pending.get(timeout=timeout())
            except Empty:
                yield None
                continue
            if line is None:
                return
            if isinstance(line, Exception):
                raise line
            yield line
    finally:
        done.set()


def consume(lines, models, flush_seconds=1.0):
    detector = Detector(models)
    previous = None
    deadline = None
    batch = []
    ids = set()

    def remaining():
        return None if deadline is None else max(0, deadline - monotonic())

    for line in timed_lines(lines, remaining):
        if line is not None:
            if len(line) > 16384:
                raise ValueError("Record too long")
            second, flow = parse(json.loads(line))
            if previous is not None and second < previous:
                raise ValueError("Input must be ordered by second")
        if batch and (line is None or second != previous or remaining() == 0):
            yield from detector.update(previous, batch)
            batch = []
            deadline = None
        if line is None:
            continue
        if previous != second:
            ids.clear()
        if flow.id in ids:
            raise ValueError("Duplicate flow ID in second")
        if len(ids) >= 50000:
            raise ValueError("Too many records in one second")
        if not batch:
            deadline = monotonic() + flush_seconds
        ids.add(flow.id)
        batch.append(flow)
        previous = second
    if batch:
        yield from detector.update(previous, batch)


if __name__ == "__main__":
    for alert in consume(sys.stdin, fit_models()):
        print(json.dumps(alert), flush=True)
