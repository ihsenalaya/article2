"""Descriptive post-acquisition check of process identity in sealed primary traces."""
from collections import Counter
import json
import struct
import tarfile

from verify import need


def classify(raw, g):
    children = set(g["child_pids"]) - {0}
    counts = Counter()
    for _, t, _, tgid, kind, path in struct.iter_unpack("<QQIIB11x256s4x", raw):
        interval = "before" if t < g["start_ns"] else "loop" if t < g["end_ns"] else "after"
        source = "generator" if tgid == g["pid"] else "child" if tgid in children else "other"
        name = path.split(b"\0", 1)[0].decode("utf8", "replace")
        counts[interval, source, kind, name] += 1
    return counts


def attribution(folder, controls):
    """Call only after verify.replay. Reconcile all events with retained totals."""
    with tarfile.open(folder / "raw.tar.gz", "r:gz") as archive:
        members = {m.name.removeprefix("./"): m for m in archive if m.isfile()}
        for row in controls:
            if row["emitted"] == 0:
                continue
            prefix = f"{row['position']:02d}-"
            g = json.load(archive.extractfile(members[prefix + "stdout.json"]))
            raw = archive.extractfile(members[prefix + "events.bin"]).read()
            counts = classify(raw, g)
            need(sum(counts.values()) == row["emitted"], "process totals")
            need(sum(value for key, value in counts.items() if key[0] == "loop")
                 == row["inside"], "process window")
            identity = {key: row[key] for key in ("block", "position", "attempt", "variant", "mode")}
            for (window, source, kind, path), count in sorted(counts.items()):
                yield dict(**identity, window=window, process=source, event_kind=kind, path=path, count=count)
