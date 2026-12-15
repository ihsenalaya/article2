"""Generate or check the fixed P roster. No live operations."""
import argparse
from collections import Counter
import csv
import hashlib
import io
from pathlib import Path

SEED = "P00-R1-20261215/v1"
HERE = Path(__file__).resolve().parent


def order(label):
    return hashlib.sha256(f"{SEED}/{label}".encode()).digest()


def roster():
    # One slot per case per block. The hash field is balanced across blocks.
    blocks = list(range(1, 11))
    decision = set(sorted(blocks, key=lambda b: order(f"field/{b}"))[:5])
    for block in blocks:
        cases = sorted(("rule", "mode", "hash", "status"),
                       key=lambda case: order(f"case/{block}/{case}"))
        for case in cases:
            field = {"rule": "P.spec.exec.allowedPaths", "mode": "P.spec.enforcementMode",
                     "status": "D.status.decision", "hash": "P.spec.derivation." +
                     ("decisionHash" if block in decision else "policyHash")}[case]
            yield block, case, field


def render():
    rows = list(roster())
    if (Counter(r[1] for r in rows) != dict.fromkeys(("rule", "mode", "hash", "status"), 10)
            or len(set((r[0], r[1]) for r in rows)) != 40
            or sum(r[2].endswith("decisionHash") for r in rows) != 5):
        raise ValueError("unbalanced roster")
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["slot", "block", "case", "changed_field"])
    for n, row in enumerate(rows, 1):
        writer.writerow([f"P-{n:03}", *row])
    return out.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check:
        if (HERE / "slots.csv").read_bytes() != render().encode():
            raise SystemExit("roster differs")
        print("40 planned slots verified")
    else:
        print(render(), end="")
