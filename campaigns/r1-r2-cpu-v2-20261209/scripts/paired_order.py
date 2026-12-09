#!/usr/bin/env python3
"""Generate the proposed 30-block schedule after the pilot selects a seed."""
import argparse
import csv
from itertools import permutations
from pathlib import Path
import random

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--seed", required=True, type=int)
parser.add_argument("--workers", required=True, nargs=2)
parser.add_argument("--out", required=True, type=Path)
args = parser.parse_args()
if len(set(args.workers)) != 2:
    parser.error("two distinct worker identities are required")

conditions = ("reference", "tetragon", "runtimeguard")
rng = random.Random(args.seed)
first_half, second_half = [], []
for base in permutations(conditions):
    # All six orders appear five times globally. Per worker each order
    # appears two or three times and each condition occupies each slot
    # exactly five times. Cyclic orders supply the extra three on worker A.
    shift = 1 if base in (conditions, conditions[1:] + conditions[:1], conditions[2:] + conditions[:2]) else 0
    first_half.extend([base] * (2 + shift))
    second_half.extend([base] * (3 - shift))
rng.shuffle(first_half)
rng.shuffle(second_half)
workers_blocks = list(zip([args.workers[0]] * 15, first_half)) + list(zip([args.workers[1]] * 15, second_half))
rng.shuffle(workers_blocks)
for worker in args.workers:
    rows = [order for name, order in workers_blocks if name == worker]
    if len(rows) != 15 or any(sum(row[slot] == c for row in rows) != 5 for c in conditions for slot in range(3)):
        raise RuntimeError("internal balance check failed")

with args.out.open("x", newline="") as output:
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("block_id", "worker", "order", "condition", "stabilization_s", "measurement_s", "seed"))
    for block, (worker, order) in enumerate(workers_blocks, 1):
        for slot, condition in enumerate(order, 1):
            writer.writerow((f"cost-{block:02d}", worker, slot, condition, 60, 180, args.seed))
