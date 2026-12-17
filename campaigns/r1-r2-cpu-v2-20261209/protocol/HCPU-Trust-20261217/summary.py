"""Summarize go test -json without exporting machine-local paths or logs."""
import collections
import json
from pathlib import Path
import sys

print("suite\tpackage\ttest\toutcome")
for suite in ("agent", "operator", "platform"):
    rows = [json.loads(line) for line in (Path(sys.argv[1]) / (suite + ".jsonl")).read_text().splitlines()]
    totals = collections.Counter()
    if any(row["Action"] in ("fail", "build-fail") or "Suite skipped" in row.get("Output", "") for row in rows):
        raise SystemExit("test failure or missing envtest assets")
    for row in rows:
        if row.get("Test") and row["Action"] in ("pass", "skip"):
            print(suite, row["Package"], row["Test"], row["Action"], sep="\t")
            if "/" not in row["Test"]:
                totals[row["Action"]] += 1
    if not totals["pass"]:
        raise SystemExit("empty suite")
    print(suite, dict(totals), file=sys.stderr)
