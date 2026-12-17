# E2 independent review — mixed permissions (R1.4 E2)

This package re-derives every indicator of the E2 series [E2-R2-20261217-A](../../../experiments/E2/E2-R2-20261217-A/README.md) from the raw archive of each slot, without importing any code of the
acquisition, the audit or the classification (`check.py` reads files and the Python standard library only).

## What is recomputed for every slot

The integrity of the sealed archive and its ledger events; that the policy applied at each of the ten generations is the archived policy; that the kernel rule tables read after each application hold exactly
the entries the documented loader semantics imply (FNV-1a 64 of the path bytes, raw little-endian IPv4 with port 0 as wildcard, deny written after allow); that the 50 operations of each generation were run once
each; the observed verdict of every operation from its return code and its witness (program marker, file content, marker in the node file, receiver log); and the expected verdict from the archived policy with a
second implementation of the evaluator, compared with the verdict archived with the policy and with the series' own `report/operations.csv`.

## Result

20 of 20 positions evaluable; 10 000 operations: 10 000 match, 0 undue allow, 0 wrongful deny, 0 inconclusive. Problems found (disagreement with the acquisition, unexplained error): **0**.
`check.py --complete` exits 0 only if every position ends evaluable. The policy digest `a51d83e07ec91cb623168fc86eaf23c59703619a9ecc3adde21331b7324da387` is the one frozen in `conditions.json`.

| file | content |
|---|---|
| `results/operations.csv` | the 10 000 decisions as derived by the review (slot, generation, policy, index, class, target, expected, observed, status) |
| `results/summary.json` | counts and problems (empty) |
| `regression.txt` | the 5 synthetic tests of the checker (a clean series, a divergence that is reported as a finding and not as a problem, a tampered archive that is found, a disagreement with the series' own analysis that is found, an incomplete series that fails `--complete`) |

## Reproduce

From a clean clone of the branch: `python3 -B check.py --complete results` in this folder (a few seconds), then compare `results/SHA256SUMS`. The tests: `RTREE=<experiment folder> python3 -B test_check.py`.
