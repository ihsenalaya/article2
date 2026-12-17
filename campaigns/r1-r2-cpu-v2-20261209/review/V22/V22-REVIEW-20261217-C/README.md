# Independent review of V22-R2-20261217-C

`check.py` derives again every Pod of the series from its sealed raw archive and from the archived variants and policies (`protocol/V22-R2-20261217-C/variants.json`), with the Python standard library only and
without any code of the acquisition, the audit or the classification. It checks the integrity of each archive, that the applied policy of each generation is the archived one, that the kernel rule tables hold exactly the entries
the documented loader semantics imply, that every archived operation ran once, the verdict of every operation and of the native control from its return code and outside witness, and the criterion of every combination;
then it compares the result with the series' own analysis (`report/operations.csv`, `report/controls.csv`).

Result (`results/summary.json`): 2 of 2 positions evaluable, 176 operations (80 match, 72 forbidden effect, 24 wrongful deny, 0 inconclusive), 44 native controls all allowed, 0 observation that the documented semantics do not explain,
**0 problem**. `test_check.py` runs the review on synthetic campaigns (clean run, build-semantics findings, a divergence, a tampered archive, an analysis mismatch, a control mismatch, an incomplete series): 7 tests OK (`regression.txt`).

Run: `python3 -B check.py --complete` (writes `results/`).
