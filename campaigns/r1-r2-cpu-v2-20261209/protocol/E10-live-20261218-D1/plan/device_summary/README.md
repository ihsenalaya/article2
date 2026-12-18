# D1 Q8 targeted GPU device opens

This reader reconstructs paired observations of a fresh open of `/dev/nvidia0`. It reads only public JSON and uses the Python 3 standard library. It neither imports the private renderer nor runs a workload.

Run from the D1 `plan/` directory. The default input directory is `experiments/HCPU/E10-live-20261218-D1/q8/` relative to the campaign. Point `--root` at another copy of that public directory if needed.

```sh
python3 -B device_summary/test_summarize.py
python3 -B device_summary/summarize.py --csv device-pairs.csv
python3 -B device_summary/summarize.py --require-pairs 10 --csv device-pairs-ten.csv
```

With no `--csv` the reader writes CSV to standard output. A named file must be new. Output uses UTF-8 and LF. The progress count goes to standard error. The last command requires all ten functional pairs. It intentionally fails during partial acquisition. The tests use temporary synthetic records and have no experimental weight.

## Evidence and counting

The design digest is pinned to the bytes of `../frozen.json` relative to the reader. The Q8 freeze must reference that design and the boot reported by the controls. The first CSV row is the separate `Q8` qualification pair from `controls.json`. Every subsequent row describes one functional pair, in the frozen order of grant followed by withhold. The initial controls contribute zero functional pairs.

The cumulative views `open-pairs-01.json` through the latest available number must be contiguous. View k must contain exactly the first 2k device slots and must reproduce every earlier record including its types. The CSV counts only the new pair in each view. It records the name and byte digest of the first file carrying that pair. Each Pod needs a distinct UID commitment, decision, policy, observation and report sequence. The boot, GPU, image and combined agent and table identity must remain constant across qualification and all functional records. Per-Pod configuration digests remain separate. The reader checks the event interval and the serial ordering of calls using the common boot's monotonic clock. It neither synthesizes missing rows nor resolves ambiguous identities.

## Interpretation

- For each arm the CSV separates the system call outcome, errno, logged hook mode and decision, PID and TID, application cgroup and generation. An attributed refusal in this view requires the exported event for the target in the call interval, equal positive PID and TID, mode 1, decision 1, a failed open and Linux EPERM. The paired indicator additionally requires a successful grant with decision 0. A logged denial accompanied by a successful open remains an observed success.
- The report fields preserve the published sequence length, boundary indices and report hashes, validity, authorization and compliance, conformance, and terminal state. The summary recomputes expected agreement independently of the exported flag. A valid adverse report or an unexpected effect stays visible. Neither clean retirement nor expected compliance follows from the open result.
- Each arm carries the two successive table-empty flags and terminal state separately. The aggregate requires all four empty readings. A passing inventory check establishes structural consistency only. Inspect the effect, report, terminal and cleanup columns independently.
- Public exports contain commitments and selected evidence. The association of an individual kernel event with the leaf, uniqueness of the raw candidate, exact device numbers, individual map identifiers, map contents, loss counters, signature verification and identity before and after the call require the private archive. This reader cannot independently reverify those underlying facts. A digest establishes file identity against a trusted copy. It does not authenticate the producer.
- The target is a fresh device open. Every input must declare `model_executed=false`. These data cannot establish inference, key release, interruption of an existing CUDA context, or the absence of alternative GPU access paths. They cannot by themselves close the complete GPU permission variant or the E10 campaign.

## Qualification snapshot

`qualification-only.csv` contains only the initial public control pair. SHA-256 is `fa247109c17c067ab6452f57a9224c0cf1d87babf829c62664a83c6eb0b05f96`. To reconstruct this snapshot after functional prefixes have appeared, point `--root` at a directory containing only the original Q8 `freeze.json` and `controls.json`. Run the reader on the full Q8 directory for current coverage.