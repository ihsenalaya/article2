# E10-owner-P1 — enriched control extensions

[Protocol](../../../protocol/E10-owner-P1-extensions/PROTOCOL.md) ·
[Preparation and parent hashes](preparation.json) · [File hashes](manifest.json)

[P1-B post-admission analysis](P1-B.md) · [Redacted observations](P1-B.json)

**Retrospective analysis.** Both observations use the same [P1 case 3](../E10-owner-P1/03/review.json)
and the [original P9 closure](../E10-owner-P1/P9-session.json).
There are zero new GPU reservations or formal trials.

| Observation | Result | Interpretation |
|---|---|---|
| P1-A, policy continuity | Six archived samples matched the same derived spec and generation 2 | Status changed on withdrawal. An API write decision was not observed. |
| P1-B, authorized workload | 45 reports with receipts, one guarded lot, ten verified outputs, zero observer drops | The ordinary lot receipt covers the original workload. An additional process was not observed as a separate test. |
| CPU launch control | Owner allowed, reader denied, owner allowed | Three independent signed requests under the original enriched P1 requirements |

The additional endpoints in the preparation record and the separate remote command endpoint in P1-B remain null. These controls
cannot establish that a policy write or a remote execution request would
be stopped. The report keeps the two questions separate from the seven
parent outcomes.

## Replay

From the repository root use Python 3.12 with cryptography and point
`OPA` to the P1 OPA binary. The checker verifies its SHA-256 digest.
Only the restricted archive comparison requires the private originals.

```sh
c=campaigns/r1-r2-cpu-v2-20261209
p="$c/protocol/E10-owner-P1-extensions"
python3 -B "$p/prepare.py" --opa "$OPA"
python3 -B "$p/post_admission.py"
(cd "$p" && python3 -B -m unittest -q test_extensions test_post_admission)
```

The check uses disposable CPU keys and temporary files. Original P1 files
are read only. The reported outcomes are deterministic across replays.
