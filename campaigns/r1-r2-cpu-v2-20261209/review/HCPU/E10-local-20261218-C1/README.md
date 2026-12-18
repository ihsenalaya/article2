# E10-C1 | Local key-release rehearsal

18 December 2026 · base 1363c8a95b1822a77360598b8292abd5a14a6b54 · local only

## Evidence and scope

C1-01 stopped during service startup because the H100-R3 adapter's inputs.json was absent. No workload started. The runner removed the local resources. C1-02 included the pinned manifest and completed in 125.288 seconds including setup and removal. No cloud host was used. The C1-02 summary, lot-4 joins, source hashes and test logs are under ../../experiments/HCPU/E10-local-20261218-C1/. The private raw records are retained outside Git. Only aggregates and commitments are included here.

The run used eight isolated Docker containers on an internal network with no published ports. The service roles were OPA, OpenBao Transit, issuer, software report signer, verifier, key broker, independent TCP witness and workload. The issuer uses OPA and obtains Ed25519 signatures through Transit. The verifier checks the decision, policy derivation, fixture attestation, identity, report signature, report chain and recipient possession. The key service controls the schedule, one-time challenges and key wrapping. Requests are bound to their ciphertext commitment. The report sequence and request counter are separate. The recipient unwraps a single AES-256-GCM batch key through RSA-OAEP using the challenge as associated context. Each session has a new recipient. The model adapter receives only a decrypted batch after a positive response. No key, complaint text or credential appears in the review files.

The previous software plan omitted classification of the first three lots in both fault scenarios. The new client passes every granted lot to the existing H100-R3 classification interface. A local keyword function implements the generator callback and returns synthetic labels. It does not import weights or execute a GPU model. The same 100 document IDs and batch assignments as HCPU were checked. No claims about classification accuracy or GPU latency follow from these runs.

| Local unit | Observed |
|---|---:|
| Functional variants × repetitions | 24 × 10 |
| Complete ten-lot sessions | 10 |
| Lot 4 refused after network violation | 10/10 |
| Same request accepted in a no-delivery counterfactual omitting T | 10/10 |
| Lot 4 refused after separate decision withdrawal | 10/10 |
| Decrypted documents for the 20 refused fourth lots | 0 |
| Functional classifications, including 600 before interventions | 1,600 |
| Cost pilot / main pairs, software only | 20 / 300 |
| Verified broker decisions | 434 |
| Wrapped and decrypted test grants / denied requests | 224 / 210 |
| Replay attempts refused after a successful grant | 10 |
| Additional software signatures | 1,000 |
| Hardware E10 trials | 0 |

All 224 granted batches have one matched sequence of ten document identifiers. Functional releases comprise 100 in valid sessions, 30 before violation and 30 before revocation. Another 64 releases cover the pilot and main paired conditions. The simulation omitting T never issues a key. The cost control condition really delivers a test key. The cost schedule is balanced within repetitions, by chronological thirds and across orders for each lot. The inherited hardware proposal in matrix.py is descriptive and is never executed by this runner. The E10 engine remains vLLM.

## Limits and readiness

* Docker software roles and test certificates share a machine. Identity replacement is a UID fixture, with no Kubernetes Pod recreation. The CPU signer uses an ephemeral P-256 key and receives scenario data from the workload. Its attestations, PCR state and GPU assignment are fixtures. It must not be trusted in production. OpenBao uses a disposable development instance. Broker state lasts only for this process. No session may be resumed after an interruption.
* The isolated syscall fixture uses child-only seccomp and a dummy file. The witness observed both controls for each of the ten refused connections. This does not establish a RuntimeGuard LSM verdict on E10 hardware. Revocation checks the next request, without estimating production propagation time or persistence.
* The separate native replay verified the 100 archived A11 reports against the original verifier at issuance time. Of these, 92 were conforming and authorized, five were inactive and three indicated violation while authorized. All 100 are stale now. The historical verifier did not issue credentials. The per-request companion function was tested with disposable keys. It binds the original report bytes, concrete recipient, one-time challenge, context, evidence and lot. It does not confer hardware authorization.
* A live grant still requires a trusted external verifier instead of the simulated issuer evidence, fresh CPU and NVIDIA evidence, observed GPU assignment, a certified vTPM signer for the scoped countersignature, a real ephemeral delivery recipient enrolled before launch, an independent active-D check, a fresh complete native T chain and the real KBS policy. The historical H0 recipient is a launch key. Do not equate it with a new decryption identity. Fail closed if any prerequisite is unavailable. Before paid use, integrate these endpoints over private authenticated channels, verify revocation timing, qualify restart and loss handling, recheck worker timing, the independent stop, export and the separate spending authorization. Rehearse the updated flow in an authorized CPU environment before using the GPU. Neither the local signer nor the historical replay is a hardware fallback.

## Reproduction

Use the base checkout with the three C1 directories added. The Python checks were run with Python 3.12 and cryptography 50.0.2. The Docker runner needs the pinned local Docker Desktop Linux image and the existing private corpus cache. It never pulls an image. Use a new private destination for every fresh rehearsal. The unsigned SHA256SUMS inventories detect drift. They do not authenticate the accompanying evidence on their own.

```powershell
$p = 'campaigns/r1-r2-cpu-v2-20261209/protocol/E10-local-20261218-C1'
python -B "$p/test_local.py"
python -B "$p/replay.py" $privateRun
python -B "$p/test_archive.py" $privateRun
# Optional full CPU rerun, with a new destination outside Git
python -B "$p/run_local.py" $privateCorpusCache $newPrivateRun
python -B "$p/replay.py" $newPrivateRun
```

For the separate native retrospective check, run the following command on Linux with the private A11 ledger and original pinned verifier available.

```sh
python3 -B campaigns/r1-r2-cpu-v2-20261209/protocol/E10-local-20261218-C1/native.py "$A11_LEDGER" "$PINNED_VERIFIER"
```

No command in this rehearsal starts an Azure resource. There was no deployment, image publication or push.
