# H0-A5 | Protected Qwen startup on a confidential H100

This is commissioning evidence. There is no E10 observation. H0 did not pass. The release guard, the image and the live agent are separate objects. The A5 build used the A4 overlay on agent source 7101769f387f07572b78fb3a90954ae1ec68c66a. See the [experiment record](../../experiments/HCPU/H100-launch-20261218-A5/README.md).

## Replay

From the repository root with Python 3.11 or later, run

```sh
c=campaigns/r1-r2-cpu-v2-20261209
p="$c/protocol/H100-launch-20261218-A5"
python3 -IB "$p/test_profile.py"
python3 -IB "$p/candidate/test_timer.py"
python3 -IB "$p/replay.py"
```

The public replay checks both inventories, the per-attempt provenance, the number and order of actions, all 210 report summaries, cleanup commitments and the numerical control against the unchanged R3 inputs. It cannot verify the private signatures, UTC clocks or Azure state from hashes alone. To recheck all signatures in an authorized private environment, put the original A4 reports.py on PYTHONPATH and run the following against a **copy** of the sealed ledger with the matching verify-evidence binary. The public verification code expects unmodified JSON. Do not copy the resulting private directory into Git.

```sh
python3 -B "$p/verify_private.py" "$ledger" "$verifier" >review.local.json
cmp review.local.json "$ledger/review.json"
python3 -B "$p/export_private.py" "$ledger" >events.local.json
cmp events.local.json "$c/experiments/HCPU/H100-launch-20261218-A5/events.json"
```

The retrospective verifier uses the signed issuance second to recheck signatures and the hash chain. It does not infer a live reception deadline. The live column counts persisted verifier outputs, including reports collected during removal. A positive operational decision additionally requires current authorization and compliance.

## Changes and invariants

* The A5 BPF overlay uses the signed prefix marker defined in profile.py at path component boundaries for regular files and directories only. Exact device and execution checks remain separate. The first 64 path bytes bound directory lookup. This is a distinct, experimental profile based on path hashes. It is not a general path canonicalization guarantee. Each policy revision used a fresh signed D and Pod. Rules were never appended to a live P. Private PID namespaces were used. The entries for local PIDs 64 and 82 were observed in this configuration and are not portable process identities. A worker PID change must fail closed.
* The first four model attempts used initial/handler.py and initial/entry_state.py. The new handler records the original createRuntime event, waits for completion of trusted NVIDIA setup, checks the same PID and start ticks, reads the native created state, and withholds return from create. The subsequent start requires the matching release and a one-use marker. The controller checks the provisional denial, derives and verifies P, reads the active maps, verifies T and rechecks the handoff. The signed decision covers the model process. **NVIDIA setup before that boundary is trusted host work.** This does not demonstrate confinement of those earlier helper accesses. The same agent and worker boot remained in use through both device controls and the change of handler.
* The binary, source and initial profile hashes are in build.json. To reproduce the initial build, use a temporary copy of this protocol with initial/profile.py copied to profile.py, then run build5.py with the parent protocol directory and a fresh output directory under the same A3/A4 build prerequisites. The compiler hashes and original generator are part of the evidence. Later profiles use the same tree marker and BPF object. The initial renderer inventory missed aliases resolved outside a temporary image mount. Observed aliases were added individually to later signed profiles.
* The admit-NN files are the distinct historical controller sources, with shared dependencies on the prior activation modules and private provisioning adapter. Use the SHA in each row to identify its controller. They are records of attempted configurations and must not be used as automatic launch scripts. The generated profile for the last attempt is policy-13.py. A5 changed the model load ceiling from 420 seconds to 200 and 120 for the last two attempts. Total entry checks changed from 820 to 600 and 520 seconds, preserving the additional 400 seconds in each case and adding a check against the K3s rollback deadline. These are engineering attempts, not an inference latency comparison. No numerical threshold changed.
* The A5 admissibility check used signature consistency, the independently observed Pod assignment and policy, a certified reporter key, and actual maps. The R5 verifier outputs keep hardware_verified and may_release false. Do not equate signature consistency with complete hardware certification or with key release. No batch or application key was released.
* The image and weight pass took longer than the first 205-second SSH deadline. The image check finished and the remote model hash pass continued. The first readback hit an existing mount. The successful readback used another mount and validated the immutable inventory. The first failed withdrawal wait was reconciled by UID and two clean reads before moving on. The isolated agent logs report an unavailable signing pin between unassigned Pods. No evidence is claimed for those intervals.

## Candidate for a new qualification

The final incident was a refusal during the FlashInfer timer build. The pinned FlashInfer utilities use torch.utils.cpp_extension.load_inline for the globaltimer kernel. In the observed environment the build requested a shell. The log then warned that CUDA event timing may be unreliable in confidential mode. The monitor stopped the run. The controller also treated a warning containing a traceback as an engine error. A signed violation independently disqualifies this attempt.

candidate/prepare_timer.py extracts the original kernel and build arguments only from a hashed source file. It prepares the existing kernel on a separate CPU builder with no GPU, network or credentials in the same immutable image. The candidate loader reads a precompiled, digest-pinned extension from a root-owned read-only mount. It aborts on mismatch. The only modified Python definition in the proposed overlay is the timer factory. No timer fallback is used by this loader.

This candidate has **not** been built or executed on the H100. Test the build under Python 3.12 with the native CUDA 13.0 compiler, the pinned A5 image and a new, empty output location. Run `python3 -IB prepare_timer.py /out/build` with /out as the sole writable artifact destination and a private writable temporary directory. Independently validate the toolchain and ELF, sign the module and loader digests in the next manifest and authorization chain, verify mounts, and requalify controls. Do not mount scratch objects. A different loader or any change to the tuning configuration constitutes a distinct qualification. Preserve the refusal of an unconstrained shell. A successful CPU build alone does not establish a correct timestamp or valid numerical inference on the H100.
