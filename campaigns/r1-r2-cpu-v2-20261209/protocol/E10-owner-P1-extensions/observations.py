"""Passive measurements on a verified P1 archive. No raw objects in the output."""
from prepare import require_enriched
from owner import check, digest, read, sha, wire

STAGES = ("read_1", "read_2", "selected", "admitted", "last_sample", "withdrawn")
READS = ("policy-read-00","policy-read-01","policy","active","last-policy",
         "withdrawn-policy-00","guarded-lot-verified","owner/derived.json")
OWNER_NAMES = dict(profile="profile", opa_decision_id="opaDecisionID",
                   rego_revision="regoRevision", opa_input_sha256="opaInputSHA256",
                   opa_response_sha256="opaResponseSHA256", require_vm="requireVM",
                   require_gpu="requireGPU", max_age_seconds="maxAgeSeconds",
                   vm_pcr_sha256="vmPCRSHA256", gpu_ueid_sha256="gpuUEIDSHA256")


def owner_fields(plan, row):
    opa = row["opa"]
    req = dict(require_enriched(plan), opa_decision_id=opa["decision_id"],
               rego_revision=opa["rego_revision"], opa_input_sha256=opa["input_sha256"],
               opa_response_sha256=opa["response_sha256"])
    return {OWNER_NAMES[k]:v for k,v in req.items()}


def check_controls(obs, plan, row, meta):
    """Check the public projection. Original file comparison needs the private archive."""
    check(set(obs) == {"spec", "lot", "source_commitments"}, "projection fields")
    check(set(obs["source_commitments"]) == set(READS), "archive coverage")
    for h in obs["source_commitments"].values():
        check(len(h) == 64 and bytes.fromhex(h).hex() == h, "archive checksum")
    expected = dict(stages=list(STAGES), generation=meta["historical_generation"],
                    same_object=True, same_spec=True, assignment_preserved=True,
                    owner_fields_sha256=digest(owner_fields(plan, row)),
                    policy_hash=row["policy_hash"], decision_hash=row["decision_hash"],
                    status_at_admission="active", status_at_withdrawal="rejected")
    check(wire(obs["spec"]) == wire(expected), "archive policy projection")
    w = row["workload"]
    check(w["key_releases"] == 1 and w["inference_outputs"] == 10 and
          w["cuda_nvml_assignment"] is True, "positive launch control")
    check(wire(obs["lot"]) == wire(dict(t_sha256=w["t_sha256"],
          outputs_sha256=w["outputs_sha256"], key_releases=w["key_releases"],
          inference_outputs=w["inference_outputs"], decrypted=1)), "archived lot")


def project_verified(folder, plan, row, meta):
    """Call only after the parent private replay of the matching enriched case 3."""
    check(row["profile"] == "enriched" and row["case"] == 3 and
          row["attempt"] == meta["historical_attempt"] and row["allowed"] is True and
          row["observer_dropped"] == 0, "eligible P1 control")
    blobs = {}
    for name in READS:
        path = folder / name
        check(path.is_file() and not path.is_symlink() and
              path.resolve().is_relative_to(folder.resolve()), "private archive scope")
        blobs[name] = path.read_bytes()
    from owner import decode
    src = {k:decode(b) for k,b in blobs.items()}
    policy = src["policy"]
    spec = src["owner/derived.json"]
    fields = owner_fields(plan, row)
    check(wire(spec["ownerRequirements"]) == wire(fields), "P1 owner projection")
    binding, trace = spec["binding"], spec["derivation"]
    check(binding["gpuAssignmentHash"] == trace["evidenceHash"] and
          binding["modelDigest"] == plan["workload"]["model_digest"] and
          binding["imageDigest"] == plan["workload"]["image"], "assignment or workload")
    uid = policy["metadata"]["uid"]
    gen = policy["metadata"]["generation"]
    first, = src["policy-read-00"]["matches"]
    second, = src["policy-read-01"]["matches"]
    last, = [x for x in src["last-policy"]["items"] if x["metadata"]["uid"] == uid]
    active, closed = src["active"], src["withdrawn-policy-00"]
    for snapshot in (first, second, policy, active, last, closed):
        check(snapshot["kind"] == "RuntimeSecurityPolicy" and uid and
              snapshot["metadata"]["uid"] == uid and
              snapshot["metadata"]["generation"] == gen, "P1 object continuity")
        check(wire(snapshot["spec"]) == wire(spec), "P1 spec continuity")
    a = active["status"]["attestation"]
    check(a["allowed"] is a["valid"] is True and a["generation"] == gen and
          a["podUID"] == binding["podUID"] and a["decisionHash"] == trace["decisionHash"] and
          a["policyHash"] == trace["policyHash"] and a["verdictSHA256"] == row["verdict_sha256"]
          and a["vm"] == row["vm"] and a["gpu"] == row["gpu"], "P1 binding")
    receipt = src["guarded-lot-verified"]
    check(receipt["slot"] == "P1-F-03", "lot scope")
    obs = dict(source_commitments={k:sha(b) for k,b in blobs.items()},
        spec=dict(stages=list(STAGES), generation=gen, same_object=True, same_spec=True,
                  assignment_preserved=True, owner_fields_sha256=digest(spec["ownerRequirements"]),
                  policy_hash=trace["policyHash"], decision_hash=trace["decisionHash"],
                  status_at_admission=active["status"]["decision"],
                  status_at_withdrawal=closed["status"]["decision"]),
        lot=dict(t_sha256=receipt["report_sha256"], outputs_sha256=receipt["outputs_sha256"],
                 key_releases=receipt["guarded_deliveries"], decrypted=receipt["decrypted"],
                 inference_outputs=receipt["classifications"]))
    check_controls(obs, plan, row, meta)
    return obs
