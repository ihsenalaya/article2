"""Review two non-application probes. No authority to enroll, launch, or release a key."""
import base64
import datetime as dt
from pathlib import Path
import subprocess

from cryptography import x509

import attestation as att
from owner import check, digest, read, sha, wire

# Exact certificate in the JWKS committed by the original N10 pilot.
NRAS_INTERMEDIATE = "2df8907cf4d6c277b855d407ec178a649930a8e73f7294e8fce66e6ee27c5175"
PARENT = "93b13fd853519e0cb964bd15d53bdca6fd547b205a2f10baeef312e3ec4fe432"


def original(root):
    info, pins, plan = (read(root/name) for name in ("freeze.json","anchors.json","plan.json"))
    check(digest(info) == PARENT and digest(pins) == info["trust_sha256"]
          and digest(plan) == info["owner_sha256"], "parent record drift")
    return info, pins, plan


def signer(verifier, jwks, timestamp):
    """Check only the active signer. No other key in the submitted set becomes trusted."""
    kid = verifier["KeyID"]
    entry, = [j for j in jwks["keys"] if j["kid"] == kid]
    leaf_der, ca_der = [att.dec(v) for v in entry["x5c"]]
    check(sha(ca_der) == NRAS_INTERMEDIATE, "unexpected NRAS intermediate")
    ca = x509.load_der_x509_certificate(ca_der)
    leaf = x509.load_der_x509_certificate(leaf_der)
    when = dt.datetime.fromtimestamp(timestamp, dt.timezone.utc)
    for cert in (ca,leaf):
        check(cert.not_valid_before_utc <= when <= cert.not_valid_after_utc, "issuer time")
        check(all(not ext.critical or isinstance(ext.value,(x509.BasicConstraints,x509.KeyUsage))
                  for ext in cert.extensions), "unhandled critical extension")
    check(ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
          ca.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign and
          leaf.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature and
          not leaf.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign,
          "invalid certificate role")
    leaf.verify_directly_issued_by(ca)
    key = att.public_der(leaf.public_key())
    check(key == att.public_der(att._pub(entry)) == att.dec(verifier["GPUKeyDER"]),
          "NRAS key disagreement")
    return {kid:sha(key)}


def invariant(parent, candidate):
    """All non-device platform constraints remain those of the approved parent."""
    check(set(candidate) == set(parent) and all(candidate[k] == parent[k] for k in
          ("vm","ak_sha256","t_name")), "VM, PCR, AK or T key drift")
    check(dict(candidate["gpu"], UEID=parent["gpu"]["UEID"]) == parent["gpu"],
          "GPU model, driver, VBIOS or algorithm drift")
    for kid in candidate["signers"].keys() & parent["signers"].keys():
        check(candidate["signers"][kid] == parent["signers"][kid], "issuer key conflict")


def signed_bundle(executable, verifier, full, timestamp):
    # The caller binds the verifier's values to the archived controller mapping,
    # original platform policy, active issuer certificate and both proof families.
    enc = lambda data: base64.b64encode(data).decode("ascii")
    packet = dict(Timestamp=timestamp, Verifier=enc(verifier), Digest=sha(verifier), Bundle=enc(full))
    reply = subprocess.run([executable], input=wire(packet), timeout=10, capture_output=True)
    check(reply.returncode == 0 and att.strict(reply.stdout) == dict(
        signatures_consistent=True, hardware_verified=False, may_release=False),
        "SNP, vTPM, GPU or T signature verification failed")


def probe(folder, parent, executable, arm):
    check(arm in ("grant","withhold"), "unexpected probe")
    env = read(folder/"expected")
    raw_verifier = att.raw(folder/"verifier")
    verifier = att.strict(raw_verifier)
    mapping = att.fixed(att.obj(folder/"mapping"),att.MAP_ORDER)
    ctx = att.fixed(verifier["Session"],att.SESSION_ORDER)
    issued = env["Issued"]
    check(verifier == env["Verifier"] and mapping == env["Mapping"] and
          0 < env["Expires"]-issued <= 15 and
          ctx["Assignment"] == sha(att.wire(mapping)) and
          all(mapping[k] == ctx[k] for k in ("GPU","UID","Cgroup","Node","Image","Model")) and
          mapping["RuntimeClass"] == "nvidia" and mapping["PID"] > 0, "probe context")
    anchors = att.owner_pins(folder)
    invariant(parent,anchors)
    keys = signer(verifier,att.obj(folder/"nras/jwks.json"),issued)
    check(anchors["signers"][verifier["KeyID"]] == keys[verifier["KeyID"]], "active key")
    evidence = att.load_source(folder)
    context = dict(session=ctx,issued_at=issued,now=issued,max_age=50)
    # This counterfactual records why the earlier fixed pins would stop acquisition.
    previous = att.assess(evidence,pins=parent,**context)
    observed = att.assess(evidence,pins=dict(anchors,signers=keys),**context)
    for component, field in (("vm","vm_pcr_sha256"),("gpu","gpu_ueid_sha256")):
        result = observed[component]
        check(result["state"] == "valid" and result["measurement_sha256"] ==
              att.references(anchors)[field], "unverified component")
    bundle = att.obj(folder/"bundle")
    full = att.raw(folder/"with-T")
    decoded = att.strict(full)
    status = decoded.pop("T")["status"]
    signed = status["signature"]
    stamp = int(dt.datetime.fromisoformat(signed["issuedAt"].replace("Z","+00:00")).timestamp())
    ext = att.obj(folder/"external")
    check(decoded == bundle and issued <= stamp < env["Expires"] and
          ext["Challenge"] == observed["challenge"] and ext["Assignment"] == ctx["Assignment"] and
          ext["KeyName"] == ctx["KeyName"] and ext["Session"] == ctx["ID"] and
          ext["Evidence"] == sha(att.raw(folder/"bundle")) and
          ext["Binding"] == status["trustBinding"] and ext["may_release"] is False and
          ext["hardware_verified"] is False, "signed evidence linkage")
    signed_bundle(executable,raw_verifier,full,stamp)
    verdict = read(folder/"post-T-verdict")
    check(verdict["valid"] is True and verdict["authorized_and_compliant"] is (arm=="grant")
          and read(folder/"result.json")["errno"] == (0 if arm=="grant" else 1), "diagnostic result")
    for n in range(2):
        cleanup = read(folder/("removed-%02d.json"%n))
        check(set(cleanup) == {"exec_rules","file_rules","net_rules","cgroup_configs"} and
              all(v == [] for v in cleanup.values()), "unclean probe")
    audit = dict(arm=arm, issued=issued, signed_at=stamp, bundle_sha256=sha(full),
                 verifier_sha256=sha(raw_verifier), receipt_sha256=sha(att.raw(folder/"post-T-verdict")),
                 issuer_verified=True, signatures_consistent=True,
                 original_pins={k:previous[k]["state"] for k in ("vm","gpu")},
                 diagnostic_components={k:observed[k]["state"] for k in ("vm","gpu")})
    return dict(pins=dict(anchors,signers=keys), context=ctx, boot=mapping["Boot"],
                challenge=observed["challenge"], audit=audit)


def pair(first, second):
    a,b = first["context"],second["context"]
    p,q = first["pins"],second["pins"]
    check((first["audit"]["arm"],second["audit"]["arm"]) == ("grant","withhold")
          and first["audit"]["signed_at"] <= second["audit"]["issued"]
          and second["audit"]["signed_at"] - first["audit"]["issued"] <= 180,
          "probe order or time")
    check(first["boot"] == second["boot"] and first["boot"] and
          all(a[k] == b[k] for k in ("ID","Node","GPU","KeyName","Image","Model")) and
          all(a[k] != b[k] for k in ("Nonce","UID","Cgroup","Assignment","Decision","Policy"))
          and first["challenge"] != second["challenge"], "unrelated or reused diagnostics")
    check(dict(p,signers=q["signers"]) == q, "device changed between probes")
    check(all(q["signers"][k] == p["signers"][k] for k in p["signers"].keys() & q["signers"].keys()),
          "signer conflict between probes")
    return dict(p,signers={**p["signers"],**q["signers"]})


def review(folder, parent, executable):
    probes = []
    for arm in ("grant","withhold"):
        path, = folder.glob(arm+"-*")
        probes.append(probe(path,parent,executable,arm))
    candidate = pair(*probes)
    local = read(folder/"identity/local")
    claim, = local["claims"]
    check(local["result_code"] == 0 and claim["measres"] == "success" and
          claim["ueid"] == candidate["gpu"]["UEID"] and
          sha(read(folder/"identity/uuid").encode()) == candidate["gpu_uuid_sha256"] ==
          read(folder/"identity/nvml")["uuid_sha256"], "local identity disagreement")
    facts = dict(diagnostics=[p["audit"] for p in probes],same_boot=True, independent_challenges=True,
                 stable_vm_pcr_ak_and_t_key=True, stable_gpu_software=True,
                 gpu_ueid_changed=parent["gpu"]["UEID"] != candidate["gpu"]["UEID"],
                 gpu_uuid_changed=parent["gpu_uuid_sha256"] != candidate["gpu_uuid_sha256"],
                 gpu_chain_changed=parent["gpu_cert_sha256"] != candidate["gpu_cert_sha256"],
                 vcek_changed=parent["vcek_sha256"] != candidate["vcek_sha256"],
                 active_signers=len(candidate["signers"]),
                 new_signers=len(candidate["signers"].keys()-parent["signers"].keys()))
    return candidate, facts
