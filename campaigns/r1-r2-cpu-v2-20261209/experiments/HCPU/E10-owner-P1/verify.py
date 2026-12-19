"""Public P1 replay. Hardware cannot be inferred from a CPU or historical row."""
import argparse
import hashlib
from pathlib import Path
import sys
import subprocess
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent
P = ROOT.parents[2] / "protocol/E10-owner-P1"
sys.path.insert(0,str(P))
from owner import CONTEXT, check, decode, digest, read, sha, wire

def verify_preflight():
    pre = read(ROOT/"P2-preflight.json")
    check(pre["scope"]=="E10-P2" and pre["stage"]=="offline preparation"
          and pre["formal_cases_added"]==pre["hardware_cases"]==pre["historical_repetitions_added"]==0,
          "P2 preflight is not a measurement")
    for folder, pins in ((ROOT,pre["files"]), (P,pre["protocol_sha256"])):
        for f, h in pins.items():
            check(Path(f).name==f and sha((folder/f).read_bytes())==h, f)
    checks=read(ROOT/"P2-simulation.json")
    labels=checks["checks"]
    tests=(ROOT/"P2-bootstrap.log").read_text().splitlines()
    calls=(ROOT/"P2-integration.log").read_text().splitlines()
    check(checks["tests_passed"]==len(set(labels))==len(labels)==74 and
          {"wrong GPU","clock veto","dead owner","stopped is not deallocated",
           "no cloud queue traffic","P1 hash substitution"} <= set(labels), "simulation log")
    check(len([l for l in tests if l.endswith(" ... ok")])==36 and tests[-1]=="OK",
          "bootstrap tests")
    check(calls[:6]==[f"simulated controller {i} pass" for i in range(2,8)]
          and len(set(calls[6:]))==12 and len(calls)==18 and "rejected unexpected-map" in calls and
          all(l.startswith("rejected ") for l in calls[6:]), "controller simulation")
    check(pre["simulated"]==dict(paths=6,bootstrap_and_rollout=36,lease_checks=74,rejected_mutations=12),
          "preflight counts")

def verify_build(binaries):
    entry = read(ROOT/"P2-build.json")
    check(entry["schema"]=="R214-build-v2" and entry["active_measurements"]==0 and
          entry["build_script_sha256"]==sha((P/"build_p2.sh").read_bytes()) and
          entry["expected_sha256"]==sha((ROOT/"freeze.json").read_bytes()) and
          entry["previous_sha256"]==sha((ROOT/"P2-preflight.json").read_bytes()),"build chain")
    cases = read(P/"cases.json")
    result = entry["private_replay"]
    check(result["cpu_development"] is True and result["formal_attempts"]==0 and
          not result["hardware"] and not result["oci_deployed"] and
          result["api_simulated"] and result["observations_simulated"] and
          result["live_OPA"]==result["live_Transit"]==6,"CPU only")
    check(result["reasons"]==[dict(case=k,allowed=k<4,expected=cases[str(k)],observed=cases[str(k)])
                              for k in range(2,8)],"unexpected CPU replay")
    old = read(ROOT/"hardware-preparation.json")
    pins = entry["exact_binaries"]
    check(set(pins)=={"agent","manager","owner-policy","agent-owner-check","gpu-decision",
                      "rg-observer","verify-evidence"} and set(entry["images"])=={"manager","agent"},
          "component inventory")
    for role, detail in entry["images"].items():
        check(detail["binary_sha256"]==pins[role] and
              (detail["image"]==old["image_manifests"][role]["image"])==(role=="manager"),
              "OCI build identity")
    for name in ("rg-observer","verify-evidence"):
        check(pins[name]==old["executables"][name],"unexpected change")
    if binaries is not None:
        for name,expected in pins.items():
            check(sha((binaries/"bin"/name).read_bytes())==expected,name)
        print("P2 deployment executables reproduced",len(pins))
        if (binaries/"oci").exists():
            manifests=read(binaries/"oci/images.json")
            for role, detail in entry["images"].items():
                check(all(manifests[role][k]==v for k,v in detail.items()) and
                      sha((binaries/"oci"/(role+".oci.tar")).read_bytes())==detail["archive_sha256"],
                      "OCI packaging mismatch")
            print("Private seed OCI archives reproduced",len(manifests))


def verify_startup():
    prior = read(ROOT/"P2-incident.json")
    pre = read(ROOT/"P3-preflight.json")
    check(prior["exit_status"]==1 and prior["formal_reservations"]==prior["app_starts"]==0 and
          not prior["ssh"] and prior["deployments"]==0 and
          [row["event"] for row in prior["events"]]==["reserved","start-request","closing","off"],
          "P2 acquisition boundary")
    check(sum(e.get("event")=="unavailable" and e.get("op")=="view" for e in prior["gateway"])==2 and
          any(e.get("cause")=="unconfirmed power state" for e in prior["observer"]),"P2 observation")
    state = "PowerState/deallocated"
    last=prior["events"][-1]
    check(prior["view"]["status"]==last["state"]==state and
          any(e.get("status")==state and e["event"]=="power" for e in prior["observer"]) and
          round(last["seconds"]*6.98/3600,4)==last["computeUSD"],"P2 termination")
    check(pre["prior_sha256"]==sha((ROOT/"P2-incident.json").read_bytes()) and
          pre["build_sha256"]==sha((ROOT/"P2-build.json").read_bytes()) and
          pre["owner_freeze_sha256"]==sha((ROOT/"freeze.json").read_bytes()) and
          pre["logical_slots"]==[f"P1-F-{i:02d}" for i in range(2,8)],"P3 lineage")
    for name,h in pre["public_sha256"].items():
        check(Path(name).name==name and sha((P/name).read_bytes())==h,name)
    check(pre["controller_sha256"]["rollout.py"]==pre["public_sha256"]["rollout_p3.py"] and
          pre["tests"]["unit_log_sha256"]==sha((ROOT/"P3-start-tests.log").read_bytes()),"P3 launch files")


def verify_target():
    from target_p4 import check as target_check
    target_check()
    from boot_pin import RULE_SHA, A3_SHA, N10_SHA
    issue = read(ROOT/"P3-incident.json")
    pre = read(ROOT/"P4-preflight.json")
    build = read(ROOT/"P4-build.json")
    check(issue["boot_pins"] == dict(source="h0-a3-tmpfiles",bootstrap_sha256=A3_SHA,rule_sha256=RULE_SHA,
              readback="n10",active_before_diagnostics_sha256=N10_SHA),"P3 boot anchors")
    check(issue["starts"]==issue["reservations"]==issue["diagnostic_pods"]==0 and
          issue["controller_exit"]==issue["second_restore_rc"]==1 and issue["timer_stop_exit"]==5
          and issue["remote_restoration_receipt_collected"] is False
          and issue["unconfirmed_root_cause"] is True,"P3 evidence boundary")
    off=issue["events"][-1]
    check(off["event"]=="off" and off["state"]==issue["view"]["status"]==issue["independent_state"]
          =="PowerState/deallocated" and round(off["seconds"]*6.98/3600,4)==off["computeUSD"],"P3 release")
    check(pre["prior_sha256"]==sha((ROOT/"P3-incident.json").read_bytes()) and
          pre["build_sha256"]==sha((ROOT/"P4-build.json").read_bytes()) and
          pre["owner_freeze_sha256"]==sha((ROOT/"freeze.json").read_bytes()) and
          pre["logical_slots"]==[f"P1-F-{i:02d}" for i in range(2,8)],"P4 lineage")
    for f,h in pre["public_sha256"].items():
        check(Path(f).name==f and sha((P/f).read_bytes())==h,f)
    check(pre["controller_sha256"]["rollout.py"]==pre["public_sha256"]["rollout_p4.py"] and
          pre["tests"]["unit_log_sha256"]==sha((ROOT/"P4-offline.log").read_bytes()) and
          pre["tests"]["supervisor_sha256"]==sha((ROOT/"P4-simulation.json").read_bytes()),"P4 controls")
    check(build["baseline_readback"]["object_sha256"]==build["kernel"]["sha256"]==
          build["readback"]["object_sha256"] and build["previous_readback"]["object_sha256"]==
          build["kernel"]["generic_sha256"],"target object mismatch")


def check_p6():
    p5=read(ROOT/"P5-incident.json")
    p6=read(ROOT/"P6-preflight.json")
    check(p6["prior_sha256"]==sha((ROOT/"P5-incident.json").read_bytes()) and
          p5["prior_check_sha256"]==sha((ROOT/"P5-local-preflight.json").read_bytes()) and
          p5["formal_reservations"]==p5["formal_verified"]==0 and p5["guest_connection"] is False
          and p5["view"]["status"]==p5["independent_state"]=="PowerState/deallocated",
          "P5 age or disposition")
    check(p6["owner_freeze_sha256"]==read(ROOT/"P5-preflight.json")["owner_freeze_sha256"] and
          p6["previous_attempt"]==read(ROOT/"02/incident.json")["attempt"] and
          p6["technical_repeat"]==[2] and p6["permitted_slots"]==list(range(2,8)) and
          p6["formal_attempts_added"]==0,"P6 preflight scope")
    for folder,pins in [(ROOT,p6["control_sha256"]),(P,p6["public_sha256"])]:
        check(all(Path(name).name==name and sha((folder/name).read_bytes())==value
                  for name,value in pins.items()),"P6 input digest")
    pair=read(ROOT/"P6-adapter.json")
    before=pair["historical_control"]
    after=pair["candidate"]
    check(before["live_Transit"]==0 and before["file_grants"]==197 and
          after["live_Transit"]==6 and after["file_grants"]==201 and
          all(v["live_OPA"]==6 and v["formal_attempts"]==0 and v["hardware"] is False and
              v["api_simulated"] is v["observations_simulated"] is True for v in pair.values()),
          "package reproduction")
    check(after["bundle_sha256"]["controller"]==read(ROOT/"02/incident.json")["expected_controller_sha256"]
          and [r["case"] for r in after["reasons"]]==list(range(2,8))
          and all(r["expected"]==r["observed"] for r in after["reasons"]),"adapter results")


def check_p7():
    pre = read(ROOT/"P7-preflight.json")
    old = read(ROOT/"02/incident-p6.json")
    check(pre["session"] == "P7" and pre["predecessor"] == "P6" and
          pre["previous_attempt"] == old["attempt"] and
          pre["prior_sha256"] == sha((ROOT/"P6-session.json").read_bytes()) and
          pre["owner_freeze_sha256"] == read(ROOT/"P6-preflight.json")["owner_freeze_sha256"] and
          pre["build_sha256"] == sha((ROOT/"P4-build.json").read_bytes()) and
          pre["permitted_slots"] == list(range(2, 8)) and pre["technical_repeat"] == [2] and
          pre["formal_attempts_added"] == 0, "P7 predecessor and scope")
    check(pre["duration_seconds"] == 4500 and pre["stop_reserve_seconds"] == 900 and
          pre["compute_ceiling_usd"] == 8.73 and pre["utc_ceiling"] == "2026-12-19T12:30:00Z",
          "P7 reservation limits")
    sources = {"adapter_bundle_p7_test.py", "adapter_p7_test.py", "p1_adapter_p7.py",
               "rollout_p7.py", "rollout_p7_test.py", "series_p7.py"}
    reports = {"P7-unit.log", "P7-adapter.json", "P7-simulation.json"}
    for folder, pins, expected in ((ROOT, pre["control_sha256"], reports),
                                   (P, pre["public_sha256"], sources)):
        check(set(pins) == expected and all(sha((folder/name).read_bytes()) == value
              for name, value in pins.items()), "P7 source or record changed")
    tests = read(ROOT/"P7-simulation.json")
    for name, count in (("safety_p7", 161), ("safety_p7_test", 139)):
        run = tests[name]
        check(run["tests_passed"] == len(run["checks"]) == count and
              run["simulation_only"] is True, "P7 simulation scope")
    log = (ROOT/"P7-unit.log").read_text()
    check("Ran 139 tests" in log and log.strip().endswith("OK"), "P7 unit results")
    runs, cases = read(ROOT/"P7-adapter.json"), read(P/"cases.json")
    check(set(runs) == {"1", "2", "7"}, "P7 generation coverage")
    for key, run in runs.items():
        check(run["bundle_sha256"]["adapter"] == pre["public_sha256"]["p1_adapter_p7.py"] and
              run["D_generation"] == 1 and run["P_generation"] == int(key) and
              run["cpu_development"] is True and run["hardware"] is False and
              run["api_simulated"] is run["observations_simulated"] is True and
              run["formal_attempts"] == 0 and run["file_grants"] == 201 and
              run["live_OPA"] == run["live_Transit"] == 6 and
              run["pin_checks"] == 54 and run["stale_checks"] == 18, "P7 adapter checks")
        check([r["case"] for r in run["reasons"]] == list(range(2, 8)), "P7 simulated cases")
        for r in run["reasons"]:
            check(r["expected"] == r["observed"] == cases[str(r["case"])] and
                  r["policy_generation"] == int(key) and r["decision_generation"] == 1 and
                  r["pin_checks"] == 9 and r["stale_checks"] == 3, "P7 generation replay")



    session = read(ROOT/"P7-session.json")
    check(session["scope"] == "E10-P7" and
          session["preflight_sha256"] == sha((ROOT/"P7-preflight.json").read_bytes()) and
          session["controller_manifest_sha256"] == pre["private_source_manifest_sha256"] and
          session["diagnostic_pods"] == session["formal_reservations"] ==
          session["formal_verified_by_driver"] == 0 and not session["attempts"],
          "P7 has no formal result")
    check(session["error"] == dict(activation_exit=75, cause="command-failed", code=255,
          root_cause_confirmed=False, stage="diagnostics") and session["controller_exit"] == 1
          and session["restoration_rc"] == 0 and session["closed_rc"] is None
          and session["previous_restoration_confirmed"] is session["original_images_and_binaries_matched"] is True
          and session["operational_success"] is session["driver_closed"] is session["supervisor_restored"] is False,
          "P7 activation or restoration record")
    events, ops = session["events"], session["operations"]
    off = events[-1]
    check(events[0]["event"] == "reserved" and events[0]["cap"] <= pre["utc_ceiling"] and
          [e["event"] for e in events].count("start-request") == 1 and
          all(e["event"] not in ("stage", "reserved-model", "model-complete") for e in events) and
          off["event"] == "off" and off["at"] < events[0]["cap"] and
          ops[-1]["event"] == "confirmed" and any(op.get("status") == "PowerState/running" for op in ops) and
          off["state"] == ops[-1]["status"] == session["independent_state"] ==
          session["view"]["status"] == "PowerState/deallocated", "P7 release")
    previous = read(ROOT/"P6-session.json")["estimate_p1_to_p6_usd"]
    check(0 < off["seconds"] <= pre["duration_seconds"] and session["hourly_usd"] == 6.98 and
          round(off["seconds"] * session["hourly_usd"] / 3600, 4) == off["computeUSD"] and
          round(previous + off["computeUSD"], 4) == session["estimate_p1_to_p7_usd"],
          "P7 estimated compute")


def check_p8():
    pre = read(ROOT/"P8-preflight.json")
    check(pre["session"] == "P8" and pre["predecessor"] == "P7" and
          pre["previous_attempt_session"] == "P6" and
          pre["previous_attempt"] == read(ROOT/"02/incident-p6.json")["attempt"] and
          pre["prior_sha256"] == sha((ROOT/"P7-session.json").read_bytes()) and
          pre["owner_freeze_sha256"] == read(ROOT/"P7-preflight.json")["owner_freeze_sha256"] and
          pre["build_sha256"] == sha((ROOT/"P4-build.json").read_bytes()) and
          pre["permitted_slots"] == list(range(2, 8)) and pre["technical_repeat"] == [2] and
          pre["formal_attempts_added"] == 0, "P8 deployment and attempt lineage")
    check(pre["duration_seconds"] == 4500 and pre["stop_reserve_seconds"] == 900 and
          pre["compute_ceiling_usd"] == 8.73 and pre["utc_ceiling"] == "2026-12-19T12:30:00Z",
          "P8 reservation limits")
    sources = {"series_p8.py", "rollout_p8.py", "rollout_p8_test.py", "p1_adapter_p7.py",
               "r214_preflight.py", "r214_stage.py", "r214_payload.py"}
    reports = {"P8-simulation.json", "P7-adapter.json"}
    for folder, pins, expected in ((ROOT, pre["control_sha256"], reports),
                                   (P, pre["public_sha256"], sources)):
        check(set(pins) == expected and all(sha((folder/name).read_bytes()) == value
              for name, value in pins.items()), "P8 source or record changed")
    from r214_stage import diagnostics
    deployed = pre["controller_sha256"]
    check(deployed["rollout.py"] == sha(diagnostics((P/"rollout_p8.py").read_text()).encode())
          and all(deployed[key] == pre["public_sha256"][name] for key, name in
                  (("series_p8.py", "series_p8.py"), ("p1_adapter.py", "p1_adapter_p7.py"),
                   ("r214_preflight.py", "r214_preflight.py"), ("assets/r214_payload.py", "r214_payload.py"))),
          "P8 rendered controller")
    simulation = read(ROOT/"P8-simulation.json")
    for key, count in (("safety_p8", 178), ("safety_p8_test", 153)):
        run = simulation[key]
        check(run["tests_passed"] == len(run["checks"]) == count and
              run["simulation_only"] is True, "P8 simulation results")


def check_p8_outcome(table):
    from datetime import datetime
    def at(value):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))

    def one(events, name, stage=None):
        hits = [e for e in events if e["event"] == name and (stage is None or e.get("stage") == stage)]
        check(len(hits) == 1, "absent or ambiguous P8 milestone")
        return hits[0]

    previous = read(ROOT/"P7-session.json")
    pre = read(ROOT/"P8-preflight.json")
    session = read(ROOT/"P8-session.json")
    prior = read(ROOT/"P8-prior-check.json")
    path = ROOT/"02/incident-p8.json"
    incident = read(path)
    earlier = [read(ROOT/"02"/name) for name in ("incident.json", "incident-p6.json")]
    check(session["preflight_sha256"] == sha((ROOT/"P8-preflight.json").read_bytes()) and
          session["controller_manifest_sha256"] == pre["private_source_manifest_sha256"] and
          session["prior_check_sha256"] == sha((ROOT/"P8-prior-check.json").read_bytes()) and
          prior["prior_session_sha256"] == pre["prior_sha256"] and
          prior["prior_restoration"] == dict(verified=True, receipt_sha256=previous["canonical_restoration_sha256"])
          and prior["previous_boot_distinct"] is True and prior["diagnostic_rollout_completed"] is True,
          "P8 preflight or restoration continuity")
    rollout = P/"rollout_p7.py"
    check(prior["prior_source_sha256"] == sha(rollout.read_bytes()) and
          prior["prior_trace_location"] == dict(available=True, lines=[950,906,805,357,100]) and
          'run("bpftool", "-j", "link", "show")' in rollout.read_text().splitlines()[356] and
          prior["previous_failure_site"] == "bpftool -j link show" and
          prior["previous_command_exit"] == previous["error"]["code"] == 255 and
          prior["underlying_reason_confirmed"] is False, "P7 traceback projection")
    check(session["formal_reservations"] == len(session["attempts"]) == 1 and
          session["formal_verified_by_driver"] == 0 and not session["operational_success"] and
          session["controller_exit"] == 1 and session["scope"] == "E10-P8", "P8 disposition")
    slot = session["attempts"][0]
    check(slot["case"] == incident["case"] == 2 and slot["completed"] is False and
          slot["attempt"] == incident["attempt"] and incident["reservation"] == "P8" and
          slot["previous_attempt"] == incident["previous_id"] == pre["previous_attempt"] and
          slot["incident_sha256"] == sha(path.read_bytes()) and
          len({x["attempt"] for x in earlier+[incident]}) == 3 and
          len({x["opa"]["decision_id"] for x in earlier+[incident]}) == 3, "P8 attempt lineage")
    if table["2"]["state"] != "complete":
        item = table["2"]
        check(item["state"] == "incident" and item["incident_file"] == path.name and
              item["previous_id"] == incident["previous_id"] and
              all(table[str(i)]["state"] == "not_started" for i in range(3,8)), "P8 case index")
    else:
        item = table["2"]
        check(item["previous_id"] == incident["attempt"] != item["attempt"] and
              item["reservation"] == "P9", "P9 continuation of P8 attempt")
    d = incident["derivation_replay"]
    events = session["events"]
    decision = one(events, "D-P-owner")
    check(incident["opa"]["allow"] is True and d["authenticated_decision"] is True and
          d["policy_matches"] is True and d["api_reads"] == 2 and
          int(at(decision["at"]).timestamp()) == d["validation_epoch"] and
          d["matched_generation"] == incident["policy_generation"] == decision["generation"] == 2,
          "P8 signed decision and policy projection")
    check(incident["state"] == "incident" and incident["observed"] == "GPUIdentityMismatchBeforeChallenge"
          and incident["verifier_source_sha256"] == sha((P/"attestation_live.py").read_bytes())
          and incident["identity"] == dict(uuid_sha256_matches=False, ueid_matches=False,
                                           local_matches_mapping=True, vm_id_matches=True)
          and all(incident[k] is None for k in ("vm","gpu","owner_decision"))
          and all(incident[k] is False for k in ("challenge_created","execution","owner_refusal_demonstrated"))
          and incident["records"] == 6 and incident["exec_count"] == incident["trace_drops"] == 0
          and incident["observer_complete"] is True and incident["withdrawn"] is True
          and incident["removed_empty_reads"] == 2 and incident["markers"] ==
          dict.fromkeys(("armed","oci-released","owner-deny","owner-stopped","start-once"),False),
          "P8 incident misclassified")
    for arm, errno in (("grant",0),("withhold",1)):
        row = session["diagnostics"][arm]
        check(row["valid"] is True and row["authorized_and_compliant"] is (errno == 0)
              and row["errno"] == errno and row["empty_reads"] == 2, "P8 device diagnostics")
    check(session["restoration_rc"] == session["closed_rc"] == 0 and session["supervisor_restored"] is True
          and session["original_images_and_binaries_matched"] is True and
          one(events, "running-binaries-verified", "closed")["at"] < one(events,"closing")["at"],
          "P8 restoration")
    start, off = events[0], events[-1]
    watch = session["operations"][-1]
    check(start["event"] == "reserved" and off["event"] == "off" and watch["event"] == "confirmed"
          and session["view"]["status"] == session["independent_state"] == off["state"] ==
          watch["status"] == "PowerState/deallocated" and at(start["cap"]) <= at(pre["utc_ceiling"])
          and (at(start["cap"])-at(start["at"])).total_seconds() == pre["duration_seconds"]
          and (at(start["cap"])-at(start["guard"])).total_seconds() >= pre["stop_reserve_seconds"]
          and at(one(events,"closing")["at"]) < at(start["guard"])
          and all(at(start["at"]) < at(x["at"]) < at(start["cap"]) for x in (off,watch,session["view"]))
          and abs((at(off["at"])-at(start["at"])).total_seconds()-off["seconds"]) < 1
          and session["hourly_usd"] == 6.98 and round(off["seconds"]*6.98/3600,4) ==
          off["computeUSD"] <= pre["compute_ceiling_usd"] and session["estimate_p1_to_p8_usd"] ==
          round(previous["estimate_p1_to_p7_usd"]+off["computeUSD"],4), "P8 release and estimate")
    prep = session["preparation"]
    for key, source in (("P4","P4-incident.json"),("P6","P6-session.json"),("P8","P8-session.json")):
        marks = read(ROOT/source)["events"]
        begin, end, cache = [one(marks,"stage",k)["at"] for k in ("opened","switch","cache")]
        done = one(marks,"cache-verified")["at"]
        check(begin < cache < done < end and prep["windows"][key] ==
              dict(opened=begin,switch=end,cache_stage=cache,cache_verified=done,
                   window_s=(at(end)-at(begin)).total_seconds(),
                   exposed_cache_s=(at(done)-at(cache)).total_seconds()), "preparation duration")
    windows = prep["windows"]
    scan = one(events,"payload-scan-ready")
    check(prep["same_profile_as_p6"] is True and prep["scan"] == scan and
          scan["files_hashed"] == 44 and scan["bytes_reused"] == scan["hits"] == 0
          and scan["wait_ms"] <= scan["elapsed_ms"] and
          windows["P6"]["window_s"]-windows["P8"]["window_s"] == prep["saved_s_vs_p6"] == 143 and
          one(events,"payload-scan-start")["at"] <= one(events,"attested-local")["at"] <
          scan["at"] < one(events,"reserved-model")["at"] <= decision["at"], "P8 overlap")


def check_identity_replay():
    report = read(ROOT/"P8-identity-replay.json")
    pre = read(ROOT/"P8-preflight.json")
    sources = {"r214_identity.py","r214_identity_stage.py","r214_identity_test.py","r214_identity_replay.py"}
    check(report["offline_only"] is True and report["reservations"] == report["formal_observations"] == 0
          and report["uuid_input"] == "archived identify output"
          and report["manifest_sha256"] == pre["private_source_manifest_sha256"]
          and set(report["source_sha256"]) == sources
          and all(sha((P/name).read_bytes()) == report["source_sha256"][name] for name in sources)
          and report["staged_sha256"]["p1_adapter.py"] == pre["controller_sha256"]["p1_adapter.py"]
          and report["staged_sha256"]["r214_identity.py"] == report["source_sha256"]["r214_identity.py"],
          "identity replay scope or source drift")
    rows = report["observations"]
    check(set(rows) == {"N10","P4","P6","P8"} and
          report["distinct_uuids"] == report["distinct_ueids"] == 4, "identity replay coverage")
    for session, row in rows.items():
        match = session == "N10"
        check(row == dict(before_upload_pass=match, after_identify_pass=match, ueid_matches=match,
                          local_matches_mapping=True, vm_id_matches=True), "identity replay disagreement")


def check_enrollment_review():
    from enrollment_review import NRAS_INTERMEDIATE, PARENT
    from enrollment_replay import SOURCES
    from attestation_replay import RECEIPT_SHA256
    review = read(ROOT/"P8-enrollment-review.json")
    cpu = read(ROOT/"P8-enrollment-cpu.json")
    check(review["parent"] == PARENT == digest(read(ROOT/"freeze.json")) and
          review["scope"] == "historical diagnostic replay" and review["offline"] is True and
          review["historical_only"] is True and review["formal_observations"] ==
          review["new_reservations"] == 0 and review["may_release"] is False and
          review["enrollment_approved"] is False and review["fresh_revocation_check"] is False,
          "enrollment review scope")
    check(review["sources"] == {n:sha((P/n).read_bytes()) for n in SOURCES} and
          review["issuer"]["n10_receipt_sha256"] == RECEIPT_SHA256 and
          review["issuer"]["nras_intermediate_sha256"] == NRAS_INTERMEDIATE,
          "enrollment sources or issuer")
    sessions = review["sessions"]
    check(set(sessions) == {"N10","P4","P6","P8"}, "diagnostic coverage")
    seen = set()
    for key, row in sessions.items():
        new = key != "N10"
        check(all(row[k] is True for k in ("same_boot","independent_challenges",
                  "stable_vm_pcr_ak_and_t_key","stable_gpu_software")) and
              all(row[k] is new for k in ("gpu_ueid_changed","gpu_uuid_changed",
                  "gpu_chain_changed","vcek_changed")) and row["active_signers"] == 2 and
              row["new_signers"] == (2 if new else 0), "diagnostic invariants")
        pair = row["diagnostics"]
        check([d["arm"] for d in pair] == ["grant","withhold"] and
              pair[0]["signed_at"] <= pair[1]["issued"] and
              pair[1]["signed_at"]-pair[0]["issued"] <= 180, "diagnostic order")
        if new:
            session = read(ROOT/("P4-incident.json" if key=="P4" else key+"-session.json"))
        for d in pair:
            check(0 <= d["signed_at"]-d["issued"] < 15 and
                  d["issuer_verified"] is True and d["signatures_consistent"] is True and
                  d["diagnostic_components"] == dict(vm="valid",gpu="valid") and
                  d["original_pins"] == dict.fromkeys(("vm","gpu"),"invalid" if new else "valid"),
                  "diagnostic replay classification")
            for name in ("bundle_sha256","verifier_sha256","receipt_sha256"):
                value = d[name]
                check(len(value) == 64 and bytes.fromhex(value).hex() == value and value not in seen,
                      "diagnostic digest or duplicate")
                seen.add(value)
            if new:
                check(d["receipt_sha256"] == session["diagnostics"][d["arm"]]["receipt_sha256"],
                      "diagnostic receipt")
    check(cpu["formal_observations"] == 0 and cpu["physical_evidence"] is False and
          cpu["ephemeral_principals"] is True and cpu["tools"]["opa"] == read(ROOT/"freeze.json")["pins"]["opa"]
          and cpu["extra_checks"] == sorted(read(ROOT/"cpu-rehearsal.json")["agent_checks"]),
          "CPU trial scope")
    expected = read(P/"cases.json")
    check(cpu["cases"] == [dict(case=i,opa_allowed=i!=1,signed_D=i!=1,verified_D_to_P=i!=1,
          observed=expected[str(i)],simulated_starts=int(i in (2,3))) for i in range(1,8)],
          "CPU exercise outcomes")


def check_issuer_roster():
    review = read(ROOT/"P8-enrollment-review.json")
    data = read(ROOT/"P8-issuer-replay.json")
    history = read(ROOT/"historical-replay.json")
    check(data["scope"] == "offline issuer replay" and data["activated"] is False
          and data["may_release"] is False and data["formal_observations"] == 0
          and data["historical_pairs"] == data["vm_only"] == data["gpu_only"] == history["complete_pairs"] == 46
          and data["distinct_n10_signers"] == 4 and
          data["rejected"] == ["unlisted signer","different certificate","different GPU identity"]
          and data["sources"] == {n:sha((P/n).read_bytes()) for n in
                                  ("enrollment_roster.py","enrollment_roster_replay.py")},
          "issuer replay scope")
    counts = dict(N10=24,P4=29,P6=32,P8=32)
    check(set(data["sessions"]) == set(counts), "issuer replay coverage")
    for key, count in counts.items():
        row = data["sessions"][key]
        pair = review["sessions"][key]
        check(row["distinct_active_keys"] == pair["active_signers"] <= row["key_count"] == count and
              row["enrolled_at"] == pair["diagnostics"][1]["signed_at"] and
              len(row["input_sha256"]) == 2 and
              all(len(v) == 64 and bytes.fromhex(v).hex() == v
                  for v in [row["commitment"],*row["input_sha256"]]), "issuer snapshot correspondence")


def check_p9_preparation():
    from r214_stage import diagnostics
    from enrollment_stage import live
    from session_enrollment import CHECKER, PARENT, RULE
    pre = read(ROOT/"P9-preflight.json")
    old = read(ROOT/"02/incident-p8.json")
    check(pre["scope"] == "hardware-preparation" and pre["session"] == "P9" and
          pre["predecessor"] == pre["previous_attempt_session"] == "P8" and
          pre["prior_sha256"] == sha((ROOT/"P8-session.json").read_bytes()) and
          pre["previous_attempt"] == old["attempt"] and old["state"] == "incident" and
          pre["permitted_slots"] == RULE["cases"] == list(range(2,8)) and
          pre["technical_repeat"] == [2] and pre["formal_attempts_added"] == 0 and
          pre["build_sha256"] == sha((ROOT/"P4-build.json").read_bytes()) and
          pre["parent_freeze_sha256"] == PARENT == digest(read(ROOT/"freeze.json")) and
          pre["enrollment_precedes_switch"] is True and pre["active_gpu_reference"] is None,
          "P9 preparation lineage")
    check(pre["duration_seconds"] == 4500 and pre["stop_reserve_seconds"] == 900 and
          pre["compute_ceiling_usd"] == 8.73 and pre["utc_ceiling"] == "2026-12-19T12:30:00Z"
          and pre["require_fresh_approval_for_reservation"] is True, "P9 proposed envelope")
    expected = {"rollout_p9.py","rollout_p9_test.py","p1_adapter_p9.py","series_p9.py",
                "enrollment_stage.py","session_enrollment.py","session_enrollment_test.py",
                "session_rehearsal.py","enrollment_review.py","enrollment_roster.py",
                "attestation_live.py","r214_stage.py","r214_preflight.py","r214_payload.py"}
    reports = {"P9-simulation.json","P9-rehearsal.json","P8-enrollment-review.json",
               "P8-issuer-replay.json","02/incident-p8.json"}
    for names,folder,values in ((expected,P,pre["public_sha256"]),(reports,ROOT,pre["control_sha256"])):
        check(set(values) == names and all(sha((folder/n).read_bytes()) == values[n] for n in names),
              "P9 record drift")
    code = pre["controller_sha256"]
    check(code["check-enrollment"] == CHECKER and
          code["rollout.py"] == sha(diagnostics((P/"rollout_p9.py").read_text()).encode()) and
          code["attestation_live.py"] == sha(live((P/"attestation_live.py").read_text()).encode()) and
          code["p1_adapter.py"] == pre["public_sha256"]["p1_adapter_p9.py"] and
          all(code[n] == pre["public_sha256"][n] for n in ("series_p9.py","session_enrollment.py",
              "enrollment_review.py","enrollment_roster.py","r214_preflight.py")), "P9 staged code")
    rehearsal = read(ROOT/"P9-rehearsal.json")
    check(rehearsal["physical_attempts"] == 0 and rehearsal["ephemeral_signer"] is True and
          rehearsal["simulated_lease"] is True and rehearsal["parent_target_rejected"] is True and
          rehearsal["candidate_target_accepted"] is True and rehearsal["may_release"] is False and
          rehearsal["hardware_verdict"] is False and
          rehearsal["issuer_count"] == read(ROOT/"P8-issuer-replay.json")["sessions"]["P8"]["key_count"]
          and all(code[n] == value for n,value in rehearsal["source_sha256"].items()),
          "P9 offline scope")
    check(rehearsal["case_checks"] == [
        dict(case=i,profile="control" if i==2 else "enriched",opa_allow=True,requirements_match=True)
        for i in range(2,8)], "P9 OPA profiles")
    check(rehearsal["diagnostic_subsets"] == [
        dict(arm=arm,omitted=omitted,vm="absent" if omitted=="vm" else "valid",
             gpu="absent" if omitted=="gpu" else "valid")
        for arm in ("grant","withhold") for omitted in (None,"gpu","vm")], "P9 presentations")
    checks = read(ROOT/"P9-simulation.json")
    for label,total in (("safety_p9",211),("safety_p9_test",175)):
        run = checks[label]
        check(run["simulation_only"] is True and run["tests_passed"] == len(run["checks"]) == total,
              "P9 supervisor simulation")


def check_p9_enrollment(parent_plan):
    from session_enrollment import PARENT, RULE
    from owner import freeze
    registration = read(ROOT/"P9-enrollment.json")
    f = registration["diagnostics"]
    check(registration["scope"] == "pre-application enrollment" and
          registration["study"] == "E10-owner-P1/P9" and registration["parent"] == PARENT and
          registration["rule_sha256"] == digest(RULE) and registration["private_signature_verified"] is True
          and digest(f) == registration["diagnostics_sha256"],"signed enrollment projection")
    check(all(f[k] is True for k in ("same_boot","independent_challenges","stable_vm_pcr_ak_and_t_key",
              "stable_gpu_software")) and 0 < f["active_signers"] <= registration["issuer_count"],
          "P9 enrollment invariants")
    rows = f["diagnostics"]
    check([x["arm"] for x in rows] == RULE["order"] and
          rows[0]["signed_at"] <= rows[1]["issued"] and
          rows[1]["signed_at"] - rows[0]["issued"] <= RULE["probe_pair_seconds"] and
          rows[1]["signed_at"] <= registration["frozen_ns"]/1e9 <= registration["switch_reserved"] <
          registration["expires"], "P9 enrollment chronology")
    for d in rows:
        check(0 <= d["signed_at"] - d["issued"] < 15 and
              d["diagnostic_components"] == dict(vm="valid",gpu="valid") and
              d["issuer_verified"] is True and d["signatures_consistent"] is True,
              "P9 diagnostic signatures")
    plan = freeze(registration["references"],parent_plan["principals"])
    check(plan["workload"] == parent_plan["workload"] and plan["rego"] == parent_plan["rego"] and
          digest(plan) == registration["owner_sha256"] and
          plan["cases"]["2"] == parent_plan["cases"]["2"] and
          plan["cases"]["3"]["vm_pcr_sha256"] == parent_plan["cases"]["3"]["vm_pcr_sha256"] and
          f["gpu_ueid_changed"] is (plan["cases"]["3"]["gpu_ueid_sha256"] !=
                                   parent_plan["cases"]["3"]["gpu_ueid_sha256"]),
          "unexpected owner requirement change")
    return plan


def check_p9_prefix(table):
    registration = read(ROOT/"P9-enrollment.json")
    end = registration["frozen_ns"]
    count = 0
    for case in range(2,8):
        item = table[str(case)]
        if item["state"] != "complete":
            continue
        check(case == 2+count and item["reservation"] == "P9", "noncontiguous P9 sequence")
        timing = read(ROOT/f"{case:02d}/timing.json")
        check(timing["freeze_sha256"] == registration["freeze_sha256"] and
              timing["enrollment_sha256"] == sha((ROOT/"P9-enrollment.json").read_bytes()) and
              timing["session_maps_sha256"] == read(ROOT/"P9-summary.json")["session_maps_sha256"] and
              end < timing["issued_ns"] < timing["closed_ns"] < registration["expires"]*10**9 and
              registration["switch_reserved"] < timing["issued_ns"]/1e9,"P9 enrollment or order")
        end = timing["closed_ns"]
        count += 1
    data = read(ROOT/"P9-summary.json")
    check(data["enrollment_sha256"] == sha((ROOT/"P9-enrollment.json").read_bytes()) and
          data["summary"]["counts"]["opa_responses_reconstructed"] == count,"P9 reconstruction")
    return count


def check_p9_closure(table):
    from datetime import datetime
    def ts(value):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()

    session = read(ROOT/"P9-session.json")
    pre = read(ROOT/"P9-preflight.json")
    enroll = read(ROOT/"P9-enrollment.json")
    prior = read(ROOT/"P8-session.json")
    for field, name in (("preflight", "P9-preflight"), ("enrollment", "P9-enrollment"),
                        ("summary", "P9-summary"), ("index", "results")):
        check(session[field+"_sha256"] == sha((ROOT/(name+".json")).read_bytes()), "P9 "+field)
    check(session["scope"] == "E10-P9" and session["status"] == "complete" and
          session["controller_manifest_sha256"] == pre["private_source_manifest_sha256"] and
          session["previous_restoration_sha256"] == prior["canonical_restoration_sha256"] and
          session["formal_reservations"] == session["formal_verified_by_driver"] ==
          session["exported"] == len(session["attempts"]) == 6, "P9 scope and lineage")
    check(all(session[k] is True for k in ("previous_restoration_confirmed",
          "original_images_and_binaries_matched", "supervisor_restored", "driver_closed",
          "operational_success")) and session["controller_exit"] == session["restoration_rc"] ==
          session["closed_rc"] == 0, "P9 restoration")
    for name in ("grant", "withhold"):
        probe = session["diagnostics"][name]
        check(probe["valid"] is True and probe["authorized_and_compliant"] is (name == "grant")
              and probe["errno"] == int(name == "withhold") and probe["empty_reads"] == 2,
              "P9 diagnostic "+name)
    events = session["events"]
    def select(kind, count=1, stage=None):
        hits = [e for e in events if e["event"] == kind and
                (stage is None or e.get("stage") == stage)]
        check(len(hits) == count, "P9 event count "+kind)
        return hits if count != 1 else hits[0]

    start, off = events[0], events[-1]
    observed = session["operations"][-1]
    check(start["event"] == "reserved" and off["event"] == "off" and
          observed["event"] == "confirmed" and off["state"] == observed["status"] ==
          session["view"]["status"] == session["independent_state"] == "PowerState/deallocated",
          "P9 deallocation")
    cap = ts(start["cap"])
    check(cap - ts(start["at"]) == pre["duration_seconds"] == 4500 and
          cap <= ts(pre["utc_ceiling"]) and ts(start["guard"]) == enroll["expires"] and
          cap - enroll["expires"] >= pre["stop_reserve_seconds"] == 900 and
          all(ts(start["at"]) < ts(e["at"]) < cap for e in [observed, off, session["view"]]) and
          abs(ts(off["at"])-ts(start["at"])-off["seconds"]) < 1 and
          session["hourly_usd"] == 6.98 and round(off["seconds"]*6.98/3600,4) ==
          off["computeUSD"] <= pre["compute_ceiling_usd"] and
          session["estimate_p1_to_p9_usd"] == round(prior["estimate_p1_to_p8_usd"] +
          off["computeUSD"],4), "P9 time and cost")
    setup = session["preparation"]
    opened = ts(select("stage", stage="opened")["at"])
    switch = ts(select("stage", stage="switch")["at"])
    signed = select("owner-enrolled")
    check(opened < ts(select("cache-verified")["at"]) < ts(signed["at"]) < switch and
          signed["freeze"] == enroll["freeze_sha256"] and
          ts(signed["at"]) == enroll["frozen_ns"]//10**9 and
          switch-opened == setup["opened_to_switch_s"] and
          setup["scan"] == select("payload-scan-ready") and
          prior["preparation"]["windows"]["P6"]["window_s"]-(switch-opened) ==
          setup["saved_s_vs_p6"], "P9 preparation")
    reserved, held, policy, done = (select(k,6) for k in
            ("reserved-model","held","D-P-owner","model-complete"))
    effects = select("protected-launch",2) + select("owner-denial-observed",4)
    for i, record in enumerate(session["attempts"]):
        n = i+2
        item = table[str(n)]
        timing = read(ROOT/f"{n:02d}/timing.json")
        check(record["case"] == n and record["attempt"] == item["attempt"] and
              record["completed"] is True and record["review_sha256"] == item["sha256"] and
              record["timing_sha256"] == item["timing_sha256"] and
              record["reserved_sha256"] == timing["registration_sha256"] and
              record["closure_sha256"] == timing["closure_sha256"] and
              record["stage"] == timing["stage"], "P9 ledger")
        check(record["opa_allowed"] is record["signed_D_verified"] is
              record["derived_P_verified"] is True and record["generation"] == policy[i]["generation"]
              and record["pair_valid"] is (n < 6) and record["decider"] == "RuntimeGuard agent" and
              record["boundary"] == "OCI hold" and record["reason"] == item["observed"] ==
              done[i]["reason"] and record["outcome"] == ("released" if n < 4 else "withheld"),
              "P9 decision stages")
        check(reserved[i]["slot"] == done[i]["slot"] == f"P1-F-{n:02d}" and
              (n < 4 or effects[i]["slot"] == done[i]["slot"]) and
              # The second-resolution log may be written just after the ledger second rolls over.
              abs(ts(reserved[i]["at"])-timing["issued_ns"]/1e9) < 1 and
              ts(done[i]["at"]) == timing["closed_ns"]//10**9 and
              switch < ts(reserved[i]["at"]) < ts(held[i]["at"]) < ts(policy[i]["at"]) <
              ts(effects[i]["at"]) < ts(done[i]["at"]) < ts(select("restored")["at"]) <
              ts(select("running-binaries-verified",stage="closed")["at"]) <
              ts(select("closing")["at"]) < ts(off["at"]), "P9 event order")


def check_history(table):
    p4=read(ROOT/"P4-incident.json")
    path=ROOT/"02/incident.json"
    incident=read(path)
    p5=read(ROOT/"P5-preflight.json")
    check(p5["prior_sha256"]==sha((ROOT/"P4-incident.json").read_bytes()) and
          p4["incident_sha256"]==sha(path.read_bytes()) and p4["formal_verified"]==0 and
          p4["formal_reservations"]==1 and p4["restoration_rc"]==p4["closed_rc"]==0 and
          p4["view"]["status"]==p4["independent_state"]=="PowerState/deallocated",
          "P4 disposition")
    check(p5["previous_attempt"]==incident["attempt"] and incident["opa"]["allow"] is True and
          incident["agent_decision"] is None and not incident["owner_refusal_demonstrated"] and
          incident["trace_drops"]==0 and not incident["application_execution"] and
          incident["removed_empty_reads"]==2,"pre-signing incident")
    for folder,pins in [(ROOT,p5["control_sha256"]),(P,p5["public_sha256"])]:
        check(all(Path(name).name==name and sha((folder/name).read_bytes())==value
                  for name,value in pins.items()),"P5 input digest")
    p6=read(ROOT/"P6-session.json")
    failed=read(ROOT/"02/incident-p6.json")
    check(failed["previous_id"]==incident["attempt"] and failed["attempt"]!=incident["attempt"]
          and p6["attempts"][0]["attempt"]==failed["attempt"] and
          p6["preflight_sha256"]==sha((ROOT/"P6-preflight.json").read_bytes()) and
          p6["formal_reservations"]==1 and p6["formal_verified_by_driver"]==0 and
          p6["restoration_rc"]==p6["closed_rc"]==0 and
          p6["view"]["status"]==p6["independent_state"]=="PowerState/deallocated",
          "P6 chain and closure")
    d=failed["derivation_replay"]
    check(d["policy_matches"] is True and d["authenticated_decision"] is True and
          d["matched_generation"]==failed["policy_generation"]==2 and failed["controller_assumption"]==1
          and failed["owner_decision"] is None and not failed["execution"] and failed["trace_drops"]==0,
          "P6 incident stage")
    if table["2"]["state"]=="complete":
        item=table["2"]
        review=read(ROOT/"02/review.json")
        p8=read(ROOT/"02/incident-p8.json")
        check(item["previous_id"]==p8["attempt"]!=item["attempt"] and
              len({r["opa"]["decision_id"] for r in (incident,failed,p8,review)})==4,"reissued attempt")


def verify_hardware(plan, table, *, enrolled=False):
    from summary_p2 import verify
    rows=[]
    for n in range(2,8):
        item=table[str(n)]
        path=ROOT/f"{n:02d}/review.json"
        if item["state"]=="not_started":
            check(item["observed"] is None and not path.exists(),"unverified hardware claim")
            continue
        if item["state"] in ("incident","unresolved","adverse"):
            name=item.get("incident_file","incident.json")
            check(name=="incident.json" or (n==2 and name in ("incident-p6.json","incident-p8.json")),
                  "unknown incident file")
            file=ROOT/f"{n:02d}"/name
            check(not path.exists() and sha(file.read_bytes())==item["sha256"]
                  and read(file)["case"]==n and read(file)["attempt"]==item["attempt"]
                  and item["observed"]==read(file)["observed"],"missing incident")
            continue
        row=read(path)
        check(item["state"]=="complete" and sha(path.read_bytes())==item["sha256"] and
              row["case"]==n and row["attempt"]==item["attempt"] and
              row["reason"]==item["observed"],"hardware row")
        tpath=path.parent/"timing.json"
        timing=read(tpath)
        check(sha(tpath.read_bytes())==item["timing_sha256"] and timing["case"]==n and
              timing["attempt"]==row["attempt"] and timing["evidence_sha256"]==row["evidence_sha256"]
              and timing["issued_ns"]<timing["closed_ns"] and timing["cleanup"] is True
              and timing["boundary_begin_s"]<=timing["boundary_end_s"]
              and timing["leader_exit_ns"]>0,"boundary or archive mismatch")
        if n<4:
            check(0<timing["first_exec_ns"]<timing["leader_exit_ns"] and
                  timing["stage"]=="five authenticated admissions","positive launch evidence")
        else:
            check(timing["first_exec_ns"] is None and
                  timing["stage"]=="agent comparison and OCI stop","negative launch evidence")
        rows.append(row)
    if rows:
        refs={k:plan["cases"]["3"][k] for k in ("vm_pcr_sha256","gpu_ueid_sha256")}
        summary=verify(rows,complete=len(rows)==6,refs=refs)
        actual=read(ROOT/"P9-summary.json")["summary"] if enrolled else read(ROOT/"P7-summary.json")
        check(summary==actual,"public hardware aggregate")
    return len(rows)


def replay(opa=None):
    verify_target()
    verify_startup()
    verify_preflight()
    f = read(ROOT/"freeze.json")
    plan = read(ROOT/"plan.json")
    cases = read(P/"cases.json")
    check(f["expected"] == cases and digest(plan) == f["owner_sha256"],"owner data")
    check(plan["workload"] == read(P/"workload.json") and plan["rego"] == f["pins"]["launch.rego"],"workload")
    for filename, pin in f["pins"].items():
        if filename != "opa":
            check(sha((P/filename).read_bytes()) == pin,filename)
    from owner import freeze
    check(plan == freeze(plan["cases"]["3"],plan["principals"]), "profile variation")
    w = ROOT/"01"
    receipt = read(w/"receipt.json")
    r = receipt["facts"]
    key = lambda name: Ed25519PublicKey.from_public_bytes(bytes.fromhex(f["keys"][name]))
    key("recorder").verify(bytes.fromhex(receipt["signature"]), b"RuntimeGuard/OPA-receipt/v1\0"+wire(r))
    reservation = read(w/"reservation.json")
    check(r["freeze"] == reservation["freeze"] == digest(f) and
          f["frozen_ns"] < reservation["created_ns"] < r["finished_ns"],"order")
    for filename,h in r["files"].items():
        if filename != "request.json":
            check(sha((w/filename).read_bytes()) == h,filename)
    owner = read(w/"data.json")["owner"]
    check(owner["constraints"] == plan["cases"]["1"] and owner["workload"] == plan["workload"]
          and owner["subject"] == "model-owner","data")
    rev = digest(dict(rego=plan["rego"],data={k:v for k,v in owner.items() if k != "revision"}))
    inp = read(w/"input.json")
    body = {k:inp[k] for k in ("request_id","trial","issued","request")}
    reader = f["keys"]["reader"]
    sig = (w/"reader.sig").read_text().strip()
    key("reader").verify(bytes.fromhex(sig), CONTEXT+wire(body))
    # The request is reconstructed only in memory. All lab signatures have expired for service use.
    body["request"] = read(P/"workload.json")
    from owner import decode as parse
    body["request"] = parse(wire(body["request"]))
    check(sha(wire(dict(body=body,key=reader,signature=sig), True)) == r["files"]["request.json"],"identity")
    check(inp["authenticated"] is True and inp["subject"] == plan["principals"][reader] == "reader"
          and inp["trial"]==r["trial"]==reservation["trial"] and r["case"]==reservation["case"]==1
          and inp["request"]==plan["workload"],"request")
    check(0<=r["finished_ns"]/1e9-inp["issued"]<=15,"request expiry")
    value = read(w/"eval.json")["result"][0]["expressions"][0]["value"]
    check(value == r["observed"] == dict(allow=False,reason=cases["1"],decision_id=inp["request_id"],
                                       policy_revision=rev), "explicit refusal")
    check(r["opa"]==read(w/"opa.json") and digest(value)==r["opa"]["response_sha256"] and
          r["opa"]["input_sha256"]==digest(inp) and rev==inp["revision"]==owner["revision"]==
          r["opa"]["rego_revision"] and not any(r["effects"].values()),"receipt")
    if opa:
        check(sha(opa.read_bytes())==f["pins"]["opa"],"OPA binary")
        out = subprocess.check_output([opa,"eval","--strict-builtin-errors","--fail","--format=json",
            "-i",w/"input.json","-d",P/"launch.rego","-d",w/"data.json","data.runtimeguard.launch.decision"])
        check(decode(out)["result"][0]["expressions"][0]["value"]==value,"OPA replay")
    dev = read(ROOT/"cpu-rehearsal.json")
    check(dev["rehearsal"] and len(dev["agent_checks"])==17 and
          [row["case"] for row in dev["rows"]]==list(range(1,8)), "development checks")
    for row in dev["rows"]:
        case = row["case"]
        obs = row["child_observer"]
        check(row["observed"]==cases[str(case)] and row["verified_D_to_P"]==(case!=1)
              and row["opa"]["allow"]==(case!=1) and obs["exec_count"]==int(case in (2,3)) and
              obs["dropped"]==0 and obs["complete"] is True and obs["simulated"],"rehearsal")
        if case>1:
            for name in ("vm","gpu"):
                component = row["evidence"][name]
                absent = (case,name) in [(6,"gpu"),(7,"vm")]
                check(component=={"state":"absent"} if absent else
                      component["state"]=="valid" and len(component["evidenceSHA256"])==64,"component")
    table = read(ROOT/"results.json")
    check(list(table)==list(cases) and table["1"]["attempt"]==r["trial"] and
          table["1"]["sha256"]==sha((w/"receipt.json").read_bytes()),"index")
    for k,row in table.items():
        check(row["expected"]==cases[k],"endpoint")
    check_history(table)
    check_p6()
    check_p7()
    check_p8()
    check_p8_outcome(table)
    check_identity_replay()
    check_enrollment_review()
    check_issuer_roster()
    check_p9_preparation()
    active_plan=check_p9_enrollment(plan)
    hw=verify_hardware(active_plan,table,enrolled=True)
    check(hw==check_p9_prefix(table),"P9 progress")
    check(hw == 6, "P9 incomplete")
    check_p9_closure(table)
    first = read(ROOT/"P1-incident.json")
    check(first["formal_starts"]==first["formal_reservations"]==0 and first["exit_status"]==1
          and first["view"]["status"]==first["independent_state"]=="PowerState/deallocated",
          "hardware incident")
    check(first["extra_sha256"]["rollout"]==sha((P/"rollout.py").read_bytes()) and
          first["extra_sha256"]["build"]==read(ROOT/"hardware-preparation.json")["private_manifest_sha256"],
          "measurement sources")
    off=first["events"][-1]
    check(off["event"]=="off" and round(off["seconds"]*6.98/3600,4)==off["computeUSD"]
          and first["known_sha256"]["bootstrap_public_key_file"]!=first["known_sha256"]["previous_public_key_file"],
          "incident timing and anchors")
    print(f"P1 • formal CPU 1/1 • hardware {hw}/6 • development 7/7 + 17 checks • OPA re-executed",bool(opa))

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--opa",type=Path)
    cli.add_argument("--build",type=Path)
    args=cli.parse_args()
    verify_build(args.build)
    replay(args.opa)
