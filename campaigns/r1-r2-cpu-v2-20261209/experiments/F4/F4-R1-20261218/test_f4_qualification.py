"""All records here are synthetic fixtures for offline tests."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from uuid import NAMESPACE_URL, uuid5

import f4_qualification as q
from f4_plan import roster
from test_f4_metrics import group, single

NS = 10**9


def fake_uid(label):
    return str(uuid5(NAMESPACE_URL, "synthetic-only/" + label))


def write_fixture(folder, row, kind="formal", retry_of=None):
    """Populate an existing temporary directory with one synthetic F4 receipt."""
    name = folder.name
    on = row["observation"] == "ON"
    mask = row["user_mask"]
    trial_uid = fake_uid(name)
    common = dict(slot=row["slot"], uid=trial_uid, attempt=name)
    scope = dict(uid=trial_uid, agent_uid=fake_uid("agent"), boot_id=fake_uid("boot"),
                 cgroup=750, cid=hashlib.sha256(name.encode()).hexdigest())
    profiles = []
    for phase, second in [("before", 5), ("during", 6), ("after", 7)]:
        entry = dict(scope, phase=phase, online="0-7", siblings="0-1",
                     slices={k: mask for k in q.SLICES}, outside_mask_threads=0, mode="audit",
                     agent_mask=mask, pod_mask=mask, hooks={k: 15+i for i,k in enumerate(q.HOOKS)},
                     read_ns=[second*NS, second*NS+1000], clock_offset_ns=[-1000, 1000])
        if phase == "during":
            entry.update(generator_mask=mask, pid=42, start_ticks=9800)
        else:
            policy = dict(uid=fake_uid("P"+name), target_uid=trial_uid, decision="active", generation=2,
                          enforcement_ready_at="2026-01-01T00:00:00Z", mode="audit")
            binding = dict(cgroup=750, mode="audit", policy_matches=True, benchmark_mode=0, deny_override=0)
            n = 50 if on and phase == "after" else 10
            entry.update(config_map_id=52, lookup_complete=True, policy=policy if on else None,
                         decision_uid=fake_uid("D"+name) if on else None, entry=binding if on else None,
                         counters=dict(map_id=53, generated=[n]*8, emitted=[n]*8,
                                       dropped=[0]*8, lsm_hook_entered=[0]*8))
        profiles.append(entry)
    invocation = dict(pid=42, start_ticks=9800, cgroup=750, target="/bin/true", exit_code=0,
                      argv=row["argv"].split(), read_ns=[5*NS+10000, 7*NS])
    reports = [dict(uid=trial_uid, node=row["node"], policy_uid=fake_uid("P"+name), generation=2,
                    sha256="d"*64, valid=True, authorized_and_compliant=True, mode="simulated")] if on else []
    obs = dict(scope, slot=row["slot"], attempt=name, node=row["node"], vm_size="Standard_D8s_v7",
               clock="CLOCK_MONOTONIC", image=q.IMAGE, binary_sha256=q.BINARY, agent_image=q.AGENT,
               agent_restarts=0, restarts=0, exclusive=True, previous_absent=True, stream_complete=True,
               tracking_continuous=True, invocations=[invocation], profiles=profiles, ready_ns=NS,
               watch_complete=True, reports=reports, revisions=len(reports),
               report_coverage="observed" if on else "not_applicable", collected_ns=43*NS,
               cleanup=dict(uid=trial_uid, cgroup=750, checked_ns=45*NS, requested_ns=44*NS,
                            pod_absent=True, policy_absent=True, decision_absent=True,
                            binding_absent=True, evidence_absent=True))
    c = row["concurrency"]
    raw = single(errors=3) if c == 1 else group(c=c, errors=3)
    raw["cpu_user_seconds"] += int(scope["cid"][:10], 16) / 1e13
    total = raw["cpu_user_seconds"] + raw["cpu_sys_seconds"]
    raw["cpu_total_seconds"] = total
    raw["usec_per_op_cpu_total" if c == 1 else "usec_per_attempt_cpu_total"] = total*1e6 / row["attempts"]
    receipt = dict(common, schema="f4-v1", kind=kind, retry_of=retry_of, sha256={})
    (folder/"stdout.json").write_text(json.dumps(raw), encoding="utf-8")
    (folder/"stderr.txt").write_bytes(b"")
    commit_fixture(folder, receipt, obs)
    return receipt, obs


def commit_fixture(folder, receipt, obs):
    (folder/"observations.json").write_text(json.dumps(obs), encoding="utf-8")
    receipt["sha256"] = {name: hashlib.sha256((folder/name).read_bytes()).hexdigest() for name in q.FILES}
    (folder/"receipt.json").write_text(json.dumps(receipt), encoding="utf-8")


class QualificationTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.folder = Path(d.name)
        self.row = roster()[0]
        self.rec, self.obs = write_fixture(self.folder, self.row)
        self.before, self.during, self.after = self.obs["profiles"]

    def reject(self, reason):
        commit_fixture(self.folder, self.rec, self.obs)
        with self.assertRaisesRegex(ValueError, reason):
            q.qualify(self.folder, self.row)

    def test_entire_draft_matrix_and_nonzero_errors(self):
        for row in roster():
            rec, _ = write_fixture(self.folder, row)
            out = q.qualify(self.folder, row)
            self.assertEqual(out, dict(slot=row["slot"], attempt=self.folder.name, uid=rec["uid"],
                                       qualification="passed", stdout_path="stdout.json",
                                       stdout_sha256=rec["sha256"]["stdout.json"]))

    def test_excluded_pilot_and_retry(self):
        write_fixture(self.folder, self.row, "pilot")
        self.assertEqual(q.qualify(self.folder, self.row)["qualification"], "pilot")
        prior = dict(kind="formal", attempt="first", slot=self.row["slot"], uid=fake_uid("first"),
                     reason="interrupted stream", status="technical_failure")
        self.rec, self.obs = write_fixture(self.folder, self.row, "retry", prior)
        self.assertEqual(q.qualify(self.folder, self.row)["qualification"], "passed")
        prior["status"] = "slow"
        self.reject("ineligible retry")
        prior.update(status="technical_failure", kind="pilot")
        self.reject("ineligible retry")

    def test_receipt_identity_and_roster(self):
        with self.assertRaisesRegex(ValueError, "roster mismatch"):
            q.qualify(self.folder, dict(self.row, attempts=8))
        self.rec["attempt"] = "different"
        self.reject("mixed attempt")

    def test_hash_and_truncation(self):
        (self.folder/"stderr.txt").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "integrity"):
            q.qualify(self.folder, self.row)
        (self.folder/"stdout.json").write_bytes(b"{}")
        self.reject("schema")

    def test_duplicate_invocation(self):
        self.obs["invocations"] *= 2
        self.reject("one invocation")

    def test_timing(self):
        self.obs["invocations"][0]["read_ns"] = [5*NS, 5*NS+1]
        self.reject("outside invocation")
        self.obs["invocations"][0]["read_ns"] = [5*NS+10000, 7*NS]
        self.during["clock_offset_ns"] = [21, 20]
        self.reject("clock uncertainty")

    def test_cpu_masks_and_generator(self):
        self.during["slices"]["azure.slice"] = "0-7"
        self.reject("CPU profile")
        self.during["slices"]["azure.slice"] = "0-1"
        self.during["pid"] += 1
        self.reject("generator identity")

    def test_image_and_command(self):
        self.obs["image"] = "scratch"
        self.reject("build")
        self.obs["image"] = q.IMAGE
        self.obs["invocations"][0]["argv"].append("--run-id=other")
        self.reject("generator invocation")

    def test_on_policy(self):
        self.after["policy"]["target_uid"] = fake_uid("other")
        self.reject("inactive policy")
        self.after["policy"]["target_uid"] = self.rec["uid"]
        self.after["entry"]["benchmark_mode"] = 1
        self.reject("configuration")

    def test_off_binding_and_settle(self):
        self.row = next(r for r in roster() if r["observation"] == "OFF")
        self.rec, self.obs = write_fixture(self.folder, self.row)
        self.obs["profiles"][0]["entry"] = {}
        self.reject("OFF cgroup")
        self.obs["profiles"][0]["entry"] = None
        self.obs["ready_ns"] = 4*NS
        self.reject("settling")

    def test_boot_or_hook_drift(self):
        self.during["boot_id"] = fake_uid("changed")
        self.reject("profile identity")
        self.during["boot_id"] = self.obs["boot_id"]
        self.after["hooks"][q.HOOKS[0]] += 99
        self.reject("hook drift")

    def test_counters_and_measured_loss(self):
        counters = self.after["counters"]
        counters["dropped"][0] = 2
        counters["generated"][0] += 2
        commit_fixture(self.folder, self.rec, self.obs)
        self.assertEqual(q.qualify(self.folder, self.row)["qualification"], "passed")
        counters["emitted"][0] = 0
        self.reject("counter reset")
        counters["emitted"].pop()
        self.reject("per-CPU")

    def test_negative_verdict_and_missing_verdict(self):
        self.obs["reports"][0]["valid"] = False
        commit_fixture(self.folder, self.rec, self.obs)
        self.assertEqual(q.qualify(self.folder, self.row)["qualification"], "passed")
        self.obs["reports"][0]["valid"] = None
        self.reject("verifier")

    def test_missing_report_or_observed_absence(self):
        self.obs["reports"].clear()
        self.reject("incomplete report")
        self.obs.update(revisions=0, report_coverage="observed_absence")
        commit_fixture(self.folder, self.rec, self.obs)
        self.assertEqual(q.qualify(self.folder, self.row)["qualification"], "passed")
        self.obs["watch_complete"] = False
        self.reject("incomplete report")

    def test_post_observation_and_cleanup(self):
        self.obs["collected_ns"] = 41*NS
        self.reject("evidence wait")
        self.obs["collected_ns"] = 43*NS
        self.obs["cleanup"]["requested_ns"] = 42*NS
        self.reject("cleanup")


if __name__ == "__main__":
    unittest.main()
