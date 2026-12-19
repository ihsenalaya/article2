"""Offline P6 rollback, pre-mutation provenance and diagnostic regression tests."""
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

import rollout_p6 as r
import rollout_test as fixtures


class Controllers(unittest.TestCase):
    def setUp(self):
        pin = patch.object(r, "P4_BOOT_SHA", hashlib.sha256(b"test-previous-boot").hexdigest())
        pin.start()
        self.addCleanup(pin.stop)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        old = Path.cwd()
        self.addCleanup(os.chdir, old)
        self.root = Path(td.name)
        self.work = self.root / ("e10p6-" + "5" * 14)
        self.work.mkdir(mode=0o700)
        os.chdir(self.work)
        self.inputs = fixtures.data()
        self.inputs[2]["H0_SESSION"] = self.work.name
        self.inputs[0][r.CFG]["data"]["H0_SESSION"] = "e10n10-8c534da8d7137f"
        self.inputs[1]["h0-live-assignment"]["H0_SESSION"] = "e10n10-8c534da8d7137f"
        for key in (r.MGR, r.DS):
            self.inputs[0][key]["spec"]["template"]["metadata"]["annotations"][r.STAMP] = "e10n10-8c534da8d7137f"
        self.states = r.profiles(*self.inputs)
        self.before = self.inputs[0]
        self.record = dict(boot="next-boot", states=self.states, before=self.before, stop=time.time()+540,
                           unit="rg-" + self.work.name + "-restore-controllers")
        r.atomic(Path("rollout.json"), r.wire(self.record))
        fake = patch.object(r, "boot", return_value="next-boot")
        fake.start()
        self.addCleanup(fake.stop)

    def prior(self):
        folder = self.root / r.P4.name
        folder.mkdir(mode=0o700)
        marker = dict(boot="test-previous-boot", session=self.states["base"][r.CFG]["H0_SESSION"],
                      maps=dict(exec_rules=1, file_rules=2, net_rules=3, cgroup_configs=4),
                      hooks={k: [i, i+3] for i, k in enumerate(r.HOOKS, 1)})
        for role, image in (("agent", r.ORIGINAL), ("manager", r.BASE)):
            marker[role] = dict(pod="old-"+role, container="containerd://"+"7"*64,
                                image=image, binary_sha256=r.PREVIOUS[image][2])
        record = copy.deepcopy(self.record)
        record["boot"] = "test-previous-boot"
        record["unit"] = "rg-" + folder.name + "-restore-controllers"
        record["states"]["activate"][r.CFG]["H0_SESSION"] = folder.name
        for name, value in (("rollout.json", record), ("restored-controllers.json", marker)):
            r.atomic(folder / name, r.wire(value))
        files = {"rollout.py": hashlib.sha256(b"P4 fixture").hexdigest(),
                 "restored-controllers.json": hashlib.sha256(r.wire(marker)).hexdigest()}
        r.atomic(folder / "rollout.py", b"P4 fixture")
        fake = patch.multiple(r, P4=folder, P4_FILES=files)
        fake.start()
        self.addCleanup(fake.stop)
        return folder, marker

    def test_p4_receipt_pinned_exactly(self):
        folder, marker = self.prior()
        # Equivalent JSON is still a different file.
        r.atomic(folder / "restored-controllers.json", r.wire(marker) + b"\\n")
        with self.assertRaisesRegex(RuntimeError, "foreign P4 file"):
            r.validate_prior(self.before, self.states)
        self.assertFalse(Path("p4-checked.json").exists())

    def test_wrong_boot_rejected(self):
        self.prior()
        with patch.object(r, "boot", return_value="test-previous-boot"), self.assertRaises(RuntimeError):
            r.validate_prior(self.before, self.states)

    def test_previous_anchor_is_the_deployed_script(self):
        self.assertEqual(r.P4_FILES["rollout.py"], r.sha(Path(__file__).with_name("rollout_p4.py")))
        self.assertEqual(r.P4_FILES["boot_pin.py"], r.sha(Path(__file__).with_name("boot_pin.py")))
        self.assertIn("restored-controllers.json", r.P4_FILES)

    def test_invalid_prior_record_location(self):
        folder, marker = self.prior()
        record = folder / "restored-controllers.json"
        record.chmod(0o644)
        with self.assertRaises(RuntimeError):
            r.validate_prior(self.before, self.states)
        other = self.root / "other"
        other.write_bytes(r.wire(marker))
        record.unlink()
        record.symlink_to(other)
        with self.assertRaises(RuntimeError):
            r.validate_prior(self.before, self.states)

    def test_bounded_guest_timer(self):
        cap = 1797670920
        now = cap - 4500
        end = cap - 900 - 345
        r.check_deadline(end, now)
        r.check_deadline(end - 60, now - 60)
        for target, start in ((end + 1, now), (end, now - 1), (end + 1, now + 1),
                              (end, end - 180), (float(end), now)):
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                r.check_deadline(target, start)

    def intermediate_case(self):
        boot_ids = ["1"*32, "2"*32, "3"*32]
        old, middle, active = ["containerd://" + c*64 for c in "abc"]
        prior = dict(pod="uid", image=r.ORIGINAL, container=old)
        st = dict(name="agent", state={"running": {}}, restartCount=2, containerID=active,
                  lastState={"terminated": {"containerID": middle}})
        status = {}
        for idx, cid, stamp in ((1, middle, r.P5_FIRST_S + 8), (2, active, r.P5_LAST_S + 101)):
            status[cid[13:]] = dict(id=cid[13:], image=dict(image=r.ORIGINAL), startedAt=stamp * 10**9,
                                    state="CONTAINER_EXITED" if idx == 1 else "CONTAINER_RUNNING",
                                    labels={"io.kubernetes.pod.uid": "uid", "io.kubernetes.pod.namespace": r.SYSTEM,
                                            "io.kubernetes.container.name": "agent"},
                                    metadata=dict(name="agent", attempt=idx))
        event = dict(_BOOT_ID=boot_ids[1], __REALTIME_TIMESTAMP=str((r.P5_FIRST_S + 5)*10**6))

        def command(*args, **kwargs):
            if args[:2] == ("journalctl", "--list-boots"):
                return "\n".join(f"{i - 2} {key} date" for i, key in enumerate(boot_ids)).encode()
            if args[0] == "journalctl":
                self.assertIn("--output-fields=_BOOT_ID", args)
                return r.wire(event)
            self.assertEqual(args[:3], ("k3s", "crictl", "inspect"))
            return r.wire(dict(status=status[args[3]]))

        for fake in (patch.object(r, "boot", return_value=r.hyphenate(boot_ids[2])),
                     patch.object(r, "P4_BOOT_SHA", hashlib.sha256(r.hyphenate(boot_ids[0]).encode()).hexdigest()),
                     patch.object(r, "run", side_effect=command),
                     patch.object(Path, "read_text", return_value="btime "+str(r.P5_LAST_S+100)),
                     patch.object(time, "time_ns", return_value=(r.P5_LAST_S+110)*10**9)):
            fake.start()
            self.addCleanup(fake.stop)
        return st, prior, boot_ids, event, status

    def test_intermediate_boot_requires_whole_chain(self):
        st, prior, ids, event, status = self.intermediate_case()
        r.check_status(st, "uid", prior)
        r.check_status(st, "uid", prior)
        proof = r.read("p4-restart-agent.private.json")
        self.assertEqual(proof["attempts"], [0, 1, 2])
        self.assertEqual(proof["intermediate"]["boot"], r.hyphenate(ids[1]))
        for uid, item in (("uid", None), ("foreign", prior)):
            with self.assertRaises(RuntimeError):
                r.check_status(st, uid, item)
        for override in (dict(restartCount=3), dict(lastState={}), dict(containerID=prior["container"])):
            with self.assertRaises(RuntimeError):
                r.check_status(st | override, "uid", prior)

    def test_missing_or_unproven_intermediate_boot(self):
        st, prior, ids, event, status = self.intermediate_case()
        event["__REALTIME_TIMESTAMP"] = str((r.P5_LAST_S+2)*10**6)
        with self.assertRaises(RuntimeError):
            r.check_status(st, "uid", prior)
        event["__REALTIME_TIMESTAMP"] = str((r.P5_LAST_S-2)*10**6)
        ids.pop(1)
        with self.assertRaises(RuntimeError):
            r.check_status(st, "uid", prior)
        self.assertFalse(Path("p4-restart-agent.private.json").exists())

    def test_bad_cri_lineage(self):
        st, prior, _, _, status = self.intermediate_case()
        key = "b"*64
        old = status[key]
        for override in (dict(metadata={"name":"agent", "attempt":2}), dict(state="CONTAINER_RUNNING"),
                         dict(startedAt=(r.P5_LAST_S+1)*10**9), dict(image={"image":"other"}),
                         dict(labels=old["labels"] | {"io.kubernetes.pod.uid": "other"})):
            status[key] = old | override
            with self.assertRaises(RuntimeError):
                r.check_status(st, "uid", prior)
        del status[key]
        with self.assertRaises(KeyError):
            r.check_status(st, "uid", prior)
        self.assertFalse(Path("p4-restart-agent.private.json").exists())

    def test_stale_status_never_admitted(self):
        st = dict(restartCount=1, state={"running": {"startedAt":"2026-12-19T07:22:05Z"}})
        self.assertTrue(r.stale_preboot_status(st))
        self.assertFalse(r.stale_preboot_status(st | dict(restartCount=2)))
        self.assertFalse(r.stale_preboot_status(st | dict(state={"running": {"startedAt":"2026-12-19T07:32:05Z"}})))
        with self.assertRaises(RuntimeError):
            r.check_status(st, "uid", None)

    def test_single_restart_does_not_require_intermediate_boot(self):
        prior = dict(pod="uid", container="prior")
        st = dict(restartCount=1, containerID="new", state={"running": {}},
                  lastState={"terminated": {"containerID": "prior"}})
        with patch.object(r, "confirm_intermediate_boot") as probe:
            r.check_status(st, "uid", prior)
            probe.assert_not_called()

    def test_receipt_before_change(self):
        folder, marker = self.prior()
        with patch.object(r, "process", return_value={"verified": True}) as process, \
                patch.object(r, "idle"), patch.object(r, "get", self.before.get):
            r.verify_bootstrap(self.before, self.states)
            self.assertEqual(process.call_count, 2)
        self.assertEqual(r.read("p4-receipt.private.json"), marker)
        checked = r.read("p4-checked.json")
        self.assertEqual(checked, dict(verified=True, receipt_sha256=r.sha(folder / "restored-controllers.json")))

    def test_reject_prior_drift(self):
        folder, marker = self.prior()
        for key in ("boot", "session", "manager", "agent", "maps", "hooks"):
            altered = copy.deepcopy(marker)
            if key in ("manager", "agent"):
                altered[key]["binary_sha256"] = "0"*64
            else:
                altered[key] = {}
            r.atomic(folder / "restored-controllers.json", r.wire(altered))
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                r.validate_prior(self.before, self.states)
        (folder / "restored-controllers.json").unlink()
        with self.assertRaises(FileNotFoundError):
            r.validate_prior(self.before, self.states)

    def test_reject_foreign_owner(self):
        self.prior()
        bad = copy.deepcopy(self.before)
        bad[r.DS]["metadata"]["uid"] = "foreign"
        with self.assertRaises(RuntimeError):
            r.validate_prior(bad, self.states)

    def test_no_current_restart(self):
        st = dict(state={"running": {}}, restartCount=1, containerID="new", lastState=dict(terminated=dict(containerID="old")))
        previous = dict(pod="uid", container="old")
        r.check_status(st, "uid", previous)  # Only the pre-existing Pod after a proven reboot.
        for count, current, previous_row in ((1, "uid", None), (1, "new", previous), (2, "uid", previous),
                                             (0, "uid", None), (1, "uid", dict(pod="uid", container="foreign"))):
            with self.assertRaises(RuntimeError):
                r.check_status(dict(st, restartCount=count), current, previous_row)
        with patch.object(r, "boot", return_value="test-previous-boot"), self.assertRaises(RuntimeError):
            r.check_status(st, "uid", previous)

    def test_proven_reboot_without_last_state(self):
        cid = "2"*64
        st = dict(name="agent", state={"running": {}}, restartCount=1, containerID="containerd://"+cid)
        prior = dict(pod="uid", container="old")
        labels = {"io.kubernetes.pod.uid": "uid", "io.kubernetes.pod.namespace": r.SYSTEM,
                  "io.kubernetes.container.name": "agent"}
        status = dict(id=cid, labels=labels, metadata=dict(name="agent", attempt=1),
                      state="CONTAINER_RUNNING", startedAt="2026-12-18T01:01:27.201259387Z")
        with patch.object(r, "run", return_value=r.wire({"status": status})), \
                patch.object(Path, "read_text", return_value="btime 1700000000"), \
                patch.object(time, "time_ns", return_value=1800000000000000000):
            r.check_status(st, "uid", prior)
            r.check_status(st, "uid", prior)
            with self.assertRaises(RuntimeError):
                r.check_status(st, "uid", None)
        proof = r.read("p4-restart-agent.private.json")
        self.assertEqual(proof["attempt"], 1)
        self.assertEqual(proof["started_ns"] % 10**9, 201259387)
        for override in (dict(startedAt="2022-01-01T00:00:00Z"),
                         dict(startedAt="2030-01-01T00:00:00Z"),
                         dict(metadata=dict(name="agent", attempt=2)),
                         dict(id="1"*64), dict(state="CONTAINER_EXITED"),
                         dict(labels={**labels, "io.kubernetes.pod.uid": "foreign"})):
            with self.subTest(case=override), patch.object(r, "run", return_value=r.wire({"status": status | override})), \
                    patch.object(Path, "read_text", return_value="btime 1700000000"), \
                    patch.object(time, "time_ns", return_value=1800000000000000000), self.assertRaises(RuntimeError):
                r.check_status(st, "uid", prior)

    def test_non_proven_restart_rejected(self):
        prior = dict(pod="uid", container="old")
        st = dict(name="agent", state={"running": {}}, restartCount=1, containerID="containerd://"+"a"*64)
        with patch.object(r, "run", side_effect=FileNotFoundError), self.assertRaises(FileNotFoundError):
            r.check_status(st, "uid", prior)
        st["lastState"] = dict(terminated=dict(containerID="different"))
        with patch.object(r, "run") as call, self.assertRaises(RuntimeError):
            r.check_status(st, "uid", prior)
        call.assert_not_called()

    def test_pid_disappears(self):
        cid = "1" * 64
        cri = r.wire(dict(status=dict(id=cid, state="CONTAINER_RUNNING"), info=dict(pid=6522)))
        failed = FileNotFoundError(2, "gone", "/proc/6522/cgroup")
        with patch.object(r, "run", return_value=cri), patch.object(r, "entry", side_effect=failed):
            with self.assertRaises(FileNotFoundError):
                r.process_identity(cid)
        self.assertEqual(r.cause(failed), "process-missing")
        with patch.object(r, "run", return_value=cri), patch.object(r, "entry", return_value="other"):
            with self.assertRaises(RuntimeError):
                r.process_identity(cid)

    def test_diagnostic_before_rollback(self):
        secret = "PRIVATE_LOG_CONTENT"
        def api(*args, **unused):
            if args[0] == "logs":
                return b"panic: " + secret.encode()
            role = args[3].split("=")[1].removeprefix("h0-")
            st = dict(name=role, ready=False, restartCount=1, state={"waiting": {"reason": secret}},
                      lastState={"terminated": {"exitCode": 75, "message": secret}})
            pod = dict(metadata=dict(name="h0-"+role+"-fixture"), status=dict(containerStatuses=[st]))
            return r.wire(dict(items=[pod]))

        def change(record, target):
            if target == "diagnostics":
                raise FileNotFoundError(2, secret, "/proc/6522/cgroup")
            self.assertEqual(target, "base")
            self.assertTrue(r.INCIDENT.is_file())
            self.assertTrue((r.PRIVATE / "manager-current").exists())

        with patch.object(r, "kub", side_effect=api), patch.object(r, "change", side_effect=change):
            with self.assertRaises(FileNotFoundError):
                r.execute("diagnostics")
        report = r.execute("summary")
        self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(report["cause"], "process-missing")
        for role in ("agent", "manager"):
            self.assertEqual(report[role]["reason"], "unknown")
            self.assertEqual(report[role]["previous_exit_code"], 75)
            self.assertEqual(report[role]["hint"], "panic")
            for kind in ("current", "previous", "pods"):
                p = r.PRIVATE / (role + "-" + kind)
                self.assertEqual(report[role]["files"][kind], r.sha(p))
                self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(r.PRIVATE.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(r.INCIDENT.stat().st_mode), 0o600)
        with self.assertRaises(RuntimeError):
            r.execute("activate")
        r.snapshot_failure("restore", RuntimeError("later"))
        self.assertEqual(r.execute("summary"), report)
        report["agent"]["reason"] = secret
        r.atomic(r.INCIDENT, r.wire(report))
        with self.assertRaises(RuntimeError):
            r.execute("summary")

    def test_failed_logs_do_not_block_restoration(self):
        with patch.object(r, "kub", side_effect=subprocess.TimeoutExpired("private", 2)), \
                patch.object(r, "change", side_effect=[RuntimeError("controller restarted"), {}]) as change:
            with self.assertRaises(RuntimeError):
                r.execute("diagnostics")
            self.assertEqual(change.call_args.args[1], "base")
        self.assertEqual(r.execute("summary")["cause"], "restarted")

    def test_verified_second_stop(self):
        stable = {"status": "verified"}
        r.atomic(Path("restored-controllers.json"), r.wire(stable))
        with patch.object(r, "idle"), patch.object(r, "verify", return_value=stable) as verify, \
                patch.object(r, "timer_state", return_value=("not-found", "inactive")), patch.object(r, "run") as run:
            self.assertEqual(r.change(self.record, "base"), stable)
            verify.assert_called_once_with(self.record, "base")
            run.assert_not_called()
        with patch.object(r, "idle"), patch.object(r, "verify", return_value={"different": 1}), \
                patch.object(r, "stop_verified_timer") as stop, self.assertRaises(RuntimeError):
            r.change(self.record, "base")
        stop.assert_not_called()

    def test_timer_exit_five_requires_proof(self):
        gone = subprocess.CalledProcessError(5, "stop")
        for state in (("loaded", "active"), ("not-found", "inactive"), ("loaded", "failed")):
            with patch.object(r, "timer_state", side_effect=[("loaded", "active"), state]), \
                    patch.object(r, "run", side_effect=gone):
                if state == ("not-found", "inactive"):
                    r.stop_verified_timer(self.record)
                else:
                    with self.assertRaises(RuntimeError):
                        r.stop_verified_timer(self.record)

    def test_other_timer_failure_or_foreign_timer(self):
        with patch.object(r, "timer_state", return_value=("loaded", "active")), \
                patch.object(r, "run", side_effect=subprocess.CalledProcessError(1, "stop")):
            with self.assertRaises(subprocess.CalledProcessError):
                r.stop_verified_timer(self.record)
            with self.assertRaises(RuntimeError):
                r.stop_verified_timer(dict(self.record, unit="other"))


if __name__ == "__main__":
    unittest.main()
