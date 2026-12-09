#!/usr/bin/env python3
"""Run short, isolated orchestration checks on the dedicated kind cluster."""
import argparse
from collections import Counter
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

CLUSTER = "runtimeguard-r1r2-orchestration"
CONTEXT = "kind-" + CLUSTER
WORKER = CLUSTER + "-worker"
CP = CLUSTER + "-control-plane"
NS = "runtimeguard-orchestration"
EVIDENCE_NS = "aiops-system"
OP_NS = "runtime-guard-operator-system"
AGENT_NS = "runtime-guard-agent-system"
IMAGE = "runtimeguard-r1r2-perf:orchestration"
TETRAGON = "runtimeguard-r1r2-orchestration"
FIXTURE = "RuntimeGuard direct file validation\n"
HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
BIN = ROOT/"operator/bin"


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def read_rows(raw):
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def read_file(path):
    if not path.exists():
        return []
    return read_rows(path.read_text())


class KindRun:
    def __init__(self, path, kubeconfig):
        self.path = path
        self.kubeconfig = kubeconfig.resolve()
        self.path.mkdir(exist_ok=False, parents=True)
        self.windows_config = subprocess.check_output(
            ["wslpath", "-w", str(self.kubeconfig)], text=True,
        ).strip()
        self.index = 0

    def journal(self, event, **info):
        with (self.path/"journal.jsonl").open("a") as out:
            out.write(json.dumps({"event": event, "utc": utc(), "host_monotonic_ns": time.monotonic_ns(), **info})+"\n")

    def cmd(self, label, argv, *, body=None, check=True, capture=True, env=None, timeout=220):
        self.index += 1
        stem = f"{self.index:03d}-{label}"
        started = time.monotonic_ns()
        self.journal("command_started", record=stem)
        try:
            binary = isinstance(body, bytes)
            proc = subprocess.run(argv, input=body, capture_output=True, text=not binary, timeout=timeout, env=env)
            if binary:
                proc.stdout = proc.stdout.decode(errors="replace")
                proc.stderr = proc.stderr.decode(errors="replace")
        except subprocess.TimeoutExpired:
            self.journal("command_timeout", record=stem, command=argv)
            raise
        report = {"command": argv, "exit_code": proc.returncode, "duration_ns": time.monotonic_ns()-started}
        if capture:
            report.update(stdout=proc.stdout, stderr=proc.stderr)
        (self.path/(stem+".json")).write_text(json.dumps(report,indent=2)+"\n")
        if check:
            proc.check_returncode()
        return proc

    def k(self, label, *options, **kwargs):
        return self.cmd(label, ["kubectl.exe", "--kubeconfig", self.windows_config,
                               "--context", CONTEXT, *options], **kwargs).stdout

    def apply(self, name, obj):
        return self.k(name, "apply", "-f", "-", body=json.dumps(obj))

    def obj(self, label, ns, resource, name):
        return json.loads(self.k(label, "-n", ns, "get", resource, name, "-o", "json"))

    def workers(self):
        data = json.loads(self.k("nodes", "get", "nodes", "-o", "json"))
        if {n["metadata"]["name"] for n in data["items"]} != {WORKER, CP}:
            raise RuntimeError("unexpected context: no cluster changes were made")

    def namespace(self, name):
        self.apply("namespace-"+name, {"apiVersion":"v1", "kind":"Namespace","metadata":{"name":name}})

    def clock(self):
        return int(self.k("worker-clock", "-n", NS, "exec", "clock", "--",
                          "/perf-workload", "--print-monotonic-ns").strip())

    @staticmethod
    def pod(name, container, **spec):
        return {"apiVersion":"v1", "kind":"Pod","metadata":{"name":name,"namespace":NS},
                "spec":{"restartPolicy":"Never", "automountServiceAccountToken":False,
                        "containers":[container], **spec}}

    def setup_common(self):
        self.workers()
        self.cmd("load-images", ["kind.exe", "load", "docker-image", IMAGE,
                                 "runtimeguard-r1r2-agent:local", "runtimeguard-r1r2-operator:local", "--name", CLUSTER])
        self.namespace(NS)
        self.apply("fixture", {"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"fixture","namespace":NS},
                              "data":{"expected.txt":FIXTURE,
                                      "record_tcp_effects.py":(HERE/"scripts/record_tcp_effects.py").read_text()}})
        listener = {"name":"listener","image":"python:3.10-alpine","command":["python3"],
                    "args":["/validation/record_tcp_effects.py","--bind","$(POD_IP)","--port","8080",
                            "--duration","540","--out","/tmp/listener.jsonl"],
                    "env":[{"name":"POD_IP","valueFrom":{"fieldRef":{"fieldPath":"status.podIP"}}}],
                    "volumeMounts":[{"name":"fixture","mountPath":"/validation","readOnly":True}],
                    "readinessProbe":{"exec":{"command":["test","-s","/tmp/listener.jsonl"]},"periodSeconds":1}}
        self.apply("listener", self.pod("listener", listener, nodeName=CP,
                    tolerations=[{"key":"node-role.kubernetes.io/control-plane","operator":"Exists","effect":"NoSchedule"}],
                    volumes=[{"name":"fixture","configMap":{"name":"fixture"}}]))
        self.apply("clock-pod", self.pod("clock", {"name":"clock","image":IMAGE,"imagePullPolicy":"Never",
                                                   "command":["sleep","infinity"]}, nodeName=WORKER))
        self.k("common-ready", "-n", NS, "wait", "pod/listener", "pod/clock",
               "--for=condition=Ready", "--timeout=150s")
        self.target = self.obj("listener-identity", NS, "pod", "listener")["status"]["podIP"]+":8080"

    def setup_runtimeguard(self):
        self.namespace(EVIDENCE_NS)
        self.namespace(AGENT_NS)

        def keys():
            proc = self.cmd("generate-keypair", [str(BIN/"r1r2-gen-keypair")], capture=False)
            return dict(row.split("=", 1) for row in proc.stdout.splitlines() if "=" in row)

        self.scheduler = keys()
        proof = keys()
        (self.path/"agent-public-key.txt").write_text(proof["PUBLIC_KEY_HEX"]+"\n")
        self.apply("scheduler-key", {"apiVersion":"v1","kind":"ConfigMap",
            "metadata":{"namespace":EVIDENCE_NS,"name":"attestation-scheduler-public-key"},
            "data":{"publicKeyHex":self.scheduler["PUBLIC_KEY_HEX"]}})
        self.apply("agent-secret", {"apiVersion":"v1","kind":"Secret",
            "metadata":{"namespace":AGENT_NS,"name":"runtime-guard-agent-signing-key"},
            "stringData":{"privateKeyHex":proof["PRIVATE_KEY_HEX"]}})
        crd = subprocess.check_output(["wslpath", "-w", str(ROOT/"deploy/kind/upstream-aiplacementdecision-crd.yaml")],
                                      text=True).strip()
        self.k("upstream-crd", "apply", "-f", crd)
        baseline = HERE/"local/raw/20261209T111218Z"
        self.apply("operator", json.loads((baseline/"operator-effective.json").read_text()))
        agent = json.loads((baseline/"agent-effective.json").read_text())
        for item in agent["items"]:
            if item["kind"] == "DaemonSet":
                item["spec"]["template"]["spec"]["containers"][0]["args"] = [
                    "--poll-interval=1s", "--evidence-interval=2s",
                ]
        (self.path/"agent-kind-effective.json").write_text(json.dumps(agent,indent=2)+"\n")
        self.apply("agent", agent)
        self.k("operator-ready", "-n", OP_NS, "rollout", "status",
               "deployment/runtime-guard-operator-controller-manager", "--timeout=150s")
        self.k("agent-ready", "-n", AGENT_NS, "rollout", "status",
               "daemonset/runtime-guard-agent", "--timeout=150s")

    def stop_runtimeguard(self):
        self.k("delete-agent", "-n", AGENT_NS, "delete", "daemonset/runtime-guard-agent", "--wait=true")
        self.k("delete-operator", "-n", OP_NS, "delete",
               "deployment/runtime-guard-operator-controller-manager", "--wait=true")
        self.k("wait-no-agent", "-n", AGENT_NS, "wait", "pod", "--all", "--for=delete", "--timeout=60s", check=False)
        self.k("wait-no-operator", "-n", OP_NS, "wait", "pod", "--all", "--for=delete", "--timeout=60s", check=False)
        for ns in (OP_NS, AGENT_NS):
            items = json.loads(self.k("separate-conditions", "-n", ns, "get", "pods", "-o", "json"))["items"]
            if items:
                raise RuntimeError("RuntimeGuard Pod still present before comparator runs")

    def setup_tetragon(self):
        scope = ["--kubeconfig", str(self.kubeconfig), "--kube-context", CONTEXT, "--namespace", "kube-system"]
        self.cmd("tetragon-install", ["helm", "install", TETRAGON, "cilium/tetragon", "--version", "1.8.0", *scope,
            "--set", "rthooks.enabled=true", "--set", "rthooks.interface=nri-hook", "--wait", "--timeout", "180s"], timeout=195)
        self.cmd("tetragon-values", ["helm", "get", "values", TETRAGON, *scope, "--all"])
        self.cmd("tetragon-manifest", ["helm", "get", "manifest", TETRAGON, *scope])
        self.k("comparator", "-n", "kube-system", "get", "pods", "-l", "app.kubernetes.io/instance="+TETRAGON, "-o", "json")

    def resume_before_tetragon(self, previous):
        summary = json.loads((previous/"status.json").read_text())
        former = summary["conditions"]
        if (summary["context"] != CONTEXT or summary["status"] != "failed"
                or former.get("runtimeguard", {}).get("status") != "failed" or "tetragon" in former):
            raise RuntimeError("recovery requires a recorded failure before the comparator was started")
        self.workers()
        recorded, = previous.glob("*-listener-identity.json")
        identity = json.loads(json.loads(recorded.read_text())["stdout"])
        listener = self.obj("listener-identity", NS, "pod", "listener")
        if (identity["metadata"]["uid"] != listener["metadata"]["uid"]
                or listener["status"]["phase"] != "Running"):
            raise RuntimeError("the original TCP listener is unavailable")
        self.target = listener["status"]["podIP"] + ":8080"

    def sign(self, name, pod_uid):
        proc = self.cmd("mint-signed-test-decision", [str(BIN/"r1r2-mint-test-decision"),
            "--name="+name, "--namespace="+NS, "--target-name="+name, "--pod-uid="+pod_uid,
            "--node-identity="+WORKER, "--exec-enforcement-mode=audit", "--exec-default-action=allow",
            "--file-default-action=allow", "--network-default-action=allow"],
            capture=False, env=dict(os.environ, TRUST_ANCHOR_PRIVATE_KEY_HEX=self.scheduler["PRIVATE_KEY_HEX"]))
        self.k("apply-signed-decision", "apply", "-f", "-", body=proc.stdout)
        self.k("allow-decision", "-n", NS, "patch", "aiplacementdecision", name,
               "--subresource=status", "--type=merge", "-p", '{"status":{"decision":"allow"}}')

    def check_policy(self, name, uid):
        self.k("policy-ready", "-n", NS, "wait", "runtimesecuritypolicy/"+name,
               "--for=condition=EnforcementReady", "--timeout=15s")
        policy = self.obj("policy-identity", NS, "runtimesecuritypolicy", name)
        meta, spec, status = policy["metadata"], policy["spec"], policy["status"]
        if (spec["binding"]["podUID"] != uid or status.get("appliedNodeName") != WORKER
                or status.get("appliedPolicyGeneration") != meta["generation"]
                or status.get("evidenceMode") != "simulated" or status.get("decision") != "active"
                or status.get("verificationStatus") != "Verified" or not status.get("appliedCgroupIDs")):
            raise RuntimeError(f"{name}: current signed audit policy or cgroup binding unavailable")
        return {"policy": name, "policy_generation": meta["generation"],
                "decision": spec["placementDecisionRef"]["name"], "cgroup_ids": status["appliedCgroupIDs"]}

    def collectors(self, root):
        processes = []
        for resource, namespace in (("evidence", EVIDENCE_NS), ("policy", NS)):
            target = root/(resource+".jsonl")
            argv = [str(BIN/"r1r2-collect-evidence"), "--kubeconfig", str(self.kubeconfig), "--context", CONTEXT,
                    "--namespace", namespace, "--resource", resource, "--out", str(target), "--duration", "125s"]
            self.journal("collector_command", command=argv)
            child = subprocess.Popen(argv, stderr=subprocess.PIPE, text=True)
            processes.append((child, resource, target))
        deadline = time.monotonic()+15
        try:
            while not all(p.exists() and '"type":"WATCH_OPEN"' in p.read_text() for _, _, p in processes):
                if time.monotonic() > deadline or any(c.poll() is not None for c, _, _ in processes):
                    raise RuntimeError("evidence streams failed to open")
                time.sleep(.1)
        except BaseException:
            self.stop_collectors(root, processes)
            raise
        return processes

    def stop_collectors(self, root, processes):
        for child, _, _ in processes:
            if child.poll() is None:
                child.terminate()
        failed = []
        for child, resource, _ in processes:
            try:
                _, stderr = child.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                _, stderr = child.communicate(timeout=5)
            (root/(resource+"-collector-status.json")).write_text(json.dumps({"exit_code":child.returncode,
                "stderr":stderr},indent=2)+"\n")
            if child.returncode:
                failed.append(resource)
        if failed:
            raise RuntimeError(f"collector failed: {failed}")

    def workloads(self, mode, root, started_ns):
        names = []
        items = []
        for role in ("a", "b"):
            name = f"{mode}-{role}"
            names.append(name)
            image = "runtimeguard-missing-fixture:never" if mode == "interrupted" and role == "b" else IMAGE
            container = {"name":"workload", "image":image,"imagePullPolicy":"Never","command":["/perf-workload"],
                "args":["--op=mixed","--mixed-cycle=exec,file,network","--file-target=/validation/expected.txt",
                        "--network-target="+self.target,"--offered-ops-per-second=9","--stabilization=2s","--duration=4s",
                        "--run-id="+mode,"--role="+role,"--start-monotonic-ns="+str(started_ns),"--observe-effects"],
                "volumeMounts":[{"name":"fixture","mountPath":"/validation","readOnly":True}]}
            pod = self.pod(name, container, nodeName=WORKER, volumes=[{"name":"fixture","configMap":{"name":"fixture"}}])
            pod["metadata"]["labels"] = {"runtimeguard-validation-condition":mode}
            items.append(pod)
        manifest = {"apiVersion":"v1","kind":"List","items":items}
        (root/"workloads.json").write_text(json.dumps(manifest,indent=2)+"\n")
        self.apply("workloads-"+mode, manifest)
        return names

    def read_pod(self, mode, name, rawdir):
        pod = self.obj("pod-"+name, NS, "pod", name)
        raw = self.k("pod-logs-"+name, "-n", NS, "logs", name, check=False)
        (rawdir/(name+".jsonl")).write_text(raw)
        (rawdir/(name+"-pod.json")).write_text(json.dumps(pod,indent=2)+"\n")
        return pod, read_rows(raw)

    def check_records(self, mode, root, result, pods, start):
        listener = self.k("listener-log-"+mode, "-n", NS, "exec", "listener", "--", "cat", "/tmp/listener.jsonl")
        (root/"listener.jsonl").write_text(listener)
        observed = Counter(tuple(row["peer"]) for row in read_rows(listener) if row["event"]=="accepted")
        expected_digest = hashlib.sha256(FIXTURE.encode()).hexdigest()
        joins = []
        for name, pod, records in pods:
            if pod["status"]["phase"] != "Succeeded" or pod["spec"]["nodeName"] != WORKER:
                raise RuntimeError(f"{name}: workload did not finish on the common worker")
            phase = {row["phase"]:row for row in records if row["type"]=="phase"}
            duration = {"stabilization":2,"measurement":4}
            if set(phase) != set(duration):
                raise RuntimeError(f"{name}: missing phase summary")
            info = result["pods"][name]
            for label, width in duration.items():
                summary = phase[label]
                origin = start + (2_000_000_000 if label == "measurement" else 0)
                skew = summary["started_monotonic_ns"] - origin
                if (summary["planned_start_monotonic_ns"] != origin
                        or summary["planned_end_monotonic_ns"] != origin+width*1_000_000_000
                        or abs(skew) > 100_000_000):
                    raise RuntimeError(f"{name} {label}: phase does not match common worker clock: {skew} ns")
                attempts = [row for row in records if row["type"]=="attempt" and row["phase"]==label]
                if (len(attempts) != 9*width or len(attempts) != summary["succeeded_in_window"]
                        or summary["not_started_ops"] or summary["finished_after_window"]):
                    raise RuntimeError(f"{name} {label}: missing operations in positive control")
                for attempt in attempts:
                    cls = attempt["class"]
                    if attempt.get("error"):
                        raise RuntimeError(f"{name}: {attempt['error']}")
                    effect = {"pod_name": name, "pod_uid": pod["metadata"]["uid"], "attempt":attempt,
                              "binding": info.get("binding")}
                    if cls == "exec":
                        effect["oracle"] = "child_exit_zero"
                        good = attempt.get("exit_code") == 0
                    elif cls == "file":
                        effect["oracle"] = "opened_and_read_expected_fixture_bytes"
                        good = attempt.get("read_sha256") == expected_digest
                    else:
                        effect["oracle"] = "listener_accept_by_peer_tuple"
                        ip, port = attempt.get("local_tcp","").rsplit(":",1)
                        good = ip == pod["status"]["podIP"] and observed[(ip,int(port))] == 1
                    if not good:
                        raise RuntimeError(f"{name} {cls}: no matching positive effect")
                    joins.append(effect)
                info[label] = {"start_skew_ns":skew,"operations":len(attempts),"accepted_connects":sum(
                    a["class"]=="network" for a in attempts)}
        (root/"joined-attempts.jsonl").write_text("".join(json.dumps(row)+"\n" for row in joins))
        result["joined_attempts"] = len(joins)

    def comparator_observations(self, root, pods):
        components = json.loads(self.k("find-tetragon-worker", "-n", "kube-system", "get", "pods",
                        "-l", "app.kubernetes.io/instance="+TETRAGON, "-o", "json"))
        names = {p["metadata"]["name"] for p in components["items"] if p["spec"].get("nodeName")==WORKER and
                 any(c["name"]=="export-stdout" for c in p["spec"]["containers"])}
        if len(names) != 1:
            raise RuntimeError("unexpected Tetragon worker exporter count")
        expected = {
            name: {a["target"] for a in records if a["type"] == "attempt" and a["class"] == "exec"}
            for name, _, records in pods
        }
        deadline = time.monotonic()+35
        while time.monotonic() < deadline:
            # Bound by log line count so wall-clock corrections do not affect
            # which parts of this short run are selected.
            raw = self.k("read-tetragon-events", "-n", "kube-system", "logs", next(iter(names)),
                         "-c", "export-stdout", "--tail=3000", timeout=15, capture=False)
            matched = []
            workload_execs = Counter()
            for line in raw.splitlines():
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                process = event.get("process_exec", {}).get("process", {})
                desc = process.get("pod", {})
                name = desc.get("name")
                if desc.get("namespace") == NS and name in expected:
                    matched.append(event)
                    if process.get("binary") in expected[name]:
                        workload_execs[name] += 1
            counts = Counter(x["process_exec"]["process"]["pod"]["name"] for x in matched)
            (root/"tetragon-events.jsonl").write_text("".join(json.dumps(e)+"\n" for e in matched))
            if set(workload_execs) == set(expected):
                break
            time.sleep(2)
        else:
            (root/"tetragon-export-tail.jsonl").write_text(raw)
        return {name: counts[name] for name in expected}, {name: workload_execs[name] for name in expected}

    def trial(self, mode):
        root = self.path/mode
        root.mkdir()
        result = {"formal":False, "condition":mode, "status":"started", "pods":{}}
        names = [f"{mode}-{role}" for role in ("a","b")]
        processes = []
        pods = []
        try:
            if mode == "runtimeguard":
                processes = self.collectors(root)
            # Same node clock for all actors in this block. Select a future
            # start so Pods and any derived signed policies can be checked.
            lead = 24 if mode == "runtimeguard" else 15
            start = self.clock()+lead*1_000_000_000
            result["common_start_monotonic_ns"] = start
            self.workloads(mode, root, start)
            for name in names:
                if mode=="interrupted" and name.endswith("-b"):
                    continue
                self.k("pod-ready-"+name,"-n",NS,"wait","pod/"+name,"--for=condition=Ready","--timeout=12s")
                pod = self.obj("live-"+name, NS, "pod", name)
                uid = pod["metadata"]["uid"]
                result["pods"][name] = {"pod_uid":uid,"pod_ip":pod["status"]["podIP"],
                                         "worker":pod["spec"]["nodeName"]}
                if mode=="runtimeguard":
                    self.sign(name,uid)
            if mode=="interrupted":
                denied_start = self.cmd("expected-missing-image", ["kubectl.exe","--kubeconfig",self.windows_config,
                    "--context",CONTEXT,"-n",NS,"wait","pod/"+names[1],"--for=condition=Ready","--timeout=2s"], check=False)
                pending = self.obj("missing-image-pod",NS,"pod",names[1])
                state = pending.get("status",{}).get("containerStatuses",[{}])[0].get("state",{}).get("waiting",{})
                if denied_start.returncode == 0 or state.get("reason")!="ErrImageNeverPull" or self.clock() >= start:
                    raise RuntimeError("expected pre-window missing-image interruption was not reproduced")
                result["failure"] = {"pod":names[1],"pod_uid":pending["metadata"]["uid"],"reason":state["reason"]}
                result["status"] = "interrupted_before_measurement"
                return result
            if mode=="runtimeguard":
                for name in names:
                    result["pods"][name]["binding"] = self.check_policy(name,result["pods"][name]["pod_uid"])
            if self.clock() >= start:
                raise RuntimeError("readiness checks crossed the common start")
            self.k("workload-completed", "-n", NS, "wait", *(f"pod/{n}" for n in names),
                   "--for=jsonpath={.status.phase}=Succeeded", "--timeout=45s")
            for name in names:
                pod, records = self.read_pod(mode, name, root)
                pods.append((name,pod,records))
            self.check_records(mode,root,result,pods,start)
            if mode=="runtimeguard":
                stopped = processes
                processes = []
                self.stop_collectors(root,stopped)
                self.cmd("appraise", [sys.executable,str(HERE/"scripts/appraise_evidence.py"),
                    "--evidence",str(root/"evidence.jsonl"),"--policy",str(root/"policy.jsonl"),
                    "--verifier",str(BIN/"r1r2-verify-evidence"),"--public-key-file",str(self.path/"agent-public-key.txt"),
                    "--out",str(root/"appraisal.jsonl")])
                appraisals = read_file(root/"appraisal.jsonl")
                observed = Counter(a["pod_uid"] for a in appraisals if a.get("status")=="appraised"
                                   and a["verdict"].get("valid") is True)
                evidence = read_file(root/"evidence.jsonl")
                linked = {}
                for name, info in result["pods"].items():
                    uid = info["pod_uid"]
                    binding = info["binding"]
                    revisions = set()
                    for row in evidence:
                        obj = row.get("object") or {}
                        status = obj.get("status",{})
                        if (status.get("podUID")==uid and status.get("policyGeneration")==binding["policy_generation"]
                                and status.get("cgroupID") in binding["cgroup_ids"] and status.get("signature",{}).get("signature")
                                and status.get("evidenceMode")=="simulated"):
                            revisions.add(status["evidenceSequence"])
                    linked[name] = {"sequences":sorted(revisions),"valid_appraisals":observed[uid]}
                result["evidence_links"] = linked
                if any(not x["valid_appraisals"] or len(x["sequences"]) < 2 for x in linked.values()):
                    raise RuntimeError("missing successive signed evidence or valid appraisal")
            if mode=="tetragon":
                observed, targeted = self.comparator_observations(root,pods)
                result.update(observed_exec_events=observed, observed_workload_exec_events=targeted)
                if not all(targeted.values()):
                    raise RuntimeError("Tetragon did not export a workload-target exec with Pod identity for each Pod")
            result["status"] = "passed"
            return result
        except BaseException as exc:
            result.update(status="failed",reason=str(exc))
            raise
        finally:
            # Export before deletion, even when a workload never reached Ready.
            if processes:
                try:
                    self.stop_collectors(root,processes)
                except Exception as exc:
                    self.journal("collector_cleanup_error",condition=mode,message=str(exc))
            captured = {p[0] for p in pods}
            for name in names:
                if name in captured:
                    continue
                try:
                    self.read_pod(mode,name,root)
                except Exception as exc:
                    self.journal("partial_artifact_not_available",pod=name,message=str(exc))
            self.k("delete-trial-pods","-n",NS,"delete","pod",*names,"--ignore-not-found=true",
                   "--wait=true","--timeout=20s",check=False)
            (root/"status.json").write_text(json.dumps(result,indent=2)+"\n")
            self.journal("trial_finished",condition=mode,status=result["status"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--kubeconfig",type=Path,required=True)
    parser.add_argument("--resume-tetragon-from", type=Path,
                        help="run the remaining isolated comparator condition from a failed local trial")
    args = parser.parse_args()
    run = KindRun(args.out.resolve(),args.kubeconfig)
    overview = {"formal":False,"context":CONTEXT,"status":"failed","conditions":{}}
    try:
        if args.resume_tetragon_from is None:
            run.setup_common()
            conditions = ("reference", "interrupted", "runtimeguard", "tetragon")
        else:
            overview["resumes"] = args.resume_tetragon_from.name
            run.resume_before_tetragon(args.resume_tetragon_from)
            conditions = ("tetragon",)
        for mode in conditions:
            if mode=="runtimeguard":
                run.setup_runtimeguard()
            if mode=="tetragon":
                run.stop_runtimeguard()
                run.setup_tetragon()
            overview["conditions"][mode] = run.trial(mode)
        overview["status"] = "passed"
    except BaseException as exc:
        overview["failure"] = str(exc)
        for directory in sorted(run.path.iterdir()):
            info = directory/"status.json"
            if directory.is_dir() and info.is_file():
                overview["conditions"][directory.name] = json.loads(info.read_text())
        raise
    finally:
        (run.path/"status.json").write_text(json.dumps(overview,indent=2)+"\n")
    print(json.dumps(overview,indent=2))


if __name__ == "__main__":
    main()
