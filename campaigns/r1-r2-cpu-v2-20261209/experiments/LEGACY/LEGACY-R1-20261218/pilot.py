"""LEGACY E1/E4 pilot. Only the controlling process supplies signed manifests."""
import base64
import concurrent.futures as cf
import hashlib
import http.client
import json
import os
from pathlib import Path
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
import zlib

BASE = Path(__file__).resolve().parent
NS = 10**9
POLL_NS = NS // 2
NODE = "runtimeguard-worker-a"
mono = time.monotonic_ns
output_lock = threading.Lock()
forbidden = ("placement-token", "PRIVATE KEY", "privateKeyHex", "Bearer ",
             "client-key-data", "PRIVATE_KEY_HEX", "AGENT_SIGNING_KEY_HEX")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def emit(kind, **row):
    row.setdefault("mono_ns", mono())
    msg = json.dumps(dict(kind=kind, **row), separators=(",", ":"), allow_nan=False)
    check(not any(k in msg for k in forbidden), "private field in journal")
    if len(msg) > 1200:
        msg = "Z" + base64.b64encode(zlib.compress(msg.encode(), 2)).decode()
    with output_lock:
        print(msg, flush=True)


def rpc(op, **row):
    emit("request", op=op, **row)
    return json.loads(sys.stdin.readline())


def setup():
    command = ["./bin/kubectl", "--kubeconfig=.kube/runtimeguard-campaign",
               "config", "view", "--raw", "--minify", "-ojson"]
    cfg = json.loads(sp.run(command, capture_output=True, check=True, timeout=15).stdout)
    user = cfg["users"][0]["user"]
    cluster = cfg["clusters"][0]["cluster"]
    host, _, port = cluster["server"].split("://")[1].partition(":")
    ctx = ssl.create_default_context(cadata=base64.b64decode(cluster["certificate-authority-data"]).decode())
    with tempfile.TemporaryDirectory() as d:
        for x, y in (("cert", "certificate"), ("key", "key")):
            Path(d, x).write_bytes(base64.b64decode(user["client-" + y + "-data"]))
        ctx.load_cert_chain(d + "/cert", d + "/key")
    return lambda: http.client.HTTPSConnection(host, int(port or 443), context=ctx, timeout=20)


def manifest(slot, name):
    return dict(apiVersion="v1", kind="Pod", metadata=dict(
        namespace=slot["namespace"], name=name, labels={"scale-run": slot["namespace"], "experiment": "scale"}),
        spec=dict(nodeSelector={"kubernetes.io/hostname": NODE}, restartPolicy="Never",
                  automountServiceAccountToken=False, terminationGracePeriodSeconds=1,
                  containers=[dict(name="workload", image=slot["image"], imagePullPolicy="Never",
                                   command=["sleep", "3600"])]))


def active(policy):
    status = policy.get("status", {})
    return status.get("decision") == "active" and bool(status.get("enforcementReadyAt"))


def pod_observation(pod):
    state = pod.get("status", {})
    ready = any(c.get("type") == "Ready" and c.get("status") == "True"
                for c in state.get("conditions", []))
    node = pod["spec"].get("nodeName")
    check(not node or node == NODE, "placement")
    return dict(uid=pod["metadata"]["uid"], node=node, running=state.get("phase") == "Running", ready=ready)


def policy_observation(policy):
    spec, state = policy["spec"], policy.get("status", {})
    return dict(uid=spec.get("binding", {}).get("podUID"), mode=spec.get("enforcementMode"),
                decision=state.get("decision"), enforcement_ready_at=state.get("enforcementReadyAt"))


def normalize(row, observations):
    """Use actual LIST receipt times. An assignment GET cannot supply the polling endpoint."""
    out = dict(row, assigned_ns=None, running_ns=None, ready_ns=None, active_ns=None,
               policy_uid_target=None, policy_decision=None, enforcement_ready_at=None)
    for poll in observations:
        info = poll["records"].get(row["name"])
        if info is None:
            continue
        stamp = poll["mono_ns"]
        check(row["uid"] and stamp >= row["request_ns"], "stale poll")
        if poll["resource"] == "pod":
            check(info["uid"] == row["uid"], "Pod UID changed")
            for key, observed in (("assigned_ns", info["node"]), ("running_ns", info["running"]),
                                  ("ready_ns", info["ready"])):
                if observed and out[key] is None:
                    out[key] = stamp
        elif info["decision"] == "active" and info["enforcement_ready_at"]:
            check(info["mode"] == "audit" and info["uid"] == row["uid"], "active policy scope")
            if out["active_ns"] is None:
                check(row["decision_ns"] is not None and row["decision_ns"] <= stamp, "unexpected activation")
                out.update(active_ns=stamp, policy_uid_target=info["uid"], policy_decision=info["decision"],
                           enforcement_ready_at=info["enforcement_ready_at"], outcome="active")
    return out


class APIError(Exception):
    pass


class Pilot:
    def __init__(self, slot, connect, pins, boot):
        self.slot, self.connect, self.pins, self.boot = slot, connect, pins, boot
        self.names = slot["names"]
        n = slot["pods"]
        check(n == len(self.names) == slot.get("concurrency", n) and 1 <= n <= 100
              and set(self.names.values()) == {NODE} and slot.get("mode", "audit") == "audit",
              "wrong roster or node")
        check(slot["converge_timeout_s"] > 0 and slot["post_wait_s"] in (0, 40), "deadline")
        ns = slot["namespace"]
        core = "/api/v1/namespaces/" + ns
        crd = "/apis/aiops.imperium.io/v1alpha1/namespaces/"
        self.paths = dict(pod=core + "/pods", policy=crd + ns + "/runtimesecuritypolicies",
                          report=crd + "aiops-system/runtimeplacementevidences", scheduler=core + "/events")
        self.decisions = crd + ns + "/aiplacementdecisions"
        self.local = threading.local()
        self.done = threading.Event()
        self.freeze = threading.Event()
        self.rows, self.policies, self.jobs = {}, {}, {}
        self.polls, self.watchers = [], []

    def api(self, method, path, body=None):
        if not hasattr(self.local, "conn"):
            self.local.conn = self.connect()
        c = self.local.conn
        ct = "application/merge-patch+json" if method == "PATCH" else "application/json"
        c.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                  headers={"Accept": "application/json", "Content-Type": ct})
        response = c.getresponse()
        data = response.read()
        at = mono()
        if response.status not in (200, 201, 202):
            emit("api_error", mono_ns=at, method=method, path=path, status=response.status)
            if method == "GET" or response.status >= 500 or response.status in (401, 403, 429):
                raise RuntimeError("unreliable API response")
            raise APIError(response.status)
        return at, response.status, json.loads(data)

    def appraise(self, report, received):
        meta, state = report["metadata"], report["status"]
        name, rv = meta["name"], meta["resourceVersion"]
        key = (name, state["policyGeneration"])
        for _ in range(100):
            policy = self.policies.get(key)
            if policy and active(policy):
                break
            time.sleep(.02)
        policy = self.policies.get(key)
        if not policy:
            emit("unmatched", name=name, rv=rv, generation=key[1])
            raise ValueError("unmatched report")
        now = time.time_ns()
        with tempfile.TemporaryDirectory() as d:
            Path(d, "evidence.json").write_text(json.dumps(report))
            Path(d, "policy.json").write_text(json.dumps(policy))
            args = ["--max-age", "45s", "--max-authorization-age", "45s", "--evidence-file", "evidence.json",
                    "--policy-file", "policy.json", "--public-key-hex", self.pins[report["spec"]["nodeName"]],
                    "--now-unix", str(now // NS)]
            begin = mono()
            result = sp.run([BASE / "verify-evidence", *args], cwd=d, capture_output=True, timeout=12)
            at = mono()
            check(result.returncode in (0, 1), "verifier invocation")
            verdict = json.loads(result.stdout)
            check(type(verdict.get("valid")) is bool and verdict["valid"] == (result.returncode == 0),
                  "invalid verifier result")
            emit("verdict", name=name, rv=rv, received=received, begin_ns=begin, mono_ns=at, now=now,
                 policy_rv=policy["metadata"]["resourceVersion"], rc=result.returncode, options=args,
                 result=verdict, stderr_sha256=hashlib.sha256(result.stderr).hexdigest())

    def observe(self, kind, event, obj, at):
        meta = obj["metadata"]
        name = meta["name"] if kind != "scheduler" else obj.get("involvedObject", {}).get("name")
        if name not in self.names:
            return
        meta.pop("managedFields", None)
        meta.pop("annotations", None)
        if kind == "scheduler" and obj.get("involvedObject", {}).get("kind") != "Pod":
            return
        emit(kind, mono_ns=at, obj=obj, event=event)
        if kind == "policy":
            self.policies[name, meta["generation"]] = obj
        if kind == "report" and event != "DELETED" and obj.get("status", {}).get("signature", {}).get("signature"):
            key = name, str(meta["resourceVersion"])
            if key not in self.jobs:
                self.jobs[key] = self.verifiers.submit(self.appraise, obj, at)

    def watch(self, kind, path, opened):
        _, _, initial = self.api("GET", path + "?limit=1")
        rv = initial["metadata"]["resourceVersion"]
        while not self.done.is_set():
            c = self.connect()
            try:
                c.request("GET", path + "?watch=1&timeoutSeconds=4&resourceVersion=" + rv)
                resp = c.getresponse()
                check(resp.status == 200, "watch rejected")
                opened.set()
                for line in resp:
                    at = mono()
                    if self.done.is_set():
                        return
                    record = json.loads(line)
                    check(record["type"] in ("ADDED", "MODIFIED", "DELETED"), "watch discontinuity")
                    obj = record["object"]
                    rv = obj["metadata"]["resourceVersion"]
                    self.observe(kind, record["type"], obj, at)
            finally:
                c.close()

    def monitor(self):
        tick = self.origin + POLL_NS
        while not self.freeze.wait(max(0, tick - mono()) / NS):
            for resource, extract in (("pod", pod_observation), ("policy", policy_observation)):
                begin = mono()
                at, _, data = self.api("GET", self.paths[resource])
                records = {o["metadata"]["name"]: extract(o) for o in data["items"]
                           if o["metadata"]["name"] in self.names}
                row = dict(resource=resource, tick_ns=tick, begin_ns=begin, mono_ns=at,
                           rv=data["metadata"]["resourceVersion"], records=records)
                self.polls.append(row)
                emit("poll", **row)
            tick += POLL_NS
            if tick < mono() - POLL_NS:
                tick += ((mono() - tick) // POLL_NS) * POLL_NS

    def health(self):
        for f in self.watchers:
            if f.done():
                f.result()
                raise RuntimeError("watch ended")
        if hasattr(self, "poller") and self.poller.done() and not self.freeze.is_set():
            self.poller.result()
            raise RuntimeError("poller ended")

    def create(self, name):
        body = manifest(self.slot, name)
        row = dict(name=name, uid=None, pilot_boot_id=self.boot, attempt=self.slot["attempt"],
                   request_ns=mono(), assignment_timeout_ns=None, decision_ns=None, outcome="create_failed")
        self.rows[name] = row
        try:
            at, _, obj = self.api("POST", self.paths["pod"], body)
        except APIError as exc:
            emit("create_failed", name=name, status=exc.args[0], begin_ns=row["request_ns"])
            return None
        check(obj["metadata"]["name"] == name and obj["metadata"]["uid"], "create receipt")
        uid = row["uid"] = obj["metadata"]["uid"]
        emit("created", mono_ns=at, name=name, uid=uid, begin_ns=row["request_ns"])
        for i in range(120):
            begin = mono()
            at, _, item = self.api("GET", self.paths["pod"] + "/" + name)
            node = item["spec"].get("nodeName")
            check(item["metadata"]["uid"] == uid and (not node or node == NODE), "unexpected assignment")
            emit("assignment_check", name=name, uid=uid, check=i + 1, node=node,
                 begin_ns=begin, mono_ns=at, rv=item["metadata"]["resourceVersion"])
            if node:
                return [name, uid, 1]
            time.sleep(.25)
        row.update(assignment_timeout_ns=mono(), outcome="assignment_timeout")
        emit("assignment_timeout", name=name, uid=uid, mono_ns=row["assignment_timeout_ns"])
        return None

    def apply(self, name, obj):
        meta = obj["metadata"]
        check(meta["name"] == name and meta["namespace"] == self.slot["namespace"], "signed object target")
        tok = meta["annotations"]["ai.sovereign.io/placement-token"]
        sha = hashlib.sha256(tok.encode()).hexdigest()
        canonical = hashlib.sha256(json.dumps(json.loads(tok), sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        row = self.rows[name]
        begin = mono()
        try:
            created, _, _ = self.api("POST", self.decisions, obj)
            at, status, _ = self.api("PATCH", self.decisions + "/" + name + "/status",
                                     {"status": {"decision": "allow"}})
        except APIError as exc:
            row.update(outcome="decision_failed")
            emit("decision_failed", name=name, begin_ns=begin, status=exc.args[0],
                 version=1, token_sha256=sha, token_hash=canonical)
            return
        row.update(decision_ns=begin, outcome="convergence_timeout")
        emit("initial", name=name, version=1, begin_ns=begin, created_ns=created, mono_ns=at,
             status=status, token_sha256=sha, token_hash=canonical)

    def submit(self):
        with cf.ThreadPoolExecutor(len(self.names)) as clients:
            pending = {clients.submit(self.create, n) for n in self.names}
            sent = []
            while pending:
                self.health()
                first, _ = cf.wait(pending, timeout=.25, return_when=cf.FIRST_COMPLETED)
                if not first:
                    continue
                # One short coalescing interval per batch. Other submissions keep running.
                if len(first) < len(pending):
                    time.sleep(.005)
                ready = [f for f in pending if f.done()]
                pending.difference_update(ready)
                items = [item for f in ready if (item := f.result())]
                for i in range(0, len(items), 32):
                    group = items[i:i+32]
                    docs = rpc("sign", items=group)
                    check(isinstance(docs, list) and len(docs) == len(group), "signature batch")
                    sent.extend(clients.submit(self.apply, item[0], doc) for item, doc in zip(group, docs))
            for f in sent:
                f.result()
        check(set(self.rows) == set(self.names), "submission coverage")

    def snapshot(self):
        at, _, data = self.api("GET", self.paths["report"])
        signed = set()
        for obj in data["items"]:
            m = obj["metadata"]
            if m["name"] not in self.names:
                continue
            m.pop("managedFields", None)
            m.pop("annotations", None)
            emit("report_snapshot", mono_ns=at, obj=obj)
            if obj.get("status", {}).get("signature", {}).get("signature"):
                signed.add((m["name"], str(m["resourceVersion"])))
        limit = mono() + 5 * NS
        while not signed.issubset(self.jobs):
            self.health()
            check(mono() < limit, "watch missing final signed revision")
            time.sleep(.05)
        emit("snapshot", received_ns=at, rv=data["metadata"]["resourceVersion"], signed=len(signed))

    def measure(self):
        self.submit()
        submitted = mono()
        limit = self.slot["converge_timeout_s"] * NS
        deadline = min(self.origin + limit + 30 * NS, submitted + limit)
        emit("submitted", mono_ns=submitted, deadline_ns=deadline)
        while True:
            self.health()
            polls = list(self.polls)
            waiting = sum(normalize(row, polls)["outcome"] == "convergence_timeout"
                          for row in self.rows.values())
            if not waiting or mono() >= deadline:
                break
            emit("waiting", count=waiting)
            time.sleep(min(.5, max(0, deadline - mono()) / NS))
        end = min(mono(), deadline)
        self.freeze.set()
        self.poller.result()
        check(end >= submitted, "submission exceeded historical context")
        eligible = [p for p in self.polls if p["mono_ns"] <= end]
        rows = [normalize(self.rows[n], eligible) for n in self.names]
        emit("freeze", slot=self.slot["slot"], attempt=self.slot["attempt"], pilot_boot_id=self.boot,
             clock="CLOCK_MONOTONIC", freeze_ns=end, rows=rows)
        hold = self.slot["post_wait_s"]
        if hold:
            uids = [r["uid"] for r in rows if r["uid"]]
            answer = rpc("freeze", freeze_ns=end, post_wait_s=hold, uids=uids)
            check(answer is True or (isinstance(answer, dict) and answer.get("ok") is True), "worker follow-up")
            while mono() < end + hold * NS:
                self.health()
                time.sleep(.05)
            emit("followup", freeze_ns=end, post_wait_s=hold)
        self.snapshot()
        self.health()

    def run(self):
        emit("pilot", boot=self.boot, utc=time.time_ns(), clock="CLOCK_MONOTONIC",
             slot=self.slot["slot"], attempt=self.slot["attempt"])
        with cf.ThreadPoolExecutor(4) as self.verifiers, cf.ThreadPoolExecutor(5) as streams:
            try:
                for kind, path in self.paths.items():
                    opened = threading.Event()
                    self.watchers.append(streams.submit(self.watch, kind, path, opened))
                    for _ in range(150):
                        self.health()
                        if opened.wait(.1):
                            break
                    else:
                        raise TimeoutError("opening watch")
                self.origin = mono()
                emit("origin", mono_ns=self.origin, concurrency=self.slot["pods"], poll_ns=POLL_NS)
                self.poller = streams.submit(self.monitor)
                self.measure()
            finally:
                self.freeze.set()
                self.done.set()
            for future in self.watchers:
                future.result()
            for job in self.jobs.values():
                job.result()
        emit("closed", verdicts=len(self.jobs), polls=len(self.polls), rows=len(self.rows))


def main():
    os.umask(0o077)
    slot = rpc("slot")
    pins = json.loads((BASE / "pins.json").read_bytes())
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    Pilot(slot, setup(), pins, boot).run()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Keep payloads, response bodies, stderr and private RPC replies off the wire.
        import traceback
        emit("pilot_error", exception=type(exc).__name__,
             location=[f.lineno for f in traceback.extract_tb(exc.__traceback__) if Path(f.filename).name == "pilot.py"])
        sys.exit(1)
