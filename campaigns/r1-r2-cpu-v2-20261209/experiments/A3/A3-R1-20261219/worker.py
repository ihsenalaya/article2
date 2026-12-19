#!/usr/bin/env python3
"""One private A3 series on worker A. Standard library only, no API credentials."""
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import subprocess as sp
import sys
import time

TOP = Path("/sys/kernel/tracing/instances")
BOOT = Path("/proc/sys/kernel/random/boot_id")
PODS = Path("/var/log/pods")
LINKS = Path("/var/log/containers")
UID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
CID = r"[a-f0-9]{64}"
POD = r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]"
LEAF = re.compile(r"pod(" + UID.replace("-[", "_[") +
                  r")\.slice/cri-containerd-(" + CID + r")\.scope(?:\s|$)")
EXEC = re.compile(r"sched_process_exec: filename=/runtime-guard-launcher pid=(\d+)\b")
TOPIC = re.compile(rb"(?:^|\s)k8s\.io\s+(/containers/create|/tasks/create|/tasks/start)\s+")
LIMIT = 131072


class Fault(Exception):
    pass


def raw():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


def stamp(sid, top):
    clock = (top / "trace_clock").read_text().strip()
    if "[mono_raw]" not in clock:
        raise Fault("clock_selection")
    return dict(id=sid, boot=BOOT.read_text().strip(), raw_ns=raw(),
                mono_ns=time.monotonic_ns(), clock="mono_raw", trace_clock=clock)


def parse_event(line, seen):
    """Discard all but the selected topic, identity and local receipt time."""
    match = TOPIC.search(line)
    if not match:
        return None
    data = json.loads(line[match.end():])
    topic = match[1].decode("ascii")
    cid = data.get("id") if topic == "/containers/create" else (
        data.get("container_id") or data.get("containerId") or data.get("containerID"))
    if not isinstance(cid, str) or not re.fullmatch(CID, cid):
        return None
    row = dict(topic=topic, cid=cid, seen_raw_ns=seen)
    if topic != "/containers/create":
        pid = int(data.get("pid", 0))
        if pid <= 0:
            return None
        row["pid"] = pid
    return row


def leaf(line):
    m = LEAF.search(line)
    if m:
        return m[1].replace("_", "-"), m[2]


def proc_witness(pid):
    """Short-lived independent check when the exec trace arrives promptly."""
    d = Path("/proc") / str(pid)
    try:
        start = raw()
        group = (d / "cgroup").read_text()
        pair = leaf(group)
        if (pair and os.readlink(d / "exe") == "/runtime-guard-launcher"
                and group == (d / "cgroup").read_text()):
            return dict(pid=pid, uid=pair[0], cid=pair[1], lo_ns=start, hi_ns=raw())
    except (OSError, UnicodeError):
        pass
    return None


def inventory(ns):
    """Reconcile the scoped CRI history and the kubelet's log link identities."""
    owned, sources, errors = {}, {}, []

    def add(cid, uid, pod, source):
        if not (re.fullmatch(CID, cid) and re.fullmatch(UID, uid) and re.fullmatch(POD, pod)):
            raise Fault("identity_format")
        if owned.setdefault(cid, (uid, pod)) != (uid, pod):
            raise Fault("identity_conflict")
        sources.setdefault(cid, []).append(source)

    try:
        data = sp.check_output(["crictl", "--runtime-endpoint", "unix:///run/containerd/containerd.sock",
                                "ps", "-a", "--label", "io.kubernetes.pod.namespace=" + ns,
                                "-o", "json"], stderr=sp.DEVNULL, timeout=8)
        for c in json.loads(data)["containers"]:
            labels = c.get("labels") or {}
            meta = c.get("metadata") or {}
            if labels.get("io.kubernetes.pod.namespace") != ns or meta.get("name") != "launcher":
                continue
            if int(meta.get("attempt", 0)) != 0:
                raise Fault("launcher_retry")
            add(c["id"], labels["io.kubernetes.pod.uid"], labels["io.kubernetes.pod.name"], "cri")
    except (sp.SubprocessError, OSError, KeyError, TypeError, ValueError):
        errors.append("cri_inventory")
    for link in LINKS.glob("*_" + ns + "_launcher-*.log"):
        m = re.fullmatch("(" + POD + ")_" + ns + "_launcher-(" + CID + r")\.log", link.name)
        if not m:
            continue
        try:
            target = os.readlink(link)
        except OSError:
            errors.append("log_link")
            continue
        prefix = str(PODS / (ns + "_" + m[1] + "_"))
        path = re.fullmatch(re.escape(prefix) + "(" + UID + r")/launcher/0\.log", target)
        if path:
            add(m[2], path[1], m[1], "link")
        else:
            errors.append("unexpected_log_link")
    return {cid: dict(uid=uid, pod=pod, sources=sources[cid]) for cid, (uid, pod) in owned.items()}, errors


def read_log(ns, item):
    """Use directory-relative opens. Never follow a workload-supplied link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(PODS, flags)
    try:
        for name in (ns + "_" + item["pod"] + "_" + item["uid"], "launcher"):
            sub = os.open(name, flags, dir_fd=directory)
            os.close(directory)
            directory = sub
        fd = os.open("0.log", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("type")
        data = f.read(LIMIT + 1)
        if not data or len(data) > LIMIT:
            raise ValueError("size")
        return data.decode("utf-8").splitlines()


def loss_free(stats):
    for content in stats.values():
        for key in ("overrun", "commit overrun", "dropped events"):
            values = re.findall(r"^" + key + r":\s*(\d+)\s*$", content, re.M)
            if values != ["0"]:
                return False
    return bool(stats)


class Capture:
    def __init__(self, sid):
        self.sid = sid
        self.ns = "run-rgs-a3-" + sid
        self.top = TOP / ("rg-a3-" + sid)
        self.created = False
        self.proc = self.pipe = self.ctr = None
        self.buffers = {}
        self.trace, self.events, self.witness = [], [], []
        self.parse_errors = 0
        self.lost = False
        self.attach = False
        self.out = dict(id=sid, namespace=self.ns, ok=False, clean=False, logs={},
                        log_errors={}, stats={}, trace=[], events=[], proc=[])

    def put(self, path, value):
        (self.top / path).write_text(str(value) + "\n")

    def start(self):
        self.top.mkdir()
        self.created = True
        self.put("tracing_on", 0)
        self.put("trace_clock", "mono_raw")
        self.put("buffer_size_kb", 2048)
        if (self.top / "buffer_percent").exists():
            self.put("buffer_percent", 0)
        self.put("events/sched/sched_process_exec/filter", 'filename == "/runtime-guard-launcher"')
        self.put("events/sched/sched_process_exec/enable", 1)
        self.put("events/cgroup/cgroup_mkdir/enable", 1)
        if (self.top / "events/cgroup/cgroup_attach_task/enable").exists():
            self.put("events/cgroup/cgroup_attach_task/enable", 1)
            self.attach = True
        self.pipe = os.open(self.top / "trace_pipe", os.O_RDONLY | os.O_NONBLOCK)
        try:
            self.proc = sp.Popen(["ctr", "-n", "k8s.io", "events"], stdin=sp.DEVNULL,
                                 stdout=sp.PIPE, stderr=sp.DEVNULL, bufsize=0)
            self.ctr = self.proc.stdout.fileno()
            os.set_blocking(self.ctr, False)
            time.sleep(0.35)
            if self.proc.poll() is not None:
                self.ctr = None
        except OSError:
            self.ctr = None
        self.put("tracing_on", 1)
        return dict(**stamp(self.sid, self.top), ready=True, ctr=self.ctr is not None,
                    attach=self.attach, namespace=self.ns)

    def line(self, fd, data, seen):
        if fd == self.pipe:
            line = data.decode("utf-8", "replace")
            if "LOST " in line and "EVENTS" in line:
                self.lost = True
            m = EXEC.search(line)
            if m:
                p = proc_witness(int(m[1]))
                if p:
                    self.witness.append(p)
            if m or leaf(line):
                self.trace.append(line)
        else:
            try:
                event = parse_event(data, seen)
                if event:
                    self.events.append(event)
            except (TypeError, ValueError, AttributeError):
                self.parse_errors += 1
        if len(self.trace) + len(self.events) > 50000:
            raise Fault("observer_capacity")

    def read(self, fd):
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            return False
        seen = raw()
        if not chunk:
            if fd == self.ctr:
                self.ctr = None
            return False
        lines = (self.buffers.get(fd, b"") + chunk).split(b"\n")
        self.buffers[fd] = lines.pop()
        if len(self.buffers[fd]) > 1048576:
            raise Fault("line_capacity")
        for data in lines:
            self.line(fd, data, seen)
        return True

    def wait(self):
        deadline = time.monotonic() + 550
        command = b""
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Fault("timeout")
            fds = [0, self.pipe] + ([self.ctr] if self.ctr is not None else [])
            for fd in select.select(fds, [], [], left)[0]:
                if fd != 0:
                    self.read(fd)
                    continue
                chunk = os.read(0, 6)
                if not chunk:
                    raise Fault("eof")
                command += chunk
                if command == b"stop\n":
                    return
                if not b"stop\n".startswith(command):
                    raise Fault("unexpected_input")

    def finish(self):
        # Account for pending notifications after the launcher logs have been read.
        deadline = time.monotonic() + 0.6
        while time.monotonic() < deadline:
            fds = [self.pipe] + ([self.ctr] if self.ctr is not None else [])
            for fd in select.select(fds, [], [], max(0, deadline - time.monotonic()))[0]:
                self.read(fd)
        self.put("tracing_on", 0)
        while self.read(self.pipe):
            pass
        self.out.update(stamp(self.sid, self.top))
        self.out.update(stats={p.parent.name: p.read_text() for p in (self.top / "per_cpu").glob("cpu*/stats")},
                        ctr=self.ctr is not None and self.proc.poll() is None,
                        ctr_parse_errors=self.parse_errors, trace_lost=self.lost,
                        trace_partial=bool(self.buffers.get(self.pipe)))
        owned, errors = inventory(self.ns)
        self.out.update(owned=owned, inventory_errors=errors)
        for cid, item in owned.items():
            try:
                self.out["logs"][cid] = read_log(self.ns, item)
            except (OSError, ValueError) as err:
                self.out["log_errors"][cid] = type(err).__name__
        self.restrict(owned)
        if self.lost or self.out["trace_partial"] or not loss_free(self.out["stats"]):
            raise Fault("trace_loss")

    def restrict(self, owned):
        def match(uid, cid):
            return cid in owned and owned[cid]["uid"] == uid
        events = [e for e in self.events if e["cid"] in owned]
        proc = [w for w in self.witness if match(w["uid"], w["cid"])]
        pids = {r["pid"] for r in events + proc if "pid" in r}
        for line in self.trace:
            pair = leaf(line)
            if pair and match(*pair) and "cgroup_attach_task:" in line:
                pid = re.search(r"\bpid=(\d+)\b", line)
                if pid:
                    pids.add(int(pid[1]))
        filtered = []
        for line in self.trace:
            pair, m = leaf(line), EXEC.search(line)
            if (pair and match(*pair)) or (m and int(m[1]) in pids):
                filtered.append(line)
        self.out.update(events=events, proc=proc, trace=filtered)

    def close(self):
        try:
            if self.proc is not None:
                if self.proc.poll() is None:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=2)
                    except sp.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=2)
                self.proc.stdout.close()
        finally:
            if self.pipe is not None:
                os.close(self.pipe)
            if self.created:
                try:
                    self.put("tracing_on", 0)
                    self.put("events/enable", 0)
                finally:
                    self.top.rmdir()
        self.out["clean"] = True


def emit(data):
    print(json.dumps(data, separators=(",", ":"), allow_nan=False), flush=True)


def interrupt(signum, frame):
    raise Fault("interrupted")


def main():
    if len(sys.argv) != 2 or not re.fullmatch("[0-9a-f]{12}", sys.argv[1]):
        return 2
    if os.geteuid() != 0 or socket.gethostname() != "runtimeguard-worker-a":
        emit(dict(ready=False, reason="worker_scope"))
        return 2
    capture = Capture(sys.argv[1])
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, interrupt)
    ready = False
    reason = None
    try:
        emit(capture.start())
        ready = True
        try:
            capture.wait()
        except Fault as err:
            reason = str(err)
        capture.finish()
    except Exception as err:
        reason = str(err) if isinstance(err, Fault) else type(err).__name__
    finally:
        for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, signal.SIG_IGN)
        try:
            capture.close()
        except Exception:
            reason = "cleanup"
    if not ready:
        emit(dict(ready=False, reason=reason))
    capture.out.update(ok=reason is None, reason=reason)
    emit(capture.out)
    return 0 if reason is None else 1


if __name__ == "__main__":
    sys.exit(main())
