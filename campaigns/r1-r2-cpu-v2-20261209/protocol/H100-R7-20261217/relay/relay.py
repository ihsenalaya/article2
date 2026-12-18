#!/usr/bin/python3 -I
"""H0 host transport only. No signing key, default permit or cloud operations."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = Path("/opt/runtimeguard/h100")
SOCK = Path("/run/runtimeguard/h100-verifier.sock")
DOMAIN = b"RuntimeGuard/H100/OCI/v1\0"
LIMIT = 65536


def need(ok, what):
    if not ok:
        raise ValueError(what)


def wire(x):
    return json.dumps(x, separators=(",", ":"), sort_keys=True, allow_nan=False).encode()


def decode(raw):
    obj = json.loads(raw)
    need(type(obj) is dict and wire(obj) == raw, "noncanonical or duplicate fields")
    return obj


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def guarded(path, private=False):
    need(path.is_absolute() and path.resolve() == path, "path alias")
    for item in (path, *path.parents):
        st = item.stat()
        need(st.st_uid == 0 and not st.st_mode & 0o022, "unsafe path")
    if private:
        need(path.is_file() and not path.stat().st_mode & 0o077, "client key permissions")
    return path


def tls(ca, cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(ca))
    ctx.load_cert_chain(str(cert), str(key), password=b"")
    return ctx


def remaining(end):
    left = end - time.monotonic()
    need(left > 0, "time budget exhausted")
    return left


def frame(conn, end):
    buf = bytearray()
    while len(buf) < LIMIT:
        conn.settimeout(remaining(end))
        chunk = conn.recv(min(4096, LIMIT - len(buf)))
        need(chunk, "incomplete frame")
        buf.extend(chunk)
        if b"\n" in chunk:
            need(buf[-1:] == b"\n" and buf.count(b"\n") == 1, "bad framing")
            return decode(bytes(buf[:-1]))
    raise ValueError("oversized frame")


def observe(ob):
    need(set(ob) == {"pid", "boot", "process_start_ticks", "container_id", "leaf"}, "fields")
    pid, cid = ob["pid"], ob["container_id"]
    need(all(type(ob[k]) is int and ob[k] > 0 for k in ("pid", "process_start_ticks", "leaf"))
         and re.fullmatch("[a-f0-9]{64}", cid), "invalid observation")
    proc = Path("/proc") / str(pid)

    def ticks():
        return int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])

    need(Path("/proc/sys/kernel/random/boot_id").read_text().strip() == ob["boot"]
         and ticks() == ob["process_start_ticks"], "boot or PID drift")
    row = (proc / "cgroup").read_text().strip()
    need(row.startswith("0::/") and "\n" not in row, "not unified")
    leaf = Path("/sys/fs/cgroup") / row[4:]
    need(leaf.resolve() == leaf and leaf.name in (cid, f"cri-containerd-{cid}.scope")
         and leaf.stat().st_ino == ob["leaf"] and str(pid) in (leaf / "cgroup.procs").read_text().split()
         and ticks() == ob["process_start_ticks"], "wrong cgroup")


def endpoint(cfg):
    ip = ipaddress.IPv4Address(cfg["address"])
    need(any(ip in ipaddress.ip_network(net) for net in
             ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")), "private IPv4 only")
    need(type(cfg["port"]) is int and 1 <= cfg["port"] <= 65535
         and re.fullmatch("[0-9a-f]{64}", cfg["server_cert_sha256"]), "endpoint pin")
    return (str(ip), cfg["port"])


def forward(cfg, context, req, end):
    address = endpoint(cfg)
    # No DNS, proxies, HTTP redirects or ambient CA store.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(remaining(end))
        raw.connect(address)
        raw.settimeout(remaining(end))
        with context.wrap_socket(raw, server_hostname=cfg["server_name"]) as upstream:
            need(digest(upstream.getpeercert(binary_form=True)) == cfg["server_cert_sha256"],
                 "external verifier certificate drift")
            upstream.settimeout(remaining(end))
            upstream.sendall(wire(req) + b"\n")
            return frame(upstream, end)


def peer(conn):
    pid, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    need(pid > 0 and uid == 0, "unauthorized hook")
    return pid


class Transaction:
    """One OCI hook, one release sequence, no reconnect after a failed frame."""
    def __init__(self, pin, cfg, context):
        need(pin["action"] in ("H0-transformers", "H0-vllm", "H0-device-positive", "H0-device-negative")
             and pin["session"] and pin["deadline"] > time.time(), "closed or non-H0 session")
        self.pin, self.cfg, self.context = pin, cfg, context
        self.key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin["release_key"]))
        self.start = time.monotonic()
        self.end = self.start + min(40, pin["deadline"] - time.time())
        self.before = None
        self.stage = "prepare"

    def exchange(self, conn, pid):
        stage, self.stage = self.stage, None
        need(stage, "already consumed")
        req = frame(conn, self.end)
        need(set(req) == {"session", "stage", "previous", "nonce", "observed"}
             and req["session"] == self.pin["session"] and req["stage"] == stage
             and re.fullmatch("[a-f0-9]{64}", req["nonce"]), "request mismatch")
        if stage == "prepare":
            need(req["previous"] is None, "invalid initial link")
        else:
            need((pid, wire(req["observed"]), req["nonce"], req["previous"]) == self.before,
                 "hook identity or previous release changed")
        observe(req["observed"])
        need(time.time() < self.pin["deadline"], "past deadline")
        reply = forward(self.cfg, self.context, req, self.end)
        need(set(reply) == {"body", "signature"}, "bad envelope")
        b = reply["body"]
        self.key.verify(bytes.fromhex(reply["signature"]), DOMAIN + wire(b))
        observe(req["observed"])
        now = time.time()
        need(wire(b["request"]) == wire(req) and b["action"] == self.pin["action"]
             and type(b["issued"]) is int and type(b["expires"]) is int
             and 0 <= now - b["issued"] <= 15
             and now < b["expires"] <= min(self.pin["deadline"], b["issued"] + 15), "stale or foreign")
        # R5 checks all evidence fields, including T, maps, policy, keys and nonce use.
        # This process has no release key and never synthesizes or edits a reply.
        if stage == "prepare":
            self.before = (pid, wire(req["observed"]), req["nonce"], digest(wire(reply)))
            self.stage = "confirm"
            self.end = min(self.end, time.monotonic() + b["expires"] - now)
        conn.settimeout(remaining(self.end))
        conn.sendall(wire(reply) + b"\n")


def once():
    need(os.geteuid() == 0, "requires protected host context")
    os.umask(0o077)
    cfg = json.loads(guarded(BASE / "relay.json").read_bytes(),
                     object_pairs_hook=unique)
    pin = json.loads(guarded(BASE / "host.json").read_bytes(),
                     object_pairs_hook=unique)
    endpoint(cfg)
    ctx = tls(guarded(BASE / "controller-ca.pem"), guarded(BASE / "relay.pem"),
              guarded(BASE / "relay.key", private=True))
    guarded(SOCK.parent)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(SOCK))
        try:
            listener.listen(1)
            listener.settimeout(min(60, pin["deadline"] - time.time()))
            conn, _ = listener.accept()
            with conn:
                tx = Transaction(pin, cfg, ctx)
                tx.exchange(conn, peer(conn))
            listener.settimeout(remaining(tx.end))
            conn, _ = listener.accept()
            with conn:
                tx.exchange(conn, peer(conn))
        finally:
            SOCK.unlink()


def unique(pairs):
    need(len(dict(pairs)) == len(pairs), "duplicate configuration")
    return dict(pairs)


if __name__ == "__main__":
    try:
        once()
    except Exception as exc:
        print("H0 relay stopped:", type(exc).__name__, file=sys.stderr)
        sys.exit(75)
