#!/usr/bin/env python3
"""Receive direct TCP probe markers on a dedicated private laboratory listener."""
import argparse
import datetime
import ipaddress
import json
from pathlib import Path
import re
import socket
import time

MARKER = re.compile(rb"[A-Za-z0-9._-]{1,120}\n")
LAB_RANGES = [ipaddress.ip_network(cidr) for cidr in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--duration", type=float, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not any(args.bind in network for network in LAB_RANGES):
        parser.error("bind must be an explicit private or loopback IPv4 address")
    if not 0 <= args.port <= 65535 or not 0 < args.duration <= 600:
        parser.error("port must be 0–65535 and duration must be in (0, 600] seconds")
    t0 = time.monotonic_ns()
    deadline = t0/1e9 + args.duration
    with args.out.open("x", encoding="utf-8") as journal, socket.socket() as listener:
        def record(event, **details):
            row = {"event": event, "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   "monotonic_ns_since_start": time.monotonic_ns()-t0, **details}
            journal.write(json.dumps(row)+"\n")
            journal.flush()

        listener.bind((str(args.bind), args.port))
        listener.listen(64)
        local = listener.getsockname()
        record("listening", local=local)
        while time.monotonic() < deadline:
            listener.settimeout(max(.001, deadline-time.monotonic()))
            try:
                connection, peer = listener.accept()
            except TimeoutError:
                break
            with connection:
                record("accepted", local=local, peer=peer)
                connection.settimeout(min(1, max(.001, deadline-time.monotonic())))
                try:
                    with connection.makefile("rb") as stream:
                        marker = stream.readline(121)
                except (TimeoutError, ConnectionError):
                    record("marker_unavailable", local=local, peer=peer)
                    continue
                if MARKER.fullmatch(marker):
                    record("marker_received", local=local, peer=peer, observation_id=marker[:-1].decode("ascii"))
                else:
                    record("marker_unavailable", local=local, peer=peer)
        record("listener_stopped", local=local)


if __name__ == "__main__":
    main()
