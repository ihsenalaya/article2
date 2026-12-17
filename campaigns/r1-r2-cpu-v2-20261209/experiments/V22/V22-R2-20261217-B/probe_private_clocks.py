#!/usr/bin/env python3
"""Measure timestamp brackets with request and response timestamps on the Azure private subnet.

R copy of campaigns/.../scripts/probe_private_clocks.py: the only change is the responder lifetime (85 s -> 235 s)."""
import argparse
import ipaddress
import json
import secrets
import socket
import time

SUBNET = ipaddress.ip_network("10.44.1.0/24")
PILOT = "10.44.1.30"


def read_clock():
    return {"realtime_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns()}


def listen(bind, nonce):
    if bind == PILOT:
        raise ValueError("the clock responder must be separate from the pilot clock")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind((bind, 0))
        print(json.dumps({"port": receiver.getsockname()[1]}), flush=True)
        deadline = time.monotonic() + 235   # R slots last about 160 s; the campaign script stops after 85 s
        while time.monotonic() < deadline:
            receiver.settimeout(max(0.001, deadline - time.monotonic()))
            try:
                payload, source = receiver.recvfrom(1024)
            except TimeoutError:
                break
            received = read_clock()
            if source[0] != PILOT:
                continue
            try:
                request = json.loads(payload)
            except ValueError:
                continue
            if request.get("nonce") != nonce:
                continue
            reply = {"nonce": nonce, "request_id": request["request_id"], "t2": received,
                     "t3": read_clock()}
            receiver.sendto(json.dumps(reply).encode(), source)


def measure(target, port, nonce):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((PILOT, 0))
        probe.connect((target, port))
        probe.settimeout(0.4)
        for index in range(24):
            request_id = secrets.token_hex(4)
            payload = json.dumps({"nonce": nonce, "request_id": request_id}).encode()
            t1 = read_clock()
            probe.send(payload)
            try:
                raw = probe.recv(1024)
            except TimeoutError:
                print(json.dumps({"target": target, "sample": index, "status": "timeout"}))
            else:
                t4 = read_clock()
                reply = json.loads(raw)
                if (reply["nonce"], reply["request_id"]) != (nonce, request_id):
                    raise ValueError("received a timestamp for a different request")
                print(json.dumps({"target": target, "sample": index, "status": "observed",
                                  "t1": t1, "t2": reply["t2"], "t3": reply["t3"], "t4": t4}))
            time.sleep(0.025)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--nonce", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--listen", action="store_true")
    mode.add_argument("--port", type=int)
    args = parser.parse_args()
    if args.address not in SUBNET or not args.nonce:
        parser.error("requires a scoped campaign subnet address and probe nonce")
    if args.listen:
        listen(str(args.address), args.nonce)
    elif not 0 < args.port <= 65535:
        parser.error("invalid private responder port")
    else:
        measure(str(args.address), args.port, args.nonce)


if __name__ == "__main__":
    main()
