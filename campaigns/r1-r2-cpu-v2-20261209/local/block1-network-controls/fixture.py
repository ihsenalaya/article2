"""Loopback-only positive controls for the Block 1 network effect observer."""
import json
from pathlib import Path
import socket
import sys
import time

# Two ordinary unprivileged containers share the fixture Pod's loopback interface.
CASES = (
    ("connected-udp", socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1", 18081),
    ("udp-sendto", socket.AF_INET, socket.SOCK_DGRAM, "127.0.0.1", 18082),
    ("ipv6-tcp", socket.AF_INET6, socket.SOCK_STREAM, "::1", 18083),
)

def exercise(case, family, kind, address, port, receiver):
    ready = Path("/fixture") / (case + ".ready")
    payload = ("block1-positive-" + case).encode("ascii")
    with socket.socket(family, kind) as sock:
        sock.settimeout(8)
        if receiver:
            sock.bind((address, port))
            if kind == socket.SOCK_STREAM:
                sock.listen(1)
            ready.touch(exist_ok=False)
            if kind == socket.SOCK_DGRAM:
                data, peer = sock.recvfrom(1024)
            else:
                conn, peer = sock.accept()
                with conn:
                    conn.settimeout(8)
                    data = conn.makefile("rb").read(1024)
            return {"marker": data.decode("ascii"), "peer": peer, "matched": data == payload}
        deadline = time.monotonic() + 10
        while not ready.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("fixture listener readiness")
            time.sleep(0.05)
        if case == "udp-sendto":
            size = sock.sendto(payload, (address, port))
        else:
            sock.connect((address, port))
            sock.sendall(payload)
            size = len(payload)
        return {"bytes_sent": size, "matched": size == len(payload)}

if __name__ == "__main__":
    role, = sys.argv[1:]
    if role not in ("receiver", "sender"):
        raise ValueError(role)
    for case, family, kind, address, port in CASES:
        try:
            result = exercise(case, family, kind, address, port, role == "receiver")
        except (OSError, UnicodeError) as error:
            result = {"error": str(error), "matched": False}
        print(json.dumps({"role": role, "case": case, **result}), flush=True)
