"""A single real, in-memory OpenBao Transit instance per local rehearsal."""
from contextlib import contextmanager
import base64
import http.client
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from owner import wire, decode, check, save

class Client(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(8)
        self.sock.connect(self.address)

@contextmanager
def transit(bao):
    with tempfile.TemporaryDirectory(prefix="p1-", dir="/tmp") as name:
        w = Path(name)
        addr = w / "transit.sock"
        cfg = dict(ui=False, disable_clustering=True, api_addr="http://127.0.0.1:8200",
                   listener={"unix":{"address":str(addr),"socket_mode":"0600","tls_disable":True}},
                   storage={"inmem":{"disable_clustering":True}})
        save(w/"config.json", cfg)
        token = None
        def call(method, endpoint, data=None):
            client = Client("localhost")
            client.address = str(addr)
            try:
                headers = {"Content-Type":"application/json"}
                if token:
                    headers["X-Vault-Token"] = token
                client.request(method, "/v1/"+endpoint, None if data is None else wire(data), headers)
                result = client.getresponse()
                raw = result.read()
                check(result.status in (200,204), "OpenBao status " + str(result.status))
                return decode(raw) if raw else {}
            finally:
                client.close()
        with open(w/"server.log","xb") as log:
            proc = subprocess.Popen([bao,"server","-config=config.json"], cwd=w, umask=0o177,
                                    env={"HOME":str(w),"PATH":"/usr/bin:/bin"}, stdout=log, stderr=log)
            try:
                for _ in range(120):
                    if addr.exists() or proc.poll() is not None:
                        break
                    time.sleep(.1)
                if addr.exists():
                    addr.chmod(0o600)
                check(addr.exists() and (addr.stat().st_mode & 0o777) == 0o600, "private Transit socket")
                init = call("PUT","sys/init",dict(secret_shares=1,secret_threshold=1))
                call("PUT","sys/unseal",dict(key=init["keys"][0]))
                token = init["root_token"]
                call("POST","sys/mounts/transit",dict(type="transit"))
                call("POST","transit/keys/decision",dict(type="ed25519",exportable=False,allow_plaintext_backup=False))
                call("PUT","sys/policies/acl/p1",dict(policy='path "transit/sign/decision" { capabilities = ["update"] }' +
                    '\npath "transit/keys/decision" { capabilities = ["read"] }'))
                token = call("POST","auth/token/create",dict(policies=["p1"],no_default_policy=True,ttl="20m"))["auth"]["client_token"]
                del init
                info = call("GET","transit/keys/decision")["data"]
                check(info["type"]=="ed25519" and info["exportable"] is False and
                      info["allow_plaintext_backup"] is False and info["latest_version"] == 1, "key custody")
                yield call, base64.b64decode(info["keys"]["1"]["public_key"], validate=True).hex()
            finally:
                proc.terminate()
                try:
                    proc.wait(8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
