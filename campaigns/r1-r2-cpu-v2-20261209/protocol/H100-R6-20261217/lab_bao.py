"""Disposable OpenBao integration over a local Unix socket. No dev token or remote endpoint."""
import base64,contextlib,hashlib,http.client,json,os,shutil,socket,subprocess,tarfile,time
from pathlib import Path

HERE=Path(__file__).resolve().parent
BASE=HERE.parent/"H100-R3-20261217"

def check(ok,why):
    if not ok: raise ValueError(why)

def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024**2),b""):h.update(chunk)
    return h.hexdigest()

def binaries(assets,work):
    names=["openbao_2.7.3_linux_amd64.tar.gz","opa_linux_amd64_static"]
    hashes={x["path"]:x["sha256"] for x in json.loads((BASE/"inputs.json").read_bytes())["downloads"]}
    for name in names:
        check(digest(assets/name)==hashes[name],"service digest mismatch")
    with tarfile.open(assets/names[0],"r:gz") as archive:
        exe=archive.getmember("bao")
        check(exe.isfile() and 0<exe.size<400*1024**2,"unexpected archive")
        with archive.extractfile(exe) as f,(work/"bao").open("xb") as out:
            shutil.copyfileobj(f,out)
        (work/"bao").chmod(0o700)
    # Copy before running to prevent a later change to the external path.
    shutil.copyfile(assets/names[1],work/"opa")
    check(digest(work/"opa")==hashes[names[1]],"OPA drift")
    (work/"opa").chmod(0o700)
    return {n:hashes[n] for n in names}

def environment(work):
    return dict(PATH="/usr/bin:/bin",HOME=str(work),LANG="C.UTF-8",GOMAXPROCS="1",GOMEMLIMIT="64MiB",
                CHECKPOINT_DISABLE="1",OPA_TELEMETRY_SERVICE_URL="",BAO_DISABLE_MLOCK="true",
                PYTHONDONTWRITEBYTECODE="1")

class LocalHTTP(http.client.HTTPConnection):
    def __init__(self,path):
        super().__init__("localhost",timeout=6)
        self.path=path
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.path))

class Transit:
    def __init__(self,path):
        self.path=path
        self.token=None
    def api(self,method,endpoint,payload=None,expected=(200,204)):
        headers={"Content-Type":"application/json"}
        if self.token:headers["X-Vault-Token"]=self.token
        conn=LocalHTTP(self.path)
        try:
            conn.request(method,"/v1/"+endpoint,None if payload is None else json.dumps(payload),headers)
            res=conn.getresponse()
            body=res.read(1024**2)
            check(res.status in expected,"OpenBao "+endpoint+" HTTP "+str(res.status))
            return json.loads(body) if body else {}
        finally:conn.close()
    def configure(self):
        init=self.api("PUT","sys/init",{"secret_shares":1,"secret_threshold":1})
        unseal=self.api("PUT","sys/unseal",{"key":init["keys"][0]})
        check(not unseal["sealed"],"sealed")
        self.token=init["root_token"]
        self.api("POST","sys/mounts/transit",dict(type="transit"))
        self.api("POST","transit/keys/decision",dict(type="ed25519",exportable=False,allow_plaintext_backup=False))
        self.api("PUT","sys/policies/acl/lab-sign",dict(policy=(
            'path "transit/sign/decision" { capabilities = ["update"] }' +"\n"+
            'path "transit/keys/decision" { capabilities = ["read"] }')))
        token=self.api("POST","auth/token/create",dict(policies=["lab-sign"],no_default_policy=True,ttl="3m"))
        self.token=token["auth"]["client_token"]
        data=self.api("GET","transit/keys/decision")["data"]
        check(data["type"]=="ed25519" and not data["exportable"] and data["latest_version"]==1,"wrong key profile")
        pub=base64.b64decode(data["keys"]["1"]["public_key"],validate=True)
        check(len(pub)==32,"Ed25519 pin")
        self.public=pub.hex()
        self.api("POST","transit/keys/decision/rotate",{},expected=(403,))
        self.api("GET","transit/export/signing-key/decision",expected=(403,))
    def sign(self,request):
        check(request["key_version"]==1,"wrong request pin")
        result=self.api("POST","transit/sign/decision",request)
        return {"data":{"signature":result["data"]["signature"]}}

@contextlib.contextmanager
def ephemeral(work):
    check(work.is_absolute() and work.stat().st_mode & 0o077==0,"private work directory required")
    endpoint=work/"transit.sock"
    cfg=dict(ui=False,disable_clustering=True,api_addr="http://127.0.0.1:8200",
         listener={"unix":{"address":str(endpoint),"socket_mode":"0600","tls_disable":True}},
         storage={"inmem":{"disable_clustering":True}})
    (work/"server.json").write_text(json.dumps(cfg))
    with (work/"service.log").open("xb") as log:
        proc=subprocess.Popen([str(work/"bao"),"server","-config="+str(work/"server.json")],
            cwd=work,env=environment(work),stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
        try:
            client=Transit(endpoint)
            for _ in range(120):
                check(proc.poll() is None,"private service failed to start")
                if endpoint.exists():
                    try:
                        client.api("GET","sys/init")
                        break
                    except OSError:pass
                time.sleep(.05)
            else:raise TimeoutError("service startup")
            check(endpoint.is_socket() and endpoint.stat().st_mode&0o077==0,"insecure socket mode")
            client.configure()
            yield client
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(6)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(3)
