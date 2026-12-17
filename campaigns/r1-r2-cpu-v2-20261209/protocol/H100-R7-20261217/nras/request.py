"""Opt-in historical replay to NVIDIA NRAS. No model or cloud control API."""
import base64, hashlib, json, os, re, subprocess, sys, time
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, HTTPRedirectHandler

ORIGIN = "https://nras.attestation.nvidia.com"
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise ValueError("unexpected JWKS redirect")

def need(ok):
    if not ok: raise ValueError("invalid private replay inputs")

def request(binary,libdir,source,summary,dest):
    os.umask(0o077)
    need(binary.is_absolute() and libdir.is_absolute() and dest.is_absolute())
    need(source.stat().st_size<=1<<20)
    record,=json.loads(source.read_bytes())
    need(set(record)=={"arch","nonce","evidence","certificate"} and record["arch"]=="HOPPER")
    need(re.fullmatch("[0-9a-f]{64}",record["nonce"]))
    report=base64.b64decode(record["evidence"],validate=True)
    need(report[4:36].hex()==record["nonce"])
    need(hashlib.sha256(report).hexdigest()==json.loads(summary.read_bytes())["report_sha256"])
    secret=os.environ["NV_ATTESTATION_SERVICE_KEY"]
    need(secret and not any(ch.isspace() for ch in secret))
    dest.mkdir(mode=0o700,exist_ok=False)
    snapshot=dest/"captured.json"
    snapshot.write_text(json.dumps([record]))
    url=ORIGIN+"/.well-known/jwks.json"
    with build_opener(ProxyHandler({}),NoRedirect()).open(url,timeout=15) as result:
        need(result.url==url)
        body=result.read((1<<20)+1)
        need(len(body)<=1<<20 and json.loads(body)["keys"])
        (dest/"jwks.json").write_bytes(body)
    env=dict(PATH="/usr/bin:/bin",HOME=str(dest),LD_LIBRARY_PATH=str(libdir),NV_ATTESTATION_SERVICE_KEY=secret)
    sent=time.time()
    p=subprocess.run([str(binary),"--format","json","attest","--device","gpu",
                      "--verifier","remote","--nras-url",ORIGIN,"--nonce",record["nonce"],
                      "--gpu-evidence-source","file","--gpu-evidence-file",str(snapshot)],
                     env=env,capture_output=True,timeout=60)
    received=time.time()
    (dest/"timing.json").write_text(json.dumps(dict(sent=sent,received=received,exit=p.returncode)))
    need(secret.encode() not in p.stdout and len(p.stdout)<=1<<20)
    (dest/"response.json").write_bytes(p.stdout)
    need(p.returncode==0 and json.loads(p.stdout)["result_code"]==0)
    print("Remote historical appraisal returned 0. Verify both signatures separately.")

if __name__=="__main__":
    try:request(*map(Path,sys.argv[1:]))
    except Exception as exc:
        print("Request failed",type(exc).__name__,file=sys.stderr)
        sys.exit(1)
