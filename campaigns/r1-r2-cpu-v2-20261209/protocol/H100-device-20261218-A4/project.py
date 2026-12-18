"""Private projection. Requires original commissioning ledger, OCI archive and verifier."""
import sys, json, datetime, tarfile, subprocess, base64, hashlib
from pathlib import Path
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here.parent/"H100-activation-20261218-A3"),str(here.parent/"H100-activation-20261218-A4")]
from redact import need,one,read,sha,tag,fingerprint
from reports import validate
def timeline(w,exe):
    uid=read(w/"pod-record")["uid"]
    area=base64.b64decode(read(w/"bundle")["TPM"]["Public"],validate=True)
    ref=read(w/"external")
    point=(b"\x04"+area[-66:-34]+area[-32:]).hex()
    need("000b"+sha(area)==ref["KeyName"])
    folder=w/"archive"/uid
    tip,=[t for t in read(w/"tail")["items"] if t.get("status",{}).get("podUID")==uid]
    items=[]; rows=[]
    for f in sorted(folder.glob("*.published.json")):
        x=read(f);s=x["status"];items.append(x)
        stem=f.name.split(".")[0]
        before=folder/(stem+".prepared.json")
        need(all(read(before)[k]==x[k] for k in ["spec","status"]))
        at=int(datetime.datetime.fromisoformat(s["signature"]["issuedAt"]).timestamp())
        result=subprocess.run([exe,"-evidence-file",f,"-policy-file",w/"active","-p256-public-hex",point,
            "-trust-binding-sha256",ref["Binding"],"-max-age","15s","-now-unix",str(at)],capture_output=True,timeout=8)
        verdict=json.loads(result.stdout)
        checks={q["name"]:q["passed"] for q in verdict["checks"]}
        need(checks["signature"] and checks["signature-algorithm"])
        flag=folder/(stem+".verified")
        receipt=read(flag) if flag.exists() else None
        if receipt:
            need(receipt["raw"]==fingerprint(f) and receipt["valid"] and result.returncode==0)
            need(receipt["authorized_and_compliant"]==verdict["authorized_and_compliant"])
        rows.append(dict(n=s["evidenceSequence"],at=s["signature"]["issuedAt"],authorization=s["authorizationState"],
            conformance=s["conformance"],signature=checks["signature"],valid_at_issuance=verdict["valid"],
            failed_at_issuance=[k for k,v in checks.items() if not v],live_verified=bool(receipt),
            live_age_s=receipt["freshness_seconds"] if receipt else None,
            live_approved=receipt["authorized_and_compliant"] if receipt else None,
            previous=s.get("previousEvidenceDigest",""),digest=s["signature"]["payloadDigest"],
            prepared=fingerprint(before),published=fingerprint(f)))
    need(items[-1]["status"]==tip["status"] and len(list(folder.glob("*.prepared.json")))==len(items))
    validate(items,uid,read(w/"observation")["Cgroup"],items[0]["status"]["monitorEpoch"],ref["Binding"],tip["status"]["evidenceSequence"])
    return rows
def project(d,exe,oci):
    events=[json.loads(line) for line in (d/"events.jsonl").read_text().splitlines()]
    off=events[-1];need(off["event"]=="off")
    identity=read(d/"archive-opened-identity")
    need(identity==read(d/"archive-closed-identity"))
    need(not read(d/"archive-closed-workloads.json")["items"])
    for stage in ("opened","closed"):
        for key in identity["maps"]:
            need(read(d/("archive-"+stage+"-"+key+".json"))==[])
    traces=[];label="initial"
    for ev in events:
        if ev["event"]=="pair-start":label="early"
        if ev["event"]=="batch-start":label="batch"
        if ev["event"]!="begin":continue
        w=d/ev["name"]
        x=one(w)
        need(read(w/"map-pins")==identity)
        x.update(collector=label,begin_utc=ev["at"],chain=timeline(w,exe),
          removal=[{k:len(v) for k,v in read(f).items()} for f in sorted(w.glob("removed-*.json"))])
        x["private_sha256"].update({f.name:fingerprint(f) for f in [w/"tail",w/"map-pins",*w.glob("removed-*.json")]})
        traces.append(x)
    need({x["control"] for x in traces}=={w.name for w in d.glob("*-*") if (w/"manifest").exists()})
    attached={v["prog_id"] for v in read(d/"archive-closed-links.json") if "prog_id" in v}
    hooks=sorted(p["name"] for p in read(d/"archive-closed-prog.json") if p["type"]=="lsm" and p["id"] in attached)
    with tarfile.open(oci) as archive:
        raw=archive.extractfile("index.json").read()
        idx="sha256:"+sha(raw)
        digest,={v["digest"] for v in json.loads(raw)["manifests"]}
    software={}
    for pod in read(d/"archive-closed-pods.json")["items"]:
        st,=pod["status"]["containerStatuses"];name=st["name"]
        raw=(d/("archive-closed-exe-"+name+".out")).read_text()
        need(st["containerID"].split("://")[1] in raw and st["ready"])
        software[name]=dict(image=pod["spec"]["containers"][0]["image"],observed=st["imageID"].split("@")[-1],
            executable=raw.split()[0],restarts=st["restartCount"])
    need(software["agent"]["observed"]==idx and software["agent"]["image"].endswith("@"+digest))
    return dict(stage="A4-device",base_source="ee6837b9027343832b3148c9912f14009aa3cbea",controls=traces,
        software=software,agent_archive_sha256=fingerprint(oci),hooks=hooks,constant_identity_sha256=fingerprint(d/"archive-opened-identity"),
        maps=identity["maps"],final={k:len(read(d/("archive-closed-"+k+".json"))) for k in identity["maps"]},
        confirmed=read(d/"view.json"),started=events[0]["at"],off=off["at"],seconds=off["seconds"],compute_usd=off["computeUSD"],
        hourly_usd=read(d/"lease.json")["per_hour"],return_codes={f.stem:int(f.read_text()) for f in d.glob("*.rc")},
        private_sha256={f.name:fingerprint(f) for f in [d/"events.jsonl",d/"view.json",d/"pair-withhold.err",d/"step-grant.err",
           d/"sources.sha256",d/"guard-active.json",d/"lease.json",*d.glob("archive-closed-*"),*d.glob("archive-opened-*")]},
        recorded_sources={e["event"]:e["source"] for e in events if e["event"] in ["batch-start","pair-start"]})
if __name__=="__main__":
    print(json.dumps(project(*map(Path,sys.argv[1:])),indent=2,sort_keys=True))
