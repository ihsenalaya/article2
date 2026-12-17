"""Linux CPU-only process boundary exercise. No deployment, CUDA or key service.
The real SO_PEERCRED PID and boot are used with a synthetic GPU leaf and TPM proof.
The host production socket and release keys are never read.
"""
import hashlib,json,os,socket,sqlite3,struct,subprocess,sys,time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lab_bao import HERE,check,environment
sys.path.insert(0,str(HERE.parent/"H100-R5-20261217"))
import preflight,continuity,integration,startup,run,audit
from startup import wire

def identity(pid,leaf):
    start=Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].split()[19]
    return dict(pid=pid,process_start_ticks=int(start),container_id="f"*64,container_name="vllm",
                session="local-cpu-fixture",boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                leaf=leaf)

def peer(s):
    return struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))

def client():
    # The unprivileged user owns a private temporary directory. The kernel
    # supplies both endpoint PIDs. Production startup requires UID 0 instead.
    pin=audit.load(sys.stdin.buffer.readline(4096))
    def ask(req,timeout):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
            s.settimeout(min(timeout,4))
            s.connect("verifier.sock")
            check(peer(s)[:2]==(os.getppid(),os.getuid()),"unexpected verifier")
            s.sendall(wire(req)+b"\n")
            data=s.makefile("rb").readline(65537)
            check(data.endswith(b"\n") and len(data)<65537,"missing reply")
            return audit.load(data)
    try:
        startup.wait_for_release(pin,lambda:identity(os.getpid(),pin["leaf"]),ask)
    except Exception:
        return 75
    # First instruction of the separate, harmless CPU application after exec.
    marker="import json,os,time;print(json.dumps([os.getpid(),time.monotonic_ns(),sum(range(1001))]))"
    os.execv(sys.executable,[sys.executable,"-I","-B","-c",marker])

def burn(db,session,nonce):
    # The consumed row survives verifier reconnects and failed deliveries.
    with sqlite3.connect(db,timeout=1) as c:
        c.execute("PRAGMA synchronous=FULL")
        c.execute("CREATE TABLE IF NOT EXISTS used(session TEXT, nonce TEXT, PRIMARY KEY(session,nonce))")
        c.execute("INSERT INTO used VALUES(?,?)",(session,nonce))

def send_pair(work,case):
    arm="withhold" if case=="target_absent" else "grant"
    issuer,release=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    now=int(time.time())
    _,pin=run.prepare(arm,now)
    sample=integration.sample(work,arm,pin)
    leaf=pin["leaf"]
    trace=sample["policy"]["spec"]["derivation"]
    pub=(work/"public").read_text()
    host=dict(action="H0-vllm",uid=leaf["UID"],model=leaf["ModelDigest"],image=leaf["ImageDigest"].split("@sha256:")[1],
        leaf=leaf["Cgroup"],release_key=integration.public(release),assignment_key=integration.public(issuer),
        decision_key=pub,session="local-cpu-fixture",deadline=now+15)
    proof=dict(Binding="a"*64,Challenge="c"*64,Evidence="b"*64,Session=host["session"],
               KeyName="000b"+"a"*64,Assignment=leaf["AssignmentSHA256"])
    db=work/"used.sqlite"
    server=work/"verifier.sock"
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        listener.bind(str(server))
        listener.settimeout(6)
        listener.listen(1)
        p=subprocess.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"client"],
                cwd=work,env=environment(work),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            p.stdin.write(wire(host)+b"\n")
            p.stdin.close()
            observed=identity(p.pid,host["leaf"])
            data=dict(Session=host["session"],Boot=observed["boot"],Name="vllm",Container=observed["container_id"],
                Binding=proof["Binding"],Decision=trace["decisionHash"],Policy=trace["policyHash"],PID=p.pid,
                Evidence=proof["Evidence"],Challenge=proof["Challenge"],KeyName=proof["KeyName"],
                Issued=now,Expires=now+15,Leaf=leaf)
            permit=integration.envelope(issuer,data)
            previous=None
            signed=[]
            reason=None
            for stage in ("prepare","confirm"):
                with listener.accept()[0] as s:
                    s.settimeout(4)
                    check(peer(s)[:2]==(p.pid,os.getuid()),"caller identity")
                    req=audit.load(s.makefile("rb").readline(65536))
                    check(req["observed"]==identity(p.pid,host["leaf"])==observed and req["stage"]==stage
                        and req["previous"]==previous and req["session"]==host["session"],"session continuity")
                    if stage=="prepare":
                        nonce=req["nonce"]
                    else:
                        check(nonce==req["nonce"],"challenge continuity")
                        if case=="disconnect":
                            reason="disconnect"
                            break
                        if case=="policy_drift":
                            sample["policy"]["spec"]["fileAccess"]["allowedPathPrefixes"].append("/tmp/change")
                        if case=="wrong_key_name":proof["KeyName"]="000b"+"9"*64
                    try:
                        binding=continuity.correlate(permit,host["assignment_key"],observed,pin,pub,proof,sample,int(time.time()))
                    except ValueError as ex:
                        expected={"policy_drift":"D/P mismatch","wrong_key_name":"unrelated platform evidence"}
                        check(stage=="confirm" and str(ex)==expected.get(case),"unexpected policy rejection")
                        reason=case
                        break
                    if "/dev/nvidia0" not in sample["paths"]:
                        reason="target_absent"
                        break
                    if stage=="confirm":
                        if case=="replay":burn(db,host["session"],nonce)
                        try:burn(db,host["session"],nonce)
                        except sqlite3.IntegrityError:
                            reason="replay"
                            break
                    # Synthetic hardware flags intentionally exercise the offline
                    # receiver with throwaway keys confined to this process.
                    binding["maps"]=hashlib.sha256((work/(arm+".plan")).read_bytes()).hexdigest()
                    body=dict(binding=binding,request=req,action=host["action"],issued=now,expires=now+15,
                        assignment_key=host["assignment_key"],decision_key=pub,nonce_consumed=stage=="confirm")
                    for k in ("provisional_deny","signed_d","verified_p","effective_enforce","map_readback",
                            "agent_live","tpm_certified","assignment_verified","protected_shutdown","immutable_model",
                            "cc_on","attestation_fresh","no_loss","native_hooks"):body[k]=True
                    bad=stage=="confirm" and case in ("agent_lost","bad_signature","map_change")
                    if bad:
                        reason=case
                        if case=="agent_lost":body["agent_live"]=False
                        if case=="map_change":body["binding"]["maps"]="0"*64
                    reply=dict(body=body,signature=release.sign(startup.DOMAIN+wire(body)).hex())
                    if bad and case=="bad_signature":reply["signature"]="0"*128
                    previous=hashlib.sha256(wire(reply)).hexdigest()
                    signed.append(time.monotonic_ns())
                    s.sendall(wire(reply)+b"\n")
            rc=p.wait(timeout=6)
            result=p.stdout.read(1024)
            if case=="valid":
                pid,executed,total=json.loads(result)
                check(pid==p.pid and total==500500 and len(signed)==2 and signed[0]<signed[1]<executed and rc==0,
                      "release did not precede the application")
                try:burn(db,host["session"],nonce)
                except sqlite3.IntegrityError:pass
                else:raise ValueError("duplicate confirmation")
                return dict(case=case,exit=rc,marker=True,prepare_ns=signed[0],confirm_ns=signed[1],
                    first_marker_ns=executed,nonce_reuse_rejected=True)
            check(reason==case and not result and rc==75,"unexplained or unsafe launch")
            return dict(case=case,exit=rc,marker=False)
        finally:
            if p.poll() is None:p.kill();p.wait()
            server.unlink(missing_ok=True)

def exercise(work):
    return [send_pair(work,c) for c in ("valid","target_absent","disconnect","policy_drift","wrong_key_name",
                                       "replay","agent_lost","bad_signature","map_change")]

if __name__=="__main__":
    if sys.argv[1:]!=["client"]:raise SystemExit(2)
    raise SystemExit(client())
