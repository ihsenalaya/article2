"""One host read. Raw records are returned only over the pinned external channel."""
import base64,concurrent.futures,hashlib,json,sys,time,os,subprocess
from pathlib import Path
F=Path("/var/lib/runtimeguard-h0/act5")
H=Path("/opt/runtimeguard/h100")
MODEL=Path("/var/lib/runtimeguard-h0/qwen-a09a3545/model")
def need(ok):
    if not ok: raise ValueError("unbound sample")
def command(cmd,data=b""):
    return subprocess.run(cmd,check=True,input=data,capture_output=True,timeout=7).stdout
def read(command_args,data=b""):return json.loads(command(command_args,data))
def ident(p):
    s=p.stat()
    return [s.st_dev,s.st_ino,s.st_size,s.st_ctime_ns]
def inventory():
    return {p.name:ident(p) for p in MODEL.iterdir()}
def main():
    q=json.load(sys.stdin)
    w=F/q["uid"]
    h=json.loads((w/'seen').read_bytes())
    o=h["observed"]
    tls="/var/lib/rancher/k3s/server/tls/"
    phase=q['phase']
    need(phase in ("running","creating"))
    api=['k3s','kubectl','--request-timeout=5s','get']
    def observe():
        args=[str(H/'observe-assignment'),'--phase',phase,'--pod',q["pod"],'--uid',q["uid"],'--node',q["node"],
              '--namespace','rg-h0','--container','vllm','--ca',tls+'server-ca.crt','--client-cert',tls+'client-admin.crt','--client-key',tls+'client-admin.key']
        return read(args,json.dumps(h["state"]).encode() if phase=='creating' else b'')['observation']
    pid=Path("/proc")/str(o["pid"])
    observed=[o["pid"],o["process_start_ticks"],o["boot"],o["leaf"],o["container_id"]]
    def tip():
        vals=read(api+['runtimeplacementevidences','-n','aiops-system','-o','json'])['items']
        ts=[t for t in vals if t.get('status',{}).get('podUID')==q['uid']]
        if not ts:return None
        t,=ts
        spool=Path('/var/lib/runtime-guard-agent/h100-reports')/q['uid']
        reports={}
        seq=t["status"]["evidenceSequence"]
        for n in range(max(1,min(seq,q['after']+1)),seq+1):
            for part in ('prepared','published'):
                f=spool/('%020d.%s.json'%(n,part))
                if not f.exists():time.sleep(.03)
                reports[q['uid']+'/'+f.name]=base64.b64encode(f.read_bytes()).decode()
        return dict(tip=t,reports=reports)
    def maps():
        seen=read(['bpftool','-j','map','show'])
        def dump(name,rid):
            need([i['id'] for i in seen if i.get('name')==name]==[rid])
            return read(['bpftool','-j','map','dump','id',str(rid)])
        return {name:dump(name,rid) for name,rid in q["maps"].items()}
    def hooks():
        links={v['prog_id'] for v in read(['bpftool','-j','link','show']) if 'prog_id' in v}
        return sorted(i['name'] for i in read(['bpftool','-j','prog','show']) if i['type']=='lsm' and i['id'] in links)
    def mount():
        need(inventory()==json.loads((F/"model-stat").read_bytes()))
        cfg=json.loads((Path(h['state']['bundle'])/'config.json').read_bytes())
        need(cfg["annotations"]["io.kubernetes.cri.sandbox-uid"]==q['uid'])
        for dst,source in [('/models/Qwen2.5-7B-Instruct',MODEL),('/opt/rg-verified',F/'verified'),('/opt/rg-dispatch.py',H/'dispatch.py'),('/run/rg-session',Path('/run/rg-h0/launch'))]:
            x,=[m for m in cfg["mounts"] if m["destination"]==dst]
            need(Path(x["source"])==source and "ro" in x["options"])
            if phase=="running":
                dest=pid/'root'/dst.lstrip('/')
                need(ident(dest)==ident(source) and os.statvfs(dest).f_flag & os.ST_RDONLY)
        return hashlib.sha256((Path(h['state']['bundle'])/'config.json').read_bytes()).hexdigest()
    jobs=dict(ob=observe,maps=maps,hooks=hooks,mount=mount,
        agent=lambda:read(api+['pods','-n','aiops-system','-l','app.kubernetes.io/name=h0-agent','-o','json'])['items'],
        policies=lambda:read(api+['runtimesecuritypolicies','-n','rg-h0','-o','json'])['items'],chain=tip)
    if q.get("initial"):jobs={"ob":observe,"mount":mount}
    with concurrent.futures.ThreadPoolExecutor(7) as pool:
        out={k:v.result() for k,v in {k:pool.submit(f) for k,f in jobs.items()}.items()}
    x=out['ob']
    need(observed==[x['PID'],x['StartTicks'],x['Boot'],int(x['Cgroup']),x['ContainerID']])
    out.update(utc=time.time(),lsms=Path('/sys/kernel/security/lsm').read_text().strip().split(","),
               btf=Path('/sys/kernel/btf/vmlinux').is_file(),hub=(w/'oci-released').is_file())
    print(json.dumps(out,separators=(',',':')))
if __name__=="__main__":main()
