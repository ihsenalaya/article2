from device_control import *
def verify(stage):
 assert stage in ('opened','closed')
 def save(name,raw):
  target=d/('archive-'+stage+'-'+name)
  if target.exists():
   target=d/('archive-'+stage+'-'+name+'-'+str(time.time_ns()))
  saveb(target,raw)
 def raw(name,cmd):
  x=sh(cmd); save(name,x);return json.loads(x)
 info=collector.baseline(sh)
 tables=collector.read_tables(sh,info)
 save("identity",info)
 for n,t in tables.items():save(n+'.json',t)
 pods=raw("pods.json","k3s kubectl -n aiops-system get pods -o json")
 loads=raw("workloads.json","k3s kubectl -n rg-h0 get pods,runtimesecuritypolicies,aiplacementdecisions -o json")
 links=raw("links.json","bpftool -j link show")
 progs=raw("prog.json","bpftool -j prog show")
 maps=raw("maps.json","bpftool -j map show")
 save('agent.log',kub('-n aiops-system logs ds/h0-agent --tail=-1'))
 save('manager.log',kub('-n aiops-system logs deploy/h0-manager --tail=80'))
 ids={l.get("prog_id") for l in links}
 seen={i["name"] for i in progs if i["type"]=="lsm" and i["id"] in ids}
 require({"lsm_exec","lsm_file_open","lsm_connect"}<=seen,'live LSM')
 digest=local(repo/'build.json')
 images={'manager':local('../H0-ready-7101769f/guest/images.json')['manager']['image'],'agent':digest['image']}
 require(not loads["items"],'live workloads')
 for name in images:
  pod,=[j for j in pods["items"] if j["metadata"]["labels"].get("app.kubernetes.io/name")=="h0-"+name and not j['metadata'].get("deletionTimestamp")]
  st,=pod['status']['containerStatuses'];c,=pod['spec']['containers']
  require(st["ready"] and not st["restartCount"] and c["image"]==images[name] and c["env"][0]["value"]==digest['image'],'controller identity')
  ident=st["containerID"].split('://')[1]
  require(re.fullmatch('[a-f0-9]{64}',ident),'container id')
  cri=raw('cri-'+name+'.json','k3s crictl inspect '+ident)
  pid=int(cri['info']['pid'])
  require(cri['status']['id']==ident and pid>1,'cri')
  exe=sh('sha256sum /proc/%d/exe; cat /proc/%d/cgroup'%(pid,pid))
  save('exe-'+name+'.out',exe)
  expected=digest["binary_sha256"] if name=="agent" else (prior/'exe-manager.out').read_text().split()[0]
  require(ident in exe.decode() and exe.decode().split()[0]==expected,'executable drift')
  if name=="agent":
   mounts=sh('cat /proc/%d/mountinfo'%pid);save('mountinfo',mounts)
   require(any(b' / /host/sys/fs/cgroup ' in l and b' - cgroup2 ' in l for l in mounts.splitlines()),'partial cgroup view')
 require(not any(tables.values()),'residual state')
 if stage=='closed':require(info==local(d/'archive-opened-identity'),'boot/agent drift')
 note('running-binaries-verified',stage=stage,empty=True,hooks=sorted(seen))
 progress()
if __name__=='__main__':verify(sys.argv[1])
