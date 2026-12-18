"""E78 · the peer tools (Tetragon 1.7.1, KubeArmor 1.7.8) as temporary, digest-pinned installations on the isolated worker.

Each tool is installed from a frozen rendering of its upstream chart (toolfiles/): images by digest, `IfNotPresent`, the node agents on the worker, the single-replica
control parts on the control plane. Nothing else of the chart is changed (export, throttling and visibility keep their upstream defaults). A tool is active only inside the pass
of its own configuration: it is removed (foreground deletion, then proof that no Pod of it and no program of it remain on the worker) before another configuration starts."""
import copy,hashlib,json,re,subprocess as sp,time
from pathlib import Path
import yaml
from qualify import ssh,LAB,CP,PILOT,WORKERS,wait_for,write,K
def kub(cmd,body=None,timeout=100):
    return ssh(PILOT,K+' '+cmd,body=body,timeout=timeout).stdout
here=Path(__file__).resolve().parent
worker=WORKERS[0]
FILES=here/'toolfiles'
IMAGES=json.loads((FILES/'tool-images.json').read_bytes())
NS=dict(tetragon='kube-system',kubearmor='kubearmor')
CTR='sudo -n ctr -n k8s.io images'
def ref_of(image):
    """Digest reference of a manifest image: repository without tag, @, frozen digest."""
    name=image.rsplit(':',1)[0]
    for key,rec in IMAGES.items():
        if rec['tag']==image.removeprefix('docker.io/'):
            repo=name.removeprefix('docker.io/')
            if not repo.startswith('quay.io/'):repo='docker.io/'+repo
            return repo+'@'+rec['local_id']
    raise KeyError(image)
def tool_refs(tool):
    return sorted({ref_of(i) for i in manifest_images(tool)})
def manifest_images(tool):
    out=set()
    for d in docs(tool):
        spec=(d.get('spec') or {}).get('template',{}).get('spec') if d['kind'] in ('DaemonSet','Deployment') else None
        for c in ((spec or {}).get('containers') or [])+((spec or {}).get('initContainers') or []):out.add(c['image'])
    return out
def docs(tool):
    name={'tetragon':'tetragon-1.7.1.yaml','kubearmor':'kubearmor-1.7.8.yaml'}[tool]
    return [d for d in yaml.safe_load_all((FILES/name).read_text()) if d]
def render(tool):
    """The manifest actually applied. Only what a pinned, isolated lab needs differs from the upstream rendering: digest images, IfNotPresent, node placement."""
    out=[]
    for d in copy.deepcopy(docs(tool)):
        if d['kind'] in ('DaemonSet','Deployment'):
            spec=d['spec']['template']['spec']
            for c in (spec.get('containers') or [])+(spec.get('initContainers') or []):
                c['image']=ref_of(c['image']);c['imagePullPolicy']='IfNotPresent'
            host=worker if d['kind']=='DaemonSet' else CP
            spec['nodeSelector']={'kubernetes.io/hostname':host}
            spec['tolerations']=[dict(operator='Exists')]
            if tool=='kubearmor' and d['metadata']['name']=='kubearmor-relay':
                # Alerts are exported to the container's standard output, as Tetragon's events are by its default export.
                env=spec['containers'][0]['env']
                next(e for e in env if e['name']=='ENABLE_STDOUT_ALERTS')['value']='true'
            if tool=='kubearmor' and d['metadata']['name']=='kubearmor':
                # The daemon reads the namespaces of the containers from the host procfs; the chart passes -procfsMount=/host/procfs but does not mount it (the operator manifest of the same project does).
                spec['hostPID']=True
                spec['containers'][0]['volumeMounts'].append(dict(name='host-procfs',mountPath='/host/procfs',readOnly=True))
                spec['volumes'].append(dict(name='host-procfs',hostPath=dict(path='/proc',type='Directory')))
        out.append(d)
    return yaml.safe_dump_all(out,sort_keys=True).encode()
def manifest_sha(tool):return hashlib.sha256(render(tool)).hexdigest()
def load_images(tool,hosts=None):
    """Local Docker store -> containerd of the nodes, by digest (same method as the application images)."""
    hosts=hosts or [worker,CP]
    for host in hosts:
        def refs():
            return {r.split()[0]:r.split()[2] for r in ssh(host,CTR+' ls').stdout.decode().splitlines()[1:] if r.strip()}
        for image in sorted(manifest_images(tool)):
            key=next(k for k,r in IMAGES.items() if r['tag']==image.removeprefix('docker.io/'))
            rec=IMAGES[key];ref=ref_of(image);sha=rec['local_id']
            assert sp.check_output(['docker','inspect','--format','{{.Id}}',rec['tag']],text=True).strip()==sha,key+' differs from the frozen local image'
            if refs().get(ref)==sha:continue
            tag='rg-e78/%s:pinned'%key
            sp.run(['docker','tag',rec['tag'],tag],check=True)
            with sp.Popen(['docker','image','save',tag],stdout=sp.PIPE) as p:
                out=sp.run(['ssh','-F',str(LAB/'ssh_config'),host,CTR+' import --platform linux/amd64 --digests -'],stdin=p.stdout,capture_output=True,timeout=900)
                p.stdout.close()
                assert p.wait(timeout=60)==0 and out.returncode==0,out.stderr[:200]
            assert refs()['docker.io/'+tag]==sha,key+' digest after import'
            ssh(host,CTR+' tag --force docker.io/'+tag+' '+ref)
        listed={r for x in json.loads(ssh(host,'sudo -n crictl --runtime-endpoint unix:///run/containerd/containerd.sock images -o json').stdout)['images'] for r in (x.get('repoDigests') or [])}
        for image in manifest_images(tool):assert ref_of(image) in listed,(host,image)
def pods(tool):
    return json.loads(kub('-n '+NS[tool]+' get pods -ojson'))['items']
def present(tool):
    return [p['metadata']['name'] for p in pods(tool)] if kub('get namespace '+NS[tool]+' --ignore-not-found -o name').strip() else []
def applied(tool):
    return kub('get '+('daemonset/runtimeguard-r1r2-tetragon' if tool=='tetragon' else 'daemonset/kubearmor')+' -n '+NS[tool]+' --ignore-not-found -o name').strip()!=b''
def install(tool,step=None):
    """Apply, then wait for every part. `step` is called with a short label when a stage is reached (durable progress for the supervisor)."""
    step=step or (lambda label:None)
    assert not present(tool) or not applied(tool),'tool already installed'
    kub('apply --server-side --force-conflicts -f -',render(tool),timeout=100)
    step('applied')
    if tool=='tetragon':
        kub('-n kube-system rollout status deployment/runtimeguard-r1r2-tetragon-operator --timeout=155s',timeout=170)
        wait_for(lambda:kub('get crd/tracingpoliciesnamespaced.cilium.io --ignore-not-found -o name').strip(),55,'tetragon CRD')
        kub('wait --for=condition=Established crd/tracingpoliciesnamespaced.cilium.io --timeout=45s')
        for name in ('runtimeguard-r1r2-tetragon','runtimeguard-r1r2-tetragon-rthooks'):
            kub('-n kube-system rollout status daemonset/'+name+' --timeout=155s',timeout=170)
    else:
        kub('-n kubearmor rollout status daemonset/kubearmor --timeout=170s',timeout=185)
        kub('-n kubearmor rollout status deployment/kubearmor-relay --timeout=120s')
        kub('wait --for=condition=Established crd/kubearmorpolicies.security.kubearmor.com --timeout=45s')
    step('ready')
def remove(tool,step=None):
    step=step or (lambda label:None)
    kub('delete --ignore-not-found --cascade=foreground --timeout=100s -f -',render(tool),timeout=115)
    if tool=='kubearmor':kub('delete namespace kubearmor --ignore-not-found --timeout=100s',timeout=115)
    def gone():
        left=[n for n in present(tool) if n.startswith(('kubearmor','runtimeguard-r1r2-tetragon'))]
        return not left
    wait_for(gone,100,tool+' pods still present')
    step('removed')
def policy_namespaces():
    """Policy objects of the peer tools in the E78 namespaces (they are namespaced, so they disappear with the namespace of a trial)."""
    out=[]
    for kind,crd in (('tracingpolicynamespaced.cilium.io','tracingpoliciesnamespaced.cilium.io'),('tracingpolicy.cilium.io','tracingpolicies.cilium.io'),('kubearmorpolicies.security.kubearmor.com','kubearmorpolicies.security.kubearmor.com')):
        if not kub('get crd '+crd+' --ignore-not-found -o name').strip():continue      # the kind exists only while its tool is installed
        got=kub('get '+kind+' -A --ignore-not-found -o name').decode().split()
        out+=[kind+':'+g for g in got]
    return out
