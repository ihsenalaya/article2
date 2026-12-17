"""Local-only operating boundary. No remote kubeconfig, registry push or VM operation."""
import sys,subprocess as sp,platform,os,shutil,tempfile,tarfile,json,datetime,time,base64,hashlib,secrets,random
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from assets import corpus,digest,download
from common import canon,check,raw,b64,AESGCM,FAMILIES
root=Path(__file__).resolve().parent
cache=Path.cwd()/'assets'
cfg=Path.cwd()/'kubeconfig'
owner=Path.cwd()/'ownership.json'
ns='hcpu'
roles=['opa','bao','issuer','verifier','kbs','witness','work']
node='kindest/node:v1.35.0'
name=os.environ.get('HCPU_CLUSTER','rg-hcpu-171226')
context='kind-'+name
check(name.startswith('rg-hcpu-') and name.replace('-','').isalnum(),'cluster name')
os.environ.update(KUBECONFIG=str(cfg),KIND_EXPERIMENTAL_PROVIDER='docker',
                  DOCKER_HOST='npipe:////./pipe/dockerDesktopLinuxEngine' if os.name=='nt' else 'unix:///var/run/docker.sock')
for k in ('KUBERNETES_MASTER','DOCKER_CONTEXT','KUBERNETES_SERVICE_HOST'):os.environ.pop(k,None)
def cmd(*args,body=None,timeout=120):
    p=sp.run(list(map(str,args)),input=body,capture_output=True,timeout=timeout)
    if p.returncode:
        # Never include objects sent on stdin or key material in an exception.
        if body is None:print(p.stderr.decode(errors='replace')[-500:],file=sys.stderr)
        raise RuntimeError(f'{args[0]} {args[1]} exited {p.returncode}')
    return p.stdout
def k(*args,**kw):
    return cmd('kubectl','--kubeconfig',cfg,'--context',context,'-n',ns,*args,**kw)
def write(path,o): Path(path).write_bytes(json.dumps(o,indent=2,sort_keys=True).encode()+b'\n')
def local():
    a=json.loads(cmd('kubectl','--kubeconfig',cfg,'config','view','-o','json'))
    check(len(a['clusters'])==1 and a['clusters'][0]['name']==context and a['clusters'][0]['cluster']['server'].startswith('https://127.0.0.1:'),'local API only')
    check(not any('exec' in v['user'] or 'auth-provider' in v['user'] for v in a['users']),'no exec plugin')
    dn=name+'-control-plane'
    meta=json.loads(cmd('docker','inspect',dn))[0]
    check(meta['Config']['Labels']['io.x-k8s.kind.cluster']==name,'not the owned kind cluster')
    return {'name':name,'container':meta['Id'],'config':digest(cfg)}
def lock():
    check(owner.exists() and local()==json.loads(owner.read_bytes()),'ownership changed')
def init():
    check(not cfg.exists() and not owner.exists() and name not in cmd('kind','get','clusters').decode().split(),'new cluster required')
    check(cmd('docker','image','inspect',node,'--format','{{.Id}}').decode().strip()=='sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661','node digest')
    cmd('kind','create','cluster','--name',name,'--image',node,'--wait','120s','--kubeconfig',cfg,timeout=260)
    write(owner,local())
def close():
    lock()
    cmd('kind','delete','cluster','--name',name,'--kubeconfig',cfg,timeout=180)
    check(name not in cmd('kind','get','clusters').decode().split(),'cluster remains')
    owner.rename('closed-'+str(time.time_ns())+'.json')
    if cfg.exists():cfg.unlink()
    print('Local cluster removed',name)
def build():
    lock()
    download(cache)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
        t=Path(temp)
        for f in ['Dockerfile','common.py','service.py','client.py','fixture.py','policy.rego']:shutil.copyfile(root/f,t/f)
        (t/'wheel').mkdir()
        for item in json.loads((root/'inputs.json').read_bytes())['downloads']:
            if item['path'].startswith('wheel/'):
                shutil.copyfile(cache/item['path'],t/item['path'])
        with tarfile.open(cache/'openbao_2.7.3_linux_amd64.tar.gz') as z:
            (t/'bao').write_bytes(z.extractfile('bao').read())
        shutil.copyfile(cache/'opa_linux_amd64_static',t/'opa')
        check(cmd('docker','image','inspect','python:3.10-alpine','--format','{{.Id}}').decode().strip()=='sha256:8ca9f9d0f4df2af674092e7e9d79ce7985e783cecfe070f8ea850801b6520bf7','python digest')
        tag='rg-hcpu:'+hashlib.sha256(b''.join((t/f).read_bytes() for f in sorted(p.name for p in t.iterdir() if p.is_file()))).hexdigest()[:14]
        p=sp.run(['docker','build','--network=none','--pull=false','-t',tag,'.'],cwd=temp,capture_output=True,timeout=360)
        Path('build.log').write_bytes(p.stdout+p.stderr)
        check(p.returncode==0,'docker build failed, see private build.log')
    img=cmd('docker','image','inspect',tag,'--format','{{.Id}}').decode().strip()
    cmd('docker','run','--rm','--network=none','--entrypoint','/app/opa',tag,'check','policy.rego')
    cmd('docker','run','--rm','--network=none','--entrypoint','/app/bao',tag,'version')
    cmd('kind','load','docker-image',tag,'--name',name,timeout=240)
    runtime=json.loads(cmd('docker','exec',name+'-control-plane','crictl','inspecti','docker.io/library/'+tag))['status']
    check('docker.io/library/'+tag in runtime['repoTags'],'unbound runtime image')
    write('image.json',dict(tag=tag,docker_digest=img,digest=runtime['id']))
    print(tag,img)
def certificate(cn,ca=None):
    key=ec.generate_private_key(ec.SECP256R1())
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])
    now=datetime.datetime.now(datetime.timezone.utc)
    x=x509.CertificateBuilder().subject_name(name).issuer_name(ca[0].subject if ca else name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=3))
    x=x.add_extension(x509.BasicConstraints(ca=not ca,path_length=None),critical=True)
    if ca:x=x.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]),critical=False)
    return x.sign(ca[1] if ca else key,hashes.SHA256()),key
def create(kind,name,**extra):
    obj=dict(apiVersion='v1',kind=kind,metadata={'name':name,'labels':{'lab':'rg-hcpu',**({'role':name} if kind=='Pod' else {})}},**extra)
    return json.loads(k('create','-f','-','-ojson',body=canon(obj)))
def mount(n,path):
    return dict(name=n,mountPath=path,readOnly=True)
def secret(n,entries):
    create('Secret',n,data={k:b64(v) for k,v in entries.items()})
def encrypt():
    data=corpus(cache)
    bundle={};keys={};index=[]
    for i in range(10):
        group=data[10*i:10*i+10]
        batch=[dict(id=q['id'],text=q['text']) for q in group]
        key=AESGCM.generate_key(256)
        iv=secrets.token_bytes(12)
        label={'batch':i+1,'ids':[q['id'] for q in batch]}
        ct=iv+AESGCM(key).encrypt(iv,canon(batch),canon(label))
        keys[str(i+1)]=b64(key)
        bundle[str(i+1)]={'aad':label,'data':b64(ct)}
        index.append(dict(batch=i+1,ciphertext_sha256=hashlib.sha256(ct).hexdigest(),ids=label['ids']))
    check(len(set(keys.values()))==10,'key reuse')
    secret('batches',{'boxes.json':canon(bundle)})
    secret('deks',{'keys.json':canon(keys)})
    write('batches.json',index)
def pod(role,image):
    vols=[dict(name='tls',secret={'secretName':role})]
    mounts=[mount('tls','/private')]
    if role in ('kbs','work'):
        s={'kbs':'deks','work':'batches'}[role]
        vols.append(dict(name='data',secret={'secretName':s}));mounts.append(mount('data','/data'))
    env=[dict(name='ROLE',value=role),dict(name='PIN_IMAGE',value=image['digest']),dict(name='MODEL',value=digest(root/'inputs.json'))]
    for key,field in [('UID_REAL','metadata.uid'),('NODE','spec.nodeName')]:
        env.append(dict(name=key,valueFrom={'fieldRef':{'fieldPath':field}}))
    container=dict(name=role,image=image['tag'],imagePullPolicy='Never',env=env,volumeMounts=mounts,
        readinessProbe=dict(tcpSocket={'port':8443},periodSeconds=2,failureThreshold=20),
        resources={'requests':{'cpu':'20m','memory':'24Mi'},'limits':{'cpu':'1','memory':'384Mi'}},
        securityContext=dict(allowPrivilegeEscalation=False,capabilities={'drop':['ALL']}))
    return create('Pod',role,spec=dict(serviceAccountName='kbs' if role=='kbs' else 'default',restartPolicy='Never',automountServiceAccountToken=(role=="kbs"),
        activeDeadlineSeconds=3600,terminationGracePeriodSeconds=2,containers=[container],volumes=vols,
        securityContext=dict(runAsNonRoot=True,runAsUser=65532,seccompProfile={'type':'RuntimeDefault'})))
def deploy():
    lock()
    image=json.loads(Path('image.json').read_bytes())
    create('Namespace',ns)
    k('wait','--for=create','serviceaccount/default','--timeout=60s')
    for obj in [
        dict(kind='Role',rules=[dict(apiGroups=[''],resources=['pods'],resourceNames=['work'],verbs=['get'])]),
        dict(kind='RoleBinding',roleRef=dict(apiGroup='rbac.authorization.k8s.io',kind='Role',name='pod-reader'),
             subjects=[dict(kind='ServiceAccount',name='kbs',namespace=ns)])]:
        obj.update(apiVersion='rbac.authorization.k8s.io/v1',metadata={'name':'pod-reader'})
        k('create','-f','-',body=canon(obj))
    create('ServiceAccount','kbs')
    encrypt()
    ca=certificate('rg-kind-only')
    for role in roles:
        cert,key=certificate(role,ca)
        secret(role,{'ca.crt':ca[0].public_bytes(serialization.Encoding.PEM),'tls.crt':cert.public_bytes(serialization.Encoding.PEM),
              'tls.key':key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())})
        ports=[dict(name='https',port=8443,targetPort=8443)]
        if role=='witness':ports.append(dict(name='control',port=32181,targetPort=32181))
        create('Service',role,spec={'selector':{'role':role},'ports':ports})
        pod(role,image)
    k('wait','--for=condition=Ready','pod','--all','--timeout=100s',timeout=115)
    record()
def record():
    pods=json.loads(k('get','pod','-ojson'))['items']
    info={p['metadata']['name']:dict(uid=p['metadata']['uid'],image=p['status']['containerStatuses'][0]['imageID'],
        restarts=p['status']['containerStatuses'][0]['restartCount'],node=p['spec']['nodeName']) for p in pods}
    check(set(info)==set(roles) and all(x['restarts']==0 for x in info.values()),'pod coverage')
    check(all(q['image']==json.loads(Path('image.json').read_bytes())['digest'] for q in info.values()),'image drift')
    write('pods.json',info)
if __name__=='__main__':
    for action in sys.argv[1:]:
        {'init':init,'close':close,'build':build,'deploy':deploy}[action]()
