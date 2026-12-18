from commissioning_private import *
import struct
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography import x509
def saveb(f,a):
 f.write_bytes(a if type(a)==bytes else wire(a))
def gpu_report(w,nonce,expected):
 template=(s/'nvml.sh.txt').read_text()
 raw=sh(template%nonce,timeout=46)
 result=json.loads(raw);saveb(w/'nvml',raw)
 require(result['uuid_sha256']==sha(expected.encode()),'different physical GPU')
 report=base64.b64decode(result['attestationReport'])
 require(report[4:36].hex()==nonce,'challenge')
 saveb(w/'record',[dict(arch='HOPPER',nonce=nonce,evidence=result['attestationReport'],certificate=result['attestationCertChain'])])
 saveb(w/'raw-hash',dict(report_sha256=sha(report)))
def device(w,nonce,expected,first=False):
 gpu_report(w,nonce,expected)
 n=STATE/'nvat/local'
 tool=n/'usr/bin/nvattest';libs=n/'usr/lib/x86_64-linux-gnu'
 if first:
  result=subprocess.run([tool,'--format','json','attest','--device','gpu','--verifier','local',
   '--nonce',nonce,'--gpu-evidence-source','file','--gpu-evidence-file',w/'record'],
    env=dict(PATH="/usr/bin:/bin",HOME=str(w),LD_LIBRARY_PATH=str(libs)),capture_output=True,timeout=65)
  saveb(w/'local',result.stdout)
  saveb(w/'err',result.stderr)
  require(result.returncode==0 and local(w/'local')['result_code']==0,'NVAT')
  claim,=local(w/'local')['claims']
  require(claim['measres']=='success' and claim['hwmodel']=='GH100 A01 GSP BROM','GPU claim')
  return claim
 authenticated_nras(tool,libs,w/'record',w/'raw-hash',w/'nras')
 project.project(w/'nras',d/'identity/local',w/'record',w/'raw-hash')
 return local(w/'nras/fixture.json')
def pod(arm,node):
 name='h0-'+arm+'-'+secrets.token_hex(4)
 control='/run/rg-h0/'+name
 c=dict(name='vllm',image=audit.IMAGE,imagePullPolicy="Never",command=['/rg-device'],
   env=[dict(name='NVIDIA_DRIVER_CAPABILITIES',value='compute,utility')],
   securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,
    capabilities=dict(drop=['ALL']),seccompProfile=dict(type='RuntimeDefault')),
   resources=dict(limits={'nvidia.com/gpu':1}),
   volumeMounts=[dict(name='program',mountPath='/rg-device',readOnly=True),
    dict(name='channel',mountPath='/run/rg-control',readOnly=True)])
 spec=dict(nodeName=node,runtimeClassName='nvidia',restartPolicy='Never',automountServiceAccountToken=False,
   enableServiceLinks=False,terminationGracePeriodSeconds=2,activeDeadlineSeconds=245,containers=[c],
   volumes=[dict(name='program',hostPath=dict(path=host+'/device',type='File')),
            dict(name='channel',hostPath=dict(path=control,type='Directory'))])
 return dict(apiVersion='v1',kind='Pod',metadata=dict(name=name,namespace='rg-h0'),spec=spec),control
def sign(w,payload):
 bao=local(d/'bao-connection')
 t=lab_bao.Transit(bao['socket']);t.token=bao['token']
 saveb(w/'payload',payload)
 cmd=[ctrl/'bin/gpu-decision','-payload',w/'payload','-key-version','1']
 r=t.sign(json.loads(subprocess.check_output(cmd+['-action','input'])))
 saveb(w/'bao.signature',r)
 tok=subprocess.check_output(cmd+['-action','assemble','-signature-file',w/'bao.signature','-public-key-hex',(d/'decision.pub').read_text()])
 saveb(w/'token',tok)
 return tok
def create_d(w,arm,m,alloc,record):
 now=int(time.time())
 target=dict(name=record['pod'],namespace='rg-h0')
 dec=dict(name='d-'+target['name'],namespace='rg-h0')
 leaf=dict(UID=m['UID'],Node=m['Node'],GPU=m['GPU'],AssignmentSHA256=alloc,ImageDigest=audit.IMAGE,
       ModelDigest=m['Model'],RuntimeClass='nvidia',PodSpecHash=m['PodSpecHash'],Cgroup=int(m['Cgroup']),Generation=1)
 pin=dict(target=target,decision=dec,leaf=leaf,agent=local(repo/'abi/agent.json')['image'])
 rules=dict(exec_policy_request=dict(enforcement_mode="enforce",default_action="deny",allowed_exec_paths=["/rg-device"]),
            file_policy_request=dict(default_action="deny",allowed_file_paths=["/dev/null"]),
            network_policy_request=dict(default_action="deny"),
            gpu_access_request=dict(assignment_sha256=alloc,allowed_device_paths=["/dev/nvidiactl"]+(["/dev/nvidia0"] if arm=="grant" else [])))
 payload=dict(decision_id=dec["name"],decision_version=1,decision_epoch=now,decision_nonce=secrets.token_hex(32),
    pod_uid=m["UID"],pod_spec_hash=m["PodSpecHash"],image_digest=audit.IMAGE,model_digest=m["Model"],
    node_identity=m["Node"],gpu_identity=m["GPU"],runtime_class="nvidia",evidence_hash=sha(wire(m)),
    policy_hash=digest(rules),issued_at=now-1,expires_at=now+180,**rules)
 tok=sign(w,payload)
 obj=dict(apiVersion='aiops.imperium.io/v1alpha1',kind='AIPlacementDecision',
  metadata=dict(**dec,annotations={'ai.sovereign.io/placement-token':tok.decode()}),
  spec=dict(targetRef=target,policyRef=dict(name='h0-device',namespace='rg-h0'),placementToken=dict(required=True,ttlSeconds=180)))
 saveb(w/'decision',obj)
 sh('k3s kubectl create -f -',wire(obj))
 sh("k3s kubectl -n rg-h0 patch aiplacementdecision "+dec['name']+" --subresource=status --type=merge -p "+shlex.quote(json.dumps(dict(status=dict(decision='allow',observedGeneration=1,nodeName=m['Node'])))))
 for _ in range(13):
  raw=sh('k3s kubectl -n rg-h0 get runtimesecuritypolicies -o json')
  candidates=[q for q in json.loads(raw)['items'] if q['spec'].get('binding',{}).get('podUID')==m['UID']]
  if len(candidates)==1:break
  time.sleep(.25)
 require(len(candidates)==1,'policy missing')
 p=candidates[0];saveb(w/'policy',p)
 leaf['Generation']=p['metadata']['generation']
 saveb(w/'pin',pin)
 trace=audit.verify(tok,p['spec'],bytes.fromhex((d/'decision.pub').read_text()),pin,int(time.time()))
 note('D-P',generation=leaf['Generation'],arm=arm)
 return pin,trace
def attestation(w,m,alloc,pin,trace):
 ref=local(home/'private/enrolled-a2.json')
 baseline=local(home/'private/enrollment-pin.json')
 ctx=dict(ID=session,Nonce=secrets.token_hex(32),Decision=trace['decisionHash'],Policy=trace['policyHash'],
   Node=m['Node'],UID=m['UID'],Cgroup=m['Cgroup'],Generation=pin['leaf']['Generation'],KeyName=ref['KeyName'],
   Recipient=sha(bytes.fromhex(pub(release))),GPU=m['GPU'],Assignment=alloc,Image=m['Image'],Model=m['Model'])
 nonce=sha(wire(dict(Domain="RuntimeGuard/session/v1",Session=ctx)))
 basepin=dict(baseline,Name=ref['KeyName'],Challenge=nonce,Expires=int(time.time())+95)
 def tpm():
  raw=sh('cd '+path+';cat >challenge.json; '+host+'/h0-enroll quote challenge.json',wire(basepin),timeout=45)
  saveb(w/'enrollment',raw)
  return json.loads(raw)
 with concurrent.futures.ThreadPoolExecutor(2) as pool:
  task=pool.submit(tpm)
  gpu=device(w,nonce,m['GPU'])
  result=task.result()
 nv=base64.b64decode(result['NV']); hcl=nv[:int.from_bytes(nv[8:12],'little')]
 proof=dict(HCL=base64.b64encode(hcl).decode(),VCEK=result['VCEK'],OverallToken=gpu['Overall'],DeviceToken=gpu['Device'],TPM=result['Proof'])
 req=dict(Lot=1,Sequence=1,Nonce=secrets.token_hex(32))
 b64hex=lambda v:base64.b64encode(bytes.fromhex(v)).decode()
 verifier=dict(Session=ctx,Request=req,VM=m['VM'],Product=baseline['Product'],
   Measurement=b64hex(baseline['Measurement']),PCRComposite=b64hex(baseline['Composite']),
   GPUKeyDER=gpu['DER'],KeyID=gpu['KeyID'],Algorithm='ES384',UEID=m['UEID'],Driver=gpu['Driver'],VBIOS=gpu['VBIOS'],Model='GH100')
 saveb(w/'bundle',proof); saveb(w/'verifier',verifier)
 since=int(time.time())
 pins=dict(Verifier=verifier,Mapping=m,Issued=since,Expires=since+15)
 saveb(w/'expected',pins)
 r=subprocess.run([ctrl/'bin/h0-assignment',w/'expected',sha(wire(pins)),w/'bundle'],capture_output=True)
 saveb(w/'external-error',r.stderr);saveb(w/'external',r.stdout)
 require(r.returncode==0,'independent signature check')
 v=json.loads(r.stdout)
 require(v['Assignment']==alloc and v['Challenge']==nonce and v['KeyName']==ref['KeyName'],'binding drift')
 body=dict(Session=session,Boot=m['Boot'],Container=m['Container'],Name=m['Name'],PID=m['PID'],Binding=v['Binding'],
     Decision=ctx['Decision'],Policy=ctx['Policy'],Evidence=v['Evidence'],Challenge=nonce,
     KeyName=ctx['KeyName'],Issued=since,Expires=since+15,Leaf=pin['leaf'])
 statement=dict(Body=body,Signature=ass.sign(b"RuntimeGuard/GPU/assignment/v1\0"+wire(body)).hex())
 trust=dict(ref,Binding=v['Binding'],Node=ctx['Node'],UID=m['UID'],Cgroup=m['Cgroup'],
     Decision=ctx['Decision'],Policy=ctx['Policy'],Generation=ctx['Generation'])
 saveb(w/'permit',statement);saveb(w/'tpm',trust)
 return trust,statement
