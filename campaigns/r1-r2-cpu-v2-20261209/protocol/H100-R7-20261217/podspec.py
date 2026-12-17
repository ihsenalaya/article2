"""A single disposable diagnostic. No model, workload keys, network access or privileged Pod."""
import json,re,sys
from pathlib import Path
image="docker.io/library/python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d"
def manifest(ns):
 if not re.fullmatch(r'rg-cuda-[a-f0-9]{10}',ns):raise ValueError("namespace")
 code=(Path(__file__).parent/'checkcuda.py').read_text()
 code=code.replace("context=vp();", """import uuid,time
raw=(C.c_ubyte*16)()
call('cuDeviceGetUuid_v2',C.byref(raw),dev)
gpu_hash=sha256(('GPU-'+str(uuid.UUID(bytes=bytes(raw)))).encode('ascii')).hexdigest()
context=vp();""").replace("dict(gpu=name","dict(uuid_sha256=gpu_hash,gpu=name")
 code+="\n# Keep the already completed probe available for host identity collection.\ntime.sleep(100)\n"
 compile(code,'probe','exec')
 env=[dict(name=n,value=v) for n,v in [('NVIDIA_DRIVER_CAPABILITIES','compute,utility'),('CUDA_CACHE_DISABLE','1'),('HOME','/tmp')]]
 pod=dict(apiVersion='v1',kind='Pod',metadata=dict(name='cuda',namespace=ns),spec=dict(
  automountServiceAccountToken=False,enableServiceLinks=False,restartPolicy='Never',activeDeadlineSeconds=200,terminationGracePeriodSeconds=2,
  runtimeClassName='nvidia',securityContext=dict(runAsNonRoot=True,runAsUser=65532,runAsGroup=65532,seccompProfile=dict(type='RuntimeDefault')),
  volumes=[dict(name='tmp',emptyDir=dict(medium='Memory',sizeLimit='64Mi'))],
  containers=[dict(name='cuda',image=image,imagePullPolicy='IfNotPresent',command=['python3','-I','-B','-u','-c',code],
   env=env,volumeMounts=[dict(name='tmp',mountPath='/tmp')],resources=dict(limits={'nvidia.com/gpu':1,'cpu':'2','memory':'2Gi'}),
   securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,capabilities=dict(drop=['ALL']))) ]))
 policy=dict(apiVersion="networking.k8s.io/v1",kind="NetworkPolicy",metadata=dict(namespace=ns,name="isolate"),spec=dict(podSelector={},policyTypes=["Ingress","Egress"]))
 namespace=dict(apiVersion="v1",kind="Namespace",metadata=dict(name=ns,labels={"pod-security.kubernetes.io/enforce":"restricted"}))
 return [namespace,policy,pod]
if __name__=="__main__":print(json.dumps(manifest(sys.argv[1]),sort_keys=True))
