"""Builders of synthetic kernel snapshots and policy objects for the offline tests of the audit."""
import json
UID='cb407653-00eb-4e6d-8089-a1eab2b6a178'
CGROUPS=['15028']
M0=500_000_000_000
MS=1_000_000

def snapshot(start,rules=None,configs=None,boot='boot-1'):
    data=dict(exec_rules=[],file_rules=[],net_rules=[],configs={},all_configs=[dict(value=['0x01','0x00','0x00','0x00','0x00','0x00','0x00','0x00'])])
    if rules:
        data['exec_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,path_hash=h),value=dict(allow=a))) for (c,h),a in sorted(rules['exec'].items())]
        data['file_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,path_hash=h),value=dict(allow=a))) for (c,h),a in sorted(rules['file'].items())]
        data['net_rules']=[dict(formatted=dict(key=dict(cgroup_id=c,dest_addr_v4=ip,dest_port=p),value=dict(allow=a))) for (c,ip,p),a in sorted(rules['net'].items())]
        data['configs']={str(c):dict(formatted=dict(value=dict(enforcement_mode=v[0],exec_default_allow=v[1],file_default_allow=v[2],net_default_allow=v[3],device_default_allow=v[4])))
                         for c,v in configs.items()}
        data['all_configs']=[]
    return dict(start=start,end=start+1000,boot=boot,maps=dict(a=1),hooks=dict(lsm_exec=1,lsm_connect=2,lsm_file_open=3),data=data)

def write(d,name,data):
    (d/name).write_text(json.dumps(data,indent=1)+'\n')
def jl(d,name,rows):
    (d/name).write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in rows))

def policy_object(pol,version,active=True,uid=UID):
    cidr=lambda xs:[x+'/32' for x in xs]
    return dict(metadata=dict(generation=version),
        spec=dict(binding=dict(podUID=uid,decisionVersion=version),enforcementMode='enforce',
                  exec=dict(defaultAction=pol['exec']['default'],allowedPaths=pol['exec']['allowed'],deniedPaths=pol['exec']['denied']),
                  fileAccess=dict(defaultAction=pol['file']['default'],allowedPathPrefixes=pol['file']['allowed'],deniedPathPrefixes=pol['file']['denied']),
                  networkEgress=dict(defaultAction=pol['net']['default'],allowedCIDRs=cidr(pol['net']['allowed_cidrs']),deniedCIDRs=cidr(pol['net']['denied_cidrs']),
                                     allowedPorts=pol['net']['allowed_ports'])),
        status=dict(appliedPolicyGeneration=version,decision='active' if active else 'pending',verificationStatus='Verified',appliedCgroupIDs=CGROUPS))
