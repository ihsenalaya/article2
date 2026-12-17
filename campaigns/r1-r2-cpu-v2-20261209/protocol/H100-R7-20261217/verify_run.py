"""Independent offline scope and arithmetic checks on the two small host probes."""
from pathlib import Path
import json,sys,hashlib
def need(test):
 if not test:raise ValueError("inconsistent evidence")
def replay(path,device):
 rows=[json.loads(line) for line in path.read_text().splitlines()]
 need(rows[1]==dict(attached=False,offline_only=True))
 need(rows[0]==rows[2] and rows[0]['programs']==1 and rows[0]['maps']==4)
 need(rows[0]['object_sha256']=='b716a0baa253ad8af34108d7651acecd3a40b9ff106dd2c05a939a9c709ace83')
 boot=rows[3]['boot_sha256']
 need(rows[3]['baseline']=='opened' and rows[3]['leaf']>0 and rows[3]['pid']>0 and rows[3]['tid']>0)
 need((device and rows[3]['device']=='/dev/nvidia0' and rows[3]['dev_inode_rdev'][2]==49920) or (not device and rows[3]['file'].startswith('/run/rgh0smoke')))
 need(rows[4]['link']>0 and rows[4]['hook']=='file_open')
 last=0
 for i in range(3):
  op,event=rows[5+2*i:7+2*i]
  need(op['call']==i==event['call'] and last<op['start_ns']<=event['kernel_ns']<=op['end_ns'])
  need(event['attributed'] is True and event['hook_mode']==1)
  need(op['allow']==1-(i==1) and event['decision']==op['errno']==int(i==1))
  if device:need(event['event_type']==4 and event['event']=='DEVICE_OPEN')
  last=op['end_ns']
 need(len(rows)==13 and rows[11]==dict(after='opened',detached=True,generated_emitted_dropped=[3,3,0],maps_clean=True) and rows[12]['pass'] is True)
 return boot,rows[3]['leaf']
def check(base):
 a=replay(base/'file.jsonl',False)
 b=replay(base/'device.jsonl',True)
 need(a[1]!=b[1] and a[0]==b[0])
 z=json.loads((base/'cuda.json').read_text())
 need(z['synchronized'] and z['matched']==z['expected']==256)
 want=b''.join((i*i+7).to_bytes(4,'little') for i in range(256))
 need(hashlib.sha256(want).hexdigest()==z['output_sha256'])
 n=json.loads((base/'status.json').read_text())
 need(n['final_power']=='PowerState/deallocated' and n['k3s']['gpu_capacity']==n['k3s']['gpu_allocatable']=='1')
 need(n['h0_inference']==0 and n['e10']==0)
 need(n['host']['kernel']==n['k3s']['kernel']=='7.0.0-1019-azure-fde')
 need('bpf' in n['host']['lsm'] and n['host']['secure_boot'] and n['host']['cc']=='ON')
 print('PASS: 6/6 decisions and open returns, 2/2 clean detachments, CUDA hash for 256/256 outputs, capacity and shutdown metadata. No inference.')
if __name__=='__main__':check(Path(sys.argv[1]))
