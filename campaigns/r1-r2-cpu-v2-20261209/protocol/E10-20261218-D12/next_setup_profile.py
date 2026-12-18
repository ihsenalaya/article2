"""Build-time specialization of E10 preflight. Never patch a running or frozen session."""
from pathlib import Path
import ast,hashlib,json,re,subprocess
def check(ok,why):
 if not ok: raise ValueError(why)
def sha(f): return hashlib.sha256(f.read_bytes()).hexdigest()
def swap(t,x,y):
 check(t.count(x)==1,'template mismatch: '+x[:45])
 return t.replace(x,y)
def script(original,kind):
 check(kind in ('device-open','inference'),'scope')
 check(original.count('python3 -B cache5.py')==1 and original.count('python3 -IB verify_cache.py')==1,'input drift')
 if kind=='inference':return original
 header=original[:original.index('case "$1" in')]
 hardware=original[original.index('mokutil --sb-state'):original.index('mkdir -p view')]
 check(all(s in hardware for s in ('SecureBoot','vmlinux','cgroup.controllers','conf-compute -f','conf-compute -grs','query-compute-apps','/dev/tpmrm0')),'hardware drift')
 return header.replace('test -z "$(k3s kubectl -n rg-h0 get pods -o name)"',
 '''test "$1" = device-open
pods=$(k3s kubectl -n rg-h0 get pods -o name)
test -z "$pods"''')+'''python3 -IB verify_cache.py >verified-image
'''+hardware+'''test -c /dev/nvidia0 && test -c /dev/nvidiactl || exit 1
python3 -IB - <<'PY'
from pathlib import Path
import json
print(json.dumps(dict(scope='device-open',cc=True,secure_boot=True,v2=True,
 boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
 devices=['/dev/nvidia0','/dev/nvidiactl'],model_checked=False,
 model_scope='not mounted, no inference',image=json.loads(Path('verified-image').read_bytes()))))
PY
'''
DEVICE=r"""def pre():
 progress()
 require(not (d/'host-cache').exists() and not (d/'open-cache').exists(),'duplicate setup')
 raw=sh('cd '+path+'; /bin/bash prepare_env.sh device-open',timeout=208,label='device-image-check')
 data=json.loads(raw)
 require(data['scope']=='device-open' and data['model_checked'] is False and
         data['cc'] is True and data['secure_boot'] is True and data['v2'] is True and
         data['image']['verified'] is True and data['image']['manifest']==audit.IMAGE.split('@sha256:')[1] and
         data['boot']==local(d/'archive-opened-identity')['boot'] and
         data['devices']==['/dev/nvidia0','/dev/nvidiactl'],'device profile mismatch')
 saveb(d/'open-cache',data)
 note('device-image-verified',model_checked=False)
 progress()
def transition():
 raise ValueError('inference forbidden in device-only reservation')
def finish():
 raise ValueError('no inference receipt in device-only reservation')
"""
def stage(out,work,kind):
 out,work=Path(out),Path(work)
 check(not (out.parent.parent/'frozen.json').exists() and not (out/'setup-plan.json').exists(),'frozen or already staged')
 inputs=[out/'manage.py',out/'prepare_env.sh',out/'assets/prepare_env.sh',work/'preflight.py',work/'owner5.py']
 check(all(f.is_file()and not f.is_symlink() and f.stat().st_nlink==1 for f in inputs),'unsafe output')
 source=(work/'run_d5.py').read_text()
 check(" owner.preflight()" in source and source.index(' owner.preflight()')<source.index('  owner.start_and_confirm()'),'missing runtime check')
 check(sha(out/'assets/verify_cache.py')=='94cb14e709536ecdbeedebd7a8ca2805f3f64375f6c834d6d8d6616508512e7a','OCI checker drift')
 manage,guest,copy,pre,owner=[p.read_text()for p in inputs]
 check(guest==copy,'asset copy drift')
 if kind=='device-open':
  check("for stage in ('opened','identify','cache','grant','withhold'):" in source and 'device_extension(c,a,owner)' in source and "owner.step('switch')" not in source,'mixed reservation')
  check(sha(out/'assignment_control.py')=='9ade1310759a2f9170bc4962499fea991926f5ebceef63631c7fb81b9137ec89','unreviewed Pod manifest')
  check(sha(out/'device_batch.py')=='8085c0378e702b4da48927ee8b37eccf1ba972251b8a0fbd312d7794576657be','probe drift')
  manage=manage[:manage.index('def pre():')]+DEVICE+manage[manage.index('def restore():'):]
 guest=script(guest,kind)
 # Retain full offline qualification and the real driver check. Avoid an identical
 # third stack rehearsal in the owner's pre-reservation child, preserving its other checks.
 pre=swap(pre,'def offline():','def offline(*,rehearse=True):')
 pre=swap(pre,'linux_sequence.LocalSequence(c,a,None).preflight()',"""if sys.argv[1]=='full':linux_sequence.LocalSequence(c,a,None).preflight()""")
 pre=swap(pre,"[py,'-B','-c',check]","[py,'-B','-c','import sys\\n'+check,'full' if rehearse else 'bindings']")
 owner=swap(owner,'\n offline()\n','\n offline(rehearse=False)\n')
 for name,data in [('manage',manage),('preflight',pre),('owner',owner)]:ast.parse(data,filename=name)
 subprocess.run(['bash','-n'],input=guest.encode(),check=True)
 manifest=dict(profile=kind,model_required=kind=='inference',before=[sha(f)for f in inputs],source=sha(Path(__file__)))
 for f,data in zip(inputs,[manage,guest,guest,pre,owner],strict=True):f.write_text(data)
 manifest['after']=[sha(f)for f in inputs]
 (out/'setup-plan.json').write_text(json.dumps(manifest,sort_keys=True)+'\n')
 return manifest
