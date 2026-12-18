from device_control import *
import copy4
copy4.archive()
state=sh("""test ! -e /opt/runtimeguard/h100/host.json
test ! -S /run/runtimeguard/h100-verifier.sock
systemctl show rg-h0-relay.service rg-h0-live.service -p ActiveState -p LoadState -p UnitFileState
test -z "$(nvidia-smi --query-compute-apps=pid --format=csv,noheader)"
test -z "$(k3s kubectl -n rg-h0 get pods,runtimesecuritypolicies,aiplacementdecisions --no-headers -o name)"
""")
saveb(d/'archive-services',state)
require(state.count(b'ActiveState=inactive')==2,'relay active')
for name in ['permit.json','tpm.json']:
 addr='/run/rg-h0-agent/'+name
 data=sh('if test -f '+addr+';then cat '+addr+';fi')
 if not data:continue
 src=[w for w in d.glob('*-*') if (w/name.split('.')[0]).is_file() and local(w/name.split('.')[0])==json.loads(data)]
 require(len(src)==1,'foreign runtime file')
 sh('test "$(sha256sum '+addr+'|cut -d " " -f1)" = '+sha(data)+'; test ! -e '+path+'/expired-'+name+'; mv '+addr+' '+path+'/expired-'+name)
for f in ['decision.pub','image-agent','image-manager','SHA256SUMS','aliased','agent-start.log']:
 saveb(d/('archive-'+f),sh('cat '+path+'/'+f))
note('exported',inactive=True)
