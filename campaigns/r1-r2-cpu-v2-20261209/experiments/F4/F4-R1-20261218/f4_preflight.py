"""F4 offline evidence check. No allocation, cluster access, build or workload."""
import hashlib
import json
from pathlib import Path
from f4_metrics import validate
from f4_plan import roster

HERE=Path(__file__).resolve().parent
QCPU=HERE.parents[2]/'qcpu'
SOURCE=HERE.parents[4]/'operator/cmd/perf-workload/main.go'
PIN='ghcr.io/ihsenalaya/runtimeguard-qcpu-perf-workload@sha256:d71e3971b49bb71c363172219173e52fdf46bd74a44d519aa58d6731ff704203'
BINARY='54ece17f83bae2590c1bdf834c70d2d30b670c6eee01bda24c7ca05e6f8a820e'

def require(ok,why):
    if not ok:raise ValueError(why)

def inspect():
    cloud=QCPU/'cloud'
    main=SOURCE.read_bytes().replace(b'\r\n',b'\n')
    require(hashlib.sha256(main).hexdigest()=='70056f2d5df47ecf9a5cc29746f9ebc5899c88526dd9389370be82dfc76734c4',
            'changed Go source')
    artifacts=(QCPU/'local/binaries.sha256').read_text(encoding='utf-8').splitlines()
    require([x.split()[0] for x in artifacts if x.split()[-1]=='images/perf-workload']==[BINARY],
            'changed binary manifest')
    images=json.loads((QCPU/'images.json').read_bytes())
    require((cloud/'generator.txt').read_text().strip()==PIN!=images['perf-workload'],'generator pin')
    recipe=(cloud/'Dockerfile.perf').read_text().splitlines()
    require('FROM '+images['busybox'] in recipe and 'COPY perf-workload /perf-workload' in recipe,'package')
    tests=[]
    for name in ['scratch','local','azure']:
        path=cloud/'records'/(name+'-exec.json')
        doc=json.loads(path.read_bytes())
        if name=='azure':
            require(doc['image']==PIN and doc['node']=='runtimeguard-worker-a','wrong remote smoke record')
            doc=doc['observation']
        result=validate(doc,1,1)
        require(result['attempts']==1 and result['errors']==int(name=='scratch')
                and result['completed']==int(name!='scratch'),'unexpected smoke outcome')
        tests.append(dict(source=path.name,sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                          completed=result['completed'],errors=result['errors']))
    return dict(status='offline_preparation',formal_started=0,proposed_slots=len(roster()),
                proposed_attempts=sum(x['attempts'] for x in roster()),generator=PIN,
                executable_sha256=BINARY,source_sha256=hashlib.sha256(main).hexdigest(),
                agent=images['agent'],manager=images['manager'],prior_smoke_checks=tests)

if __name__=='__main__':print(json.dumps(inspect(),indent=2,sort_keys=True))
