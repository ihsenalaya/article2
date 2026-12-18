"""Check disclosed controls and verify the N1 ledger. Full signatures remain private."""
from pathlib import Path
import hashlib, json
def need(test):
    if not test:
        raise ValueError("inconsistent evidence")
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def audit(root):
    need((root/'SHA256SUMS').read_text().splitlines()==[
        digest(root/k)+'  '+k for k in ('README.md','acquisition.json','verify.py')])
    d=json.loads((root/'acquisition.json').read_bytes())
    need(d['reservation']=='N1' and d['target']==10 and d['slots_proposed']==
         ['N1-Q-violation-01']+['D1-F-violation-%02d'%j for j in range(1,11)])
    need(not d['records'] and not any(d['counts'].values()) and not d['complete'])
    need(not d['recovery']['after_rollback_links_confirmed'])
    a,b=d['excluded_controls']
    for control,name,errno,series in [(a,'grant',0,[0,0]),(b,'withhold',1,[2,0,0])]:
        need((control['arm'],control['errno'])==(name,errno) and control['valid'] is True)
        need(control['authorized_and_compliant'] is (errno==0))
        need(len(control['tables'])==len(series))
        for i,(sample,value) in enumerate(zip(control['tables'],series)):
            need(sample['index']==i and sample['table_rows']==dict(cgroup_configs=value,exec_rules=0,file_rules=0,net_rules=0))
        need(not any(any(x['table_rows'].values()) for x in control['tables'][-2:]))
    need(d['resource_checks']['cpu_deallocated'] and d['resource_checks']['gpu_deallocated'])
    print("N1 controls 2, pilot 0, formal trials 0/10, technical hold")
if __name__=='__main__':
    audit(Path(__file__).resolve().parent)
