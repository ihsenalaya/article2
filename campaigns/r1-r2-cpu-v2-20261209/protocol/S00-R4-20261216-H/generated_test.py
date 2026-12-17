"""Rebuild twice in isolated trees, then run the emitted verifier on every historical start."""
import tempfile,subprocess as sp,sys,os,json,shutil
from pathlib import Path
base=Path(__file__).resolve().parent
c=base.parents[1]
def main():
    with tempfile.TemporaryDirectory() as work:
        for copy in ['first','second']:
            cc=Path(work)/copy/c.name
            exp=cc/'experiments/S'/base.name
            for rel in ['scripts','qcpu','experiments/T','experiments/S/S00-R1-20261216','experiments/S/S00-R1-20261216-Q2','experiments/S/S00-R2-20261216','protocol']:
                target=cc/rel
                target.parent.mkdir(parents=True,exist_ok=True)
                target.symlink_to(c/rel,target_is_directory=True)
            generated=sp.check_output([sys.executable,'-B',base/'prepare.py',exp])
            assert generated==(base/'checks/generated.json').read_bytes()
        sp.run([sys.executable,'-B','-c',CHECK,str(Path(work)/'results')],cwd=exp,check=True)
CHECK="""
from pathlib import Path
import sys,json,collections
import verify,controller,policy_s,reservation
from facts import preserve
here=Path.cwd()
assert policy_s.ID==controller.ID==here.name and reservation.LIMIT==21600
assert all(m.__file__.startswith(str(here)) for m in (controller,policy_s,verify,reservation))
verify.here=here.parent/'S00-R1-20261216-Q2'
out=Path(sys.argv[1])
counts=collections.Counter()
for d in sorted((verify.here/'records').iterdir()):
    v=verify.verify(d,out/d.name)
    prior=json.loads((verify.here/'analysis'/d.name/'summary.json').read_text())
    assert v==prior,d.name
    counts['verified_endpoint']+=1
    counts['calls']+=v['calls']
    if d.name=='S-063':
        assert v['pre_receipts']==9 and v['after']==10
        counts['residual_hold']+=1
    else:
        stats,rows=policy_s.check_call_evidence(d,out/d.name,v)
        assert not stats['missing_post'] and not stats['unresolved_calls']
        counts['historical_clean']+=1
        counts['valid']+=stats['valid']
        counts['authorized_and_compliant']+=stats['authorized_and_compliant']
for name in ['rgs-check-0d9f60e9b05b','rgs-check-0e05db5b2e54','rgs-check-bc1990125899']:
    d=here.parent/'S00-R2-20261216/challenges'/name
    try:verify.verify(d,out/name)
    except FileNotFoundError:pass
    else:raise AssertionError('diagnostics must not qualify')
    facts=json.loads((out/name/'linkage.json').read_text())
    assert facts['complete_join']
    counts['retained_despite_deny']+=sum(c['port']==32181 and c['result']=='received_despite_deny' for c in facts['calls'])
assert counts['retained_despite_deny']==149 and counts['calls']==63000
print(json.dumps(counts,sort_keys=True))
"""
if __name__=='__main__':main()
