"""Run real Go verifier with its own simulated signed test fixture. No edits to operator/."""
import sys,os,subprocess,tempfile,json
from pathlib import Path
from binding import native,sha256,check
here=Path(__file__).resolve().parent
def run():
    repo=here.parents[3]
    cwd=repo/'operator'
    with tempfile.TemporaryDirectory() as d:
        data=Path(d)
        env=dict(os.environ,HCPU_TEMP=d,GOPROXY='off',GOTOOLCHAIN='local')
        def go(*args):
            return subprocess.run(['go',*args],cwd=cwd,env=env,capture_output=True,check=True,timeout=300).stdout.decode()
        overlay=data/'overlay.json'
        overlay.write_text(json.dumps({'Replace':{str(cwd/'cmd/verify-evidence/hcpu_test.go'):str(here/'native_test.go.txt')}}))
        exe=data/('verify.exe' if os.name=='nt' else 'verify')
        go('build','-trimpath','-p','2','-mod=readonly','-o',str(exe),'./cmd/verify-evidence')
        pin=sha256(exe.read_bytes())
        log=go('test','-count=1','-mod=readonly','-p','2','-overlay',str(overlay),'-run','^TestHCPUCandidate$','-v','./cmd/verify-evidence')
        check('--- PASS: TestHCPUCandidate' in log,'fixture skipped')
        results=[]
        for file in ('report.json','tampered.json'):
            report=native(exe,pin,json.loads((data/'public.json').read_bytes()),(data/file).read_bytes(),(data/'policy.json').read_bytes())
            r=report['result']
            results.append(dict(fixture=file,valid=r['valid'],authorized_and_compliant=r['authorized_and_compliant'],
                             rc=report['rc'],failed_checks=[v['name'] for v in r['checks'] if not v['passed']]))
        check(results[0]['valid'] and results[0]['authorized_and_compliant'] and not results[1]['valid'],'native verifier')
        return dict(scope='Go test fixture, simulation',go=go('version').strip(),verifier_sha256=pin,results=results)
if __name__=='__main__':
    try:print(json.dumps(run(),sort_keys=True,indent=2))
    except subprocess.CalledProcessError as e:
        print((e.stdout+e.stderr).decode(errors='replace')[-850:],file=sys.stderr)
        raise
