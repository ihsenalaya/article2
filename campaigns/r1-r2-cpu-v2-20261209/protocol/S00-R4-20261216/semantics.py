"""Compile source excerpts as unprivileged user-space tests. No BPF load or network."""
from linkage import *
import tempfile,subprocess as sp,os,tarfile,io,hashlib
def run():
    manifest=get(N/'manifest.json')
    env=dict(os.environ,GOTOOLCHAIN='local',GOPROXY='off',GOWORK='off',CGO_ENABLED='0',GIT_ALLOW_PROTOCOL='file')
    instrument=(N.parent/'S00-R1-20261216/instrument.py').read_text()
    for expr in ['"decision",e.Decision','"mode",e.HookMode','"trusted",trust.enabled && effectiveP==p','"trusted",result.Trusted','"enforce",enforcementMode==1']:
        require(expr in instrument,expr)
    with tempfile.TemporaryDirectory() as work:
        for arm,key in [('baseline','base'),('revision','revision')]:
            rev=manifest[key]
            archive=sp.check_output(['git','archive',rev,'operator','ebpf-agent'],cwd=C.parents[1],env=env)
            path=Path(work)/arm
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:tar.extractall(path,filter='data')
            agent=path/'ebpf-agent'
            go=(agent/'cmd/agent/main.go').read_text()
            bpf=(agent/'bpf/agent.bpf.c').read_text()
            header=(agent/'bpf/common.h').read_text()
            print(arm,rev)
            for name,text in [('main.go',go),('common.h',header),('agent.bpf.c',bpf)]:
                print(name,hashlib.sha256(text.encode()).hexdigest())
            if arm=='baseline':
                fallback=go[go.index('denied := p.DeepCopy()'):go.index('effectiveP = denied')+len('effectiveP = denied')]
                mode=go[go.index('enforcementMode := uint8(0)'):go.index('// Apply the same policy to every container')]
                test='''package main
import("fmt";aiopsv1alpha1 "github.com/ihsenalaya/runtime-guard-operator/api/v1alpha1")
func main(){
 for _,received:=range []string{"","audit","enforce"}{
 p:=&aiopsv1alpha1.RuntimeSecurityPolicy{}
 p.Spec.EnforcementMode=received
 effectiveP:=p
 '''+fallback+'\n'+mode+'''
 if effectiveP==p || effectiveP.Spec.EnforcementMode!=received || effectiveP.Spec.NetworkEgress.DefaultAction!="deny" || (enforcementMode==1)!=(received=="enforce"){panic("fallback")}
 fmt.Printf("received=%q default=%s enforcement=%d\\n",received,effectiveP.Spec.NetworkEgress.DefaultAction,enforcementMode)
 }}
'''
                (path/'fallback.go').write_text(test)
                print(sp.check_output(['go','run','-mod=readonly','-buildvcs=false',str(path/'fallback.go')],cwd=agent,env=env,text=True),end='')
            else:
                require('if !invalidate(logger, bpfAgent, key, cgroupIDs, via)' in go and 'writer.RevokeCgroup(id)' in go,'revision invalidation')
                print('untrusted path: invalidate -> RevokeCgroup (source check)')
            for name in ['HOOK_MODE_ENFORCE','DECISION_DENIED']:
                require(re.search(r'#define\s+'+name+r'\s+1\b',header),name)
            body=bpf.split('int BPF_PROG(lsm_connect,',1)[1].split('\n}',1)[0]
            block=body[body.rindex('if (cfg->'):]
            require('return -1;' in block and 'return 0;' in block,'return sites')
            prog='''#include <assert.h>
#include <stdio.h>
#define HOOK_MODE_ENFORCE 1
#define DECISION_DENIED 1
#define DECISION_ALLOWED 0
static int decision,mode;
#define emit_event(id,event,d,m,...) do{decision=(d);mode=(m);}while(0)
struct config {int enforcement_mode,deny_override;};
int evaluate(struct config *cfg,int allow){
'''+block+'''
}
int main(){
 for(int override=0;override<=REV;override++)
 for(int enforce=0;enforce<=1;enforce++){
 struct config cfg={enforce,override};
 int rc=evaluate(&cfg,0);
 assert(decision==1 && mode==1 && rc==((override||enforce)?-1:0));
 printf("enforce=%d override=%d decision=%d mode=%d return=%d\\n",enforce,override,decision,mode,rc);
 }}
'''
            (path/'case.c').write_text(prog)
            sp.run(['cc','-DREV='+str(int(arm=='revision')),'case.c','-o','case'],cwd=path,check=True)
            print(sp.check_output(['./case'],cwd=path,text=True),end='')
if __name__=='__main__':run()
