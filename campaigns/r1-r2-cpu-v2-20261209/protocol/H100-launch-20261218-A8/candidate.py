"""An offline Pod template mutation only. No signing, asset changes or launch."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import types
sys.path.insert(0,str(Path(__file__).resolve().parent))
import assemble8
from assemble import once
from guard6 import need

LABEL="H0-candidate-no-deep-gemm"
VARS=dict(VLLM_USE_DEEP_GEMM='0',INPUTRC='/dev/null')
def generate(src):
    src=once(src,'PROFILE="H0-A6-native-no-autotune"',f'PROFILE="{LABEL}"')
    src=once(src,'return dict(RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pinned)',
        'return dict(RG_H0_PROFILE=PROFILE,RG_H0_STACK_SHA256=pinned,'
        'VLLM_USE_DEEP_GEMM="0",INPUTRC="/dev/null")')
    # Both the Pod builder and the live environment verifier consume this function.
    return src

def example():
    import guard6 as g
    return dict(runtimeClassName="nvidia",containers=[dict(
        image=g.IMAGE,name='vllm',resources=dict(limits={'nvidia.com/gpu':1}),
        command=['/usr/bin/python3.12','-I','-B','/opt/rg-dispatch.py'],
        args=['H0-vllm','/models/Qwen2.5-7B-Instruct'],
        env=[dict(name=k,value=v) for k,v in {**g.RUNTIME,**g.env('2'*64)}.items()])])

def exercise(root,spec):
    import guard6 as original
    assemble8.build(root)
    src=(root/'guard6.py').read_text()
    guard=types.ModuleType("candidate")
    exec(compile(generate(src),"<offline-candidate>","exec"),guard.__dict__)
    need(guard.BLOCKED_EXE==original.BLOCKED_EXE and 'nvcc' in guard.BLOCKED_EXE
         and guard.RUNTIME==original.RUNTIME and guard.IMAGE==original.IMAGE,'policy drift')
    new=deepcopy(spec)
    ctr,=new['containers']
    env=ctr['env']
    before={v['name']:v['value'] for v in env}
    pin=before['RG_H0_STACK_SHA256']
    original.pod_check(spec,pin)
    need(not set(VARS).intersection(before),'conflicting environment')
    for item in env:
        if item['name']=='RG_H0_PROFILE':item['value']=LABEL
    env.extend(dict(name=k,value=v) for k,v in VARS.items())
    guard.pod_check(new,pin)
    need(guard.env(pin)==dict(original.env(pin),RG_H0_PROFILE=LABEL,**VARS),'wrong profile')
    def reject(obj):
        try:guard.pod_check(obj,pin)
        except ValueError:return
        raise ValueError('accepted tampered inputs')
    reject(spec)
    for k in VARS:
        for mode in ('omit','duplicate','change'):
            tampered=deepcopy(new)
            variables=tampered['containers'][0]['env']
            variable,=[v for v in variables if v['name']==k]
            if mode=='omit':variables.remove(variable)
            if mode=='duplicate':variables.append(variable.copy())
            if mode=='change':variable['value']='1' if k.startswith('VLLM') else '/etc/inputrc'
            reject(tampered)
    return dict(candidate=guard.PROFILE,offline=True,hardware=False,tampering_rejected=7,
                unchanged_executable_blocklist=True)

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as t:
        spec=example() if len(sys.argv)==1 else json.loads(Path(sys.argv[1]).read_bytes())['spec']
        print(json.dumps(exercise(Path(t)/'build',spec),sort_keys=True))
