"""Private, read-only replay on Python sources exported from the pinned A5 image.
No imports from the image. Execute only selected, hash-checked statements with test doubles.
"""
import ast,contextlib,json,sys,tarfile,textwrap
from pathlib import Path
from types import SimpleNamespace as NS
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import guard6 as g
PINS={
"vllm/model_executor/warmup/kernel_warmup.py":"feb9c9c978fd44d91ada1058c91ed9403dd3f4bf3eb343bb83f3e5d62aede68d",
"vllm/engine/arg_utils.py":"47c6ddbc3f1bdfad19a97e50c340c561ce48f8a92708e69beffb69ad669e4d08",
"vllm/entrypoints/llm.py":"b194c5c39cbf5fbd99d42b4fc346567c41a5dd1a0024651d219457bc421fde34",
"flashinfer/autotuner/autotuner.py":"6d92bcd26f5e3213c5bc3e340a5f3b4c8e9b7b5bd214144396b6f1fa396bab4d",
"flashinfer/utils.py":"8e900286e9175579e34f0a63c62ec2cedf420e5de6953f411964cc4424cf2fd2"}
def replay(path):
    code={}
    with tarfile.open(path,'r|*') as tar:
        for f in tar:
            if f.name not in PINS:continue
            g.need(f.name not in code and f.isfile() and f.size<2**21,'unexpected source file')
            raw=tar.extractfile(f).read()
            g.need(g.digest(raw)==PINS[f.name],"source drift")
            code[f.name]=raw.decode()
    g.need(code.keys()==PINS.keys(),"incomplete source archive")
    warm,args,llm,timer,utils=[code[k] for k in PINS]
    g.need(any(isinstance(c,ast.Call) and getattr(c.func,'id','')=='EngineArgs' and
        any(k.arg is None and getattr(k.value,'id','')=='kwargs' for k in c.keywords)
        for c in ast.walk(ast.parse(llm))),"engine keyword forwarding")
    g.need("get_globaltimer_kernel()" in timer and "def get_globaltimer_kernel(" in utils,"timer drift")
    def statements(source,i,j):
        return compile(textwrap.dedent("\n".join(source.splitlines()[i-1:j])),"<pinned fragment>","exec")
    paths=[]
    for flag,expected in [(None,1),(True,1),(False,0)]:
        config=NS(enable_flashinfer_autotune=None)
        runner=NS(is_pooling_model=False,attn_groups=[[NS(backend=NS(get_name=lambda:"FLASH_ATTN"))]])
        worker=NS(model_runner=runner,vllm_config=NS(kernel_config=config))
        sweep=[]; attention=[]; messages=[]
        def warm_attention(worker):
            exec(statements(warm,94,120),dict(worker=worker,get_pp_group=lambda:NS(world_size=1),
               mixed_batch_attention_warmup=attention.append,logger=NS(info_once=messages.append)))
        exec(statements(args,2827,2834),dict(self=NS(enable_flashinfer_autotune=flag),kernel_config=config))
        exec(statements(warm,385,395),dict(worker=worker,logger=NS(info_once=messages.append),
            current_platform=NS(has_device_capability=lambda sm:sm==90),has_flashinfer=lambda:True,
            _outside_kv_cache_transient_window=contextlib.nullcontext,flashinfer_autotune=sweep.append,
            _warmup_flashinfer_attention=warm_attention))
        g.need(len(sweep)==expected and not attention and bool(messages)==(flag is False),"warmup drift")
        paths.append(dict(option=flag,sweeps=len(sweep),flashinfer_attention=len(attention),messages=messages))
    return dict(test="pinned Python control flow, simulated SM90 and FLASH_ATTN, no CUDA",paths=paths,source_sha256=PINS)
if __name__=="__main__":
    print(json.dumps(replay(Path(sys.argv[1])),sort_keys=True,indent=2))
