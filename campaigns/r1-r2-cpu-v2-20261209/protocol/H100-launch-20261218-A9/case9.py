"""Exercise the image's CPython and pinned vLLM branches without a model or GPU."""
import sys,os,uuid,subprocess,shutil,re,ast,functools,hashlib,json
from types import SimpleNamespace as NS
from pathlib import Path
from concurrent.futures import Future

PINS={
'core_client':'b6307a6302935d9ccd72c0faa5ec1fa88ab2112a2166de8a97238a6661bf73e6',
'llm_engine':'a9bf10428284abc81feb8dea3cc2b6b62d0cc21a28ac14b9ee10c0961db9a12d',
'envs':'c0adcef9664b3777ca9f76888f6dfcf842cdab8e63e47a8f4f8f200800087b47',
'deep_gemm':'d4ca6e384373ba194cc5be069f4f90392d2d2ab34ec41868a60f10936f1a10cd',
'kernel_warmup':'feb9c9c978fd44d91ada1058c91ed9403dd3f4bf3eb343bb83f3e5d62aede68d'}

def source(name):
    raw=Path('/work',name+'.py').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PINS[name]:raise ValueError(name)
    return ast.parse(raw.decode())

def fn(tree,name,klass=None):
    if klass:
        tree,=[x for x in tree.body if isinstance(x,ast.ClassDef) and x.name==klass]
    f,=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name==name]
    f.decorator_list=[]
    exec(compile(ast.Module([f],type_ignores=[]),name,'exec',flags=0x1000000),globals())
    return globals()[name]

def setting(name):
    e,=[v for d in ast.walk(source('envs')) if isinstance(d,ast.Dict)
        for k,v in zip(d.keys,d.values) if isinstance(k,ast.Constant)
        and k.value==name and isinstance(v,ast.Lambda)]
    return eval(compile(ast.Expression(e),name,'eval'))()

assert sys.version_info[:3]==(3,12,3) and not uuid._generate_time_safe
import readline
assert 'GNU readline' in readline.__doc__
envs=NS(**{key:setting(key) for key in ('VLLM_ENABLE_V1_MULTIPROCESSING','VLLM_USE_DEEP_GEMM')},
        VLLM_DEEP_GEMM_WARMUP='full')
current_platform=NS(support_deep_gemm=lambda:True)
has_deep_gemm=lambda:True
logger=NS(warning_once=lambda *x:None,debug=lambda *x:None)
_DEFAULT_CUDA_HOME='/usr/local/cuda'
for name in ['_deep_gemm_nvcc_path','_nvcc_version','is_deep_gemm_supported']:
    fn(source('deep_gemm'),name)
assert _deep_gemm_nvcc_path()=='/usr/local/cuda/bin/nvcc'
expr,=[x.value for x in ast.walk(source('kernel_warmup')) if isinstance(x,ast.Assign)
       and any(isinstance(k,ast.Name) and k.id=='do_deep_gemm_warmup' for k in x.targets)]
deep=eval(compile(ast.Expression(expr),'warmup','eval'))
# Use the actual factory and both utility calls. The executor, IPC and GPU are doubles.
UsageContext=NS(ENGINE_CONTEXT=None)
engine=fn(source('llm_engine'),'from_engine_args','LLMEngine')
core=source('core_client')
factory=fn(core,'make_client','EngineCoreClient')
Executor=NS(get_class=lambda config:None)
EngineCoreRequestType=NS(UTILITY=1)
args=NS(create_engine_config=lambda usage_context:None,disable_log_stats=False)
class Client:
    def __init__(self,*args,**kwargs):
        self.engine_core=NS(reset_mm_cache=lambda:None,get_supported_tasks=lambda:('generate',))
        self.utility_results={}
    def _send_input(self,t,request):
        _,ident,op,data=request
        self.utility_results[ident].set_result(getattr(self.engine_core,op)(*data))

class SyncMPClient(Client):pass
class InprocClient(Client):pass
for c in [SyncMPClient,InprocClient]:
    for k in ('get_supported_tasks','reset_mm_cache'):
        setattr(c,k,fn(core,k,c.__name__))
SyncMPClient.call_utility=fn(core,'call_utility','SyncMPClient')
def create(**kw):
    return factory(kw['multiprocess_mode'],False,None,None,False)
client=engine(create,args,usage_context=None)
client.reset_mm_cache()
assert client.get_supported_tasks()==('generate',)
print(json.dumps(dict(python=sys.version.split()[0],native_uuid=bool(uuid._generate_time_safe),
     client=type(client).__name__,deep_gemm=deep,simulated_gpu=True)))
