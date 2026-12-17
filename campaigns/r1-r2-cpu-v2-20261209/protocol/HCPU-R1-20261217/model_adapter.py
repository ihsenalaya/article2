"""Application-side E10 candidate. No KBS endpoint or cluster-control operations.

The caller supplies one already authorized, authenticated and decoded batch.
A complete run also needs evidence and decryption integrated by the external KBS.
The fixture used under kind cannot instantiate the hardware adapter.
"""
import math,time,os,json
from pathlib import Path
from h0 import CATEGORIES,text,check,verified_model
def classify(batch,expected_ids,generate):
    check(len(expected_ids)==len(set(expected_ids))==10,'ten documents')
    check([d['id'] for d in batch]==expected_ids,'order or substitution')
    result=[]
    for d in batch:
        check(set(d)=={'id','text'} and d['text'],'input shape')
        start=time.monotonic_ns()
        label,input_count,ids,score=generate(text(d['text']))
        elapsed=time.monotonic_ns()-start
        check(len(ids)==1 and input_count+1<=4096 and input_count>0,'output length')
        check(math.isfinite(score),'nonfinite prediction')
        check(label in ('A','B','C'),'invalid prediction')
        result.append(dict(id=d['id'],product=CATEGORIES['ABC'.index(label)],
            input_tokens=input_count,generated_tokens=len(ids),token_id=ids[0],elapsed_ns=elapsed))
    return result
class Engine:
    """One warm engine for both cost arms. Only after an independently qualified H0."""
    def __init__(self,path):
        check(os.environ.get('RG_AUTHORIZED_PHASE')=='E10','E10 disabled')
        verified_model(Path(path),json.loads(Path(__file__).with_name('inputs.json').read_bytes())['model'])
        os.environ.update(HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1',VLLM_NO_USAGE_STATS='1',DO_NOT_TRACK='1')
        import torch
        from transformers import AutoTokenizer
        from vllm import LLM,SamplingParams
        check(torch.cuda.device_count()==1 and 'H100' in torch.cuda.get_device_name(0) and torch.cuda.is_bf16_supported(),'wrong device')
        self.torch=torch
        self.tok=AutoTokenizer.from_pretrained(path,local_files_only=True,trust_remote_code=False)
        self.model=LLM(model=str(path),tokenizer=str(path),trust_remote_code=False,dtype='bfloat16',
                       tensor_parallel_size=1,max_model_len=4096,seed=60001)
        self.params=SamplingParams(temperature=0,max_tokens=1,logprobs=1)
    def __call__(self,instruction):
        prompt=self.tok.apply_chat_template([dict(role='user',content=instruction)],tokenize=False,add_generation_prompt=True)
        request,=self.model.generate([prompt],self.params,use_tqdm=False)
        self.torch.cuda.synchronize()
        item,=request.outputs
        ids=list(item.token_ids)
        check(len(ids)==1 and item.logprobs and all(math.isfinite(v.logprob) for step in item.logprobs for v in step.values()),'output')
        return (self.tok.decode(ids,skip_special_tokens=True).strip(),len(request.prompt_token_ids),
                ids,item.logprobs[0][ids[0]].logprob)
