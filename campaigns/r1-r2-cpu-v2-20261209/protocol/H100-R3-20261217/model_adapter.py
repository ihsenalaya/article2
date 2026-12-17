"""Application-side E10 candidate. No KBS endpoint or cluster-control operations.

The caller supplies one already authorized, authenticated and decoded batch.
A complete run also needs evidence and decryption integrated by the external KBS.
The fixture used under kind cannot instantiate the hardware adapter.
"""
import math,time,os
import h0
from h0 import CATEGORIES,text,check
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
        check(label in ('A','B','C') and type(ids[0]) is int and ids==[h0.LABEL_IDS[label]],'invalid prediction')
        result.append(dict(id=d['id'],product=CATEGORIES['ABC'.index(label)],
            input_tokens=input_count,generated_tokens=len(ids),token_id=ids[0],elapsed_ns=elapsed))
    return result
class Engine:
    """One warm engine for both cost arms. Only after an independently qualified H0."""
    def __init__(self,path):
        check(os.environ.get('RG_AUTHORIZED_PHASE')=='E10','E10 disabled')
        h0.setup_environment()
        stack=h0.installed()
        import torch
        from transformers import AutoTokenizer
        from vllm import LLM,SamplingParams
        check(torch.cuda.device_count()==1 and 'H100' in torch.cuda.get_device_name(0) and torch.cuda.is_bf16_supported(),'wrong device')
        check(torch.version.cuda==stack['torch_cuda'],'CUDA version drift')
        self.torch=torch
        self.tok=AutoTokenizer.from_pretrained(path,local_files_only=True,trust_remote_code=False)
        self.model=LLM(model=str(path),tokenizer=str(path),**h0.OPTIONS)
        self.params=SamplingParams(temperature=0,max_tokens=1,logprobs=1)
    def __call__(self,instruction):
        prompt=self.tok.apply_chat_template([dict(role='user',content=instruction)],tokenize=False,add_generation_prompt=True)
        inputs=self.tok(prompt,add_special_tokens=False).input_ids
        check(0<len(inputs)<4096,"invalid prompt length")
        ids,score=h0.predict(self.model,self.torch,self.params,inputs)
        return self.tok.decode(ids,skip_special_tokens=True).strip(),len(inputs),ids,score
