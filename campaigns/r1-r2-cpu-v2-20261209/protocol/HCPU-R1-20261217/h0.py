"""Read local facts, run a synthetic GPU sentinel only inside an explicitly authorized H0 Pod.
No infrastructure client. This program never grants a key or verifies a hardware certificate.
"""
import argparse,hashlib,os,sys,json,time,subprocess,importlib.metadata as md
from pathlib import Path
CATEGORIES=['Credit card','Credit reporting or other personal consumer reports','Student loan']
PROMPTS=[
    ('Card purchase duplicated on my credit card statement.','A'),
    ('The credit bureau lists another person on my credit report.','B'),
    ('My university student loan repayment schedule is wrong.','C')]
def check(ok,reason):
    if not ok:raise ValueError(reason)
def text(question):
    return 'Classify the consumer product. Reply with exactly A, B or C. A = Credit card. B = Credit reporting or other personal consumer reports. C = Student loan.\nComplaint:\n'+question
def facts():
    def get(command):
        try:return subprocess.run(command,capture_output=True,timeout=8,check=True,text=True).stdout.strip()[:340]
        except (OSError,subprocess.SubprocessError):return None
    lsm=Path('/sys/kernel/security/lsm')
    return {'lsm':lsm.read_text().strip() if lsm.is_file() else None,
            'devices':[str(d) for d in Path('/dev').glob('nvidia*') if d.is_char_device()],
            'tpm_visible':Path('/dev/tpmrm0').exists(),'snp_guest_visible':Path('/dev/sev-guest').exists(),
            'pci':get(['nvidia-smi','--query-gpu=name,driver_version,pci.bus_id','--format=csv,noheader']),
            'cc':get(['nvidia-smi','conf-compute','-q']),
            'proof_of_assignment':False,'attested':False}
def verified_model(path,info):
    h=hashlib.sha256
    for a in info['files']:
        p=path/a['name']
        check(p.parent==path and p.is_file() and not p.is_symlink() and p.stat().st_size==a['size'],'missing model input')
        if a.get('sha256'):
            d=h()
            with p.open('rb') as f:
                for chunk in iter(lambda:f.read(1048576),b''):d.update(chunk)
            check(d.hexdigest()==a['sha256'],'shard digest')
        else:
            body=p.read_bytes()
            check(hashlib.sha1(b'blob '+str(len(body)).encode()+b'\0'+body).hexdigest()==a['git_blob'],'model metadata')
    check(len([a for a in info['files'] if a['name'].endswith('.safetensors')])==4,'shard count')
    check({f.name for f in path.iterdir()}=={i['name'] for i in info['files']},'unexpected model files')
def sentinel(engine,path):
    # A separate short-lived process per engine on the same assigned device.
    os.environ.update(HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1',VLLM_NO_USAGE_STATS='1',DO_NOT_TRACK='1')
    import torch
    from transformers import AutoTokenizer
    check(torch.cuda.is_available() and torch.cuda.device_count()==1 and torch.cuda.is_bf16_supported(),'CUDA/BF16 unavailable')
    check('H100' in torch.cuda.get_device_name(0),'wrong GPU')
    a=torch.arange(16,device='cuda',dtype=torch.bfloat16).reshape(4,4)
    b=a@torch.eye(4,dtype=torch.bfloat16,device='cuda')
    torch.cuda.synchronize()
    check(torch.equal(a,b) and bool(torch.isfinite(b).all()),'CUDA sentinel')
    tok=AutoTokenizer.from_pretrained(path,local_files_only=True,trust_remote_code=False)
    prompts=[tok.apply_chat_template([{'role':'user','content':text(q)}],tokenize=False,add_generation_prompt=True) for q,_ in PROMPTS]
    result=[]
    if engine=='transformers':
        from transformers import AutoModelForCausalLM
        m=AutoModelForCausalLM.from_pretrained(path,local_files_only=True,trust_remote_code=False,dtype=torch.bfloat16,use_safetensors=True).to('cuda').eval()
        for p in prompts:
            inputs=tok(p,add_special_tokens=False,return_tensors='pt').to('cuda')
            with torch.inference_mode():
                out=m.generate(**inputs,max_new_tokens=1,do_sample=False,return_dict_in_generate=True,output_logits=True)
            torch.cuda.synchronize()
            check(all(bool(torch.isfinite(v).all()) for v in out.logits),'non-finite scores')
            result.append(out.sequences[0,-1:].tolist())
    else:
        from vllm import LLM,SamplingParams
        import math
        model=LLM(model=str(path),tokenizer=str(path),trust_remote_code=False,dtype='bfloat16',tensor_parallel_size=1,max_model_len=4096,seed=60001)
        out=model.generate(prompts,SamplingParams(temperature=0,max_tokens=1,logprobs=1),use_tqdm=False)
        torch.cuda.synchronize()
        for r in out:
            item=r.outputs[0]
            check(item.logprobs and all(math.isfinite(v.logprob) for step in item.logprobs for v in step.values()),'non-finite returned log probabilities')
            result.append(list(item.token_ids))
    labels=[tok.decode(ids,skip_special_tokens=True).strip() for ids in result]
    check(len(result)==len(PROMPTS) and all(len(ids)==1 for ids in result),'token count')
    return dict(engine=engine,labels=labels,token_ids=result,expected=[x[1] for x in PROMPTS],
                gpu=torch.cuda.get_device_name(0),cuda=torch.version.cuda,versions={k:md.version(k) for k in ['torch','transformers']+(['vllm'] if engine=='vllm' else [])})
def compare(a,b):
    check(a['engine']=='transformers' and b['engine']=='vllm','engine order')
    check(a['labels']==b['labels']==[x[1] for x in PROMPTS],'category mismatch')
    check(a['token_ids']==b['token_ids'] and len(a['token_ids'])==len(PROMPTS) and
          all(len(x)==1 and type(x[0]) is int and x[0]>=0 for x in a['token_ids']),'token mismatch')
    check('H100' in a['gpu'] and a['cuda'] and a['versions']['torch']==b['versions']['torch']
          and a['versions']['transformers']==b['versions']['transformers'],'runtime mismatch')
    check(a['gpu']==b['gpu'] and a['cuda']==b['cuda'],'stack mismatch')
    return {'synthetic_sentinel_match':True,'hardware_binding_verified':False}
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--engine',choices=['transformers','vllm'])
    p.add_argument('--model',type=Path)
    p.add_argument('--out',type=Path)
    p.add_argument('--compare',nargs=2,type=Path,metavar=('TRANSFORMERS','VLLM'))
    args=p.parse_args()
    if args.compare:
        check(not args.engine,'select a single action')
        print(json.dumps(compare(*(json.loads(q.read_bytes()) for q in args.compare))))
        sys.exit(0)
    f=facts()
    if not args.engine:
        print(json.dumps(f))
    else:
        check(os.environ.get('RG_AUTHORIZED_PHASE')=='H0' and args.out and args.model,'H0 disabled')
        check(f['pci'] and 'H100' in f['pci'] and f['devices'],'no H100')
        info=json.loads(Path(__file__).with_name('inputs.json').read_bytes())['model']
        verified_model(args.model,info)
        with args.out.open('x') as out:
            try: result=sentinel(args.engine,args.model)
            except Exception as exc:
                json.dump(dict(engine=args.engine,failed=type(exc).__name__,hardware_binding_verified=False),out)
                raise
            json.dump(result,out)
