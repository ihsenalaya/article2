"""H0 numerical checks and offline comparison. No standalone hardware entry point.
No infrastructure client. This program never grants a key or verifies a hardware certificate.
"""
import argparse, hashlib, os, json, math, importlib.metadata as md
from pathlib import Path
CATEGORIES=['Credit card','Credit reporting or other personal consumer reports','Student loan']
PROMPTS=[
    ('Card purchase duplicated on my credit card statement.','A'),
    ('The credit bureau lists another person on my credit report.','B'),
    ('My university student loan repayment schedule is wrong.','C'),
    ('My card issuer charged my credit card twice for the same flight.','A')]
def check(ok,reason):
    if not ok:raise ValueError(reason)
def text(question):
    return 'Classify the consumer product. Reply with exactly A, B or C. A = Credit card. B = Credit reporting or other personal consumer reports. C = Student loan.\nComplaint:\n'+question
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
HERE = Path(__file__).resolve().parent
MODEL = json.loads((HERE / "inputs.json").read_bytes())["model"]
IMAGE = "vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484"
ENV = dict(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", VLLM_NO_USAGE_STATS="1",
           DO_NOT_TRACK="1", VLLM_CONFIDENTIAL_COMPUTE="1", VLLM_RAISE_ON_LOGIT_NANS="1",
           VLLM_USE_FLASHINFER_SAMPLER="0")
OPTIONS = dict(dtype="bfloat16", tensor_parallel_size=1, max_model_len=4096,
               max_num_seqs=1, gpu_memory_utilization=0.70, seed=60001,
               trust_remote_code=False, generation_config="vllm")
LABELS = [x[1] for x in PROMPTS]
LABEL_IDS = {"A":32, "B":33, "C":34}
def fixed_ids():
    return json.loads((HERE / "tokens.json").read_bytes())["inputs"]

def setup_environment():
    check("VLLM_USE_V2_MODEL_RUNNER" not in os.environ, "obsolete runner switch")
    for k,v in ENV.items():
        check(os.environ.get(k, v)==v, "environment drift "+k)
    os.environ.update(ENV)

def versions():
    return {p:md.version(p) for p in ("vllm","torch","transformers","tokenizers","flashinfer-python")}

def resolved_stack():
    locked=json.loads((HERE/"stack.json").read_bytes())
    check(locked["complete"] is True and locked["image"]==IMAGE and
          locked["torch_cuda"]=="13.0" and all(locked["packages"].values()),"unresolved stack")
    return locked

def installed():
    locked=resolved_stack()
    check(locked["image"]==IMAGE and locked["packages"]==versions(),"package drift")
    return locked

def tokens(tokenizer,question):
    rendered=tokenizer.apply_chat_template([dict(role="user",content=text(question))],
                                           tokenize=False,add_generation_prompt=True)
    ids=tokenizer(rendered,add_special_tokens=False).input_ids
    check(0<len(ids)<4096 and all(type(i) is int and i>=0 for i in ids),"invalid prompt")
    return ids

def predict(llm,torch,params,ids):
    response,=llm.generate([{"prompt_token_ids":ids.copy()}],params,use_tqdm=False)
    torch.cuda.synchronize()
    check(list(response.prompt_token_ids)==ids,"engine input mismatch")
    item,=response.outputs
    out=list(item.token_ids)
    check(len(out)==1 and len(item.logprobs or [])==1 and out[0] in item.logprobs[0],"missing scores")
    check(all(math.isfinite(v.logprob) for v in item.logprobs[0].values()),"non-finite scores")
    return out,item.logprobs[0][out[0]].logprob

def _sentinel(engine,path):
    """Call from a fresh process only after the external verifier and OCI gate."""
    check(engine in ("transformers","vllm"),"engine")
    setup_environment()
    lock=installed()
    import torch
    from transformers import AutoTokenizer
    check(torch.cuda.is_available() and torch.cuda.device_count()==1 and torch.cuda.is_bf16_supported(),"CUDA/BF16 unavailable")
    check("H100" in torch.cuda.get_device_name(0) and torch.version.cuda==lock["torch_cuda"],"device or CUDA drift")
    a=torch.arange(16,device="cuda",dtype=torch.bfloat16).reshape(4,4)
    b=a@torch.eye(4,dtype=torch.bfloat16,device="cuda")
    torch.cuda.synchronize()
    check(torch.equal(a,b) and bool(torch.isfinite(b).all()),"CUDA sentinel")
    tok=AutoTokenizer.from_pretrained(path,local_files_only=True,trust_remote_code=False)
    rows=[tokens(tok,q) for q,_ in PROMPTS]
    check(rows==fixed_ids(),"tokenizer or template drift")
    out_ids=[]
    if engine=="transformers":
        from transformers import AutoModelForCausalLM
        model=AutoModelForCausalLM.from_pretrained(path,local_files_only=True,trust_remote_code=False,
                   dtype=torch.bfloat16,use_safetensors=True).to("cuda").eval()
        for row in rows:
            inputs=torch.tensor([row],dtype=torch.long,device="cuda")
            with torch.inference_mode():
                out=model.generate(input_ids=inputs,attention_mask=torch.ones_like(inputs),max_new_tokens=1,
                                   do_sample=False,num_beams=1,return_dict_in_generate=True,output_logits=True)
            torch.cuda.synchronize()
            check(len(out.logits)==1 and bool(torch.isfinite(out.logits[0]).all()),"invalid reference scores")
            out_ids.append(out.sequences[0,-1:].tolist())
    else:
        from vllm import LLM,SamplingParams
        llm=LLM(model=str(path),tokenizer=str(path),**OPTIONS)
        params=SamplingParams(temperature=0,max_tokens=1,logprobs=1)
        for row in rows:
            out_ids.append(predict(llm,torch,params,row)[0])
    return dict(engine=engine,labels=[tok.decode(t,skip_special_tokens=True).strip() for t in out_ids],
                input_ids=rows,token_ids=out_ids,gpu=torch.cuda.get_device_name(0),
                cuda=torch.version.cuda,versions=versions(),cuda_sentinel=True,finite=True)

def compare(a,b):
    expected=resolved_stack()
    for item,engine in [(a,"transformers"),(b,"vllm")]:
        check(item["engine"]==engine and item["labels"]==LABELS,"engine or category mismatch")
        check(item["input_ids"]==fixed_ids() and all(type(t) is int for row in item["input_ids"] for t in row),
              "input drift")
        check(item["token_ids"]==[[LABEL_IDS[k]] for k in LABELS] and
              all(type(x[0]) is int for x in item["token_ids"]),"first token mismatch")
        check(item["cuda_sentinel"] is True and item["finite"] is True,"missing numerical control")
        check(item["versions"]==expected["packages"] and "H100" in item["gpu"] and
              item["cuda"]==expected["torch_cuda"],"runtime mismatch")
    check(a["gpu"]==b["gpu"],"GPU mismatch")
    return dict(numerical_controls=4,hardware_binding_verified=False)

if __name__=="__main__":
    cli=argparse.ArgumentParser(description="Offline H0 comparison only")
    cli.add_argument("--compare",nargs=2,type=Path,required=True)
    print(json.dumps(compare(*(json.loads(q.read_bytes()) for q in cli.parse_args().compare))))
