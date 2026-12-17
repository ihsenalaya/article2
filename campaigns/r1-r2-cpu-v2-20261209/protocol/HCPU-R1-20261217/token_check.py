"""Verify prompt size and tokenizer compatibility without loading model weights."""
from jinja2.sandbox import ImmutableSandboxedEnvironment
import tokenizers,jinja2,sys
from assets import corpus,Path,json,download,ROOT
from h0 import text,PROMPTS,check
def inspect(cache):
    download(cache)
    cfg=json.loads((cache/'model/tokenizer_config.json').read_bytes())
    tok=tokenizers.Tokenizer.from_file(str(cache/'model/tokenizer.json'))
    render=ImmutableSandboxedEnvironment(trim_blocks=True,lstrip_blocks=True).from_string(cfg['chat_template'])
    checks={}
    for _,label in PROMPTS:
        ids=tok.encode(label,add_special_tokens=False).ids
        check(len(ids)==1 and tok.decode(ids)==label,'single-token label')
        checks[label]=ids[0]
    def length(q):
        prompt=render.render(messages=[dict(role='user',content=text(q))],add_generation_prompt=True)
        check(prompt.endswith('<|im_start|>assistant\n'),'missing template')
        check(prompt.count('<|im_start|>')==3 and prompt.count('<|im_end|>')==2,'unexpected delimiter')
        return len(tok.encode(prompt,add_special_tokens=False).ids)
    lens=[length(r['text']) for r in corpus(cache)]
    check(len(lens)==100 and max(lens)+1<=4096,'context length')
    return dict(model=json.loads((ROOT/'inputs.json').read_bytes())['model']['revision'],
        tokenizers=tokenizers.__version__,jinja2=jinja2.__version__,labels=checks,documents=len(lens),
        min_input=min(lens),max_input=max(lens),sentinel_inputs=[length(q) for q,_ in PROMPTS],inference=False)
if __name__=='__main__':
    data=inspect(Path(sys.argv[1]))
    with Path(sys.argv[2]).open('x',newline='\n') as f:json.dump(data,f,indent=2,sort_keys=True);f.write('\n')
    print(data)
