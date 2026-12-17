"""Independently encode four synthetic H0 inputs using the pinned Qwen template."""
import argparse, hashlib, json
from pathlib import Path
import tokenizers
from jinja2.sandbox import ImmutableSandboxedEnvironment
import h0

def encode(path):
    for entry in h0.MODEL["files"]:
        if entry.get("sha256"):
            continue
        data=(path/entry["name"]).read_bytes()
        blob=b"blob "+str(len(data)).encode()+b"\0"+data
        h0.check(entry["git_blob"]==hashlib.sha1(blob).hexdigest(),"model metadata mismatch")
    cfg=json.loads((path/"tokenizer_config.json").read_bytes())
    tok=tokenizers.Tokenizer.from_file(str(path/"tokenizer.json"))
    template=ImmutableSandboxedEnvironment(trim_blocks=True,lstrip_blocks=True).from_string(cfg["chat_template"])
    for label,i in h0.LABEL_IDS.items():
        h0.check(tok.encode(label,add_special_tokens=False).ids==[i] and tok.decode([i])==label,"label encoding")
    rows=[]
    for q,_ in h0.PROMPTS:
        msg=template.render(messages=[dict(role="user",content=h0.text(q))],add_generation_prompt=True)
        h0.check(msg.endswith("<|im_start|>assistant\n"),"wrong template")
        rows.append(tok.encode(msg,add_special_tokens=False).ids)
    h0.check(len(set(map(tuple,rows)))==len(rows)==4 and max(map(len,rows))<4096,"control input count")
    return dict(model=h0.MODEL["revision"],inputs=rows,labels=h0.LABELS,label_ids=h0.LABEL_IDS)

if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("model",type=Path)
    cli.add_argument("--out",type=Path)
    args=cli.parse_args()
    facts=encode(args.model)
    data=(json.dumps(facts,sort_keys=True)+"\n").encode()
    if args.out:
        with args.out.open("xb") as f:f.write(data)
    else:
        h0.check(data==(h0.HERE/"tokens.json").read_bytes(),"token drift")
    print("Synthetic prompt lengths",list(map(len,facts["inputs"])),"label IDs",facts["label_ids"],"offline tokenizers",tokenizers.__version__)
