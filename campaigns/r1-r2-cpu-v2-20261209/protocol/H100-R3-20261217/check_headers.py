"""Replay from the private metadata directory only. Never fetch the weights."""
import json,sys
from pathlib import Path
import headers
from h0 import HERE,check

def main(folder):
    expected=json.loads((HERE/"evidence/headers.json").read_bytes())
    check(headers.replay(folder)==expected,"header report drift")
    print("verified",expected["tensors"],"BF16 tensors in four headers")
    for mode in ("shape","dtype","bounds","hole"):
        files={p.stem:p.read_bytes() for p in folder.glob("*.safetensors.header")}
        index=json.loads((folder/"model.safetensors.index.json").read_bytes())
        name=sorted(files)[0]
        body=json.loads(files[name][8:])
        entry=next(v for k,v in body.items() if k!="__metadata__")
        if mode=="shape":entry["shape"][0]+=1
        if mode=="dtype":entry["dtype"]="FP16"
        if mode=="bounds":entry["data_offsets"][1]+=2
        if mode=="hole":del index["weight_map"][next(iter(index["weight_map"]))]
        data=json.dumps(body,separators=(",",":")).encode().ljust(len(files[name])-8)
        files[name]=len(data).to_bytes(8,"little")+data
        try:headers.audit(index,files)
        except ValueError as ex:print(mode,"rejected",str(ex))
        else:raise ValueError("unexpected accept")
if __name__=="__main__":main(Path(sys.argv[1]))
