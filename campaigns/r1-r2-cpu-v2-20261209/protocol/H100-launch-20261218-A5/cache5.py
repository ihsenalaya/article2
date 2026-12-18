import sys,json,hashlib,os
from pathlib import Path
from sample import MODEL,inventory,F
sys.path.insert(0,str(F/'verified/H100-R3-20261217'))
import h0
start=inventory()
h0.verified_model(MODEL,h0.MODEL)
assert all(f.stat().st_uid==0 and not f.stat().st_mode&0o022 for f in [MODEL,*MODEL.iterdir()])
assert start==inventory()
(F/'model-stat').write_text(json.dumps(start))
print('verified',len(start),'model files',h0.MODEL['revision'])
