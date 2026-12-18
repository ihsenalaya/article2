"""Shared offline and live helpers of the R series. No cloud dependencies."""
import csv,json,hashlib,re,bisect
from collections import Counter
from pathlib import Path
from roster import roster,HERE
ID=HERE.name
def require(ok,why):
    if not ok:raise ValueError(why)
def get(p):return json.loads(p.read_bytes())
def rows(p):return [json.loads(v) for v in p.read_bytes().splitlines()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def clean_snapshot(s):
    data=s['data']
    require(set(s['hooks'])=={'lsm_exec','lsm_connect','lsm_file_open'},'unexpected hooks')
    require(all(data[k]==[] for k in ('net_rules','file_rules','exec_rules')),'residual rules')
    for row in data['all_configs']:
        v=tuple(int(x,0) for x in row['value'])
        require(v in [(1,0,0,0,0,0,0,0),(1,0,0,0,0,0,1,0)],'unexpected residual configuration')
    require(0<s['start']<s['end'],'map interval')
def continuity(start,finish):
    require(start['boot']==finish['boot'] and start['maps']==finish['maps'] and start['hooks']==finish['hooks'],'map replacement or boot change')
    require(start['end']<finish['start'],'map chronology')
