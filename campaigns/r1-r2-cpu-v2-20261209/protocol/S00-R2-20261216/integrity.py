"""Validate all 16 private annexes, the plan, and local pinned artifacts."""
import hashlib,json,re,subprocess as sp,sys
from policy_s import *
v1=HERE.parent/'S00-R1-20261216'
def source(prompt):
    raw=Path(prompt).read_bytes()
    text=raw.decode('utf-8').replace('\r\n','\n')
    blocks=re.findall(r'<!-- RG-BEGIN (\S+) sha256=(\w+) -->\n.{4}markdown\n(.*?)\n.{4}\n<!-- RG-END (\S+) -->',text,re.S)
    meta=get(v1/'manifest.json')
    verified={k:h for k,h,s,end in blocks if k==end and hashlib.sha256((s+'\n').encode()).hexdigest()==h}
    require(len(verified)==len(blocks)==16 and meta['protocols'].items()<=verified.items(),'annex integrity')
    return len(text.splitlines()),len(blocks)
def artifacts():
    for name in ('fixes','followup'):
        h=(Q2/name/'image.txt').read_text().split()[0]
        require('sha256:'+sha(Q2/name/'remote.manifest')==h,'registry manifest')
    for line in (v1/'checks/local-images.txt').read_text().splitlines()+[(Q2/'followup/image.txt').read_text()]:
        pin,component,tag=line.split()
        info=json.loads(sp.check_output(['docker','inspect','--type=image',tag]))[0]
        require((info['Id'],info['Os'],info['Architecture'])==(pin,'linux','amd64'),component)
        if component!='baseline-agent':require(get(Q2/'images.json')[component].endswith('@'+pin),component)
        print(component,pin,info['Os'],info['Architecture'])
if __name__=='__main__':
    print('Private directive lines and authenticated annexes',source(sys.argv[1]))
    artifacts()
