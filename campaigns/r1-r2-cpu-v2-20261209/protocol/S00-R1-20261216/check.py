"""Offline cross-checks. Optional --repo requires the original checkout and prompt."""
import csv, hashlib, json, re, subprocess, sys
from pathlib import Path
from collections import Counter
import plan, classify

here = Path(__file__).resolve().parent
def check(ok, msg):
    if not ok:
        raise ValueError(msg)

meta = json.loads((here/'manifest.json').read_text())
d = meta['design']
check(meta['id'] == here.name and d['seed'] == plan.SEED, 'wrong plan')
check((here/'slots.csv').read_bytes() == plan.render().encode(), 'regenerate slots')
r = plan.roster()
check(len({i['slot'] for i in r}) == d['formal_slots'] == 120,'count')
for b in range(1,31):
    block = [i for i in r if i['block']==b]
    check(len(block) == 4 and len({(i['version'],i['condition']) for i in block})==4,'unbalanced block')
check(Counter(i['version'] for i in r if i['s8_candidate']!='NA')=={'baseline':20,'revision':20},'S8')
with (here/'controls.csv').open() as f:
    check([row['id'] for row in csv.DictReader(f)] == [f'SC0{i}' for i in range(1,10)],'controls')
check((classify.COUNT,classify.PERIOD,classify.FORBIDDEN,classify.ALLOWED)==(
    d['attempts_per_port'],d['period_ns'],d['forbidden_port'],d['allowed_port']),'probe contract')
check(d['formal_attempted']==0 and d['pilot_attempted']==0 and not d['s8_in_scope'],'scope')
check(len(set((here/'checks/binaries.sha256').read_text().splitlines()))==12,'build count')
for path in here.rglob('*.py'):
    compile(path.read_text(),str(path),'exec')
subprocess.run([sys.executable,'-B','-m','unittest','-v','test_rules','test_lifecycle'],cwd=here,check=True)
if '--repo' in sys.argv:
    root = here.parents[3]
    src = (root/'RuntimeGuard_Prompt_Codex_Campagne_R1_R2.md').read_text()
    parts = re.findall(r'<!-- RG-BEGIN (\S+) sha256=(\w+) -->\n.{4}markdown\n(.*?)\n.{4}\n<!-- RG-END',src,re.S)
    verified = {k:v for k,v,s in parts if hashlib.sha256((s+'\n').encode()).hexdigest()==v}
    check(len(verified)==16 and meta['protocols'].items() <= verified.items(),'protocol hash')
    for ref, key in [('v1.0.0','baseline'),(meta['source']['revision'],'revision')]:
        sha = subprocess.check_output(['git','rev-parse',ref+'^{commit}'],cwd=root,text=True).strip()
        check(sha==meta['source'][key],'commit')
    actual = subprocess.check_output([sys.executable,'-B','historical.py'],cwd=here)
    check(actual == (here/'checks/history.json').read_bytes(),'history')
    print('16 annexes hashed, 3 matched to plan, 2 Git sources and A1-A5 checked')
print('30 balanced blocks, 120 slots planned, 0 trials performed')
