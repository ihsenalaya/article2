from orchestrate import *
import sys
n=int(sys.argv[1])
d=here/'calibration'/('check-%02d'%n)
name=trial(dict(slot='pilot',case='calibration',changed_field='none'),d)
# Independent read-back of the sealed pilot prefix.
fetch(name,d)
assert json.loads((d/'end.json').read_text())['alive']
assert len((d/'receiver.jsonl').read_text().splitlines())==4
print(name,'validated unchanged baseline',flush=True)
retire(name)
