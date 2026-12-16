"""Offline OCI fragment and crash-safe, single-writer journal for S.
No shell commands, deployment, Azure or Kubernetes client.
"""
from contextlib import contextmanager
import copy
import fcntl
import json
import os
from pathlib import Path
import re
from plan import roster

HOOK = dict(path='/opt/rg-s/startup-hook',args=['/opt/rg-s/startup-hook'],timeout=50)
SLOTS = [row['slot'] for row in roster()]

def prepare_bundle(spec, version, scope):
    """Apply only to an offline copy. Scope must come from the trusted host."""
    if version not in ('baseline','revision') or scope not in ('managed','outside'):
        raise ValueError('unresolved scope')
    result = copy.deepcopy(spec)
    hooks = result.get('hooks',{})
    if not isinstance(hooks,dict) or any(not isinstance(items,list) for items in hooks.values()):
        raise ValueError('invalid hook list')
    matches = [(key,i) for key,items in hooks.items() for i,h in enumerate(items)
               if h['path'] == HOOK['path']]
    required = version == 'revision' and scope == 'managed'
    if matches:
        if not required or matches != [('createRuntime',0)] or hooks['createRuntime'][0] != HOOK:
            raise ValueError('unexpected hook')
    elif required:
        result.setdefault('hooks',{}).setdefault('createRuntime',[]).insert(0,copy.deepcopy(HOOK))
    return result

def position(events):
    """An open slot must be reconciled, never issued a second time."""
    idx, active, stop = 0, None, False
    ids = set()
    for e in events:
        if stop or idx == len(SLOTS) or e['slot'] != SLOTS[idx]:
            raise ValueError('out of order or stopped')
        if not re.fullmatch('[a-f0-9]{32}',e['trial']):
            raise ValueError('trial id')
        if e['step'] == 'reserved' and not active and e['trial'] not in ids:
            ids.add(e['trial'])
            active = e['trial']
        elif active == e['trial'] and e['step'] in ('sealed','hold'):
            if not re.fullmatch('[a-f0-9]{64}',e['record_sha256']):
                raise ValueError('missing archive digest')
            stop = e['step'] == 'hold'
            idx += 1
            active = None
        else:
            raise ValueError('invalid transition')
    if stop:
        return 'hold', None
    if idx == len(SLOTS):
        return 'closed', None
    return ('reconcile' if active else 'next'), SLOTS[idx]

@contextmanager
def journal(directory):
    """Private local directory on a persistent Linux filesystem. Hold for the session."""
    path = Path(directory)/'session.jsonl'
    with path.open('a+',encoding='utf-8') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        f.seek(0)
        data = f.read()
        if data and not data.endswith('\n'):
            raise ValueError('torn journal')
        rows = [json.loads(row) for row in data.splitlines()]
        status = position(rows)
        def append(event):
            row = json.dumps(event,sort_keys=True)
            after = position(rows+[event])
            f.write(row+'\n')
            f.flush()
            os.fsync(f.fileno())
            rows.append(json.loads(row))
            return after
        yield status,append
