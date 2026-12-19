"""Reconcile prospective F4 trial folders. Never starts or controls a deployment."""
import argparse, hashlib, json
from pathlib import Path
from f4_compare import replay, require, write
from f4_plan import roster

def assemble(root):
    from f4_qualification import qualify,load
    root=root.resolve()
    rows=roster()
    assigned={x['slot']:x for x in rows}
    ledger=[]
    seen=set()
    ids=set()
    picked={}
    excluded={}
    replacements={}
    for path in sorted(root.glob('*/receipt.json')):
        source=path.parent
        require(source.resolve().is_relative_to(root),'external receipt')
        event=load(path.read_bytes())
        key,slot=event['attempt'],event['slot']
        require(key==source.name and key not in seen and slot in assigned,'attempt folder or slot')
        seen.add(key)
        uid=event.get('uid')
        if uid:
            require(uid not in ids,'UID repeated')
            ids.add(uid)
        status='unclassified'
        reason=''
        failed=source/'exclusion.json'
        if failed.exists():
            failure=load(failed.read_bytes())
            require(failure['attempt']==key and failure['slot']==slot and
                    failure['classification']=='technical' and bool(failure['reason']),'exclusion record')
            try:qualify(source,assigned[slot])
            except ValueError:pass
            else:raise ValueError('an evaluable receipt cannot be removed as a technical failure')
            require(event['kind'] in ('formal','retry','pilot'),'unknown excluded attempt')
            excluded[key]=(slot,uid,event['kind'],failure['reason'])
            status='excluded'
            reason=failure['reason']
        else:
            rec=qualify(source,assigned[slot])
            require(rec['attempt']==key and rec['slot']==slot and rec['uid']==uid,'qualification identity')
            status=rec['qualification']
            if status=='passed':
                require(slot not in picked,'multiple accepted trials for a slot')
                rec['stdout_path']=(source/rec['stdout_path']).relative_to(root).as_posix()
                picked[slot]=rec
            else:
                require(status=='pilot' and event['kind']=='pilot','unqualified trial')
        if event['kind']=='retry':
            parent=event['retry_of']['attempt']
            require(parent!=key and parent not in replacements,'invalid retry')
            replacements[parent]=(slot,key,event['retry_of'])
        ledger.append(dict(attempt=key,slot=slot,uid=uid,status=status,reason=reason,
                           receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
    for parent,(slot,key,ref) in replacements.items():
        require(excluded.get(parent)==(slot,ref['uid'],ref['kind'],ref['reason']),'retry lacks a corresponding technical exclusion')
        chain=set()
        while parent in replacements:
            require(parent not in chain,'cyclic retry')
            chain.add(parent)
            parent=replacements[parent][1]
    require(all((d/'receipt.json').is_file() for d in root.iterdir() if d.is_dir()),'folder without receipt')
    require(all(k in replacements or code=='pilot' or slot not in picked
                for k,(slot,_,code,reason) in excluded.items()),'an accepted trial bypassed a retry chain')
    missing=[row['slot'] for row in rows if row['slot'] not in picked]
    return ledger,[picked[row['slot']] for row in rows if row['slot'] in picked],missing

def run(root,output):
    ledger,index,missing=assemble(root)
    require(not missing,'unfilled roster '+str(missing))
    require(not output.resolve().is_relative_to(root.resolve()),'keep results outside the raw materials')
    output.mkdir(parents=True,exist_ok=False)
    write(output/'attempts.csv',ledger)
    write(output/'index.csv',index)
    replay(output/'index.csv',output/'metrics',root)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path)
    p.add_argument('output',type=Path)
    cfg=p.parse_args()
    run(cfg.root,cfg.output)
