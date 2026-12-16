"""Compare archival trial and diagnostic streams. No records qualify for a new series."""
from linkage import *
def replay(dest):
    dest.mkdir(parents=True,exist_ok=False)
    with (R/'audit/results/joins.csv').open() as f:
        secondary={r['marker']:r for r in csv.DictReader(f)}
    names={'entry_ns':'kernel_ns','exit_ns':'kernel_exit_ns','pid':'host_pid','ns_tid':'namespace_tid','receipt_ns':'pilot_receipt_ns'}
    all_results={}
    with (dest/'observations.jsonl').open('x') as out:
        for directory in (R/'challenges',Q/'records'):
            group=directory.name
            total=Counter()
            for d in sorted(directory.iterdir()):
                trial,w=witness(d)
                item=dict(group=group,fixture=d.name,trial=trial,formal_eligible=False,
                    raw_forbidden_receipts=sum(p==32181 for _,p,_ in w))
                total['fixtures']+=1
                total['raw_forbidden']+=item['raw_forbidden_receipts']
                try:
                    rows2=list(join(d,trial,w))
                    require(len(rows2)==1000,'partial')
                    if group=='records':
                        with (Q/'analysis'/d.name/'calls.csv').open() as f:
                            prior={r['marker']:r for r in csv.DictReader(f)}
                    else:prior=secondary
                    count=Counter()
                    for r in rows2:
                        old=prior[r['marker']]
                        for key in ('entry_ns','exit_ns','pid','ns_tid','host_tid','leaf','port','errno','receipt_ns','hook_ns'):
                            prev=old[names.get(key,key) if group=='records' or key=='receipt_ns' else key]
                            require(('' if r[key] is None else str(r[key]))==prev,'archival difference '+key)
                        if group=='challenges':
                            for key in ['first_plan','trusted_enforcing','container']:
                                require(old[key]==r[key],'diagnostic difference '+key)
                        else:
                            require({'before':'pre','after':'post','boundary':'boundary'}[r['trusted_enforcing']]==old['phase'],'formal phase drift')
                        count['joined']+=1
                        if r['decision'] is None:count['no_linked_hook']+=1
                        if r['result']=='unresolved':count['unresolved']+=1
                        if r['port']==32181 and r['receipt_ns'] is not None:
                            count['forbidden_vs_trusted_'+r['trusted_enforcing']]+=1
                            if r['result']=='received_despite_deny':count['received_despite_deny']+=1
                    item.update(count)
                    total.update(count)
                except Exception as e:
                    item['failure']=type(e).__name__+' '+str(e)
                    total['held']+=1
                print(json.dumps(item,sort_keys=True),file=out,flush=True)
            all_results[group]=dict(total)
    print(json.dumps(all_results,indent=2,sort_keys=True))
    require(all_results['challenges'].get('joined')==38000 and all_results['records'].get('joined')==63000,'incomplete offline replay')
if __name__=='__main__':replay(Path(sys.argv[1]))
