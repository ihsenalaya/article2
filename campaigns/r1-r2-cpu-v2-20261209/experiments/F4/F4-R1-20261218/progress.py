"""Write a new, point-in-time table of independently replayed formal F4 receipts."""
import argparse
from pathlib import Path
from bundle import replay_one,table
from f4_assemble import assemble
from f4_plan import roster

def progress(root,path):
    ledger,index,missing=assemble(root/'receipts')
    cells=roster()
    rows=[]
    for rec,cell in zip(index,cells):
        if rec['slot']!=cell['slot']:
            raise ValueError('out of order or incomplete')
        d,=(root/'sessions').glob('*/attempts/'+rec['attempt'])
        diag,checks,metrics=replay_one(root,d)
        rows.append(dict(**{k:cell[k] for k in ('order','slot','block','user_cpus','observation','concurrency')},
                         **{k:rec[k] for k in ('attempt','uid')},
                         **{k:metrics[k] for k in ('attempts','completed','errors','wall_seconds',
                                                   'cpu_total_seconds','cpu_us_per_attempt','completed_per_second')},
                         **{k:diag[k] for k in ('during','dropped','reports','valid','positive','snapshot_signed')}))
    table(path,rows)
    return len(rows),sum(r['completed'] for r in rows),sum(r['errors'] for r in rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('file',type=Path)
    p.add_argument('--root',type=Path,default=Path(__file__).parent)
    args=p.parse_args()
    print(progress(args.root,args.file))
