"""Verify the closed prefix before emitting a checkpoint. Do not mix in pilots."""
import argparse,csv,json
from pathlib import Path
from verify import replay,get,need,FIELDS

def table(dest,rows):
    need(rows,'empty '+str(dest))
    columns=list(dict.fromkeys(k for r in rows for k in r))
    with dest.open('x',encoding='utf8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=columns,lineterminator='\n')
        w.writeheader()
        for row in rows:
            w.writerow({k:json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)
                        if type(v) in (dict,list) else v for k,v in row.items()})

def closed(root):
    return sorted([p.parent for p in (root/'sessions').glob('*/attempts/*/result.json')],
                  key=lambda p:get(p/'result.json')['utc'])
def prefix(root,offset=0):
    rows=[]
    for d in closed(root):
        r=get(d/'result.json')
        if r['phase']!='primary' or r['status']!='accepted':continue
        need(r['block']==len(rows)+1,'out of order or duplicate')
        if r['block']<=offset:
            rows.append(None)
            continue
        v=replay(d)
        need(v==get(d/'qualified.json'),'replay differs')
        a=v['rows']
        allcpu={(x['variant'],x['mode']):sum(x[k] for k in FIELDS) for x in a}
        delta=[(allcpu[t,'C3']-allcpu[t,'C0'])/2000 for t in ('original','inherited')]
        rows.append(dict(block=r['block'],attempt=d.name,measurements=len(a),
                         attempted=sum(x['attempted'] for x in a),completed=sum(x['completed'] for x in a),
                         errors=sum(x['errors'] for x in a),original_delta_us=delta[0],inherited_delta_us=delta[1],
                         generated=sum(x['generated'] for x in v['controls']),dropped=sum(x['dropped'] for x in v['controls']),
                         exchanges=sum(x['observed'] for x in v['clocks']),during=v['clocks'][1]['during']))
    return rows[offset:]

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('dest',type=Path)
    p.add_argument('--root',type=Path,default=Path(__file__).parent)
    args=p.parse_args()
    rows=prefix(args.root)
    table(args.dest,rows)
    print(len(rows),sum(x['completed'] for x in rows),sum(x['errors'] for x in rows))
