"""E9 full schedule. All three first common anchor runs serve four analyses."""
import csv,random,sys

def roster():
    slots=[]
    def add(condition,n=50,limit=110,split=False,updates=.1,rate=10000,rules=10,count=3):
        for i in range(1,count+1):
            slots.append(dict(slot=f'{condition}-{i:02d}',condition=condition,repeat=i,pods=n,
                maxpods=limit,placement='AB' if split else 'A',updates=updates,rate=rate,rules=rules,
                warmup_s=60,duration_s=180))
    for n in (1,10,50,100):
        add('P'+str(n),n,count=3)
    for n in (100,150,200):
        add('P'+str(n)+'x',n,250,count=3)
    add('Psplit',100,split=True,count=3)
    for u in (0,1,10):add('U'+str(u),updates=u)
    for e in (1000,50000,100000):add('E'+str(e),rate=e)
    for r in (100,1000):add('R'+str(r),rules=r)
    assert len(slots)==48==len({x['slot'] for x in slots})
    random.Random(20261218).shuffle(slots)
    return sorted(slots,key=lambda x:(x['placement']=='AB',x['maxpods'],x['repeat']))
if __name__=='__main__':
    rows=roster()
    w=csv.DictWriter(sys.stdout,rows[0],lineterminator='\n')
    w.writeheader()
    w.writerows(rows)
