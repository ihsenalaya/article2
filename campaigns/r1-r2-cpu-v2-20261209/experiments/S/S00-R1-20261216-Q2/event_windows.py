"""Per-event TQ1 extension. Pilot receipts already use the target clock."""
from audit import *
from bisect import bisect_left,bisect_right
def main(out):
    stats=collections.defaultdict(collections.Counter)
    maxima=collections.Counter()
    keys=['user_ns','kernel_ns','hook_ns','kernel_exit_ns','user_return_ns']
    with (out/'events.csv').open('w',newline='') as stream:
        writer=csv.writer(stream,lineterminator='\n')
        writer.writerow(['slot','marker','pilot_receipt_ns']+[f'{k}_pilot_{b}' for k in keys for b in ['low','high']])
        for series in ['records','calibration']:
            for d in sorted((root/series).glob('*/anchors.jsonl')):
                a=root/'analysis'/d.parent.name
                if not (a/'calls.csv').exists():continue
                anchors=sorted((r[k]['monotonic_ns'],r['t1']['monotonic_ns'],r['t4']['monotonic_ns']) for r in rows(d) if r['status']=='observed' for k in ['t2','t3'])
                times=[r[0] for r in anchors]
                for call in csv.DictReader((a/'calls.csv').open()):
                    line=[a.name,call['marker'],call['pilot_receipt_ns']]
                    for k in keys:
                        if not call[k]:
                            assert k=='hook_ns' and call['verdict']=='missing'
                            line+=['','']
                            continue
                        x=int(call[k])
                        i=bisect_left(times,x-1000)-1
                        j=bisect_right(times,x+1000)
                        assert i>=0 and j<len(times)
                        lo,hi=anchors[i][1],anchors[j][2]
                        assert 0<=hi-lo<=50000000
                        if k=='kernel_ns':
                            assert (lo,hi)==(int(call['pilot_low']),int(call['pilot_high']))
                            if call['pilot_receipt_ns']:assert lo<=int(call['pilot_receipt_ns'])
                        line+=[lo,hi]
                        stats[series][k]+=1
                        maxima[series]=max(maxima[series],hi-lo)
                    writer.writerow(line)
    assert stats['records']['kernel_ns']==63000 and stats['calibration']['kernel_ns']==8000
    save(out/'events.json',dict(max_width_ns=maxima,events=stats))
if __name__=='__main__':main(Path(sys.argv[1]))
