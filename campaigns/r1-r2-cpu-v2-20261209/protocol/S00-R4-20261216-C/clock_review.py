"""Recompute the original hold and independent local clock diagnostics. No cloud API."""
import csv,hashlib,json,statistics,sys
from datetime import datetime
from pathlib import Path
C=Path(__file__).resolve().parents[2]
prior='S00-R3-20261216-A3-02'
X=C/'experiments/S'/prior
V=C/'review/S'/prior
checks=Path(__file__).resolve().parent/'checks'
def rows(path):
    with path.open() as f:return list(csv.DictReader(f))
def get(path):return json.loads(path.read_bytes())
def delta(a,b):
    return int(a['utc_ns'])-int(b['utc_ns'])-(int(a['boot_ns'])-int(b['boot_ns']))

def historical():
    hold=get(X/'HOLD.json')
    events=[json.loads(line) for line in (X/'ledger.jsonl').read_text().splitlines()]
    assert len(events)==44*3
    assert all([x['event'] for x in events[i:i+3]]==['reserved','sealed','verified'] for i in range(0,len(events),3))
    assert events[-1]['slot']==hold['after']=='SR3-044'
    levels=rows(V/'clock-trend.csv')
    last=[p for p in levels if p['utc']<=hold['utc']]
    assert all(abs(float(p['wall_s'])-float(p['boot_s'])-float(p['difference_s']))<.000002 for p in last)
    jump,a,b=max((float(b['difference_s'])-float(a['difference_s']),a['utc'],b['utc'])
        for i,b in enumerate(last) for a in last[:i] if 0<float(b['wall_s'])-float(a['wall_s'])<=300)
    assert round(jump,6)==hold['peak_increment_s'] and a==hold['peak_from_utc'] and b==hold['peak_to_utc']
    assert round(hold['wall_s']-hold['boot_s'],6)==hold['difference_s']==4.72445
    assert hold['difference_s']<5 and hold['remaining_s']<jump and max(hold['projected_s'])<5
    gap=float(last[-1]['difference_s'])-float(last[0]['difference_s'])
    assert gap>1
    return dict(ledger_rows=len(events),reserved=44,verified=44,prior_delta_s=hold['difference_s'],
                threshold_crossed=False,max_300s_rise_s=round(jump,6),margin_s=hold['remaining_s'],
                historical_first_delta_s=float(last[0]['difference_s']),rise_until_last_sample_before_hold_s=round(gap,6),
                min_unexplained_by_integer_floor_s_exclusive=round(hold['difference_s']-1,6))

def project(wsl,windows):
    # This function is for the private custodian. Export only relative intervals and counts.
    sync=rows(wsl/'real-01/sync.csv')
    fields=['utc_ns','boot_ns','mono_ns','raw_ns','timesync_marker_utc_ns']
    with (checks/'wsl-relative.csv').open('x') as out:
        wr=csv.writer(out,lineterminator='\n');wr.writerow(fields)
        for s in sync:
            wr.writerow([int(s[k])-int(sync[0][k]) for k in fields])
    host=rows(windows/'samples.csv')
    with (checks/'host-relative.csv').open('x') as out:
        wr=csv.writer(out,lineterminator='\n');wr.writerow(['seq','utc_ns','tick_ns','active_ns','span_ns','fault'])
        for s in host:
            if int(s['tick_ns'])-int(host[0]['tick_ns'])>600_000_000_000:break
            wr.writerow([s['seq']]+[int(s[k])-int(host[0][k]) for k in ['utc_ns','tick_ns','active_ns']]+[s['span_ns'],s['fault']])
    out=[]
    t=get(X/'reservation.json')
    journal=rows(wsl/'journal.csv')
    for s in journal:
        dt=(int(s['wall_us'])-t['epoch']*10**6)*1000
        db=int(s['monotonic_us'])*1000-t['initial_ns']
        # Only the clock differences are exported, no system log messages, names or account data.
        out.append((dt,db))
    with (checks/'journal-relative.csv').open('x') as stream:
        wr=csv.writer(stream,lineterminator='\n')
        wr.writerow(['utc_from_legacy_epoch_ns','mono_from_legacy_boot_ns'])
        wr.writerows(out)

def summarise():
    journal=rows(checks/'journal-relative.csv')
    offsets=[(int(t['utc_from_legacy_epoch_ns'])-int(t['mono_from_legacy_boot_ns']))/1e9 for t in journal]
    assert int(journal[0]['utc_from_legacy_epoch_ns'])<0<int(journal[1]['utc_from_legacy_epoch_ns'])
    w=rows(checks/'wsl-relative.csv')
    jumps=[];markers=[]
    for a,b in zip(w,w[1:]):
        if abs(delta(b,a))>1000000:jumps.append((int(b['boot_ns']),delta(b,a)))
        if int(b['timesync_marker_utc_ns'])!=int(a['timesync_marker_utc_ns']):markers.append(int(b['boot_ns']))
    paired=sum(min(abs(m-k) for m in markers)<=300000000 for k,v in jumps)
    h=rows(checks/'host-relative.csv')
    assert all(i==int(a['seq']) and not a['fault'] for i,a in enumerate(h))
    return dict(legacy=historical(),metadata_only=dict(rows=len(journal),origin_neighbor_proxy_s=offsets[:2]),
        wsl=dict(samples=len(w),elapsed_boot_ns=int(w[-1]['boot_ns']),utc_minus_boot_ns=delta(w[-1],w[0]),
            maximum_boot_mono_delta_ns=max(abs(int(t['boot_ns'])-int(t['mono_ns'])) for t in w),
            maximum_gap_ns=max(int(b['boot_ns'])-int(a['boot_ns']) for a,b in zip(w,w[1:])),
            mono_minus_raw_ns=int(w[-1]['mono_ns'])-int(w[-1]['raw_ns']),
            utc_boot_steps_over_1ms=len(jumps),net_steps_ns=sum(v for _,v in jumps),marker_changes=len(markers),
            steps_with_marker_change_within_300ms=paired),
        windows_initial=dict(samples=len(h),elapsed_ticks_ns=int(h[-1]['tick_ns']),
            max_abs_delta_ns=max(abs(int(t['utc_ns'])-int(t['tick_ns'])) for t in h),
            max_abs_suspend_ns=max(abs(int(t['tick_ns'])-int(t['active_ns'])) for t in h),
            max_gap_ns=max(int(b['tick_ns'])-int(a['tick_ns']) for a,b in zip(h,h[1:])),complete_six_hour_check=False))
if __name__=='__main__':
    if len(sys.argv)>1:
        if len(sys.argv)!=4 or sys.argv[1]!='--private-project':raise ValueError('arguments')
        project(Path(sys.argv[2]),Path(sys.argv[3]))
    print(json.dumps(summarise(),sort_keys=True,indent=2))
