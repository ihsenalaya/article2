#!/usr/bin/env python3
"""Draw one paired experimental figure from the actual consolidated endpoint and receipt tables."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle


TOOLS = ('runtimeguard', 'tetragon')
PHASES = ('before', 'after')
INK, GRAY, LINE = '#18282e', '#50636b', '#a8b7bd'
BLUE, MISSING, AMBER = '#18586e', '#6b7880', '#8a4719'


def records(path):
    if not path.is_file():
        return []
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def boolean(cell):
    return {'True': True, 'False': False}[cell]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def get_counts(path):
    summary = json.loads((path/'summary.json').read_text())
    require(summary['kind'] in ('two-freeze direct experiment endpoint reconciliation','three-freeze direct experiment endpoint reconciliation'), 'Expected the consolidated direct experiment')
    trials = summary['trials']
    require([t['trial'] for t in trials] == [f'trial-{n:02d}' for n in range(1,11)], 'Expected the ten prescheduled pairs')
    figure_rows = collect_attempt(path,trials,'')
    retry=summary.get('retry',{})
    if retry.get('assigned_once'):
        if retry['trial']:
            trial,endpoints,signed,partial=collect_attempt(path,[retry['trial']],'retry-')[0]
            extra=('06r',endpoints,signed,partial)
        else:
            extra=('06r',{(t,p):(None,None) for t in TOOLS for p in PHASES},[],False)
        figure_rows.insert(6,extra)
    return figure_rows


def collect_attempt(path,trials,prefix):
    phase_counts = defaultdict(Counter)
    observed_uids = defaultdict(set)
    receipts = defaultdict(list)
    unresolved = defaultdict(list)
    for r in records(path/(prefix+'attempts.csv')):
        require(r['tool'] in TOOLS and r['phase'] in PHASES, 'Unknown endpoint stratum')
        expected = boolean(r['expected_permit'])
        success = boolean(r['syscall_success'])
        present = boolean(r['effect_observed'])
        cell = phase_counts[r['trial'],r['tool'],r['phase']]
        cell['n'] += 1
        cell['returns'] += int(success if expected else (not success and r['errno'] == 'operation not permitted'))
        cell['effects'] += int(present == expected)
        observed_uids[r['trial'],r['tool']].add(r['pod_uid'])
    for r in records(path/(prefix+'receipts.csv')):
        receipts[r['trial']].append(r)
    for r in records(path/(prefix+'unappraised-receipts.csv')):
        unresolved[r['trial']].append(r)
    figure_rows = []
    for pair in trials:
        trial = pair['trial']
        arms = pair['arms']
        endpoints = {}
        for tool in TOOLS:
            total = 0
            for phase in PHASES:
                c = phase_counts.pop((trial,tool,phase), Counter())
                require(c['n'] <= 24, f'{trial}/{tool}/{phase}: more than 24 planned attempts')
                endpoints[tool,phase] = ((c['returns'],c['n']),(c['effects'],c['n'])) if c['n'] else (None,None)
                total += c['n']
            require(total==(arms[tool]['attempts_replayed'] or 0), f'{trial}/{tool}: inconsistent endpoint count')
        for tool,arm in arms.items():
            part=arm.get('partial_endpoint_inventory')
            if part:
                observed_uids[trial,tool].update(part['fixture_uids'])
                for phase,c in part['by_phase'].items():
                    endpoints[tool,phase]=((c['return_matches'],c['raw']) if c['raw'] else None,None)
        signed = []
        appraised, missing = receipts.pop(trial,[]), unresolved.pop(trial,[])
        proof = arms['runtimeguard'].get('proof')
        if proof is not None:
            current = observed_uids[trial,'runtimeguard']
            bound = {r['pod_uid'] for r in appraised if boolean(r['valid']) and boolean(r['binding_matches'])}
            require(len(current)==4 and bound<=current, f'{trial}: unidentified current fixture')
            appraised_lines = {int(r['evidence_line']) for r in appraised}
            missing_lines = {int(r['evidence_line']) for r in missing}
            require(len(appraised_lines)==len(appraised) and len(missing_lines)==len(missing) and not appraised_lines & missing_lines,
                    f'{trial}: duplicate signed journal revision')
            require(missing_lines==set(proof['signed_receipts_without_verdict']) and len(appraised)==proof['counts'].get('appraised',0),
                    f'{trial}: signed revision count differs from replay')
            no_policy = sum(r['status']=='matching_policy_missing' for r in missing)
            n = len(appraised) + len(missing)
            signed = [(len(bound),4),(len(appraised),n),(sum(not boolean(r['valid']) for r in appraised),len(appraised)),(no_policy,n)]
        else:
            require(not (appraised or missing), f'{trial}: saved receipts have no replay summary')
        partial = (not pair['paired_functional_complete'] and any(arm['attempts_replayed'] or arm.get('partial_endpoint_inventory') for arm in arms.values()))
        figure_rows.append((trial,endpoints,signed,partial))
    require(not (phase_counts or receipts or unresolved), 'Orphan measurements outside the ten planned pairs')
    return figure_rows


def draw(analysis, output):
    data = get_counts(analysis)
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':8,'pdf.fonttype':42,'axes.unicode_minus':False})
    fig,ax = plt.subplots(figsize=(7.7,7.55),layout=None)
    fig.subplots_adjust(left=.025,right=.975,bottom=.018,top=.985)
    ax.set_xlim(0,100); ax.set_ylim(0,100); ax.axis('off')
    def label(x,y,s,*,size=8,weight='normal',color=INK,align='center',style='normal'):
        ax.text(x,y,s,ha=align,va='center',color=color,fontsize=size,fontweight=weight,fontstyle=style)
    def rule(x1,x2,y,color=LINE,width=.48):
        ax.plot([x1,x2],[y,y],color=color,lw=width,solid_capstyle='butt')
    def number(x,y,value,kind='endpoint'):
        if value is None:
            label(x,y,'—',color=MISSING)
            return
        k,n=value
        if not n:
            label(x,y,'0/0',color=MISSING)
            return
        noteworthy = (kind in ('endpoint','uid','appraised') and k<n) or (kind in ('no_policy','rejected') and k>0)
        label(x,y+.13,f'{k}/{n}',weight='bold' if noteworthy else 'normal',color=AMBER if noteworthy else INK)
        ybar=y-.93
        rule(x-3.8,x+3.8,ybar,color='#cbd5d8',width=1.55)
        if k:
            rule(x-3.8,x-3.8+7.6*k/n,ybar,color=AMBER if noteworthy else '#5294a5',width=1.55)
    label(0,98,'Direct permissions and signed evidence by paired repetition',size=13,weight='bold',align='left')
    groups=[(18,38,'RuntimeGuard'),(40,60,'Tetragon'),(62,100,'RuntimeGuard evidence')]
    for left,right,title in groups:
        label((left+right)/2,93.8,title,size=9.0,weight='bold',color=BLUE)
        rule(left,right,92.1,color=BLUE,width=.9)
    xs=[23,33.5,44.5,55,65,75,85.2,95.5]
    for x,s in zip([3.5,12.7,*xs],['Pair','Phase','Return','Effect','Return','Effect','Pods','Appraised','Rejected','No policy']):
        label(x,89.9,s,size=8.0,weight='bold')
    rule(0,100,88)
    for i,(trial,endpoints,signed,partial) in enumerate(data):
        height=65.5/len(data)
        top=88-i*height
        bottom=top-height
        middle=(bottom+top)/2
        if i%2==0:
            ax.add_patch(Rectangle((0,bottom),100,top-bottom,color='#f2f5f6',lw=0,zorder=-2))
        label(3.5,middle,('06r' if trial=='06r' else trial[-2:])+('*' if partial else ''),weight='bold')
        for j, phase in enumerate(PHASES):
            y=top-height*(.27+.44*j)
            label(8.7,y,phase.capitalize(),size=7.1,color=GRAY,align='left')
            for k,tool in enumerate(TOOLS):
                for x,value in zip(xs[2*k:2*k+2],endpoints[tool,phase]):
                    number(x,y,value)
        for x,value,kind in zip(xs[4:],signed or [None]*4,['uid','appraised','rejected','no_policy']):
            number(x,middle,value,kind)
        rule(0,100,bottom,width=.26)
    for x in (17.6,39,61):
        ax.plot([x,x],[22.5,88],color=LINE,lw=.4)
    lines=[
        'Return and Effect show matches / recorded operations (24 planned per phase per tool). Returns require success or',
        'EPERM as prescribed. Effects require the expected exec marker, file read or TCP marker presence or absence.',
        'Pods counts current fixture UIDs with a valid policy-bound receipt out of four. Appraised and No policy share the',
        'denominator of scoped signed watch revisions. Rejected counts failed verdicts / appraisals. Revisions may repeat a Pod.',
        'A dash marks unavailable data. An asterisk marks an incomplete pair. Its available returns are shown as observed;',
        'the complete independent effect endpoint remains unavailable. Bars show the printed fractions.'
    ]
    if any(row[0]=='06r' for row in data):
        lines.append('06r is the one supplementary attempt at pair 6. The ten numbered primary rows retain their first attempts.')
    for i,line in enumerate(lines):
        label(0,19-i*2.35,line,size=7.1,color=GRAY,align='left')
    output.mkdir(parents=True,exist_ok=True)
    pdf=output/'direct-pairs.pdf'; png=output/'direct-pairs.png'
    if pdf.exists() or png.exists():
        raise FileExistsError('direct-pairs output already exists')
    fig.savefig(pdf,metadata={'Title':'Direct permissions and signed evidence by paired repetition',
                              'CreationDate':None,'ModDate':None,'Creator':'figure_direct_pairs.py'})
    fig.savefig(png,dpi=300,metadata={'Software':'figure_direct_pairs.py'})
    plt.close(fig)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--analysis',type=Path,required=True,help='Consolidated analysis directory')
    parser.add_argument('--out',type=Path,required=True,help='Output directory for direct-pairs.pdf and .png')
    args=parser.parse_args()
    draw(args.analysis,args.out)
