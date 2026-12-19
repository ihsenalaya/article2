"""Prepare an independent copy of the functional collectors. Never start a VM."""
import argparse
import ast
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent
SOURCES = {'D1':'D1/D1-20261219', 'E4':'E4/E4-ID-20261219'}


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('collector source drift: '+old[:46])
    return text.replace(old, new)


def instrument(text, study):
    """Check room for the original full roster at admission, then each batch."""
    text = replace_once(text, 'import lab,design,clocks_legacy,verify',
                        'import capacity\nimport lab,design,clocks_legacy,verify')
    entry='pub=Path(os.environ["'+study+'_PUB"])'
    text=replace_once(text,entry,entry+'\nneed(pub.resolve()==HERE and private.parent.resolve().is_relative_to(pub.resolve()) is False,"isolated paths")')
    # 42 new D1 IDs (20 RG pairs and one pilot). Tetragon does not issue
    # a placement. In E4, same/move use two each, restart/extra use one.
    planned = ('42' if study == 'D1' else
               '21 * sum(2 if k in ("same", "move") else 1 for k in design.KIND)')
    marker='    (private/"staging").touch()'
    text = replace_once(text, marker,
        '    capacity.check_capacity(kub, save, out/"capacity.json", '+planned+')\n'
        '    beat("decision ledger capacity checked")\n'+marker)
    anchor = 'def acquire(folder,req'+(',agents' if study=='D1' else '')+'):\n    check()'
    batch = ('    if req["tool"] == "runtimeguard":\n'
             '        capacity.check_capacity(kub, save, folder/"capacity.json", 2*req["count"])'
             if study=='D1' else
             '    size = 2 if req["kind"] in ("same","move") else 1\n'
             '    capacity.check_capacity(kub, save, folder/"capacity.json", size*req["count"])')
    text = replace_once(text, anchor, anchor+'\n'+batch)
    if study=='D1':
        anchor='            need(all(e["signature"] for e in endpoints),"pilot evidence")'
        text=replace_once(text,anchor,anchor+'\n            capacity.verify_pilot(totals)')
        # Re-admission and a historical held ID belong to the initial run only.
        a=text.index('def confirm_boot():')
        b=text.index('def prep():',a)
        text=text[:a]+text[b:]
        text=replace_once(text,'    confirm_boot()\n','')
    elif study=='E4':
        # No cross-session approval for a descriptive fallback in a new run.
        a=text.index('        prior=',text.index('def collect():'))
        b=text.index('        attempt(kind,"study")',a)
        text=text[:a]+('        pilot=attempt(kind,"pilot")\n'
                      '        (private/"pilot-reviewed").touch()\n'
                      '        beat(kind+" pilot "+pilot+" passed automatic checks")\n')+text[b:]
    # The archived first observation is immutable even on a storage failure.
    point='    save(folder/(side+".json.gz"),shot)' if study=='D1' else '    save(file,result)'
    diag=('    if rg:\n        save(folder/(side+"-ledger.json"), capacity.diagnostics(shot))'
          if study=='D1' else '    save(folder/(side+"-ledger.json"), capacity.diagnostics(result))')
    text=replace_once(text,point,point+'\n'+diag)
    ast.parse(text)
    return text


def prepare(study, src, dest):
    if dest.exists():
        raise FileExistsError('refusing to overwrite an existing study')
    collectors = [p for p in src.iterdir() if p.is_file() and
                  (p.name in ('images.json','pins.json','tetragon.json','roster.csv') or
                   p.suffix=='.py')]
    runner = instrument((src/'run.py').read_text(encoding='utf-8'), study)
    dest.mkdir(parents=True)
    for p in collectors:
        if p.name!='run.py':
            shutil.copyfile(p,dest/p.name)
    (dest/'run.py').write_text(runner, encoding='utf-8',newline='\n')
    if study=='D1':
        shutil.copytree(src/'archive',dest/'archive')
    else:
        f=dest/'figure.py'
        figure=replace_once(f.read_text(encoding='utf-8'),
            'The cross-worker group is descriptive after a failed pilot. ', '')
        figure=replace_once(figure,
            'The A to B group is descriptive only. Its pilot failed the policy linkage check.',
            'Each condition has a separate calibration pair, excluded from the counts.')
        f.write_text(figure,encoding='utf-8',newline='\n')
    for f in ('capacity.py','test_capacity.py'):
        shutil.copyfile(HERE/f,dest/f)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('study',choices=tuple(SOURCES))
    p.add_argument('destination',type=Path)
    p.add_argument('--experiments',type=Path,default=HERE.parent)
    args=p.parse_args()
    prepare(args.study,args.experiments/SOURCES[args.study],args.destination)
