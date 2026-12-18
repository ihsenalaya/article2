"""Descriptive, post hoc agreement with the archived CFPB Product field.
Use a single verified prefix at a time. Repeated predictions are not independent cases.
"""
from pathlib import Path
import json,sys,hashlib,collections,importlib.util,argparse
HERE=Path(__file__).resolve().parent
def check(ok,why):
    if not ok: raise ValueError(why)
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
def targets(cache=None):
    lab=module("rg_labels",HERE.parents[1]/"H100-R3-20261217"/"h0.py")
    check(lab.LABEL_IDS==dict(A=32,B=33,C=34),"changed token map")
    labels=lab.CATEGORIES
    check(sorted(labels)==labels and len(set(labels))==3,"class map")
    expected=[labels[i%3] for i in range(100)]
    if cache:
        asset=module("rg_corpus",HERE.parents[1]/"HCPU-R1-20261217"/"assets.py")
        rows=asset.corpus(cache)
        frozen=json.loads((HERE/'frozen.json').read_bytes())['documents']
        check([r['id'] for r in rows]==sum(frozen,[]) and [r['target']for r in rows]==expected,"source mismatch")
    return labels,expected
def evaluate(view,labels,expected):
    audit=module('rg_cost',HERE/'cost.py')
    stats=audit.replay(view)
    phase=stats['phase']
    result={}
    rows=[json.loads(line) for line in (view/'arms.jsonl').read_bytes().splitlines()]
    for arm in sorted(set(r['arm'] for r in rows)):
        preds=collections.defaultdict(list)
        matrix=[[0]*3 for _ in range(3)]
        for row in rows:
            if row['arm']!=arm:continue
            for sample in row['documents']:
                i=10*(row['lot']-1)+sample['index']-1
                check(0<=i<100 and sample['token_id'] in (32,33,34),'unmapped output')
                y=sample['token_id']-32
                preds[i].append(y)
                matrix[labels.index(expected[i])][y]+=1
        n=sum(map(sum,matrix))
        agreement=sum(matrix[k][k]for k in range(3))
        result[arm]=dict(predictions=n,matched=agreement,disagreed=n-agreement,
              distinct_documents=len(preds),documents_with_changing_predictions=sum(len(set(s))>1 for s in preds.values()),
              confusion_rows_source_columns_prediction=matrix)
    return dict(phase=phase,labels=labels,arms=result,scope='post hoc product-label agreement on a fixed, repeatedly sampled corpus',
                input_sha256=hashlib.sha256((view/'arms.jsonl').read_bytes()).hexdigest())
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('view',type=Path)
    cli.add_argument('--cache',type=Path,help='verify original CFPB rows and ordering privately')
    opt=cli.parse_args()
    print(json.dumps(evaluate(opt.view,*targets(opt.cache)),sort_keys=True,indent=2))
