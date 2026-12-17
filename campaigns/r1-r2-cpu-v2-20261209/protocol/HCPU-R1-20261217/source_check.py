"""Reconcile the archived product metadata against the CFPB. Never log text or raw identifiers."""
from assets import corpus,Path,sha,json
import urllib.request,concurrent.futures,sys,time
def check(r):
    for i in range(5):
        try:
            with urllib.request.urlopen('https://www.consumerfinance.gov/data-research/consumer-complaints/search/api/v1/'+r['source_id'],timeout=40) as f:
                rows=json.load(f)['hits']['hits']
            src,=[q['_source'] for q in rows if str(q['_source']['complaint_id'])==r['source_id']]
            return dict(id=r['id'],product_match=src['product']==r['target'],source='CFPB',text_available=bool(src.get('complaint_what_happened')))
        except Exception as e:
            if i==4:return dict(id=r['id'],error=type(e).__name__)
            time.sleep(i+1)
if __name__=='__main__':
    a=corpus(Path(sys.argv[1]))
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        out=list(pool.map(check,a))
    Path(sys.argv[2]).write_text(json.dumps(out,indent=2)+'\n',newline='\n')
    print(len(out),sum(x.get('product_match',False) for x in out),sum('error' in x for x in out))
