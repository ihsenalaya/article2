"""Assemble the negative-only workload in a separate directory. No guest operations."""
from pathlib import Path
import json,sys,hashlib
def build(src,support,delivery,out):
    src,support,delivery,out=map(Path,(src,support,delivery,out))
    v=support/'variants'
    sys.path.insert(0,str(v/'integration'))
    import adapt
    def digest(raw):return hashlib.sha256(raw).hexdigest()
    def pin(leaves):
        h={k.split('/')[-1]:digest(buf) for k,buf in leaves.items() if k.startswith('verified/') and not k.endswith('/continuity.py')}
        assert len(h)==8
        return digest(json.dumps(h,sort_keys=True,separators=(',',':')).encode()).encode()
    def tune(raw,before,after):return adapt.change(raw,before,after)
    leaves={f.relative_to(src).as_posix():f.read_bytes() for f in (src/'verified').glob('*/*') if f.is_file() and not f.is_symlink()}
    assert len(leaves)==9 and pin(leaves)==(src/'stack-pin').read_bytes()
    model='verified/H100-R3-20261217/model_adapter.py'
    reader='verified/H100-R5-20261217/preflight.py'
    code=tune(leaves[model].decode(),"user = Recipient(expected, signer, key, classify_ready)",
                  "user = NegativeRecipient(expected, signer, key, classify_ready)")
    code=tune(code,"    while not user.closed:", "    while not user.closed and not user.sealed:")
    code=tune(code,"    return sentinel\n",
        "    global _negative\n"
        "    insist(user.sealed and user.position==3 and user.classify_one is None,'not sealed')\n"
        "    _negative=user\n"
        "    return sentinel\n")
    code+="\n"+(support/"witness_stimulus.py").read_text()+"\n"+(v/"negative_guest.py").read_text()
    layer=v/"integration"
    code=tune(code,"    output(user.finalized_frame())\n    while not user.closed:",
        "    if user.variant=='revoke':\n        return revoke_status(until,interrupted,user,output)\n"
        "    output(user.finalized_frame())\n    while not user.closed:")
    code+="\n"+(layer/'status_reader.py').read_text()+"\n"
    leaves[model]=code.encode()
    mark="        print('H0 awaiting retirement '+marker+'\\n'+line,flush=True)\n"
    leaves[reader]=tune(leaves[reader].decode(),mark+"        while not received:",
        mark+"        model_adapter.negative_after_engine(until,lambda: received)\n        while not received:").encode()
    leaves['stack-pin']=pin(leaves)
    assert leaves['stack-pin']!=(src/'stack-pin').read_bytes()
    sample=(src/'sample.py').read_text()
    assert sample.count("F/'verified'")==2
    sample=tune(sample,"F/'stack-pin'","F/'nv1/stack-pin'").replace("F/'verified'","F/'nv1/verified'")
    leaves['sample.py']=sample.encode()
    leaves['guard6.py']=(src/'guard6.py').read_bytes()
    code=adapt.admit((src/'admit6.py').read_text())
    code=tune(code,"import continuation\n","import continuation\nimport ports\nimport review\nnegative_ports=ports.Ports\n")
    code=tune(code,"                       negative_ports,lambda name,value:delivery.keep(cycle.root/name,value))",
                   "                       negative_ports(cycle),lambda name,value:delivery.keep(cycle.root/name,value))")
    code=tune(code,"   note('result-fenced',engine=engine,seq=local(w/'result-boundary.json')['sequence'])",
              "   note('result-fenced',engine=engine,seq=local(w/'result-boundary.json')['sequence'])")
    code=tune(code,";python3 -B sample.py",";python3 -B nv1/sample.py")
    code=tune(code,"=path+'/verified'","=path+'/nv1/verified'")
    # Cross-check against the signed context and verifier key in controller memory.
    anchor="   return\n  x=snapshot(w,record,pins,\"running\",report['count'])"
    code=tune(code,anchor,"   verified_receipt=review.review(cycle.root,expected_context_sha256=cycle.channel.ctx,verifier_public=cycle.public.public_key().public_bytes_raw())\n   delivery.keep(cycle.root/'receipt-review',verified_receipt)\n"+anchor)
    code=tune(code, "   require(json.loads(raw)['spec']['targetRef']['name']==name,'unexpected D')\n   kub('-n rg-h0 delete aiplacementdecision d-'+name+' --wait=false')","   current=json.loads(raw)\n   original=local(w/'decision')\n   require(not (w/'transaction/delete-reserved').exists(),'unresolved deletion, preserve for review')\n   require(current['spec']['targetRef']==original['spec']['targetRef']==dict(name=name,namespace='rg-h0') and\n     current['metadata']['annotations']['ai.sovereign.io/placement-token']==original['metadata']['annotations']['ai.sovereign.io/placement-token'],'substitution')\n   target=current['metadata']['uid']\n   if (w/'policy').is_file():\n    owner,=[x for x in local(w/'policy')['metadata']['ownerReferences'] if x.get('controller') and x['kind']=='AIPlacementDecision']\n    require(owner['uid']==target and owner['name']=='d-'+name,'owner mismatch')\n   cond=dict(pod=name,pod_uid=r['uid'],name='d-'+name,uid=target,rv=current['metadata']['resourceVersion'])\n   saveb(w/'cleanup-conditional',cond)\n   out=sh('python3 -IB -c '+shlex.quote(ports.GUEST_DELETE),wire(cond),timeout=4)\n   saveb(w/'cleanup-response',out)\n   reply=json.loads(out)\n   require(reply['status_code'] in (200,202) and reply['uid']==target,'cleanup not acknowledged')")
    leaves['admit6.py']=code.encode()
    external=tune(adapt.delivery(delivery.read_text()),"import continuation","import continuation\nimport status_writer")
    external=tune(external,"  h=hashlib.sha256(data).hexdigest()","  if status_writer.send_status(self,name,data):return\n  h=hashlib.sha256(data).hexdigest()")
    leaves['delivery.py']=external.encode()
    out.mkdir(mode=0o700)
    for k,data in leaves.items():
        f=out/k
        f.parent.mkdir(parents=True,exist_ok=True)
        if k.endswith('.py'):compile(data,k,'exec')
        with f.open('xb') as h:h.write(data)
    return {k:digest(value) for k,value in sorted(leaves.items())}
