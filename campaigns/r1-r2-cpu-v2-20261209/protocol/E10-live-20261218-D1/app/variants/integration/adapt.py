"""Pure source transformations for a separate, negative-only controller tree.

Both helpers return strings. They cannot change an active controller, start a
Pod, contact a network, or reserve a slot. The original delivery.py, connect.py,
and run_d1.py files stay untouched.
"""
import ast

def change(code,old,new):
    if code.count(old)!=1:
        raise ValueError("unexpected controller anchor: "+repr(old))
    return code.replace(old,new,1)

def delivery(code):
    ast.parse(code)
    code=change(code,"import e10_channel,e10_broker,live_gate",
                      "import e10_channel,e10_broker,live_gate\nimport continuation")
    code=change(code,"  self.channel=e10_channel.ControllerChannel(ctx,self.public,self.send,self.recv)",
                      "  continuation.configure(self,ctx)")
    code=change(code,"  if ch.closed:return","  if ch.closed or ch.sealed:return")
    code=change(code,"   if ch.position==len(ch.rows) or ch.refused:\n"
                     "    keep(self.root/'close',ch.close())\n"
                     "    self.broker.close()\n"
                     "    self.broker=None\n"
                     "    return",
                     "   require(not ch.refused and result['decrypted'] and len(result['outputs'])==10,'missing positive grant')\n"
                     "   if ch.position==3:\n"
                     "    keep(self.root/'seal',ch.seal())\n"
                     "    return")
    code=change(code,"  row=ch.rows[ch.position]",
                     "  require(ch.position<3,'fourth slot outside fenced continuation')\n"
                     "  row=ch.rows[ch.position]")
    ast.parse(code)
    return code

def admit(connected):
    """Call on an E10 controller after the ordinary connect.py source adaptation."""
    ast.parse(connected)
    code=change(connected,"import delivery\n","import delivery\nimport continuation\n")
    code=change(code," ctx_extra,body_extra=e10_preflight.bundle(d,prior)",
                     " require('negative_ports' in globals(),'negative adapters not installed')\n"
                     " ctx_extra,body_extra=e10_preflight.bundle(d,prior)")
    code=change(code,"   cycle.channel.confirm_result(json.loads(data))",
                     "   continuation.stage(cycle,json.loads(data))")
    target="   note('result-fenced',engine=engine,seq=local(w/'result-boundary.json')['sequence'])\n   return"
    insertion=target.splitlines()[0]+"\n"+"""   continuation.finish(cycle,json.loads(result),last,epoch,min(hard,attested+50),
                       negative_ports,lambda name,value:delivery.keep(cycle.root/name,value))
   return"""
    code=change(code,target,insertion)
    ast.parse(code)
    return code
