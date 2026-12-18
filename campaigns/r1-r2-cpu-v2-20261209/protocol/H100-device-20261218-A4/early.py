"""Generate the A4 device-control transport revision from the immutable A4 controller."""
import ast,sys
from pathlib import Path
def render(original):
    anchor=" collector.clean(sh,w,local(w/'map-pins'))"
    mark="  collector.all_published(w,sh,record['uid'],last['count'])"
    if original.count(anchor)!=1 or original.count(mark)!=1:
        raise ValueError("unexpected A4 controller")
    src=original.replace(anchor+'\n','').replace("saveb(w/'tail',raw)","saveb(w/'at-removal',raw)")
    src=src.replace(mark,"""  note('drained-at-removal',count=last['count'],digest=last['digest'])
 collector.clean(sh,w,local(w/'map-pins'))
 if (w/'with-T').exists():
  raw=kub('-n aiops-system get runtimeplacementevidences -o json')
  saveb(w/'tail',raw)
  final,=[v for v in json.loads(raw)['items'] if v.get('status',{}).get('podUID')==record['uid']]
  if final['status']!=tip['status'] or final['spec']!=tip['spec']:
   last=collector.drainer(w,sh,ctrl/'bin/verify-evidence',final,epoch)
  collector.all_published(w,sh,record['uid'],last['count'])""")
    ast.parse(src)
    if src.index("note('drained-at-removal'")>=src.index(anchor) or src.index(mark)<=src.index(anchor):
        raise ValueError("tail ordering")
    return src
if __name__=="__main__":
    root=Path(sys.argv[1])
    with (root/"device_pair.py").open("x") as out:
        out.write(render((root/"device_control.py").read_text()))
