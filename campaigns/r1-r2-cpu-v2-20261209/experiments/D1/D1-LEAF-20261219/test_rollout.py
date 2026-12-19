import copy
import unittest
import rollout as r


def template(host, args):
    agent=host!="manager"
    c=dict(image=r.BASE["agent" if agent else "manager"],
           name="agent" if agent else "manager",
           env=[dict(name="AGENT_IMAGE_DIGEST", value=r.BASE["agent"])])
    if args:
        c["args"]=["--example"]
    return dict(containers=[c],nodeSelector={"kubernetes.io/hostname":host})


class Rollout(unittest.TestCase):
    def test_roundtrip(self):
        for role in r.ROLES:
            for args in (True,False):
                old=template(role,args)
                spec=copy.deepcopy(old)
                saved=r.plan(role,"uid",old)
                expected=r.updated(old,saved["edits"])
                for undo,target in [(False,expected),(False,expected),(True,old),(True,old)]:
                    ops=r.patch_ops("uid","42",spec,saved,undo)
                    if ops:
                        self.assertEqual([x["value"] for x in ops[:2]],["uid","42"])
                    for op in ops[2:]:
                        fields=op["path"].split("/")[4:]
                        obj=spec
                        for f in fields[:-1]:
                            obj=obj[int(f) if f.isdigit() else f]
                        k=fields[-1]
                        if k.isdigit():
                            k=int(k)
                        if op["op"]=="test":
                            self.assertEqual(obj[k],op["value"])
                        elif op["op"]=="remove":
                            del obj[k]
                        elif k=="-":
                            obj.append(op["value"])
                        else:
                            obj[k]=op["value"]
                    self.assertEqual(target,spec)
                self.assertEqual(old,template(role,args))

    def test_concurrent_change(self):
        s=template(r.A,True)
        saved=r.plan(r.A,"uid",s)
        with self.assertRaises(RuntimeError):
            r.patch_ops("foreign","1",s,saved,False)
        s["containers"][0]["args"].append("--unrelated")
        for undo in (True,False):
            with self.assertRaises(RuntimeError):
                r.patch_ops("uid","2",s,saved,undo)

    def test_placement(self):
        with self.assertRaises(RuntimeError):
            r.plan(r.A,"uid",template(r.B,False))

    def test_mode(self):
        for role in r.ROLES:
            old=template(role,True)
            new=r.updated(old,r.changes(role,old))["containers"][0]
            self.assertEqual(new["env"][0]["value"],r.AGENT)
            self.assertEqual(r.FLAG in new["args"],role!="manager")
            self.assertEqual(new["image"],r.BASE["manager"] if role=="manager" else r.AGENT)
