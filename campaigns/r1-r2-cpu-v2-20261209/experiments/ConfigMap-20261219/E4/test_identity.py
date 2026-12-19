"""Synthetic identity pairs. No cloud dependencies."""
import unittest
import design
import verify


class Identity(unittest.TestCase):
    def test_api_receipts(self):
        data=[{"metadata":{"name":n}} for n in ("pod1","pod2")]
        for raw in [design.encode({"items":data}),b" \n".join(map(design.encode,data))]:
            self.assertEqual(design.decode_created(raw,["pod1","pod2"]),data)
        self.assertEqual(design.decode_created(design.encode(data[0]),["pod1"]),data[:1])

    def test_pinned_cache(self):
        values = {"images":[{}, {"repoDigests":None},{"repoDigests":[design.IMAGE],"id":"sha256:example"}]}
        self.assertEqual(design.cached_workload(values),[{"image":design.IMAGE,"id":"sha256:example"}])

    def test_population(self):
        plan=design.roster()
        self.assertEqual(len(plan),40)
        self.assertEqual(list(design.KIND),["restart","move"])
        self.assertEqual(len({t["slot"] for t in plan}),40)
        self.assertEqual(sum(r["second"]==design.B for r in plan),20)
        for k in design.KIND:
            req=design.request(k,"study","a"*12)
            self.assertEqual(len(set(req["names"])),20)
            manifest=design.pod(req,req["names"][0],req["first"])
            self.assertIs(manifest["spec"]["automountServiceAccountToken"],False)
            self.assertEqual(manifest["spec"]["containers"][0]["command"][0],"/bin/sleep")
            self.assertFalse(manifest["spec"].get("volumes"))

    def test_placement_names(self):
        for kind in design.KIND:
            req=design.request(kind,"study","a"*12)
            names={design.placement(req,n,s) for n in req["names"] for s in ("first","second")}
            self.assertEqual(len(names),40 if kind=="move" else 20)

    def test_pairs(self):
        first=dict(uid="pod1",cid="one",policy_uid="p1",decision_uid="d1",node="a",boot="ba",
                   token_sha256="t1",parent_id=1,leaf_id=2,main_cid="one",main_restarts=0,
                   report_digest="a",sequence=1,signature=True,linked=True,applied_leaf=True,name="x-01")
        for kind in design.KIND:
            replacement=kind=="move"
            second=dict(first,cid="two",leaf_id=3,main_cid="two",
                        main_restarts=int(kind=="restart"),report_digest="b",sequence=2)
            if replacement:
                second.update(uid="pod2",policy_uid="p2",decision_uid="d2",token_sha256="t2",
                              sequence=1,parent_id=9)
            if kind=="move":
                second.update(node="b",boot="bb",leaf_id=2)
            req=design.request(kind,"pilot","a"*12)
            pair=verify.pair(req,first,second)
            self.assertTrue(pair["lifecycle"])
            self.assertTrue(pair["linked_pair"])
            self.assertEqual(pair["uid_changed"],replacement)
            self.assertTrue(pair["cgroup_changed"])
            self.assertEqual(pair["node_changed"],kind=="move")

    def test_same_observation_is_not_a_pair(self):
        r=dict(uid="pod",cid="x",policy_uid="p",decision_uid="d",node="a",boot="ba",
               token_sha256="t",parent_id=1,leaf_id=2,main_cid="x",main_restarts=0,
               report_digest="a",sequence=1,signature=True,linked=True,applied_leaf=True,name="x-01")
        for kind in design.KIND:
            result=verify.pair(design.request(kind,"pilot","c"*12),r,r)
            self.assertFalse(result["lifecycle"])
            self.assertFalse(result["linked_pair"])



class FollowupTests(unittest.TestCase):
    def test_exact_study_roster(self):
        import replay
        pairs=design.roster()
        states=[dict(cid=f"c-{i}",report_digest=f"d-{i}") for i in range(80)]
        replay.verify_roster(pairs,states)
        for group,records in [(pairs[:-1],states),(pairs,states[:-1]),(pairs,states+[states[0]]),
                               (pairs,states[:-1]+[dict(states[-1],cid=states[0]["cid"])]),
                               (pairs,states[:-1]+[dict(states[-1],report_digest=states[0]["report_digest"])])]:
            with self.assertRaises(ValueError):
                replay.verify_roster(group,records)

    def test_sizing_and_timing(self):
        import replay
        import capacity
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as work:
            folder=Path(work)
            data={"apiVersion":"v1","kind":"ConfigMap","metadata":dict(
                namespace=capacity.NAMESPACE,name=capacity.NAME,resourceVersion="100",uid="test"),
                "data":{"test":"x"*64}}
            def save(path,obj):
                path.write_bytes(design.encode(obj))
            for n in (63,1,20,2,40):
                row=dict(capacity.evaluate(data,n),utc=15)
                save(folder/"capacity.json",row)
                out=replay.capacity_receipt(folder,n,10,20,True)
                self.assertEqual(out["planned_records"],n)
                for args in ((n+1,10,20),(n,16,20),(n,10,14)):
                    with self.assertRaises(ValueError):
                        replay.capacity_receipt(folder,*args,True)
                save(folder/"capacity.json",dict(row,required_free_bytes=12))
                with self.assertRaises(ValueError):
                    replay.capacity_receipt(folder,n,10,20,True)

    def test_held_admission_is_outside_study(self):
        import replay
        import capacity
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as work:
            folder=Path(work)
            row=capacity.evaluate({"apiVersion":"v1","kind":"ConfigMap","metadata":dict(
                namespace=capacity.NAMESPACE,name=capacity.NAME,resourceVersion="100",uid="test"),
                "data":{"test":"x"*(capacity.LIMIT-88)}},63)
            (folder/"capacity.json").write_bytes(design.encode(dict(row,utc=15)))
            self.assertFalse(replay.capacity_receipt(folder,63,10,20,False)["admitted"])
            with self.assertRaises(ValueError):
                replay.capacity_receipt(folder,63,10,20,True)
