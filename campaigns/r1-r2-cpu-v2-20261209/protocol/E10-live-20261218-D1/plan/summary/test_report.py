"""All inputs are disposable software fixtures. No hardware observation is generated."""
import json
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree
import report as r

HERE=Path(__file__).resolve().parent

def checksum(folder):
    (folder/"SHA256SUMS").write_bytes(r.checksum_map({p:(folder/p).read_bytes() for p in r.PUBLIC}))

def emit(root,phase,n):
    directory=root/f"{phase}-{n}"
    directory.mkdir()
    planned=r.expected()[phase]
    table=[]
    commits=[]
    slots=planned[:n]
    values={k:[] for k in r.ENDPOINTS}
    for idx,s in enumerate(slots):
        if idx%(10 if phase=="valid" else 2)==0:
            commits.append(r.sha(("simulation"+phase+str(idx)).encode()))
        guard=s["arm"]=="guard"
        lot=s["lot"]
        if not idx%2:
            for k,(_,unit) in r.ENDPOINTS.items():
                values[k].extend([lot*1000]*(10 if unit=="document" else 1))
        times=dict(classification_ns=1000000,release_ns=3000000,completion_ns=30000000,
                   unwrap_decrypt_ns=2000000,consume_ns=20000000)
        elapsed={k:v+int(guard)*lot*1000 for k,v in times.items()}
        docs=[dict(index=i,input_tokens=20,generated_tokens=1,token_id=32,
                   elapsed_ns=elapsed["classification_ns"]) for i in range(1,11)]
        del elapsed["classification_ns"]
        table.append(dict(s,**elapsed,cycle=len(commits),valid=True,authorized_and_compliant=True,
                          delivered=True,decrypted=True,signature_verified=guard,documents=docs))
    manifest=dict(phase=phase,private_commitments=commits,schema="RuntimeGuard/E10/cost-public/v1",
                  design_sha256=r.PIN,timing=r.EXPECTED_TIMING)
    stats=dict(phase=phase,classifications=n*10,key_deliveries=n,hardware_qualification=False,
               complete_inventory=n==len(planned))
    if phase=="valid":
        stats.update(valid_sessions=n//10,target_valid_sessions=10,classification_mean_ns=1005500)
    else:
        metrics={}
        for k,vec in values.items():
            value=dict(pairs=len(vec),mean_ns=sum(vec)/len(vec),reference_ns=times[k])
            if phase=="main" and n==60:
                # Ordered percentile draws for batch means 1,000 ... 10,000 ns.
                value.update(ci95_ns=[3700,7300],relative_half_width=1800/times[k],clusters=10,draws=10000,seed=60001)
            metrics[k]=value
        stats.update(document_pairs=n*5,target_pairs=len(planned)*5,contrast="guard minus control",
                     discordant_outputs=0,effects=metrics)
    (directory/"arms.jsonl").write_bytes(b"".join(r.packed(row) for row in table))
    (directory/"manifest.json").write_bytes(r.packed(manifest))
    (directory/"statistics.json").write_bytes(r.packed(stats))
    checksum(directory)
    return directory

class Summary(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=HERE)
        self.root=Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def test_partial_no_inference(self):
        inputs=[emit(self.root,"pilot",4),emit(self.root,"main",8),emit(self.root,"valid",10)]
        data,outputs=r.render(inputs)
        self.assertNotIn("bootstrap",data)
        self.assertEqual(data["phases"]["main"]["observed"],40)
        self.assertEqual(data["phases"]["pilot"]["observed"],20)
        self.assertEqual(data["phases"]["valid"]["observed"],1)
        self.assertNotIn("mean-intervals.pdf",outputs)
        self.assertNotIn(b"lower_ns",outputs["report.json"])
        self.assertNotIn(b"precision_target_met",outputs["report.json"])
        for f in ("coverage","paired-effects"):
            self.assertTrue(outputs[f+".pdf"].startswith(b"%PDF-1.4"))
            ElementTree.fromstring(outputs[f+".svg"])

    def test_whole_lot_interval(self):
        data,outputs=r.render([emit(self.root,"main",60),emit(self.root,"pilot",4)])
        self.assertEqual(data["bootstrap"]["draws"],10000)
        self.assertEqual(data["phases"]["main"]["observed"],300)
        self.assertEqual(data["phases"]["main"]["classifications"],600)
        for t in data["paired"]:
            if t["phase"]=="pilot":
                self.assertNotIn("lower_ns",t)
            else:
                self.assertEqual((t["lower_ns"],t["delta_ns"],t["upper_ns"]),(3700,5500,7300))
                self.assertEqual(t["pairs"],300 if t["unit"]=="document" else 30)
        ElementTree.fromstring(outputs["mean-intervals.svg"])
        self.assertTrue(outputs["mean-intervals.pdf"].endswith(b"%%EOF\n"))

    def test_prefix_order_and_deduplication(self):
        inputs=[emit(self.root,"valid",100),emit(self.root,"valid",10),
                emit(self.root,"main",16),emit(self.root,"main",8)]
        data,outputs=r.render(inputs)
        self.assertEqual(data["phases"]["main"]["observed"],80)
        self.assertEqual(data["phases"]["valid"]["observed"],10)
        self.assertEqual(len(data["sessions"]),10)
        self.assertEqual(outputs,r.render(inputs[::-1])[1])
        with self.assertRaises(ValueError):
            r.render(inputs+[inputs[0]])

    def test_no_divergent_prefix(self):
        prefix=emit(self.root,"valid",10)
        full=emit(self.root,"valid",100)
        p=prefix/"arms.jsonl"
        p.write_bytes(p.read_bytes().replace(b'"token_id":32',b'"token_id":33',1))
        checksum(prefix)
        with self.assertRaisesRegex(ValueError,"divergent"):
            r.render([prefix,full])

    def test_tamper_and_arm_order(self):
        phase=emit(self.root,"main",8)
        f=phase/"arms.jsonl"
        rows=f.read_bytes().splitlines(keepends=True)
        f.write_bytes(b"".join([rows[1],rows[0]]+rows[2:]))
        with self.assertRaisesRegex(ValueError,"checksum"):
            r.render([phase])
        checksum(phase)
        with self.assertRaisesRegex(ValueError,"substituted"):
            r.render([phase])

    def test_new_output_is_required(self):
        inputs=[emit(self.root,"valid",10)]
        out=self.root/"summary"
        before=(inputs[0]/"SHA256SUMS").read_bytes()
        s=r.publish(inputs,out)
        self.assertEqual(r.publish(inputs,out,verify=True),s)
        with self.assertRaises(ValueError):
            r.publish(inputs,out)
        with self.assertRaises(ValueError):
            r.publish(inputs,inputs[0]/"overwrite")
        (out/"report.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError,"output mismatch"):
            r.publish(inputs,out,verify=True)
        self.assertEqual((inputs[0]/"SHA256SUMS").read_bytes(),before)

    def test_reject_unsupported_ci(self):
        f=emit(self.root,"main",4)
        p=f/"statistics.json"
        s=json.loads(p.read_bytes())
        s["effects"]["release_ns"]["ci95_ns"]=[1,2]
        p.write_bytes(r.packed(s))
        checksum(f)
        with self.assertRaisesRegex(ValueError,"unsupported interval"):
            r.render([f])

    def test_missing_lot(self):
        group={i:[{"delta_ns":1}]*3 for i in range(1,10)}
        with self.assertRaisesRegex(ValueError,"incomplete main lot"):
            r.interval(group,"completion_ns")

if __name__=="__main__":
    unittest.main(verbosity=2)
