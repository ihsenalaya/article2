"""Synthetic tests only. No cluster, cloud provider, driver or Docker calls."""
import copy,hashlib,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import preflight,release,runtime,startup,shutdown

class Hook(unittest.TestCase):
    def setUp(self):
        self.spec={"annotations":{"io.kubernetes.cri.sandbox-namespace":"h0",
            "io.kubernetes.cri.container-type":"container","io.kubernetes.cri.container-name":"vllm"},
            "process":{"noNewPrivileges":True,"args":["vllm","serve"]}}
        self.key=Ed25519PrivateKey.generate()
        self.pin=dict(session="test",deadline=110,release_key=self.key.public_key().public_bytes_raw().hex(),
                assignment_key="d"*64,decision_key="a"*64,action="H0-vllm",uid="test-uid",model="a"*64,image="b"*64)
        self.live=dict(pid=13,leaf=25,boot="test",process_start_ticks=77,container_id="d"*64)
        self.reason=""
        self.requests=[]
    def respond(self,q,t):
        self.assertGreater(t,0)
        self.requests.append(copy.deepcopy(q))
        confirm=q["stage"]=="confirm"
        if self.reason=="disconnect":raise TimeoutError()
        data=dict(request=q,issued=98,expires=108,action="H0-vllm",nonce_consumed=confirm,
                  assignment_key=self.pin["assignment_key"],decision_key=self.pin["decision_key"],
                  binding=dict(assignment="1"*64,evidence="2"*64,decision="3"*64,
                    policy="4"*64,maps="5"*64,model=self.pin["model"],image=self.pin["image"],tpm_binding="6"*64,
                    uid="test-uid",generation=7))
        for name in ("provisional_deny","signed_d","verified_p","effective_enforce","map_readback",
                     "agent_live","tpm_certified","assignment_verified","protected_shutdown","immutable_model",
                     "cc_on","attestation_fresh","no_loss","native_hooks"):
            data[name]=True
        if confirm:
            if self.reason=="changed":self.live["pid"]+=1
            elif self.reason=="policy":data["binding"]["policy"]="f"*64
            elif self.reason=="nonce":data["request"]=dict(q,nonce="f"*64)
            elif self.reason=="expired":data["expires"]=100
            elif self.reason=="old":data["issued"]=79
            elif self.reason=="session":data["request"]=dict(q,session="another")
            elif self.reason=="prior":data["request"]=dict(q,previous="another")
            elif self.reason in data:data[self.reason]=False
        signature=self.key.sign(startup.DOMAIN+startup.wire(data)).hex()
        if self.reason=="signature":signature="1"*128
        return dict(body=data,signature=signature)
    def gate(self):
        return startup.wait_for_release(self.pin,lambda:self.live.copy(),self.respond,lambda:100,lambda:1)
    def test_handler(self):
        before=copy.deepcopy(self.spec["process"])
        self.assertTrue(runtime.add_hook(self.spec,"h0"))
        self.assertEqual(self.spec["process"],before)
        self.assertEqual(self.spec["hooks"]["createRuntime"][0]["path"],runtime.HOOK)
        with self.assertRaises(ValueError):runtime.add_hook(self.spec,"h0")
    def test_wrong_namespace(self):
        with self.assertRaises(ValueError):runtime.add_hook(self.spec,"other")
    def test_sandbox(self):
        self.spec["annotations"]["io.kubernetes.cri.container-type"]="sandbox"
        self.assertFalse(runtime.add_hook(self.spec,"h0"))
    def test_bad_annotations(self):
        with self.assertRaises(ValueError):runtime.parse('{"a":1,"a":2}')
    def test_two_checks(self):
        self.assertEqual(self.live,self.gate())
        self.assertEqual([x["stage"] for x in self.requests],["prepare","confirm"])
        self.assertIsNotNone(self.requests[1]["previous"])
        self.gate()
        self.assertNotEqual(self.requests[0]["nonce"],self.requests[2]["nonce"])
    def test_pin_separation(self):
        self.pin["release_key"]=self.pin["decision_key"]
        with self.assertRaises(ValueError):self.gate()

def rejection(reason):
    def test(self):
        self.reason=reason
        with self.assertRaises((ValueError,InvalidSignature,TimeoutError)):self.gate()
    return test
for case in ("changed","policy","nonce","expired","old","session","prior","signature","disconnect",
             "assignment_verified","native_hooks","provisional_deny","agent_live","effective_enforce",
             "immutable_model","cc_on","map_readback","no_loss","tpm_certified","signed_d","verified_p",
             "protected_shutdown","nonce_consumed","attestation_fresh"):
    setattr(Hook,"test_reject_"+case,rejection(case))

class Watchdog(unittest.TestCase):
    def setUp(self):
        self.resource="/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/test/providers/Microsoft.Compute/virtualMachines/gpu"
        self.plan=shutdown.Reservation(self.resource,"test",100,160,20,"1.00","0.02")
        self.now=100
        self.skew=0
        self.owner="test"
        self.operations=[]
        self.alerts=[]
        self.fail=0
        self.stuck=False
        self.power="PowerState/stopped"
        self.beat=lambda:dict(lease="test",utc=self.now,progress=True,abort=False)
    def view(self,resource):
        return dict(id=resource,lease=self.owner,size="Standard_NCC40ads_H100_v5",power=self.power)
    def deallocate_if_owner(self,resource,lease):
        self.assertEqual((resource,lease),(self.resource,self.owner))
        self.operations.append(self.now)
        if self.fail:
            self.fail-=1
            raise TimeoutError()
        if not self.stuck:self.power="PowerState/deallocated"
    def sleep(self,n):self.now+=n
    def execute(self):
        return shutdown.guard(self.plan,self.resource,self,self.beat,lambda _:None,self.alerts.append,
              lambda:self.now+(self.skew if self.now>100 else 0),lambda:self.now,self.sleep)
    def test_deadline(self):
        self.assertTrue(self.execute()["in_time"])
        self.assertEqual(self.operations,[140])
    def test_heartbeat_loss(self):
        self.beat=lambda:None
        self.execute()
        self.assertEqual(self.operations,[100])
    def test_no_progress(self):
        self.beat=lambda:dict(lease="test",utc=100,progress=False,abort=False)
        self.execute()
        self.assertEqual(self.operations,[100])
    def test_lease_change(self):
        self.owner="different"
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.operations,[])
    def test_outage(self):
        self.fail=1
        self.assertTrue(self.execute()["confirmed"])
        self.assertEqual(self.operations,[140,142])
        self.assertTrue(self.alerts)
    def test_clock(self):
        self.skew=-10.758
        self.execute()
        self.assertEqual(self.operations,[102])
    def test_stopped_not_deallocated(self):
        self.stuck=True
        with self.assertRaises(RuntimeError):self.execute()
        self.assertTrue(self.alerts)
    def test_cost_overrun(self):
        from dataclasses import replace
        self.plan=replace(self.plan,ceiling="0.001")
        with self.assertRaises(ValueError):self.execute()
        self.assertEqual(self.operations,[])
    def test_no_duplicate(self):
        self.power="PowerState/deallocated"
        self.assertTrue(self.execute()["confirmed"])
        self.assertEqual(self.operations,[])

class Inputs(unittest.TestCase):
    def setUp(self):
        self.scan=json.loads((preflight.BASE/"evidence/digests.json").read_bytes())
        self.scan.update(packages={n:[v] for n,v in (("torch","2.14.0"),("vllm","0.34.0"),
            ("transformers","0.0.1"),("flashinfer-python","0.0.2"),("tokenizers","0.0.3"))},
            sources={"example/torch/version.py":{"build":[["cuda","13.0"],["__version__","2.14.0"]],
            "symbols":["VLLM_CONFIDENTIAL_COMPUTE","VLLM_RAISE_ON_LOGIT_NANS","is_confidential_compute"]}})
    def test_full_fixture(self):self.assertTrue(release.lock(self.scan)["complete"])
    def test_metadata_not_install(self):
        with self.assertRaises(ValueError):release.lock(json.loads((preflight.BASE/"evidence/digests.json").read_bytes()))
    def test_unresolved(self):
        self.scan["packages"]["tokenizers"]=[]
        with self.assertRaises(ValueError):release.lock(self.scan)
    def test_layer_substitution(self):
        self.scan["layers"].pop(16)
        with self.assertRaises(ValueError):release.lock(self.scan)
    def test_cuda(self):
        self.scan["sources"]["example/torch/version.py"]["build"][0][1]="13.2"
        with self.assertRaises(ValueError):release.lock(self.scan)
    def test_missing_cc(self):
        self.scan["sources"]["example/torch/version.py"]["symbols"]=[]
        with self.assertRaises(ValueError):release.lock(self.scan)
    def test_model_replay(self):
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            entries=[]
            for n in range(4):
                blob=bytes([n])*31
                p=folder/f"part{n}.safetensors"
                p.write_bytes(blob)
                entries.append(dict(name=p.name,size=len(blob),sha256=hashlib.sha256(blob).hexdigest(),git_blob=""))
            with patch.object(release.h0,"MODEL",dict(files=entries)):
                self.assertTrue(release.inspect_model(folder)["complete"])
                p.write_bytes(b"X"*31)
                self.assertEqual(release.inspect_model(folder)["weight_files_verified"],3)
                p.unlink()
                self.assertFalse(release.inspect_model(folder)["complete"])

if __name__=="__main__":unittest.main()
