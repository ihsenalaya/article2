"""No model download or cloud action. Synthetic model and synthetic OCI fixtures only."""
import gzip, hashlib, io, json, os, sys, tarfile, tempfile, time, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/"pilot"))
import run
import cryptography
print("Synthetic R5 checks",sys.version.split()[0],"cryptography",cryptography.__version__,flush=True)
release=run.load()


def fixture():
    raw=json.loads((release.BASE/"evidence/digests.json").read_bytes())
    raw.update(packages={name:[ver] for name,ver in (
        ("vllm","0.34.0"),("torch","2.14.0"),("tokenizers","0.0.1"),
        ("transformers","0.0.2"),("flashinfer-python","0.0.3"))},
        sources={"test/torch/version.py":{"build":[["cuda","13.0"],["__version__","2.14.0"]],
        "symbols":["VLLM_CONFIDENTIAL_COMPUTE","VLLM_RAISE_ON_LOGIT_NANS","is_confidential_compute"]}})
    return raw


class Pilot(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=ROOT if os.name=="nt" else "/dev/shm")
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.cache=self.root/"cache"
        self.model=self.cache/"model"
        self.out=self.root/"out-synthetic-only"
        self.model.mkdir(mode=0o700,parents=True)
        self.cache.chmod(0o700)
        files=[]
        for i in range(4):
            path=self.model/f"test-{i}.safetensors"
            data=bytes([i])*31
            path.write_bytes(data)
            files.append(dict(name=path.name,size=len(data),git_blob="",sha256=hashlib.sha256(data).hexdigest()))
        (self.model/"small").write_bytes(b"abc")
        files.append(dict(name="small",size=3,git_blob="f2ba8f84ab5c1bce84a7b441cb1959cfc7093b7f"))
        for p in (patch.object(release.h0,"MODEL",dict(files=files)),
                  patch.object(release.image_scan,"remote",side_effect=AssertionError("network disabled"))):
            p.start()
            self.addCleanup(p.stop)

    def test_inventory(self):
        self.assertTrue(release.lock(fixture())["complete"])
        with self.assertRaises((ValueError,KeyError)):
            release.lock(json.loads((release.BASE/"evidence/digests.json").read_bytes()))
        for key in ["tokenizers","transformers","flashinfer-python","vllm","torch"]:
            x=fixture()
            x["packages"][key]=[]
            with self.assertRaises(ValueError):
                release.lock(x)
        x=fixture()
        x["layers"].pop(0)
        with self.assertRaises(ValueError):
            release.lock(x)

    def test_release(self):
        def fake_scan(layers,out):
            self.assertFalse(layers.exists())
            out.write_text(json.dumps(fixture()))
        with patch.object(release.image_scan,"run",side_effect=fake_scan) as scanner:
            with redirect_stdout(io.StringIO()):
                release.bundle(self.model,self.out)
            self.assertEqual(scanner.call_count,1)
            with self.assertRaisesRegex(ValueError,"fresh private output"):
                release.bundle(self.model,self.out)
            for relative in ("verified-inputs/stack.json","verified-inputs/h0.py","verified-inputs/model_adapter.py",
                             "verified-inputs/inputs.json","verified-inputs/tokens.json","preflight.py"):
                self.assertTrue((self.out/release.HERE.name/relative).exists())
            self.assertEqual(release.lock(fixture()),json.loads((self.out/release.HERE.name/"verified-inputs/stack.json").read_bytes()))

    def test_model_corruption(self):
        self.assertTrue(release.inspect_model(self.model)["complete"])
        p=self.model/"test-3.safetensors"
        p.write_bytes(b"X"*31)
        self.assertEqual(release.inspect_model(self.model)["weight_files_verified"],3)
        p.unlink()
        self.assertFalse(release.inspect_model(self.model)["complete"])

    def test_real_scanner_tiny_layer(self):
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode="w") as tar:
            for name,data in {"usr/lib/dist-packages/vllm-0.34.0.dist-info/METADATA":b"",
                          "usr/lib/site-packages/torch/version.py":b"__version__='2.14.0'\ncuda='13.0'\n"}.items():
                item=tarfile.TarInfo(name)
                item.size=len(data)
                tar.addfile(item,io.BytesIO(data))
        body=gzip.compress(buf.getvalue())
        layer=dict(digest="sha256:"+hashlib.sha256(body).hexdigest(),size=len(body))
        info=release.image_scan.scan(io.BytesIO(body),layer)
        self.assertIn(["vllm","0.34.0"],info["entries"].values())
        self.assertEqual(dict(info["entries"]["usr/lib/site-packages/torch/version.py"]["build"])["cuda"],"13.0")
        with self.assertRaisesRegex(ValueError,"layer integrity"):
            release.image_scan.scan(io.BytesIO(body),dict(layer,digest="sha256:"+"0"*64))

    @unittest.skipUnless(sys.platform=="linux","Linux-only launcher")
    def test_full_launcher(self):
        import signal
        def fake_scan(layers,out):
            out.write_text(json.dumps(fixture()))
        argv=["run.py","--root",str(self.cache),"--deadline-utc",str(int(time.time()+60)),
              "--full-scan-and-stage",str(self.out)]
        try:
            with patch.object(release.image_scan,"run",side_effect=fake_scan),patch.object(sys,"argv",argv),redirect_stdout(io.StringIO()) as output:
                self.assertEqual(run.main(),0)
                final=json.loads(output.getvalue().splitlines()[-1])
                self.assertTrue(final["stage_complete"] and final["inventory_verified"])
                self.assertFalse(final["hardware_qualified"])
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)


if __name__=="__main__":
    unittest.main()
