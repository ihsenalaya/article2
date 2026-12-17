"""Use native Go policy code with two test-only overlays. No deployment."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]


def run():
    with tempfile.TemporaryDirectory() as name:
        tmp = Path(name)
        env = dict(os.environ, GOPROXY="off", GOTOOLCHAIN="local", RG_TEST_DIR=name)
        for module, pkg, text in [
            ("operator", "internal/controller", "operator_test.go.txt"),
            ("ebpf-agent", "internal/trustverify", "agent_test.go.txt"),
        ]:
            root = REPO / module
            test = root / pkg / "h100_enforce_test.go"
            if test.exists():
                raise FileExistsError(test)
            overlay = tmp / "go.json"
            overlay.write_text(json.dumps({"Replace": {str(test): str(HERE / text)}}))
            args = ["go", "test", "-mod=readonly", "-p", "2", "-overlay", str(overlay),
                    "-count=1", "-v", "-run", "^TestH100Native", "./" + pkg]
            p = subprocess.run(args, cwd=root, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=360)
            print(p.stdout, end="")
            if p.returncode or p.stdout.count("--- PASS: TestH100Native") != 5:
                raise RuntimeError("Missing or failed native tests in " + pkg)
        print("Offline D/P and plan checks passed. No kernel, inference or hardware validation.")


if __name__ == "__main__":
    run()
