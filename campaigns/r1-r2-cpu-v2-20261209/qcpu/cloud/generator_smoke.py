"""One exec and one file preflight. Requires the reserved lab and a preloaded digest."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys


def main(context, out):
    ref = Path(__file__).with_name("generator.txt").read_text().strip()
    node = "runtimeguard-worker-a"
    out.mkdir(mode=0o700)

    def kub(*args, body=None):
        return sp.check_output(["kubectl", "--context", context, "-n", "default", *args],
                               input=body, timeout=100)

    for op in ("exec", "file"):
        label = "rg-qcpu-generator-" + op + "-" + os.urandom(4).hex()
        pod = dict(apiVersion="v1", kind="Pod", metadata=dict(name=label, namespace="default"),
                   spec=dict(restartPolicy="Never", activeDeadlineSeconds=50,
                             automountServiceAccountToken=False, nodeName=node,
                             containers=[dict(name="runner", image=ref, imagePullPolicy="Never",
                                              args=["--op", op, "--n", "1"])]))
        kub("create", "-f", "-", body=json.dumps(pod).encode())
        try:
            kub("wait", "--for=jsonpath={.status.phase}=Succeeded", "pod/"+label, "--timeout=45s")
            status = json.loads(kub("get", "pod", label, "-ojson"))["status"]
            img = status["containerStatuses"][0]["imageID"]
            data = json.loads(kub("logs", label))
            record = dict(image=img, node=node, observation=data)
            with (out / ("azure-" + op + ".json")).open("x") as f:
                json.dump(record, f, indent=2)
                f.write("\n")
            if img != ref or data["n_completed"] != 1 or data["n_errors"] != 0:
                raise RuntimeError("Generator preflight failed")
        finally:
            kub("delete", "pod", label, "--wait=true", "--timeout=40s")


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]))
