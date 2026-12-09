#!/usr/bin/env python3
"""Prepare the four-VM pilot through the dedicated SSH jump host."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import urllib.request

HERE = Path(__file__).resolve().parent
CONTROL = "runtimeguard-control-plane"
WORKERS = ("runtimeguard-worker-a", "runtimeguard-worker-b")
PILOT = "runtimeguard-pilot"
CONTROL_IP = "10.44.1.10"
KUBE_VERSION = "v1.30.14"
CALICO = "https://raw.githubusercontent.com/projectcalico/calico/v3.28.2/manifests/calico.yaml"
CALICO_SHA256 = "be59408bf990e96276f631d2f9285c2a0f9802194c0ad1cecdb6d9c52623a1c8"
CAMPAIGN = HERE.parent
AGENT_IMAGE = "runtimeguard-r1r2-agent:local"
OPERATOR_IMAGE = "runtimeguard-r1r2-operator:local"
KUBECTL = "./bin/kubectl --kubeconfig=.kube/runtimeguard-campaign"


class Bootstrap:
    def __init__(self, config, out):
        self.config = config.resolve(strict=True)
        self.out = out
        self.out.mkdir(parents=True, exist_ok=False, mode=0o700)
        self.preparation = (HERE / "prepare_node.sh").read_bytes()

    def ssh(self, host, command, *, body=None, timeout=360):
        return subprocess.run(
            ["ssh", "-F", str(self.config), host, command], input=body,
            capture_output=True, timeout=timeout,
        )

    def record(self, label, result):
        data = {"exit_code": result.returncode, "stdout": result.stdout.decode(errors="replace"),
                "stderr": result.stderr.decode(errors="replace")}
        (self.out / (label + ".json")).write_text(json.dumps(data, indent=2) + "\n")
        if result.returncode:
            raise RuntimeError(f"{label} failed; see its local command record")
        return data["stdout"]

    def prepare(self, host, stage, timeout=360):
        return self.record(f"{host}-{stage}", self.ssh(
            host, f"sudo -n bash -s -- {stage}", body=self.preparation, timeout=timeout,
        ))

    def wait(self, host, former_boot_id=None):
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                result = self.ssh(host, "cat /proc/sys/kernel/random/boot_id", timeout=12)
                boot_id = result.stdout.strip()
                if result.returncode == 0 and boot_id and boot_id != former_boot_id:
                    return boot_id
            except subprocess.TimeoutExpired:
                pass
            time.sleep(3)
        raise RuntimeError(f"{host}: expected SSH session or new boot ID not observed")

    def inventory(self, host):
        boot = self.wait(host)
        self.record(f"{host}-cloud-init", self.ssh(host, "timeout 100 cloud-init status --wait", timeout=110))
        return boot, self.prepare(host, "inspect")

    def worker_bpf(self, host, boot):
        result = self.prepare(host, "prepare-bpf")
        if "reboot_required " in result:
            # A reboot may close the SSH channel; verify the new boot ID.
            self.ssh(host, "sudo -n systemctl reboot --no-block", timeout=15)
            self.wait(host, former_boot_id=boot)
        self.prepare(host, "verify-bpf")

    def join(self, host, join_command):
        cmd = f"{join_command} --cri-socket unix:///run/containerd/containerd.sock --node-name {host}"
        result = self.ssh(host, "sudo -n bash -s", body=(cmd + "\n").encode())
        if result.returncode:
            # kubeadm's output and the stdin script can carry a live bootstrap token.
            raise RuntimeError(f"{host}: kubeadm join failed (exit {result.returncode})")

    def cluster(self):
        init = self.ssh(CONTROL, f"sudo kubeadm init --kubernetes-version {KUBE_VERSION} "
                        f"--apiserver-advertise-address {CONTROL_IP} --apiserver-cert-extra-sans {CONTROL_IP} "
                        "--cri-socket unix:///run/containerd/containerd.sock --pod-network-cidr 192.168.0.0/16 "
                        f"--node-name {CONTROL}")
        if init.returncode:
            raise RuntimeError(f"kubeadm init returned {init.returncode}; inspect kubelet on the dedicated host")
        with urllib.request.urlopen(CALICO, timeout=25) as source:
            calico = source.read()
        if hashlib.sha256(calico).hexdigest() != CALICO_SHA256:
            raise RuntimeError("Calico manifest digest mismatch")
        (self.out / "calico.yaml").write_bytes(calico)
        self.record("calico-apply", self.ssh(CONTROL, "sudo kubectl --kubeconfig=/etc/kubernetes/admin.conf apply -f -",
                                           body=calico))
        token = self.ssh(CONTROL, "sudo kubeadm token create --ttl 10m --print-join-command")
        token.check_returncode()
        join_command = token.stdout.decode().strip()
        if not join_command.startswith(f"kubeadm join {CONTROL_IP}:6443 --token ") or "\n" in join_command:
            raise RuntimeError("Unexpected join endpoint or command format")
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda host: self.join(host, join_command), WORKERS))

        config = self.ssh(CONTROL, "sudo cat /etc/kubernetes/admin.conf")
        config.check_returncode()
        self.ssh(PILOT, "umask 077; mkdir -p .kube; cat > .kube/runtimeguard-campaign", body=config.stdout).check_returncode()
        client = self.ssh(CONTROL, "cat /usr/bin/kubectl", timeout=30)
        client.check_returncode()
        self.ssh(PILOT, "mkdir -p bin; cat > bin/kubectl && chmod 0755 bin/kubectl",
                 body=client.stdout, timeout=90).check_returncode()
        # Explicit node names ensure an incomplete join cannot satisfy readiness.
        self.record("nodes-ready", self.ssh(PILOT, f"{KUBECTL} wait --for=condition=Ready node/{CONTROL} "
                    f"node/{WORKERS[0]} node/{WORKERS[1]} --timeout=240s", timeout=260))
        info = json.loads(self.record("nodes", self.ssh(PILOT, f"{KUBECTL} get nodes -o json")))
        observed = {node["metadata"]["name"]: node["status"]["nodeInfo"] for node in info["items"]}
        if set(observed) != {CONTROL, *WORKERS}:
            raise RuntimeError("Observed topology differs from the pilot design")
        keys = ("kernelVersion", "osImage", "kubeletVersion", "containerRuntimeVersion", "architecture")
        if any(observed[WORKERS[0]][key] != observed[WORKERS[1]][key] for key in keys):
            raise RuntimeError("The two workers are not equivalent in the recorded runtime versions")
        if any(n["kubeletVersion"] != KUBE_VERSION or n["containerRuntimeVersion"] != "containerd://2.2.1"
               for n in observed.values()):
            raise RuntimeError("The pinned Kubernetes or containerd version is absent")

    def kubectl(self, label, arguments, body=None, timeout=90):
        return self.record(label, self.ssh(PILOT, f"{KUBECTL} {arguments}", body=body, timeout=timeout))

    def create_signed_decision(self, label, decision):
        result = self.ssh(PILOT, f"{KUBECTL} create -f -", body=decision)
        self.record(label, subprocess.CompletedProcess(result.args, result.returncode, b"", b""))

    def import_image(self, host, image):
        docker = os.environ.get("RUNTIMEGUARD_DOCKER", "docker.exe")
        with subprocess.Popen([docker, "image", "save", "--platform", "linux/amd64", image], stdout=subprocess.PIPE) as saved:
            try:
                result = subprocess.run(["ssh", "-F", str(self.config), host, "sudo ctr -n k8s.io images import -"],
                                        stdin=saved.stdout, capture_output=True, timeout=240)
            finally:
                saved.stdout.close()
                if saved.poll() is None:
                    saved.wait(timeout=15)
        self.record(f"{host}-image-import", result)
        if saved.returncode:
            raise RuntimeError(f"Local image export failed for {image}")

    def runtimeguard_hooks(self):
        with ThreadPoolExecutor(max_workers=3) as pool:
            list(pool.map(self.import_image, (CONTROL, *WORKERS), (OPERATOR_IMAGE, AGENT_IMAGE, AGENT_IMAGE)))
        for namespace in ("aiops-system", "runtime-guard-agent-system"):
            self.kubectl(f"create-{namespace}", f"create namespace {namespace}")
        keygen = CAMPAIGN.parent.parent / "operator/bin/r1r2-gen-keypair"
        for label in ("scheduler", "agent"):
            raw = subprocess.check_output([keygen], text=True, timeout=10)
            keys = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
            if label == "scheduler":
                path = self.out / "scheduler-signing-key.json"
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as private:
                    json.dump(keys, private)
                obj = {"kind": "ConfigMap", "apiVersion": "v1", "metadata": {
                    "name": "attestation-scheduler-public-key", "namespace": "aiops-system"},
                    "data": {"publicKeyHex": keys["PUBLIC_KEY_HEX"]}}
            else:
                obj = {"kind": "Secret", "apiVersion": "v1", "metadata": {
                    "name": "runtime-guard-agent-signing-key", "namespace": "runtime-guard-agent-system"},
                    "stringData": {"privateKeyHex": keys["PRIVATE_KEY_HEX"]}}
            # Do not log apply failures for an input body that can contain a key.
            secret_apply = self.ssh(PILOT, f"{KUBECTL} create -f -", body=json.dumps(obj).encode())
            if secret_apply.returncode:
                raise RuntimeError(f"Creation of the {label} test trust material failed")
        crd = CAMPAIGN.parent.parent / "deploy/kind/upstream-aiplacementdecision-crd.yaml"
        self.kubectl("upstream-schema", "apply -f -", body=crd.read_bytes())
        self.kubectl("pilot-worker-label", f"label node {' '.join(WORKERS)} runtimeguard-pilot-worker=true")
        manifests = CAMPAIGN / "local/raw/20261209T111218Z"
        for name, kind in (("operator", "Deployment"), ("agent", "DaemonSet")):
            doc = json.loads((manifests / f"{name}-effective.json").read_text())
            pod = next(item["spec"]["template"]["spec"] for item in doc["items"] if item["kind"] == kind)
            pod["containers"][0]["imagePullPolicy"] = "Never"
            if name == "operator":
                pod["nodeSelector"] = {"kubernetes.io/hostname": CONTROL}
                pod.setdefault("tolerations", []).append({"key": "node-role.kubernetes.io/control-plane",
                                                          "operator": "Exists", "effect": "NoSchedule"})
            else:
                pod["nodeSelector"] = {"runtimeguard-pilot-worker": "true"}
            payload = (json.dumps(doc, indent=2) + "\n").encode()
            (self.out / f"runtimeguard-{name}-effective.json").write_bytes(payload)
            self.kubectl(f"runtimeguard-{name}-apply", "apply -f -", body=payload)
        self.kubectl("runtimeguard-operator-ready", "-n runtime-guard-operator-system rollout status "
                     "deployment/runtime-guard-operator-controller-manager --timeout=150s", timeout=170)
        self.kubectl("runtimeguard-agent-ready", "-n runtime-guard-agent-system rollout status "
                     "daemonset/runtime-guard-agent --timeout=150s", timeout=170)
        self.kubectl("runtimeguard-agent-pods", "-n runtime-guard-agent-system get pods -l app=runtime-guard-agent -o json")
        self.check_links()

    def check_links(self):
        expected = {"lsm_exec", "lsm_file_open", "lsm_connect"}
        for host in WORKERS:
            tool = "sudo -n /usr/sbin/bpftool"
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                programs = self.ssh(host, f"{tool} -j prog show", timeout=15)
                links = self.ssh(host, f"{tool} -j link show", timeout=15)
                if programs.returncode or links.returncode:
                    failed = programs if programs.returncode else links
                    self.record(f"{host}-bpf-tool-error", failed)
                attached = {link["prog_id"] for link in json.loads(links.stdout) if link.get("attach_type") == "lsm_mac"}
                names = {p["name"] for p in json.loads(programs.stdout)
                         if p.get("type") == "lsm" and p.get("id") in attached}
                if expected.issubset(names):
                    break
                time.sleep(3)
            self.record(f"{host}-bpf-programs", programs)
            self.record(f"{host}-bpf-links", links)
            if not expected.issubset(names):
                raise RuntimeError(f"{host}: one or more RuntimeGuard LSM hooks are unattached")

    def run(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            inventory = dict(zip((CONTROL, *WORKERS, PILOT), pool.map(self.inventory, (CONTROL, *WORKERS, PILOT))))
            list(pool.map(lambda host: self.worker_bpf(host, inventory[host][0]), WORKERS))
            list(pool.map(lambda host: self.prepare(host, "install-kubernetes", timeout=600), (CONTROL, *WORKERS)))
        self.cluster()
        self.runtimeguard_hooks()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh-config", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--verify-file-policy", action="store_true", help="run the direct fixture check with the original trust key")
    args = parser.parse_args()
    session = Bootstrap(args.ssh_config, args.out)
    session.run()
    if args.verify_file_policy:
        from verify_file_policy import check_file_policy
        check_file_policy(session, session.out / "scheduler-signing-key.json")


if __name__ == "__main__":
    main()
