"""Offline checks for the RuntimeGuard chart. Requires Helm 3 and PyYAML."""
from pathlib import Path
import subprocess

import yaml


CHART = Path(__file__).resolve().parents[1]
CPU = "sha256:" + "a" * 64
GPU = "example.invalid/agent@sha256:" + "b" * 64
GPU_ARGS = {
    "gpu.session": "example-slot",
    "gpu.nodeName": "example-worker",
    "gpu.verifierKeyHex": "a1" * 32,
    "gpu.agentImage": GPU,
}


def render(profile, overrides=None, error=None):
    values = {"profile": profile, "agent.image.digest": CPU}
    values.update(overrides or {})
    args = ["helm", "template", "rg", str(CHART), "--namespace", "rg-system", "--include-crds"]
    for key, value in values.items():
        args.extend(["--set-string", f"{key}={value}"])
    result = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
    if error is not None:
        # Helm 3 reports schema paths using either JSON pointers or dotted names.
        assert result.returncode and error in result.stderr.replace("/", "."), result.stderr
        return
    assert not result.returncode, result.stderr
    docs = [doc for doc in yaml.safe_load_all(result.stdout) if doc]
    crds = {d["metadata"]["name"] for d in docs if d["kind"] == "CustomResourceDefinition"}
    assert crds == {"runtimeplacementevidences.aiops.imperium.io", "runtimesecuritypolicies.aiops.imperium.io"}
    assert len(crds) == 2 and "aiplacementdecisions.aiops.imperium.io" not in crds
    assert not any(d["kind"] == "Secret" for d in docs)

    def pod(kind):
        (obj,) = (d for d in docs if d["kind"] == kind)
        return obj["spec"]["template"]["spec"]

    worker = pod("DaemonSet")
    agent = worker["containers"][0]
    manager = pod("Deployment")["containers"][0]
    assert worker["hostPID"] and agent["securityContext"]["privileged"]
    assert manager["securityContext"]["runAsNonRoot"]
    for c in (agent, manager):
        env = {item["name"]: item.get("value") for item in c["env"]}
        assert env["AGENT_IMAGE_DIGEST"] == agent["image"]
        assert env["TRUST_ANCHOR_NAMESPACE"] == "aiops-system"
        assert "command" not in c  # Retain /manager and /agent image entrypoints.
    assert env["RG_E10_STRICT_RETIREMENT"] == str(profile != "cpu").lower()
    owner = str(profile == "h100-owner").lower()
    assert f"--require-owner={owner}" in manager["args"]
    assert "--worker-trust-validation=true" in agent["args"]
    assert "--benchmark-mode-enabled=false" in agent["args"]
    mounts = {v["name"]: v for v in agent["volumeMounts"]}
    secret = [e for e in agent["env"] if e["name"] == "AGENT_SIGNING_KEY_HEX"]
    key_dir = any(x.startswith("--node-key-dir=") for x in agent["args"])
    if profile == "cpu":
        assert agent["image"].endswith("@" + CPU)
        assert not {"tpm", "verifier"}.intersection(mounts)
        assert worker["nodeSelector"]["aiops.imperium.io/runtimeguard"] == "enabled"
        if values.get("agent.cpu.existingSigningSecret"):
            assert not key_dir
            assert secret[0]["valueFrom"]["secretKeyRef"]["name"] == values["agent.cpu.existingSigningSecret"]
        else:
            assert key_dir and not secret
    else:
        assert not secret and not key_dir
        assert agent["image"] == GPU
        assert worker["nodeSelector"]["kubernetes.io/hostname"] == values["gpu.nodeName"]
        assert mounts["verifier"]["readOnly"] and mounts["tpm"]["mountPath"] == "/dev/tpmrm0"
        assert "--poll-interval=1s" in agent["args"]
        assert "--trust-anchor-pin-path=/etc/runtimeguard-public/decision.pub" in agent["args"]


if __name__ == "__main__":
    for crd in (CHART / "crds").glob("*.yaml"):
        original = CHART.parents[1] / "operator" / "config" / "crd" / "bases" / crd.name
        assert crd.read_bytes() == original.read_bytes(), crd
    render("cpu")
    render("cpu", {"agent.cpu.existingSigningSecret": "lab-key"})
    render("h100", GPU_ARGS)
    render("h100-owner", GPU_ARGS)
    render("cpu", {"agent.image.digest": "latest"}, "agent.image.digest")
    render("cpu", {"agent.image.digest": ""}, "agent.image.digest")
    render("invalid", error="profile")
    render("h100", {**GPU_ARGS, "gpu.verifierKeyHex": ""}, "gpu.verifierKeyHex")
    render("h100", {**GPU_ARGS, "gpu.session": ""}, "gpu.session")
    render("h100", {**GPU_ARGS, "gpu.nodeName": ""}, "gpu.nodeName")
    render("h100", {**GPU_ARGS, "gpu.agentImage": "example.invalid/agent@" + CPU}, "gpu.agentImage")
    render("h100-owner", {**GPU_ARGS, "agent.cpu.existingSigningSecret": "lab-key"}, "TPM")
    print("RuntimeGuard chart passed 4 render checks and 8 invalid-input checks.")
