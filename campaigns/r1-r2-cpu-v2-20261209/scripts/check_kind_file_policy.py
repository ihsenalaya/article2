#!/usr/bin/env python3
"""Validate the Azure fixture and signed rule on a dedicated kind cluster in audit mode."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import sys
import tempfile

from run_kind_trial import KindRun, WORKER

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "azure"))
from verify_file_policy import FIXTURE, TARGET, prepare_file_policy_checks


class FileCheckKindRun(KindRun):
    def kubectl(self, label, arguments, body=None, timeout=90):
        return self.k(label, *shlex.split(arguments), body=body, timeout=timeout)

    def create_signed_decision(self, label, decision):
        # A failed API response may include the signed object. The command
        # record already retains the exit code without the response body.
        self.k(label, "create", "-f", "-", body=decision, capture=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    run = FileCheckKindRun(args.out.resolve(), args.kubeconfig)
    status = {"formal": False, "environment": "kind", "status": "failed", "kernel_denial_measured": False}
    try:
        run.workers()
        run.setup_runtimeguard()
        with tempfile.TemporaryDirectory(prefix="runtimeguard-kind-signer-") as private:
            signer = Path(private) / "signer.json"
            signer.touch(mode=0o600)
            signer.write_text(json.dumps(run.scheduler))
            checked, = prepare_file_policy_checks(run, signer, (WORKER,), "simulated")
        host, scope, name, _ = checked
        status.update(status="passed", worker=host, pod=name, namespace=shlex.split(scope)[1],
                      evidence_mode="simulated", fixture=TARGET, fixture_sha256=hashlib.sha256(FIXTURE).hexdigest(),
                      positive_read_bytes=len(FIXTURE), signed_rule_verified=True)
    finally:
        (run.path / "status.json").write_text(json.dumps(status, indent=2) + "\n")


if __name__ == "__main__":
    main()
