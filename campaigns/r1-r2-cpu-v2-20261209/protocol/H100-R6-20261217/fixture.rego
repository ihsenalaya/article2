package hcpu

import rego.v1

default allow := false

# Only disposable CPU inputs. This rule must never sign production requests.
paths := {
  "grant": ["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0"],
  "withhold": ["/dev/nvidiactl", "/dev/nvidia-uvm"]
}

allow if {
  d := input.decision
  input.scope == "local-cpu-fixture"
  d == input.pinned
  d.node_identity == "lab"
  d.pod_uid == concat("", ["lab-", input.arm])
  d.decision_id == concat("", ["test-", input.arm])
  d.decision_nonce == concat("", ["synthetic-", input.arm])
  d.runtime_class == "nvidia"
  d.exec_policy_request.enforcement_mode == "enforce"
  d.exec_policy_request.default_action == "deny"
  d.file_policy_request.default_action == "deny"
  d.network_policy_request.default_action == "deny"
  d.network_policy_request.allowed_cidrs == ["192.0.2.5/32"]
  d.network_policy_request.allowed_ports == [443]
  d.gpu_access_request.allowed_device_paths == paths[input.arm]
  d.gpu_access_request.assignment_sha256 == input.assignment
  d.issued_at <= input.now
  d.expires_at > input.now
}
