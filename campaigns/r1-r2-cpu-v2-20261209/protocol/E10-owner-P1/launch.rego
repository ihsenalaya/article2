package runtimeguard.launch

import rego.v1

default allow := false

allow if {
    input.authenticated == true
    input.subject == data.owner.subject
    input.request == data.owner.workload
    input.revision == data.owner.revision
    data.owner.constraints.require_vm
    data.owner.constraints.require_gpu
    data.owner.constraints.max_age_seconds <= 50
}

decision := {
    "decision_id": input.request_id,
    "allow": true,
    "requirements": data.owner.constraints,
    "policy_revision": data.owner.revision,
} if allow

decision := {
    "decision_id": input.request_id,
    "allow": false,
    "reason": "RequestNotAuthorized",
    "policy_revision": data.owner.revision,
} if not allow
