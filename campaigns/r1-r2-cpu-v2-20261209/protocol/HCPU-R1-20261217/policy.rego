package rg

import rego.v1

default grant := false

grant if {
    input.expected == input.request.identity
    input.request.mode == "enforce"
    input.request.session != ""
    input.request.model_sha256 == input.model
    input.request.identity.uid != ""
    input.request.identity.node != ""
    input.request.identity.cgroup > 0
    count(input.request.identity.image) == 71
    input.request.identity.image == input.image
    input.request.paths in [[], ["/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm"]]
    input.request.generation == 1
    input.request.forbidden_port == 32181
}
