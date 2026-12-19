"""Keep the distinct D10 controller and guest inputs when packaging P5."""
import hashlib
import json
from pathlib import Path
import runpy

PROFILE = "h0profile.py"
HOST = "617660781a8c34b9a7b7a69b2ff9f544ae2b18b4714f490a6ad187260c42f914"
GUEST = "11e6a328e21964c407e78b1701f0dde6f07d09851e388d160dfc1c236c5c2d82"
REQUEST = "34004146bbe4aea1a54a8664ad4ae2feac4ab9141c5cc0d5987f2dcf286fceea"
MIRROR = {"session.sh", "verify_cache.py", "hostcheck.py", "prepare_env.sh",
          "entry_stateD3.py", "sample.py", "handlerD3.py"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    require(path.is_file() and not path.is_symlink(), "invalid packaged path")
    return path.read_bytes()


def stage_asset(controller, basename, source, rendered):
    """Only propagate explicitly rewritten, initially identical inputs."""
    require(Path(basename).name == basename and basename not in {"", ".", ".."}, "asset name")
    local = controller / basename
    guest = controller / "assets" / basename
    require(not guest.exists() and not guest.is_symlink(), "duplicate guest asset")
    if basename == PROFILE:
        require(digest(read(local)) == HOST and digest(source) == GUEST
                and source == rendered, "profile source drift")
    elif local.exists() or local.is_symlink():
        require(read(local) == source, "unclassified controller/guest difference")
        if source != rendered:
            require(basename in MIRROR, "unexpected rewrite")
            local.write_bytes(rendered)
    with guest.open("xb") as output:
        output.write(rendered)


def check_controller(controller, guide, workload):
    source = controller / PROFILE
    require(digest(read(source)) == HOST and digest(read(controller / "assets" / PROFILE)) == GUEST,
            "wrong profile origin")
    require(digest(read(workload)) == REQUEST, "workload drift")
    planned = json.loads(read(workload))["rights"]
    gen = runpy.run_path(str(source))
    policy = gen["signed"](guide["python"], guide["devices"], guide["tools"])
    policy["gpu_access_request"] = dict(allowed_device_paths=guide["devices"])
    rights = {k:v for k,v in policy.items() if k.endswith("_request")}
    require(json.loads(json.dumps(rights)) == planned, "workload changed")
    return dict(controller_sha256=HOST, guest_sha256=GUEST, request_sha256=REQUEST,
                file_paths=len(rights["file_policy_request"]["allowed_file_paths"]),
                exact_rights_match=True)
