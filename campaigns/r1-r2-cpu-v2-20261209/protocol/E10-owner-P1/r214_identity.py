"""Early rejection only. Neither screen can issue a permit or a hardware verdict."""
from dataclasses import dataclass
import re

from owner import check, digest, read, sha

UUID = re.compile(r"GPU-[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
QUERY = "nvidia-smi --query-gpu=uuid --format=csv,noheader"


@dataclass(frozen=True, repr=False)
class Reference:
    uuid_sha256: str
    ueid: str


def reference(root, info):
    """Use only the trust commitment from the prevalidated owner freeze."""
    anchors = read(root / "anchors.json")
    check(digest(anchors) == info["trust_sha256"], "wrong pinned enrollment")
    expected = Reference(anchors["gpu_uuid_sha256"], anchors["gpu"]["UEID"])
    check(isinstance(expected.uuid_sha256, str) and
          re.fullmatch("[0-9a-f]{64}", expected.uuid_sha256) and
          isinstance(expected.ueid, str) and expected.ueid.strip(), "invalid enrolled identity")
    return expected


def matches(uuid, expected_sha256):
    check(isinstance(uuid, str) and UUID.fullmatch(uuid), "expected a single GPU UUID")
    return sha(uuid.encode()) == expected_sha256


def before_upload(sh, note, expected_sha256):
    """One bounded read over the existing tunnel before preparing any guest files."""
    try:
        uuid = sh(QUERY, timeout=8, label="gpu-identity").decode("ascii").strip()
        match = matches(uuid, expected_sha256)
    except Exception:
        note("gpu-identity-unavailable", stage="before-upload")
        raise ValueError("GPU identity unavailable before upload") from None
    note("gpu-identity-screen", stage="before-upload", uuid_matches=match)
    check(match, "GPU UUID differs from frozen enrollment before upload")


def after_identify(c, expected):
    """Reconcile the existing NVML and local NVAT outputs without another hardware call."""
    folder = c.d / "identity"
    uuid, nvml, local = (read(folder / name) for name in ("uuid", "nvml", "local"))
    uuid_ok = matches(uuid, expected.uuid_sha256)
    check(nvml["uuid_sha256"] == sha(uuid.encode()), "local device assignment changed")
    check(type(local["result_code"]) is int and local["result_code"] == 0 and
          isinstance(local["claims"], list) and len(local["claims"]) == 1, "invalid local report")
    claim = local["claims"][0]
    check(claim["measres"] == "success" and claim["hwmodel"] == "GH100 A01 GSP BROM" and
          isinstance(claim["ueid"], str) and claim["ueid"].strip(), "invalid local claim")
    ueid_ok = claim["ueid"] == expected.ueid
    c.note("gpu-identity-screen", stage="identify", uuid_matches=uuid_ok, ueid_matches=ueid_ok)
    check(uuid_ok and ueid_ok, "GPU identity differs from frozen enrollment at identify")


class CheckedSteps:
    """Preserve preflight scheduling and the outer controller's restoration path."""
    def __init__(self, owner, controller, expected):
        self.guard = owner.guard
        self._step = owner.step
        self._controller = controller
        self._expected = expected
        self._identified = False

    def step(self, stage):
        if stage not in ("opened", "identify"):
            check(self._identified, "missing local identity screen")
        if stage in ("opened", "identify"):
            self._identified = False
        self._step(stage)
        if stage == "identify":
            after_identify(self._controller, self._expected)
            self._identified = True
