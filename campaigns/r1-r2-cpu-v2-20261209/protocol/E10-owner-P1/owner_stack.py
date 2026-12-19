"""Generate two new, identical P1 stacks from a pinned, unmodified N10 tree."""
import hashlib
import json
from pathlib import Path

BASE = "9a4bee8f7876eeaa07ad201be80e2a03cde73f98fcec0afa6ef6a5aacb363bec"
CONTINUITY = "1a8d105e56e85cae1ca8abb7d4bcc4e591a472751cb88b69cdc0ef34e9be872d"
FILES = {
    "H100-R3-20261217": ("h0.py", "model_adapter.py", "inputs.json", "tokens.json", "stack.json"),
    "H100-R4-20261217": ("audit.py", "device_controls.py"),
    "H100-R5-20261217": ("preflight.py", "continuity.py"),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def manifest(rows):
    # The eight-file profile in guard6 and preflight commits to owner_audit
    # through its exact bytes embedded in preflight. The controller's separate
    # correlation adapter remains covered by the controller export manifest.
    files = {path.name: sha(raw) for path, raw in rows.items() if path.name != "continuity.py"}
    return sha(json.dumps(files, sort_keys=True, separators=(",", ":")).encode())


def prepare(source, controller, guest):
    source, controller, guest = map(Path, (source, controller, guest))
    if controller.resolve() == guest.resolve() or any(p.exists() or p.is_symlink() for p in (controller, guest)):
        raise ValueError("two fresh output paths required")
    rows = {}
    for folder, names in FILES.items():
        for name in names:
            target = Path(folder) / name
            p = source / target
            if p.is_symlink() or p.resolve().parent.parent != source.resolve():
                raise ValueError("unexpected source location")
            rows[target] = p.read_bytes()
    top = Path("H100-R5-20261217")
    r, c = top / "preflight.py", top / "continuity.py"
    if manifest(rows) != BASE or sha(rows[c]) != CONTINUITY:
        raise ValueError("stack differs from N10")
    marker = b'if __name__=="__main__":'
    if rows[r].count(marker) != 1:
        raise ValueError("ambiguous preflight entry point")
    code = Path(__file__).with_name("owner_audit.py").read_bytes()
    # Module-local copy leaves the separate historical device verifier
    # untouched. There is no fallback for the P1 application.
    patch = code + b'\n\naudit = SimpleNamespace(**vars(audit))\n' \
                   b'_restore_owner = install(audit, sys.modules[__name__])\n\n'
    rows[r] = rows[r].replace(marker, patch + marker)
    rows[c] += b'\nfrom preflight import wrap_continuity\ncorrelate = wrap_continuity(audit, correlate)\n'
    for k in (r, c):
        compile(rows[k], str(k), "exec")
    pin = manifest(rows)
    for out in (controller, guest):
        out.mkdir(mode=0o700, parents=True)
        for k, body in rows.items():
            dest = out / k
            dest.parent.mkdir(mode=0o700, exist_ok=True)
            with dest.open("xb") as f:
                f.write(body)
        if manifest({k: (out / k).read_bytes() for k in rows}) != pin:
            raise RuntimeError("generated stack readback")
    return pin
