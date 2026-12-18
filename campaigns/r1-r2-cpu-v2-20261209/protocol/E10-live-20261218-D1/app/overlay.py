"""Produce a separate D1 guest from a clean A11 generated tree, without modifying its source."""
import ast
import hashlib
import json
from pathlib import Path
import sys
import types

HERE = Path(__file__).resolve().parent
PROTOCOL = HERE.parents[1]
PROFILE = "E10-D1"
PINNED = "H0-A11-ordered-finalization"

def digest(data):
    return hashlib.sha256(data).hexdigest()

def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unexpected A11 source: " + repr(old))
    return text.replace(old, new)

def write(file, code):
    ast.parse(code)
    file.write_bytes(code.encode())

def edit(file, *changes):
    code = file.read_text(encoding="utf-8")
    for old,new in changes:
        code = once(code, old, new)
    write(file, code)

def apply(out):
    out = Path(out)
    tree = out / "verified"
    pre = tree / "H100-R5-20261217" / "preflight.py"
    adapter = tree / "H100-R3-20261217" / "model_adapter.py"
    original = out / "guard6.py"
    def guard():
        obj = types.ModuleType("guard")
        exec(compile(original.read_bytes(), str(original), "exec"), obj.__dict__)
        return obj
    g = guard()
    if g.PROFILE != PINNED or g.RUNTIME["RG_AUTHORIZED_PHASE"] != "H0":
        raise ValueError("A11 required")
    g.verify_stack(tree, (out/"stack-pin").read_text())
    source = (PROTOCOL / "H100-activation-20261218" / "dispatch.py").read_text()
    source = once(source, 'action in ("H0-transformers","H0-vllm")', 'action == "E10"')
    source = once(source, 'os.environ.get("RG_AUTHORIZED_PHASE")=="H0"',
                          'os.environ.get("RG_AUTHORIZED_PHASE")=="E10"')
    source = once(source, "H0-only launch client", "E10-only launch client")
    write(out/"dispatchD1.py", source)
    edit(out/"handler11.py", ("pin['action'] in ('H0-transformers','H0-vllm')", "pin['action'] == 'E10'"))
    edit(original,
         (PINNED,PROFILE),
         ('"RG_AUTHORIZED_PHASE":"H0"', '"RG_AUTHORIZED_PHASE":"E10"'),
         ("""c['args'][0] in ("H0-transformers","H0-vllm")""", """c['args'][0]=="E10" """.strip()))
    guest=(HERE/"device_binding.py").read_text()
    edit(pre,
        ("def manifest():",guest+"\n\ndef manifest():"),
        ('probe(body["device_test"],expected)','d1_verify_controls(body["device_test"],expected,verified_policy)'),
        (PINNED,PROFILE),
        ('require(action in ("H0-transformers","H0-vllm"),"not an E10 release")',
         'require(action=="E10","E10 only")'),
        ('    if action=="E10":\n        return model_adapter.Engine(path)\n    stage=first_callback()\n'
         '    return stage(register_result(h0._sentinel(action.split("-")[1],path),expected))',
         '    require(action=="E10","wrong dispatch action")\n'
         '    stage=first_callback()\n'
         '    return stage(register_result(model_adapter.run_e10(path, public_hex, expected),expected))'))
    code = (HERE / "e10_workload.py").read_bytes()
    (out/"e10_workload.py").write_bytes(code)
    write(adapter, adapter.read_text() + "\n\n" + code.decode())
    control = guard()
    hashes = {p.name:digest(p.read_bytes()) for p in tree.glob("*/*") if p.name != "continuity.py"}
    if len(hashes) != 8 or control.PROFILE != PROFILE or control.RUNTIME["RG_AUTHORIZED_PHASE"] != "E10":
        raise ValueError("unapproved D1 profile")
    pin = digest(control.manifest_bytes(hashes))
    control.verify_stack(tree,pin)
    (out/"stack-pin").write_bytes(pin.encode())
    changed = [original, out/"stack-pin", out/"handler11.py", out/"dispatchD1.py", out/"e10_workload.py", pre, adapter]
    return {f.relative_to(out).as_posix():digest(f.read_bytes()) for f in changed}

if __name__ == "__main__":
    print(json.dumps(apply(sys.argv[1]), sort_keys=True))
