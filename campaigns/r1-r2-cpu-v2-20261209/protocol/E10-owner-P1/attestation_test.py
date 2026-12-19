"""Private CPU integration check. Run with the trusted N10 and D10 state root.

No SSH, NRAS call, VM, authorization, TPM operation or key release is made.
The archived controller is imported from its original trusted installation.
Acquisition, wall time and h0-assignment stdout are replayed. Verification of
each component, the D10 Gate subclass and renewal operate on the real proof
bytes. The external signing key is disposable. Never use as a live adapter.
"""
import argparse
import ast
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import attestation_live as att
from attestation import challenge, need, obj, owner_pins, raw, sha, strict, wire
from attestation_replay import archive, N10


def stop(*args, **kwargs):
    raise RuntimeError("legacy proof path called")


def fake_env():
    src = (home/"e10-d10-build/out/controller/admit6.py").read_text()
    renew, = [f for f in ast.parse(src).body if isinstance(f, ast.FunctionDef) and f.name == "renew"]
    function = ast.get_source_segment(src, renew)
    need(sha(function.encode()) == "98d6a5888f1d6568eccd70657adee859bc4184952d392f12c4c6850d98a7f761")
    key = Ed25519PrivateKey.generate()
    attrs = dict(ass=key, wire=wire, require=lambda value, why: need(value))
    exec(function, attrs)
    private = Path.home()/".local/share/runtimeguard/h0-7101769f"
    return SimpleNamespace(attestation=stop), SimpleNamespace(
        ctrl=private/"controller", home=private, session=ctx["ID"], path="test-only",
        host="test-only", check_guard=lambda: None, ass=key, wire=wire, renew=attrs["renew"],
        attestation=stop)


def test_path(omit):
    with tempfile.TemporaryDirectory() as tmp:
        out=Path(tmp)
        ac,a=fake_env()
        undo=att.install(live_gate,pins=pins,omit=omit,max_age=50)
        meta=obj(w/'transaction/enrolled')
        restore=live_gate.install_recipient(ac,meta['recipient'],ctx['UID'],ctx['ID'],a)
        for fn in ('mapping','observation','pin','payload'):
            shutil.copyfile(w/fn,out/fn)
        record=dict(uid=ctx['UID'],node=ctx['Node'],pod=obj(w/'observation')['Pod'])
        last=None
        for index,origin in enumerate([w,*sorted(w.glob('reattest-*'))]):
            folder=out if index==0 else out/('renew-%s'%index)
            folder.mkdir(exist_ok=True)
            original=obj(origin/'expected')
            v=original['Verifier']
            at=original['Issued']
            stamp_now=[at]
            def mock_nv(dest,nonce,gpu):
                need(gpu==ctx['GPU'] and nonce==challenge(v['Session']))
                for filename in ['record','nvml','raw-hash']:
                    shutil.copyfile(origin/filename,dest/filename)
                shutil.copytree(origin/'nras',dest/'nras')
                return obj(origin/'nras/fixture.json')
            def mock_tpm(cmd,data,timeout):
                need(strict(data)['Challenge']==challenge(v['Session']))
                return raw(origin/'enrollment')
            def archived_result(cmd,**kwargs):
                need(omit is None and cmd[0]==a.ctrl/'bin/h0-assignment')
                need(raw(cmd[3])==raw(origin/'bundle'))
                need(cmd[2]==sha(raw(cmd[1]))==sha(raw(origin/'expected')))
                return subprocess.CompletedProcess(cmd,0,raw(origin/'external'),b'')
            a.sh,a.device=mock_tpm,mock_nv
            nonces=[v['Session']['Nonce'],v['Request']['Nonce']]
            trace=dict(decisionHash=ctx['Decision'],policyHash=ctx['Policy'])
            with patch('attestation_live.time.time',side_effect=lambda:stamp_now[0]),\
                                patch('attestation_live.secrets.token_hex',side_effect=nonces),\
                                patch('attestation_live.subprocess.run',side_effect=archived_result):
                if last:
                    for step in (10,20,30):
                        now=prev_stamp+step
                        stamp_now[0]=now
                        last=a.renew(first,first['Body']['Issued'],stamp+280,last,now)
                        gate._permit(last,now)
                    stamp_now[0]=at
                t,permit=a.attestation(folder,obj(w/'mapping'),ctx['Assignment'],obj(w/'pin'),trace)
                att._check_envelope(a,permit,at)
                if omit:
                    need(not (folder/'external').exists() and (folder/'partial-external').exists())
                    need(permit['Body']['OwnerVerdict'][omit.upper()]=={'State':'absent'})
                    need((folder/'presentation'/omit).exists() is False)
                    break
                if index==0:
                    gate=live_gate.Gate(a,out,record,{},meta['recipient'])
                    first=last=permit
                else:
                    gate.reattest(folder)
                    last=a.renew(first,first['Body']['Issued'],stamp+280,last,at)
                    gate._permit(last,at)
                    need(last['Body']['Challenge']==first['Body']['Challenge'])
                    need(last['Body']['OwnerVerdict']!=first['Body']['OwnerVerdict'])
                    need(last['Body']['OwnerVerdict']==permit['Body']['OwnerVerdict'])
                    need(gate.profile()['Expires']>at)
                prev_stamp=at
        restore()
        undo()
        need(a.attestation is stop and ac.attestation is stop)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("state", type=Path)
    home = args.parse_args().state.absolute()
    gate_dir = next(Path(d) for d in obj(home/"e10-d10-build/env")["PYTHONPATH"].split(":")
                    if Path(d).name == "gate_q4")
    need(sha(raw(gate_dir/"live_gate.py")) == "0d0d2e5c4d5c2b74743e99e47c773d00de46bad842cfde4a2fb1dc975ce643b4")
    sys.path.insert(0, str(gate_dir))
    import live_gate
    folders = list(archive(home/"e10-n10", N10/"acquisition.json"))
    pins = owner_pins(folders[0][0])
    for number in range(2, 8):
        w = folders[number-1][0]
        env = obj(w/"expected")
        ctx = env["Verifier"]["Session"]
        stamp = env["Issued"]
        test_path({6: "gpu", 7: "vm"}.get(number))
    print("PASS 6 archived component paths, 8 refreshes and 2 omissions, 0 formal P1 cases")
