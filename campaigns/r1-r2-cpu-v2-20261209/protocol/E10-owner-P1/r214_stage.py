"""Install the current R2.14 preflight in a fresh package, before sealing its manifest."""
from pathlib import Path
import hashlib
import shutil

HERE = Path(__file__).resolve().parent
ORIGINAL = {
    "verify_cache.py": "94cb14e709536ecdbeedebd7a8ca2805f3f64375f6c834d6d8d6616508512e7a",
    "cache5.py": "57db088d2118d5b1a920d14e602e57d2a55949feda05cfb0de9374c746f17042",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def replace(text, old, new):
    require(text.count(old) == 1, "unrecognized preflight driver")
    return text.replace(old, new)


def management(text):
    before = """ sh('cd '+path+'; /bin/bash prepare_env.sh image',timeout=208,label='image-test')
 progress()
 raw=sh('cd '+path+'; /bin/bash prepare_env.sh model',timeout=208,label='cache-test')"""
    after = """ ticket=local(d/'payload-confirm.json')
 raw=sh('cd '+path+'; /bin/bash prepare_env.sh finish',
        raw=json.dumps(ticket).encode()+b'\\n',timeout=80,label='cache-test')"""
    out = replace(text, before, after)
    compile(out, "manage.py", "exec")
    return out


def series(text):
    first = '        for stage in ("opened","identify","cache","grant","withhold","switch"):'
    last = '        keep(d/"signer-public-check",e10_broker.install(a))'
    require(text.count(first) == text.count(last) == 1, "wrong application sequence")
    start, stop = text.index(first), text.index(last)
    canonical = (HERE / "series_p7.py").read_text()
    require(text[start:stop] == canonical[canonical.index(first):canonical.index(last)],
            "unexpected stage dependency")
    out = text[:start] + """        from r214_preflight import prepare
        prepare(c, a, owner, margin=margin, clocks=clocks, diagnostics=diagnostics,
                check_controller=check_controller)
""" + text[stop:]
    compile(out, "series.py", "exec")
    return out


def guest_shell(text):
    text = replace(text, 'test -z "$(k3s kubectl',
                   'test "$1" = finish\nIFS= read -r receipt\ntest -n "$receipt"\ntest -z "$(k3s kubectl')
    original = """case "$1" in
 image) python3 -IB verify_cache.py >verified-image; exit 0 ;;
 model) test -s verified-image ;;
 *) exit 2 ;;
esac
python3 -B cache5.py >verified-model"""
    return replace(text, original, """printf '%s\\n' "$receipt" | python3 -IB r214_payload.py finish""")


def install(folder):
    """Call before pack_assets. The public controller and guest scripts are pinned separately."""
    folder = Path(folder)
    assets = folder / "assets"
    require(not any((folder/f).exists() for f in ("assets.tar", "assets/assets.sha256", "frozen.json")),
            "cannot patch a sealed controller")
    for name, digest in ORIGINAL.items():
        require(hashlib.sha256((assets/name).read_bytes()).hexdigest() == digest, "verifier source drift")
    source = (assets/"prepare_env.sh").read_text()
    require((folder/"prepare_env.sh").read_text() == source, "different controller and guest shells")
    shell = guest_shell(source)
    for dest in (assets/"r214_payload.py", folder/"r214_preflight.py"):
        require(not dest.exists() and not dest.is_symlink(), "duplicate module")
        shutil.copyfile(HERE/dest.name, dest)
    for dest in (assets/"prepare_env.sh", folder/"prepare_env.sh"):
        dest.write_text(shell)


def diagnostics(text):
    """Emit location only. No raw command, log, process arguments or traceback leaves the guest."""
    before = '            print("controller check failed: " + cause(exc), file=sys.stderr)'
    after = '''            print("controller check failed: " + cause(exc), file=sys.stderr)
            # Preserve the innermost application call site on the existing error channel.
            sites = [line for frame, line in traceback.walk_tb(exc.__traceback__)
                     if frame.f_code.co_filename == __file__ and
                     frame.f_code.co_name not in ("run", "kub", "main", "execute")]
            if sites:
                print("rollout check line %d" % sites[-1], file=sys.stderr)'''
    out = replace(text, before, after)
    compile(out, "rollout.py", "exec")
    return out


def configure(controller, driver, manager, rollout):
    """Render the three host/guest entry points and stage guest code before tar creation."""
    rendered = dict(driver=series(driver), manager=management(manager), rollout=diagnostics(rollout))
    install(controller)
    return rendered
