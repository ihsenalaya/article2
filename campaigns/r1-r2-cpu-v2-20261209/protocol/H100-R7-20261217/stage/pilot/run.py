"""Private Ubuntu launcher. R3/R4/R5 inputs are unmodified. No infrastructure operations."""
import argparse, hashlib, importlib, json, os, signal, sys, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROTO = HERE / "frozen/campaigns/r1-r2-cpu-v2-20261209/protocol"
BASE = PROTO / "H100-R3-20261217"
R5 = PROTO / "H100-R5-20261217"


def check(ok, text):
    if not ok:
        raise ValueError(text)


def load():
    for line in (HERE/"SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, rel = line.split("  ", 1)
        p = HERE/rel
        check(p.resolve() == p and p.is_relative_to(HERE) and p.is_file(), "source identity")
        check(hashlib.sha256(p.read_bytes()).hexdigest() == digest, "source changed")
    sys.path.insert(0, str(R5))
    import release
    check(release.BASE == BASE and release.HERE == R5, "protocol tree")
    check(Path(release.image_scan.__file__).resolve() == BASE/"image_scan.py", "scanner path")
    check(Path(release.h0.__file__).resolve() == BASE/"h0.py", "model path")
    expected = json.loads((BASE/"evidence/manifest.json").read_bytes())
    check(len(expected["layers"]) == 40 and sum(x["size"] for x in expected["layers"]) == 10036518499,
          "image size")
    return release


def arm(end):
    left = end - time.time()
    check(left > 0, "expired")
    # Default disposition terminates all threads, including a blocked layer scanner.
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, left)
    return time.clock_gettime(time.CLOCK_BOOTTIME) + left


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--deadline-utc", type=int, required=True)
    parser.add_argument("--fetch", action="store_true", help="enable pinned model downloads")
    parser.add_argument("--full-scan-and-stage", type=Path, help="enable streamed OCI scan to a new directory")
    args = parser.parse_args()
    os.umask(0o077)
    cutoff = arm(args.deadline_utc)
    check(args.root.is_absolute() and args.root.resolve() == args.root, "unsafe cache root")
    out = args.full_scan_and_stage
    if out is not None:
        check(out.is_absolute() and out.resolve() == out and not out.exists() and
              not out.is_relative_to(HERE) and not out.is_relative_to(args.root)
              and out.parent.is_dir(), "fresh output required")
    r = load()
    stage = importlib.import_module("stage")
    check(Path(stage.__file__).resolve() == BASE/"stage.py", "staging helper path")
    files = stage.entries(BASE/"inputs.json")
    print(json.dumps({"input_checks":True,"python":sys.version.split()[0],"model_files":len(files),
                      "image_layers":40,"image_transfer_bytes":10036518499}), flush=True)
    if args.fetch:
        stage.stage(args.root, files, stage.Deadline(args.deadline_utc), fetch=True)
    else:
        stage.folder(args.root, False)
    model = args.root/"model"
    stage.folder(model, False)
    if out is None:
        observations = r.inspect_model(model)
        print(json.dumps(observations,sort_keys=True), flush=True)
        if not observations["complete"]:
            return 2
    else:
        check(time.time() < args.deadline_utc and time.clock_gettime(time.CLOCK_BOOTTIME) < cutoff, "expired")
        r.bundle(model, out)
        locked = r.strict_load((out/R5.name/"verified-inputs/stack.json").read_bytes())
        check(locked == r.lock(r.strict_load((out/"inventory.json").read_bytes())), "inventory drift")
        print(json.dumps(locked,sort_keys=True), flush=True)
    check(time.time() < args.deadline_utc and time.clock_gettime(time.CLOCK_BOOTTIME) < cutoff, "expired")
    print(json.dumps({"stage_complete":True, "inventory_verified":out is not None,
                      "hardware_qualified":False}), flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Keep signed CDN locations and registry credentials out of the evidence.
        reason = str(exc) if type(exc) in (ValueError,RuntimeError) and "://" not in str(exc) else type(exc).__name__
        print(json.dumps({"stage_complete":False, "error":reason[:120]}), flush=True)
        sys.exit(1)
