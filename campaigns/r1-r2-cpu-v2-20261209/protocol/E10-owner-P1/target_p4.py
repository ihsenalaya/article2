"""Cross-check the target object inside the independently unpacked agent."""
import argparse
import hashlib
import json
from pathlib import Path
from build_p4 import TARGET, SOURCE, ABI, HEADER, TREE, CPU
from oci_builder import SEEDS, inspect, require, sha, check_binary

HERE=Path(__file__).resolve().parent
RESULTS=HERE.parents[1]/"experiments/HCPU/E10-owner-P1"


def check_object(data, expected):
    size={TARGET:66096, CPU:61072}[expected]
    offsets=[]
    start=1
    while True:
        where=data.find(b"\x7fELF\x02\x01",start)
        if where<0:
            break
        if data[where+18:where+20]==b"\xf7\x00":
            offsets.append(where)
        start=where+1
    require(len(offsets)==1,"missing or duplicate BPF object")
    offset=offsets[0]
    obj=data[offset:offset+size]
    require(len(obj)==size and sha(obj)==expected,"BPF object hash")
    if expected==TARGET:
        require(b"h0_file" in obj,"signed file tree helper absent")
    return obj


def check_image(path, archive, desired):
    raw=Path(path).read_bytes()
    require(sha(raw)==archive,"archive digest")
    _,entry,user,_,module=SEEDS["agent"]
    manifest,files=inspect(raw,entry,user)
    binary=files[entry]
    check_binary(binary,module)
    obj=check_object(binary,desired)
    return dict(binary_sha256=sha(binary),object_sha256=sha(obj),manifest=manifest["digest"])


def check(candidate=None, seed=None):
    data=json.loads((RESULTS/"P4-build.json").read_bytes())
    original=json.loads((RESULTS/"P2-build.json").read_bytes())
    src=data["kernel"]
    require((src["abi"],src["sha256"],src["source"],src["header"],src["helper"],
             src["generic_sha256"])==(ABI,TARGET,SOURCE,HEADER,TREE,CPU),"kernel profile")
    require(data["p2_build_sha256"]==sha((RESULTS/"P2-build.json").read_bytes()),"previous build")
    pins=data["binaries"]
    require(pins==dict(original["exact_binaries"],agent=src["agent_sha256"])
            and pins["agent"]!=original["exact_binaries"]["agent"],"unexpected executable change")
    require(data["images"]["manager"]==original["images"]["manager"],"operator image changed")
    require(data["images"]["agent"]["image"]==src["image"] and
            data["images"]["agent"]["binary_sha256"]==pins["agent"],"image drift")
    require(data["private_replay"]==original["private_replay"] and data["formal_starts"]==0,
            "development replay")
    if candidate:
        for name,value in pins.items():
            require(sha((candidate/"bin"/name).read_bytes())==value,"build mismatch "+name)
        check_object((candidate/"bin/agent").read_bytes(),TARGET)
        if (candidate/"oci").is_dir():
            image=data["images"]["agent"]
            readback=check_image(candidate/"oci/agent.oci.tar",image["archive_sha256"],TARGET)
            require(readback==data["readback"] and readback["binary_sha256"]==pins["agent"] and
                    image["image"].endswith("@"+readback["manifest"]),"image mismatch")
            require(sha((candidate/"oci/manager.oci.tar").read_bytes())==
                    data["images"]["manager"]["archive_sha256"],"manager OCI")
    if seed:
        old=check_image(seed,SEEDS["agent"][3],TARGET)
        require(old==data["baseline_readback"],"N10 mismatch")


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("--candidate",type=Path)
    cli.add_argument("--seed",type=Path)
    args=cli.parse_args()
    check(args.candidate,args.seed)
    print("P4 commitments checked. Candidate re-read:",bool(args.candidate),"N10 re-read:",bool(args.seed))
