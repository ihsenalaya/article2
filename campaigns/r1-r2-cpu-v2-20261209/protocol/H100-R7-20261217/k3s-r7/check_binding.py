#!/usr/bin/python3 -I
"""Review supplied private evidence. No API contact or host changes."""
import argparse
import json
from pathlib import Path
import sys
if __name__=="__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare as prep


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("rendered","import-list","effective","daemon","pending-pod"):
        parser.add_argument("--"+name,required=True,type=Path)
    for name in ("node","boot","nvidia-sha256"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--deadline",required=True,type=int)
    args=parser.parse_args()
    verdict=prep.check_effective(args.rendered.read_bytes(),prep.parse(args.import_list.read_bytes()),
                                 args.effective.read_bytes())
    pin=prep.bind(prep.parse(args.daemon.read_bytes()),prep.parse(args.pending_pod.read_bytes()),
                  args.node,args.boot,args.nvidia_sha256,args.deadline)
    print(json.dumps(dict(binding_candidate=pin,**verdict),sort_keys=True))


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as err:
        print("Review stopped:",type(err).__name__,file=sys.stderr)
        raise SystemExit(2)
