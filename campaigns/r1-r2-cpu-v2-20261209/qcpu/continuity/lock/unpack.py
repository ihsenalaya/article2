"""Check the frozen Ubuntu packages and extract them into an empty user directory."""
from pathlib import Path
import hashlib
import json
import subprocess as sp
import sys


def main(source, destination):
    packages = json.loads(Path(__file__).with_name("packages.json").read_bytes())
    files = {hashlib.sha256(f.read_bytes()).hexdigest(): f for f in source.glob("*.deb")}
    missing = [p["package"]+"="+p["version"] for p in packages if p["sha256"] not in files]
    if missing:
        raise SystemExit("Required exact packages missing. In the download directory use\napt-get download "
                         +" ".join(missing))
    destination.mkdir(mode=0o700)
    for p in packages:
        sp.run(["dpkg-deb", "-x", files[p["sha256"]], destination], check=True)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
