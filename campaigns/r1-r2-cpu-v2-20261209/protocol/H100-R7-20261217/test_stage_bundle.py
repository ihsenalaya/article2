"""Assemble the historical pilot layout in scratch and run synthetic tests only."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
repo = here.parents[3]

def main():
    with tempfile.TemporaryDirectory() as work:
        stage = Path(work) / "stage"
        shutil.copytree(here/"stage", stage)
        pilot = stage/"pilot"
        for line in (pilot/"SHA256SUMS").read_text().splitlines():
            want, name = line.split("  ")
            dest = (pilot/name).resolve()
            if not dest.is_relative_to(pilot):
                raise ValueError("pilot scope")
            if name.startswith("frozen/"):
                source = repo/name[7:]
                if source == here.parent/"H100-R3-20261217/stage.py":
                    source = stage/"stage.py"
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, dest)
            if hashlib.sha256(dest.read_bytes()).hexdigest() != want:
                raise ValueError(name)
        # Each entry point resolves its own stage.py and checks its exact path.
        for suite in ("test_stage", "test_pilot"):
            subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", suite],
                           check=True, cwd=stage)

if __name__ == "__main__":
    main()
