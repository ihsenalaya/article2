"""Check the frozen LEGACY file list and compare every generated output to a replay."""
import argparse
import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def fingerprint(filename):
    with filename.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def inventory(folder):
    return {f.relative_to(folder).as_posix(): fingerprint(f)
            for f in sorted(folder.rglob('*')) if f.is_file()}


def verify(root, replay=None):
    seen = set()
    for line in (root / 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        expected, name = line.split('  ', 1)
        path = (root / name).resolve()
        if name in seen or not path.is_relative_to(root) or fingerprint(path) != expected:
            raise ValueError(f'file mismatch or duplicate: {name}')
        seen.add(name)
    if not seen or 'results/closure.json' not in seen:
        raise ValueError('incomplete package index')
    print(f'{len(seen)} SHA-256 digests verified')
    if replay is not None:
        baseline, regenerated = inventory(root / 'results'), inventory(replay.resolve())
        if set(baseline) != {name[8:] for name in seen if name.startswith('results/')}:
            raise ValueError('unindexed results')
        changes = sorted(k for k in set(baseline) | set(regenerated) if baseline.get(k) != regenerated.get(k))
        if changes:
            raise ValueError(f'changed, extra or missing output: {changes}')
        print(f'{len(baseline)} results reproduced byte for byte')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('replay', type=Path, nargs='?')
    verify(ROOT, parser.parse_args().replay)
