#!/bin/bash
# Argument one is the local A9 extracted layer directory containing layers/ and fs/.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
cd "$1"
test -f fs/work/check.py
work=$(mktemp -d)
cp "$here/check_order.py" "$work/check.py"
cp "$here/prospective10.py" "$work/candidate.py"
cp "$here/../H100-launch-20261218-A9/prospective.py" "$work/life.py"
src=layers/19/usr/local/lib/python3.12/dist-packages
cp "$src/torch/_dynamo/utils.py" "$work/"
cp -r "$src/tabulate" "$work/"
unshare --user --map-root-user --mount --pid --fork --net /bin/bash -seu -- "$work" "$here" <<'SH'
mount --make-rprivate /
mount --bind fs fs
for j in null urandom random; do mount --bind "/dev/$j" "fs/dev/$j"; done
mount --bind "$1" fs/work
mount -o remount,bind,ro fs/work
mount -o remount,bind,ro fs
mount -t proc proc fs/proc -o ro,nosuid,nodev,noexec
mount -t tmpfs -o size=32m,nosuid,nodev tmpfs fs/tmp
python3 -IB "$2/drive_order.py"
SH
