#!/bin/sh
set -eu
if [ "$#" -ne 1 ]; then
  echo 'Usage: sh run.sh SNAPSHOTS' >&2
  exit 2
fi
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
"${PYTHON:-python3}" -B "$base/run.py" "$1"
"${PYTHON:-python3}" -B "$base/verify.py"
