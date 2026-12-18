#!/bin/bash
# Linux dependency probe only. No VM or GPU access.
set -euo pipefail
/usr/bin/python3 -IB -c 'import sys,readline; print(sys.version.split()[0]); assert "GNU readline" in readline.__doc__'
command -v strace >/dev/null
for mode in normal configured; do
  if [ "$mode" = configured ]; then export INPUTRC=/dev/null; else unset INPUTRC; fi
  logs=$(strace -f -e openat /usr/bin/python3 -IB -c 'import readline' 2>&1)
  printf '%s\n' "$mode"
  printf '%s\n' "$logs" | grep -E 'openat\(AT_FDCWD, "(/etc/inputrc|/dev/null)"'
  if [ "$mode" = configured ]; then
    [[ "$logs" != *'"/etc/inputrc"'* && "$logs" = *'"/dev/null"'* ]]
  else
    [[ "$logs" = *'"/etc/inputrc"'* ]]
  fi
done
