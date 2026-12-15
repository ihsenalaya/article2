#!/usr/bin/env bash
# Caption-only erratum to the frozen plotting code. No numerical changes.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
grep -qF 'empty rule tables before and after teardown.' "$here/figure.py"
sed 's/empty rule tables before and after teardown\./empty rule tables before setup and after teardown./' "$here/figure.py" | python3 -B - "$1"
