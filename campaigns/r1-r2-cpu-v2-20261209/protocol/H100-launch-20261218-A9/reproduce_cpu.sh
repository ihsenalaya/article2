#!/bin/bash
# Linux only. Run from a fresh private directory. Downloads about 10 GB of compressed layers.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
test ! -e fs
test ! -e layers
python3 -IB "$here/read_layers.py" "$here/../H100-R3-20261217" layers
python3 -IB "$here/makefs.py" fs > fs.out
cp "$here/case9.py" case9.py
vl=layers/26/usr/local/lib/python3.12/dist-packages/vllm
for f in envs.py v1/engine/core_client.py v1/engine/llm_engine.py utils/deep_gemm.py model_executor/warmup/kernel_warmup.py; do cp "$vl/$f" fs/work/; done
unshare --user --map-root-user --mount --pid --fork --net /bin/bash "$here/run_ns.sh"
python3 -IB "$here/normalize.py" . > local-observations.json
cmp local-observations.json "$here/../../experiments/HCPU/$(basename "$here")/local-observations.json"
