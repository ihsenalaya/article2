#!/bin/sh
set -eu
umask 077
state=$(mktemp -d)
export RG_TEST_SWTPM="$state/tpm.sock"
swtpm socket --tpm2 --tpmstate dir="$state" --server type=unixio,path="$RG_TEST_SWTPM" --ctrl type=unixio,path="$state/control.sock" --flags not-need-init,startup-clear --pid file="$state/pid" --daemon
trap 'kill "$(cat "$state/pid")" 2>/dev/null || true' EXIT
echo 'SOFTWARE TPM / SYNTHETIC CLOUD, POLICY, GPU AND KUBERNETES INPUTS / NO HARDWARE APPROVAL'
swtpm --version | head -1
/lab/exercise -test.v -test.run '^Test(TPMChain|SigningSourceExcludesMixing)$' -test.timeout 60s
