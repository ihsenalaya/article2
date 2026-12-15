#!/usr/bin/env bash
# Publish only a reviewed, sealed QCPU commit. Never stage working-tree files.
# Usage: bash .../checkpoint.sh PARENT_SHA SEALED_SHA PRIVATE_STATE_DIR
set -euo pipefail
umask 077
branch=refs/heads/revision/r1-r2-cpu-v2-20261209
remote=https://github.com/ihsenalaya/article2.git
scope=campaigns/r1-r2-cpu-v2-20261209/qcpu
base=${1:?}
sha=${2:?}
state=$(realpath -e "${3:?}")
[[ $base =~ ^[0-9a-f]{40}$ && $sha =~ ^[0-9a-f]{40}$ ]]
test "$(git symbolic-ref HEAD)" = "$branch"
test "$(git rev-parse "$sha^")" = "$base"
test "$(git rev-list --parents -1 "$sha" | wc -w)" -eq 2
test "$(git rev-parse HEAD)" = "$sha"
cd "$(git rev-parse --show-toplevel)"
exec 9>"$(git rev-parse --git-path qcpu-writer.lock)"
flock -n 9
git diff --quiet "$base" "$sha" -- . ":(exclude)$scope/"
git diff --check "$base" "$sha"
snapshot=$(mktemp -d "$state/snapshot.XXXXXXXX")
git archive "$sha" "$scope" | tar -xf - -C "$snapshot"
(
    cd "$snapshot/$scope"
    export LC_ALL=C
    test -f SHA256SUMS
    test -z "$(find . -type l -print -quit)"
    find . -type f ! -path ./SHA256SUMS -print0 | sort -z | xargs -0 sha256sum | cmp - SHA256SUMS
)
test -s "$snapshot/$scope/local/replay.json"
printf '%s %s\n' "$base" "$sha" > "$state/$sha.pending"
export GIT_TERMINAL_PROMPT=0
for delay in 0 5 15; do
    sleep "$delay"
    current=$(timeout 60 git ls-remote "$remote" "$branch" | cut -f1) || continue
    if [ "$current" = "$base" ]; then
        timeout 120 git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push "$remote" "$sha:$branch" || continue
    elif [ "$current" != "$sha" ]; then
        echo 'Remote changed. Preserve pending checkpoint.' >&2
        exit 2
    fi
    actual=$(timeout 60 git ls-remote "$remote" "$branch" | cut -f1) || continue
    if [ "$actual" = "$sha" ]; then
        # A retry after confirmation must not reset the publication clock.
        if [[ ! -s "$state/confirmed" || $(tail -n 1 "$state/confirmed" | cut -d' ' -f2) != "$sha" ]]; then
            printf '%s %s %s\n' "$(date -u +%FT%TZ)" "$sha" "$(wc -l < "$snapshot/$scope/SHA256SUMS")" | tee -a "$state/confirmed"
        fi
        mv "$state/$sha.pending" "$state/$sha.verified"
        exit 0
    fi
done
# Exhausted bounded remote retries. Validation failures exit earlier.
exit 75
