set -eu
cd "$G"
exec 7>"$R/git.lock"
flock 7
cred=(-c credential.helper= -c 'credential.helper=!gh auth git-credential')
repo=https://github.com/ihsenalaya/article2.git
br=refs/heads/revision/r1-r2-cpu-v2-20261209
test "refs/heads/$(git branch --show-current)" = "$br"
git diff --cached --check
if ! git diff --cached --quiet; then git commit -qm "$1"; fi
rev=$(git rev-parse HEAD)
for i in 1 2 3; do
 if git "${cred[@]}" push "$repo" "$rev:$br" && test "$(git "${cred[@]}" ls-remote "$repo" "$br" |cut -f1)" = "$rev"; then
   if test -f "$F/SHA256SUMS";then (cd "$F"; sha256sum --quiet -c SHA256SUMS);fi
   echo "$(date -u +%FT%TZ) $rev $(git show "$rev:$P/experiments/S/$ID/ledger.jsonl" 2>/dev/null|wc -l) ledger rows" |tee -a "$R/published"
   date +%s >"$R/latest"
   exit 0
 fi
 sleep 12
done
exit 1
