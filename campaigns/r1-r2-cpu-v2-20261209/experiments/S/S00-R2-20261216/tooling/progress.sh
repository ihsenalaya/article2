set -eu
touch "$R/progress-ready"
while ! test -f "$R/finished";do
 if test -s "$R/epoch" && test "$(date +%s)" -ge "$(($(cat "$R/latest")+1800))";then timeout 150 bash "$R/checkpoint.sh" 'elapsed checkpoint' || echo "checkpoint error $(date -u)";fi
 sleep 45
done
