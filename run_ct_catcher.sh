#!/bin/bash
# Cron wrapper for catch_phishing_ct.py: score one window of new CT-log certificates and append the suspicious
# domains to ct_hits/. Reads its own directory, so it is path-independent; a flock keeps two runs from overlapping.
set -u
PC="$(cd "$(dirname "$0")" && pwd)"
PY="$PC/venv/bin/python"
MIN_SCORE="${MIN_SCORE:-90}"
MAX_ENTRIES="${MAX_ENTRIES:-20000}"

exec 9>/tmp/ct_catcher.lock
flock -n 9 || { echo "$(date -Is) ct_catcher: previous run still going, skipping"; exit 0; }

cd "$PC" || exit 1
echo "$(date -Is) ct_catcher: start (min-score=$MIN_SCORE max-entries=$MAX_ENTRIES)"
"$PY" catch_phishing_ct.py --min-score "$MIN_SCORE" --max-entries "$MAX_ENTRIES"
echo "$(date -Is) ct_catcher: done"
