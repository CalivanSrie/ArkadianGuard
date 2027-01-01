#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

seconds="${1:-60}"
work="${FUZZ_WORK:-$PWD}"
targets=(engine hook command patch files)
if [ "$#" -gt 1 ]; then
  targets=("${@:2}")
fi

cargo +nightly fuzz build
mkdir -p "$work/corpus" "$work/artifacts" "$work/logs"

declare -A running
for target in "${targets[@]}"; do
  mkdir -p "$work/corpus/$target" "$work/artifacts/$target"
  words=()
  if [ -f "$target.dict" ]; then
    words=("-dict=$target.dict")
  fi
  cargo +nightly fuzz run "$target" "$work/corpus/$target" "seeds/$target" -- \
    -max_total_time="$seconds" -max_len=4096 -timeout=10 -rss_limit_mb=3000 "${words[@]}" \
    -artifact_prefix="$work/artifacts/$target/" >"$work/logs/$target.log" 2>&1 &
  running[$target]=$!
done

failed=0
for target in "${targets[@]}"; do
  if wait "${running[$target]}"; then
    echo "$target: no finding, $(grep -oE 'Done [0-9]+ runs' "$work/logs/$target.log" | tail -1)"
  else
    failed=1
    echo "$target: FINDING, see $work/logs/$target.log"
    grep -aE -m 4 'panicked|ERROR|SUMMARY' -A2 "$work/logs/$target.log" || echo "the log names no reason"
  fi
done
exit "$failed"
