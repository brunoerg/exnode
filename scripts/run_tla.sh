#!/usr/bin/env bash
# Runs TLC over every formal/tla/*.tla spec:
#   - Every *_Fixed.cfg MUST pass (exit 0).
#   - Every *_Buggy*.cfg MUST fail with an invariant violation.
#
# Usage: bash scripts/run_tla.sh /path/to/tla2tools.jar
set -euo pipefail
shopt -s nullglob

JAR="${1:?usage: $0 /path/to/tla2tools.jar}"
if [ ! -f "$JAR" ]; then
  echo "ERROR: tla2tools.jar not found at $JAR" >&2
  exit 1
fi

TMPDIR_TLC="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_TLC"' EXIT

checked_fixed=0
checked_buggy=0

for spec in formal/tla/*.tla; do
  base="${spec%.tla}"
  fixed="${base}_Fixed.cfg"
  if [ ! -f "$fixed" ]; then
    echo "ERROR: missing fixed config $fixed for $spec" >&2
    exit 1
  fi

  echo "=== TLC (Fixed): $spec ($fixed) ==="
  java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
    -deadlock -cleanup -workers auto -metadir "$TMPDIR_TLC/meta_fixed_${checked_fixed}" \
    -config "$fixed" "$spec"
  checked_fixed=$((checked_fixed + 1))

  buggy_found=0
  for buggy in "${base}"_Buggy*.cfg; do
    buggy_found=$((buggy_found + 1))
    echo "=== TLC (Buggy counterexample expected): $spec ($buggy) ==="
    out_file="$TMPDIR_TLC/buggy_${checked_buggy}.out"
    if java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
      -deadlock -cleanup -workers auto -metadir "$TMPDIR_TLC/meta_buggy_${checked_buggy}" \
      -config "$buggy" "$spec" >"$out_file" 2>&1; then
      cat "$out_file"
      echo "ERROR: buggy config $buggy unexpectedly PASSED!" >&2
      exit 1
    fi
    if ! grep -qE "Invariant .* is violated" "$out_file"; then
      cat "$out_file"
      echo "ERROR: buggy config $buggy failed, but NOT with an invariant violation!" >&2
      exit 1
    fi
    grep -m1 -E "Invariant .* is violated" "$out_file"
    checked_buggy=$((checked_buggy + 1))
  done

  if [ "$buggy_found" -eq 0 ]; then
    echo "ERROR: no *_Buggy*.cfg found for $spec" >&2
    exit 1
  fi
done

if [ "$checked_fixed" -eq 0 ] || [ "$checked_buggy" -eq 0 ]; then
  echo "ERROR: expected at least one Fixed and one Buggy TLA+ check" >&2
  exit 1
fi

echo "TLC verification OK: $checked_fixed Fixed specs passed, $checked_buggy Buggy counterexamples reproduced."
