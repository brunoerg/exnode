#!/usr/bin/env bash
# Runs TLC, with deadlock checking, over every formal/tla/*.tla spec:
#   - Every *_Fixed.cfg MUST pass.
#   - Every *_Buggy*.cfg MUST fail with exactly the violation it declares in a
#     `\* EXPECT_VIOLATION: <Name>` line. Any other failure (a syntax error, a
#     deadlock, another invariant or TypeOK) is an error.
#
# With --nightly, runs only the formal/tla/nightly/<Spec>_<Variant>.cfg configs
# (larger bounds) against formal/tla/<Spec>.tla, under the same rules: a variant
# named Buggy* must fail as declared, every other one must pass.
#
# Usage: bash scripts/run_tla.sh [--nightly] /path/to/tla2tools.jar
#
# The small default models run concurrently, one worker each, at most TLC_JOBS
# (default: number of CPUs) at a time. Nightly models run one after the other with
# all CPUs.
set -euo pipefail
shopt -s nullglob

USAGE="usage: $0 [--nightly] /path/to/tla2tools.jar"
NIGHTLY=0
if [ "${1:-}" = "--nightly" ]; then
  NIGHTLY=1
  shift
fi

JAR="${1:?$USAGE}"
if [ "$#" -ne 1 ]; then
  echo "$USAGE" >&2
  exit 1
fi
if [ ! -f "$JAR" ]; then
  echo "ERROR: tla2tools.jar not found at $JAR" >&2
  exit 1
fi

TMPDIR_TLC="$(mktemp -d)"
trap 'wait; rm -rf "$TMPDIR_TLC"' EXIT

checked_fixed=0
checked_buggy=0

die() {
  echo "ERROR: $*" >&2
  exit 1
}

cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
JOBS="${TLC_JOBS:-$cpus}"
[ "$NIGHTLY" -eq 0 ] || JOBS=1

# Starts TLC in the background: start_tlc <spec> <cfg> <workers> [extra options].
# Its output and exit code go to <name>.out and <name>.rc.
# Each run has its own java.io.tmpdir: TLC extracts the standard modules there under
# fixed names (Naturals.tla, ...), so concurrent runs sharing it would race.
start_tlc() {
  local spec="$1" cfg="$2" workers="$3" name
  shift 3
  name="$TMPDIR_TLC/$(basename "$cfg" .cfg)"
  mkdir "$name.tmp"
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 0.1; done
  {
    rc=0
    java -XX:+UseParallelGC -Djava.io.tmpdir="$name.tmp" -cp "$JAR" tlc2.TLC \
      -cleanup -metadir "$name.meta" -workers "$workers" "$@" \
      -config "$cfg" "$spec" >"$name.out" 2>&1 || rc=$?
    echo "$rc" >"$name.rc"
  } &
}

# Queues: "<spec> <cfg>" per entry.
must_pass=()
must_fail=()

add_pass() {
  must_pass+=("$1 $2")
  start_tlc "$1" "$2" "$([ "$NIGHTLY" -eq 1 ] && echo auto || echo 1)"
}

add_fail() {
  must_fail+=("$1 $2")
  # A config whose bug also causes deadlocks may opt out of deadlock checking.
  local opts=()
  if grep -qE '^[[:space:]]*\\\*[[:space:]]*ALLOW_DEADLOCK[[:space:]]*$' "$2"; then
    opts=(-deadlock)
  fi
  # One worker: the search order, and so the reported violation, is deterministic.
  start_tlc "$1" "$2" 1 ${opts[@]+"${opts[@]}"}
}

# Prints the names listed in a cfg under the given section, INVARIANT or PROPERTY.
cfg_names() {
  awk -v want="$2" '
    { sub(/\\\*.*/, "") }
    {
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^INVARIANTS?$/) section = "INVARIANT"
        else if ($i ~ /^PROPERT(Y|IES)$/) section = "PROPERTY"
        else if ($i ~ /^(SPECIFICATION|INIT|NEXT|CONSTANTS?|CONSTRAINTS?|ACTION_CONSTRAINTS?|SYMMETRY|VIEW|ALIAS|POSTCONDITION|CHECK_DEADLOCK)$/) section = ""
        else if (section == want) print $i
      }
    }' "$1"
}

check_passes() {
  local spec="$1" cfg="$2" out rc
  out="$TMPDIR_TLC/$(basename "$cfg" .cfg).out"
  rc="$(cat "${out%.out}.rc")"
  echo "=== TLC (must pass): $spec ($cfg) ==="
  cat "$out"
  [ "$rc" -eq 0 ] || die "$cfg failed (exit $rc)"
  checked_fixed=$((checked_fixed + 1))
}

check_fails() {
  local spec="$1" cfg="$2" expect error out rc
  out="$TMPDIR_TLC/$(basename "$cfg" .cfg).out"
  rc="$(cat "${out%.out}.rc")"
  echo "=== TLC (counterexample expected): $spec ($cfg) ==="

  expect="$(sed -nE 's/^[[:space:]]*\\\*[[:space:]]*EXPECT_VIOLATION:[[:space:]]*([A-Za-z0-9_]+)[[:space:]]*$/\1/p' "$cfg")"
  [[ "$expect" =~ ^[A-Za-z0-9_]+$ ]] || die "$cfg needs exactly one '\\* EXPECT_VIOLATION: <Name>' line"
  [ "$expect" != "TypeOK" ] || die "$cfg must not expect a violation of TypeOK"

  if [ "$rc" -eq 0 ]; then
    cat "$out"
    die "$cfg unexpectedly PASSED, expected a violation of $expect"
  fi

  # The first error decides: later ones only describe the counterexample.
  error="$(grep -m1 '^Error: ' "$out" || true)"
  case "$error" in
    "Error: Invariant $expect is violated." | "Error: Action property $expect is violated.") ;;
    "Error: Temporal properties were violated.")
      # TLC does not name the property, so it must be the only one.
      if [ "$(cfg_names "$cfg" PROPERTY)" != "$expect" ]; then
        cat "$out"
        die "$cfg violated a temporal property, but does not list $expect as its only property"
      fi
      ;;
    *)
      cat "$out"
      die "$cfg failed (exit $rc) with '${error:-no error message}', expected a violation of $expect"
      ;;
  esac

  echo "$error (expected: $expect)"
  checked_buggy=$((checked_buggy + 1))
}

if [ "$NIGHTLY" -eq 1 ]; then
  for cfg in formal/tla/nightly/*.cfg; do
    name="$(basename "$cfg" .cfg)"
    spec="formal/tla/${name%_*}.tla"
    [ -f "$spec" ] || die "no spec $spec for $cfg (expected a name like <Spec>_<Variant>.cfg)"
    case "${name##*_}" in
      Buggy*) add_fail "$spec" "$cfg" ;;
      *) add_pass "$spec" "$cfg" ;;
    esac
  done

  [ $((${#must_pass[@]} + ${#must_fail[@]})) -gt 0 ] || die "no configs found in formal/tla/nightly/"
else
  for spec in formal/tla/*.tla; do
    base="${spec%.tla}"
    [ -f "${base}_Fixed.cfg" ] || die "missing fixed config ${base}_Fixed.cfg for $spec"
    add_pass "$spec" "${base}_Fixed.cfg"

    buggy=("${base}"_Buggy*.cfg)
    [ "${#buggy[@]}" -gt 0 ] || die "no *_Buggy*.cfg found for $spec"
    for cfg in "${buggy[@]}"; do
      add_fail "$spec" "$cfg"
    done
  done

  if [ "${#must_pass[@]}" -eq 0 ] || [ "${#must_fail[@]}" -eq 0 ]; then
    die "expected at least one Fixed and one Buggy TLA+ check"
  fi
fi

wait

for entry in ${must_pass[@]+"${must_pass[@]}"}; do
  check_passes "${entry%% *}" "${entry#* }"
done
for entry in ${must_fail[@]+"${must_fail[@]}"}; do
  check_fails "${entry%% *}" "${entry#* }"
done

echo "TLC verification OK: $checked_fixed configs passed, $checked_buggy expected counterexamples reproduced."
