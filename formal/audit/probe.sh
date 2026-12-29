#!/usr/bin/env bash
# Checks that the formal gates catch what they are meant to catch: each probe breaks
# one thing in a scratch copy of the repository, runs scripts/check_model_sync.exs and
# scripts/run_tla.sh there, compares both results with the expected ones, and restores
# the copy.
#
# Usage: TLA_JAR=/path/to/tla2tools.jar formal/audit/probe.sh <scratch-copy> [probe...]
#
# Without probe names, runs all of them. Exits 1 if any result is unexpected.
# <scratch-copy> must be a full copy of this repository in which `mix compile` works.
# Never pass a worktree with changes to keep: the probes edit its files.
set -euo pipefail

usage="usage: TLA_JAR=/path/to/tla2tools.jar $0 <scratch-copy> [probe...]"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
COPY="$(cd "${1:?$usage}" && pwd -P)"
shift
JAR="${TLA_JAR:?$usage}"
JAR="$(cd "$(dirname "$JAR")" && pwd -P)/$(basename "$JAR")"

if [ "$COPY" = "$ROOT" ]; then
  echo "ERROR: $COPY is the repository of this script, pass a scratch copy of it" >&2
  exit 1
fi
if ! diff -rq -x .lake "$ROOT/formal" "$COPY/formal" || ! diff -rq "$ROOT/scripts" "$COPY/scripts" ||
  ! diff -rq "$ROOT/lib" "$COPY/lib"; then
  echo "ERROR: $COPY is not an unmodified copy of $ROOT" >&2
  exit 1
fi
cd "$COPY"

[ "$#" -gt 0 ] || set -- control arity misspell dropinv typeokonly generated wronginv capguard body

BD=formal/tla/BlockDownloadLiveness
SD=formal/tla/StoreDurability.tla
drop_checks='s{^ +(BytesConserved|StallingPeerHasRequest|CheckingOwnerStable|WithholderEventuallyMarked)\n}{}mg'

files=()
restore() {
  local f
  for f in ${files[@]+"${files[@]}"}; do cp "$ROOT/$f" "$COPY/$f"; done
  files=()
}

# edit <perl code> <file>: must change the file.
edit() {
  files+=("$2")
  perl -0777 -pi -e "$1" "$2"
  if cmp -s "$2" "$ROOT/$2"; then
    echo "ERROR: probe $probe does not apply to $2" >&2
    exit 1
  fi
}

log="$(mktemp)"
trap 'restore; rm -f "$log"' EXIT

# gate <command...>: "pass" or "fail"
gate() { if "$@" >>"$log" 2>&1; then echo pass; else echo fail; fi; }

unexpected=0
for probe in "$@"; do
  # want: expected results of check_model_sync.exs and run_tla.sh.
  case "$probe" in
    control) # nothing broken
      want="pass pass" ;;
    arity) # Models: cites an arity that does not exist
      want="fail pass"
      edit 's{restore_derived!/2}{restore_derived!/9}' "$SD" ;;
    misspell) # Models: cites a file that does not exist
      want="fail pass"
      edit 's{guard\.ex \(}{guard.exs (}' "$SD" ;;
    dropinv) # the Fixed config checks nothing but TypeOK
      want="fail pass"
      edit "$drop_checks" "${BD}_Fixed.cfg" ;;
    typeokonly) # a Buggy config fails only because TypeOK is wrong
      want="fail fail"
      edit 's{(/\\ total_bytes \\in 0\.\.MaxBytes)}{$1\n    /\\ (BUG_STEAL_CHECKING => total_bytes = 0)}' "$BD.tla"
      edit "$drop_checks" "${BD}_BuggySteal.cfg" ;;
    generated) # a hand-edited Lean table
      want="fail pass"
      edit 's{segwit := 481824}{segwit := 481825}' formal/lean/ExnodeFormal/Generated.lean ;;
    wronginv) # a Buggy config enables another bug than the one it declares
      want="pass fail"
      edit 's{(BUG_STEAL_CHECKING) = TRUE}{$1 = FALSE}; s{(BUG_SKIP_STALL_ON_BUDGET) = FALSE}{$1 = TRUE}' \
        "${BD}_BuggySteal.cfg" ;;
    capguard) # SelectBlock ignores the byte cap
      want="pass fail"
      edit 's{(SelectBlock\(p, b\) ==\n[^\n]*\n)    /\\ total_bytes \+ 1 <= MaxBytes\n}{$1}' "$BD.tla" ;;
    body) # KNOWN GAP: the gates do not compare function bodies with the specs
      want="pass pass"
      edit 's{(  defp depends_on_pending\?\()st, tx(\) do\n).*?(\n  end\n)}{$1_st, _tx$2    false$3}s' lib/exnode/mempool.ex ;;
    *)
      echo "ERROR: unknown probe $probe" >&2
      exit 1 ;;
  esac

  : >"$log"
  got="$(gate elixir scripts/check_model_sync.exs)"
  got="$got $(gate bash scripts/run_tla.sh "$JAR")"
  restore

  if [ "$got" = "$want" ]; then
    echo "ok   $probe: check_model_sync, run_tla = $got"
  else
    echo "FAIL $probe: check_model_sync, run_tla = $got, expected $want"
    tail -n 20 "$log"
    unexpected=1
  fi
done
exit "$unexpected"
