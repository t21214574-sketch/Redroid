#!/usr/bin/env bash
# Stress one test binary on Linux to expose flakiness that a single run hides.
#
# Usage: wsl bash scripts/wsl-stress.sh [runs] [test-target]
#
# Default: 20 runs of `tests/sync_e2e.rs`. The workspace is refreshed from the
# Windows tree first, so the script always tests the current sources.

set -uo pipefail

RUNS="${1:-20}"
TARGET="${2:-sync_e2e}"
SRC="/mnt/c/Users/Boris/OneDrive/Documents/deepseek-harness/default-workspace/redroid-farm"
WORK="$HOME/src/redroid-farm"

export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
export CARGO_TERM_COLOR=never

if [ ! -d "$WORK" ]; then
    echo "workspace $WORK is missing; run scripts/wsl-gate.sh first" >&2
    exit 2
fi

# Refresh only the test and library sources, not the whole tree: the stress run is
# about the test, and a full re-sync would hide which file changed.
cp "$SRC/crates/adb-multiplexer/tests/${TARGET}.rs" "$WORK/crates/adb-multiplexer/tests/${TARGET}.rs"

cd "$WORK" || exit 1

echo "building once..."
if ! cargo test -p adb-multiplexer --test "$TARGET" -q >/tmp/stress-build.log 2>&1; then
    echo "build failed:"
    tail -n 20 /tmp/stress-build.log
    exit 1
fi

failures=0
for run in $(seq 1 "$RUNS"); do
    if cargo test -p adb-multiplexer --test "$TARGET" -q >/tmp/stress-run.log 2>&1; then
        echo "run $run: ok"
    else
        echo "run $run: FAILED"
        grep -A6 'panicked' /tmp/stress-run.log | head -n 14
        failures=$((failures + 1))
        break
    fi
done

echo "failures: $failures / $RUNS"
