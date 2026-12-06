#!/usr/bin/env bash
# Linux verification gate for the Rust workspace.
#
# Runs where the crate actually has Linux-only code: unix listeners, SO_PEERCRED,
# abstract-socket-free paths. Copies the sources into the ext4 filesystem first,
# because building on /mnt/c (drvfs) is several times slower.
#
# Results land in <repo>/logs/wsl-gate-<timestamp>.log so the agent can read them.

set -uo pipefail

SRC="/mnt/c/Users/Boris/OneDrive/Documents/deepseek-harness/default-workspace/redroid-farm"
WORK="$HOME/src/redroid-farm"
mkdir -p "$SRC/logs"
LOG="$SRC/logs/wsl-gate-$(date +%Y%m%d-%H%M%S).log"

export PATH="$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
export CARGO_TERM_COLOR=never
export CARGO_TARGET_DIR="$WORK/target"

{
    echo "=== host ==="
    uname -srm
    echo "user=$(id -un) uid=$(id -u)"
    rustc --version
    cargo --version
    cc --version | head -n 1
    pkg-config --version 2>/dev/null || echo "pkg-config: missing"

    echo "=== sync sources ==="
    rm -rf "$WORK"
    mkdir -p "$WORK"
    tar -C "$SRC" \
        --exclude=./target \
        --exclude=./.git \
        --exclude=./logs \
        --exclude=./web/panel/node_modules \
        --exclude=./web/panel/dist \
        -cf - . | tar -C "$WORK" -xf -
    cd "$WORK" || exit 1
    echo "files: $(find . -name '*.rs' | wc -l) rust sources"

    echo "=== fmt ==="
    cargo fmt --all -- --check
    echo "FMT_EXIT=$?"

    echo "=== clippy ==="
    cargo clippy --workspace --all-targets >/tmp/clippy.log 2>&1
    echo "CLIPPY_EXIT=$?"
    echo "--- warning summary"
    grep -E '^(warning|error)' /tmp/clippy.log | sort | uniq -c | sort -rn | head -n 12
    echo "--- clippy tail"
    tail -n 20 /tmp/clippy.log

    echo "=== test ==="
    cargo test --workspace --all-targets >/tmp/test.log 2>&1
    echo "TEST_EXIT=$?"
    grep -E '^(test result|error|failures:)' /tmp/test.log | head -n 40
    tail -n 40 /tmp/test.log

    echo "=== done ==="
} 2>&1 | tee "$LOG"

echo "LOG=$LOG"
