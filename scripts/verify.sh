#!/usr/bin/env bash
# Full local verification gate for Clustivo.
#
# Runs formatting, clippy, nextest (workspace + headless GUI), taplo, typos,
# and cargo-deny. Exits non-zero on failure, and exits 77 if an optional host
# tool is missing so callers never confuse a skipped check with a pass.
set -euo pipefail

unset NO_COLOR FORCE_COLOR CLICOLOR CLICOLOR_FORCE
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

export NEXTEST_SHOW_PROGRESS="${NEXTEST_SHOW_PROGRESS:-counter}"

fast=0
for arg in "$@"; do
  case "$arg" in
    --fast) fast=1 ;;
    -h | --help)
      echo "usage: $0 [--fast]"
      exit 0
      ;;
    *)
      echo "error: unknown argument: $arg" >&2
      echo "usage: $0 [--fast]" >&2
      exit 2
      ;;
  esac
done

run_tool() {
  if command -v mise >/dev/null 2>&1; then
    mise exec -- "$@"
  else
    "$@"
  fi
}

skipped=0
step() { printf '\n== %s ==\n' "$1"; }
skip() {
  echo "SKIP: $1 not installed on this host; CI enforces it" >&2
  skipped=$((skipped + 1))
}

step "Rust formatting (cargo fmt)"
run_tool cargo fmt --all -- --check

step "TOML formatting (taplo)"
if run_tool taplo --version >/dev/null 2>&1; then
  if command -v mise >/dev/null 2>&1; then
    git ls-files -z '*.toml' | xargs -0 -r mise exec -- taplo format --check
  else
    git ls-files -z '*.toml' | xargs -0 -r taplo format --check
  fi
else
  skip "taplo"
fi

step "Spell check (typos)"
if run_tool typos --version >/dev/null 2>&1; then
  run_tool typos
else
  skip "typos"
fi

step "Clippy (workspace, all targets)"
run_tool cargo clippy --locked --workspace --all-targets -- -D warnings

step "Clippy (clustivo-gui --no-default-features, all targets)"
run_tool cargo clippy --locked -p clustivo-gui --no-default-features --all-targets -- -D warnings

step "Nextest (workspace, CI profile)"
run_tool cargo nextest run --workspace --locked --profile ci --no-input-handler

step "Nextest (clustivo-gui --no-default-features, CI profile)"
run_tool cargo nextest run -p clustivo-gui --no-default-features --locked --profile ci --no-input-handler

if [ "$fast" -eq 0 ]; then
  step "Supply-chain policy (cargo deny check)"
  if run_tool cargo deny --version >/dev/null 2>&1; then
    run_tool cargo deny check
  else
    skip "cargo-deny"
  fi
fi

if [ "$skipped" -gt 0 ]; then
  echo
  echo "verify incomplete: ${skipped} gate(s) skipped on this host; CI enforces the full set." >&2
  exit 77
fi

echo
echo "verify passed: all Clustivo gates succeeded."
