#!/usr/bin/env bash
# Headless CpuPainter multi-scene screenshot & optional Xvfb live-window smoke test.
#
# Environment variables:
#   CLUSTIVO_SMOKE_BIN              Path to prebuilt `clustivo` binary (builds if unset)
#   CLUSTIVO_SMOKE_OUT              Directory to write PNGs (temp dir cleaned on exit if unset)
#   CLUSTIVO_SKIP_XVFB=1            Skip the live Xvfb window launch stage
#   CLUSTIVO_GUI_SMOKE_HOST_DISPLAY=1  Use host DISPLAY/WAYLAND_DISPLAY instead of Xvfb
#   CLUSTIVO_GUI_SMOKE_SKIP=1       Skip entire script (exit 77)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ "${CLUSTIVO_GUI_SMOKE_SKIP:-}" = "1" ]; then
  echo "SKIP: CLUSTIVO_GUI_SMOKE_SKIP=1" >&2
  exit 77
fi

if [ -n "${CLUSTIVO_SMOKE_BIN:-}" ]; then
  BIN="$CLUSTIVO_SMOKE_BIN"
  if [ ! -x "$BIN" ]; then
    echo "error: CLUSTIVO_SMOKE_BIN is not executable: $BIN" >&2
    exit 1
  fi
else
  if command -v mise >/dev/null 2>&1; then
    mise exec -- cargo build --locked -p clustivo-gui
  else
    cargo build --locked -p clustivo-gui
  fi
  BIN="$ROOT_DIR/target/debug/clustivo"
fi

CLEANUP_OUT=0
if [ -n "${CLUSTIVO_SMOKE_OUT:-}" ]; then
  OUT_DIR="$CLUSTIVO_SMOKE_OUT"
  mkdir -p "$OUT_DIR"
else
  OUT_DIR="$(mktemp -d)"
  CLEANUP_OUT=1
fi

SANDBOX_DIR="$(mktemp -d)"
cleanup() {
  chmod -R u+rwX "$SANDBOX_DIR" 2>/dev/null || true
  rm -rf "$SANDBOX_DIR" 2>/dev/null || true
  if [ "$CLEANUP_OUT" -eq 1 ]; then
    rm -rf "$OUT_DIR" 2>/dev/null || true
  fi
}
trap cleanup EXIT

export CLUSTIVO_HOME="$SANDBOX_DIR/clustivo"
export XDG_CONFIG_HOME="$SANDBOX_DIR/config"
export XDG_DATA_HOME="$SANDBOX_DIR/data"
export XDG_CACHE_HOME="$SANDBOX_DIR/cache"
export XDG_STATE_HOME="$SANDBOX_DIR/state"
mkdir -p "$CLUSTIVO_HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME"

SCENES=(
  "workloads-inspector"
  "command-palette"
  "pulse-dark"
  "workloads-light"
  "high-contrast"
  "k9s-dense"
  "narrow-960"
)

echo "== Stage 1: Pure-CPU CpuPainter screenshot export =="
for scene in "${SCENES[@]}"; do
  out_png="${OUT_DIR}/${scene}.png"
  "$BIN" --screenshot "$scene" "$out_png"
  if [ ! -s "$out_png" ]; then
    echo "error: empty or missing screenshot for scene '${scene}': ${out_png}" >&2
    exit 1
  fi
  # Verify standard 8-byte PNG signature (\x89PNG\r\n\x1a\n).
  sig="$(od -An -tx1 -N8 "$out_png" | tr -d ' \n')"
  if [ "$sig" != "89504e470d0a1a0a" ]; then
    echo "error: invalid PNG header for '${out_png}' (got ${sig})" >&2
    exit 1
  fi
  echo "  ok: ${scene} -> ${out_png} ($(wc -c <"$out_png") bytes)"
done

if [ "${CLUSTIVO_SKIP_XVFB:-}" = "1" ]; then
  echo "gui smoke ok (${#SCENES[@]} CpuPainter scenes rendered; Xvfb stage skipped)."
  exit 0
fi

echo "== Stage 2: Live --demo window launch (4s timeout) =="
if [ "${CLUSTIVO_GUI_SMOKE_HOST_DISPLAY:-}" = "1" ] && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  run_live() { "$@"; }
elif command -v xvfb-run >/dev/null 2>&1; then
  run_live() {
    env -u WAYLAND_DISPLAY -u XDG_RUNTIME_DIR -u HYPRLAND_INSTANCE_SIGNATURE -u DISPLAY \
      xvfb-run -a "$@"
  }
else
  echo "SKIP: xvfb-run not installed and host display opt-in not set; live window check skipped." >&2
  exit 77
fi

set +e
run_live timeout 4s "$BIN" --demo --read-only >"${SANDBOX_DIR}/live.log" 2>&1
live_rc=$?
set -e

if [ "$live_rc" -ne 0 ] && [ "$live_rc" -ne 124 ]; then
  if grep -q 'no GPU adapter' "${SANDBOX_DIR}/live.log"; then
    echo "SKIP: no GPU/Vulkan adapter available under Xvfb; install mesa-vulkan-drivers for live launch." >&2
    exit 77
  fi
  cat "${SANDBOX_DIR}/live.log" >&2
  exit "$live_rc"
fi

echo "gui smoke ok (${#SCENES[@]} CpuPainter scenes rendered + live --demo launch ok)."
