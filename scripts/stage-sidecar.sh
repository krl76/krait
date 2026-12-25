#!/usr/bin/env bash
set -euo pipefail

PROFILE="release"
TARGET=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="$2"
      shift 2
      ;;
    --target)
      TARGET="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ "$PROFILE" != "debug" && "$PROFILE" != "release" ]]; then
  echo "Invalid --profile: $PROFILE (expected debug or release)" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CARGO_TOML="$REPO_ROOT/Cargo.toml"

if [[ -z "$TARGET" ]]; then
  TARGET="$(rustc -vV | awk '/^host:/ { print $2 }')"
fi

if [[ -z "$TARGET" ]]; then
  echo "Failed to detect Rust host target triple from 'rustc -vV'." >&2
  exit 1
fi

SIDECARS=("krait-elevate" "kraitd")

BUILD_ARGS=(build --manifest-path "$CARGO_TOML" --target "$TARGET")
for pkg in "${SIDECARS[@]}"; do
  BUILD_ARGS+=(-p "$pkg")
done
if [[ "$PROFILE" == "release" ]]; then
  BUILD_ARGS+=(--release)
fi

echo "Building sidecars (${SIDECARS[*]}) ($PROFILE, target=$TARGET)..."
cargo "${BUILD_ARGS[@]}"

EXT=""
if [[ "$TARGET" == *windows* ]]; then
  EXT=".exe"
fi

DEST_DIR="$REPO_ROOT/app/src-tauri/binaries"
mkdir -p "$DEST_DIR"

for bin_name in "${SIDECARS[@]}"; do
  SRC="$REPO_ROOT/target/$TARGET/$PROFILE/${bin_name}${EXT}"
  if [[ ! -f "$SRC" ]]; then
    echo "Built sidecar binary not found at: $SRC" >&2
    exit 1
  fi
  DEST="$DEST_DIR/${bin_name}-${TARGET}${EXT}"
  cp "$SRC" "$DEST"
  if [[ -z "$EXT" ]]; then
    chmod 0755 "$DEST"
  fi
  echo "Staged sidecar: $DEST"
done
