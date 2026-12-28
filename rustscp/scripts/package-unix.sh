#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VERSION="${1:-0.1.3}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="x64" ;;
  arm64|aarch64) ARCH="arm64" ;;
esac

echo "Building RustSCP v${VERSION} (${OS}-${ARCH}) in release mode..."
cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release --workspace

DIST_DIR="${ROOT_DIR}/dist"
STAGE_DIR="${DIST_DIR}/RustSCP-${VERSION}-${OS}-${ARCH}"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"

cp "${ROOT_DIR}/target/release/rscp" "${STAGE_DIR}/"
cp "${ROOT_DIR}/target/release/rscp-gui" "${STAGE_DIR}/"
cp "${ROOT_DIR}/README.md" "${STAGE_DIR}/"
if [ -f "${ROOT_DIR}/../license.txt" ]; then
  cp "${ROOT_DIR}/../license.txt" "${STAGE_DIR}/LICENSE.txt"
fi
chmod +x "${STAGE_DIR}/rscp" "${STAGE_DIR}/rscp-gui"

ARCHIVE="${DIST_DIR}/RustSCP-${VERSION}-${OS}-${ARCH}.tar.gz"
tar -C "${DIST_DIR}" -czf "${ARCHIVE}" "$(basename "${STAGE_DIR}")"
rm -rf "${STAGE_DIR}"

echo "Created portable package: ${ARCHIVE}"
