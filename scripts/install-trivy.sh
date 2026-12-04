#!/usr/bin/env bash
set -euo pipefail

VERSION="0.77.0"
SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"
DEST="${1:-$HOME/.local/bin}"

case "$VERSION" in
  0.69.4|0.69.5|0.69.6)
    echo "Trivy $VERSION está comprometida (GHSA-69fq-xp46-6x23)." >&2
    exit 1
    ;;
esac

if [ "$(uname -m)" != "x86_64" ]; then
  echo "Este instalador fija el checksum de Linux amd64 (x86_64)." >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

url="https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/trivy_${VERSION}_Linux-64bit.tar.gz"
curl -fsSL --retry 3 -o "$tmp/trivy.tar.gz" "$url"
echo "${SHA256}  ${tmp}/trivy.tar.gz" | sha256sum -c -
tar -xzf "$tmp/trivy.tar.gz" -C "$tmp"

mkdir -p "$DEST"
install -m 0755 "$tmp/trivy" "$DEST/trivy"
echo "Trivy ${VERSION} instalado en ${DEST}/trivy"
