#!/bin/sh
# Install bcnr from GitHub releases into ~/.local/bin (no sudo).
# Verifies the release archive against sha256sums.txt before installing.
set -eu

repo="ibfavas/bcnr"
install_dir="${BCNR_INSTALL_DIR:-$HOME/.local/bin}"

die() {
  printf 'install.sh: %s\n' "$1" >&2
  exit 1
}

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin) ;;
  *) die "unsupported OS: $os" ;;
esac

arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported architecture: $arch" ;;
esac

version="${1:-${BCNR_VERSION:-}}"
if [ -z "$version" ]; then
  url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest") ||
    die "cannot resolve latest release"
  version="${url##*/}"
  [ -n "$version" ] || die "cannot resolve latest release"
fi
case "$version" in
  v*) ;;
  *) version="v$version" ;;
esac

# BCNR_DOWNLOAD_BASE overrides the release asset directory (used for testing).
base="${BCNR_DOWNLOAD_BASE:-https://github.com/${repo}/releases/download/${version}}"
asset="bcnr_${version}_${os}_${arch}.tar.gz"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

curl -fsSL "${base}/${asset}" -o "${tmp}/${asset}" || die "download failed: ${base}/${asset}"
curl -fsSL "${base}/sha256sums.txt" -o "${tmp}/sha256sums.txt" || die "download failed: ${base}/sha256sums.txt"

expected=$(awk -v a="$asset" '$2 == a { print $1 }' "${tmp}/sha256sums.txt")
[ -n "$expected" ] || die "no checksum for ${asset} in sha256sums.txt"

if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "${tmp}/${asset}" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "${tmp}/${asset}" | awk '{ print $1 }')
else
  die "need sha256sum or shasum to verify the download"
fi

actual_lc=$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')
expected_lc=$(printf '%s' "$expected" | tr '[:upper:]' '[:lower:]')
if [ "$actual_lc" != "$expected_lc" ]; then
  die "sha256 mismatch for ${asset} (expected ${expected_lc}, got ${actual_lc})"
fi

tar -xzf "${tmp}/${asset}" -C "$tmp"
[ -f "${tmp}/bcnr" ] || die "archive did not contain bcnr"

mkdir -p "$install_dir"
install -m 0755 "${tmp}/bcnr" "${install_dir}/bcnr"
printf 'installed %s to %s\n' "$("${install_dir}/bcnr" --version)" "${install_dir}/bcnr"
case ":${PATH}:" in
  *":${install_dir}:"*) ;;
  *) printf 'note: %s is not on PATH; add: export PATH="%s:$PATH"\n' "$install_dir" "$install_dir" ;;
esac
