#!/usr/bin/env sh
set -eu

REPO="${WIREVCR_REPO:-imadeddinedz/wirevcr}"
VERSION="${WIREVCR_VERSION:-latest}"

uname_s="$(uname -s 2>/dev/null || echo Linux)"
uname_m="$(uname -m 2>/dev/null || echo amd64)"
uname_o="$(uname -o 2>/dev/null || echo "")"

case "$uname_s" in
  Linux*)
    if [ "$uname_o" = "Android" ] || [ -n "${ANDROID_ROOT:-}" ] || [ -n "${TERMUX_VERSION:-}" ]; then
      OS="android"
    else
      OS="linux"
    fi
    ;;
  Darwin*) OS="darwin" ;;
  *)
    echo "error: unsupported OS '$uname_s' (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

case "$uname_m" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture '$uname_m'" >&2
    exit 1
    ;;
esac

if [ "$OS" = "android" ] && [ "$ARCH" != "arm64" ]; then
  echo "error: prebuilt android release supports arm64 only (got $ARCH)" >&2
  exit 1
fi

resolve_tag() {
  if [ "$VERSION" != "latest" ]; then
    case "$VERSION" in
      v*) printf '%s' "$VERSION" ;;
      *)  printf 'v%s' "$VERSION" ;;
    esac
    return 0
  fi
  eff="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" || true)"
  tag="$(printf '%s' "$eff" | sed -n 's#.*/tag/\([^/?#]*\).*#\1#p')"
  if [ -z "$tag" ]; then
    tag="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  fi
  if [ -z "$tag" ]; then
    echo "error: failed to resolve latest release tag for ${REPO}; set WIREVCR_VERSION=v0.1.0" >&2
    exit 1
  fi
  printf '%s' "$tag"
}

TAG="$(resolve_tag)"
VER_NO_V="${TAG#v}"
ARCHIVE="wirevcr_${VER_NO_V}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

INSTALL_DIR="${WIREVCR_INSTALL_DIR:-}"
if [ -z "$INSTALL_DIR" ]; then
  if [ -n "${PREFIX:-}" ] && [ -d "${PREFIX}/bin" ] && [ -w "${PREFIX}/bin" ]; then
    INSTALL_DIR="${PREFIX}/bin"
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

mkdir -p "$INSTALL_DIR"

TMPDIR="$(mktemp -d 2>/dev/null || mktemp -d -t wirevcr)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "Downloading wirevcr ${TAG} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMPDIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMPDIR}/checksums.txt"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '$2 == file { print $1 }' "${TMPDIR}/checksums.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "error: checksum entry for ${ARCHIVE} not found in checksums.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMPDIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMPDIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
  echo "error: neither sha256sum nor shasum found to verify download" >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA})" >&2
  exit 1
fi

tar -xzf "${TMPDIR}/${ARCHIVE}" -C "$TMPDIR"
if [ ! -f "${TMPDIR}/wirevcr" ]; then
  echo "error: wirevcr binary missing inside ${ARCHIVE}" >&2
  exit 1
fi

chmod +x "${TMPDIR}/wirevcr"
mv "${TMPDIR}/wirevcr" "${INSTALL_DIR}/wirevcr"

echo "Installed wirevcr ${TAG} -> ${INSTALL_DIR}/wirevcr"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
