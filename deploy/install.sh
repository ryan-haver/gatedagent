#!/usr/bin/env bash
# GatedAgent Automated Installer (Linux & macOS)
# Installs Python virtualenv, GatedAgent, optional rqlite (MIT) and lego (MIT) from official releases,
# and optionally runs `gatedagent init` + `gatedagent doctor`.
set -euo pipefail

PREFIX="${GATEDAGENT_PREFIX:-/opt/gatedagent}"
WITH_RQLITE=0
WITH_LEGO=0
RUN_INIT=0
INIT_DIR=""
DOMAIN="approve.example.com"
ADMIN="admin"
PEERS=1
HUBS=1
RQLITE_VERSION="${RQLITE_VERSION:-v8.36.5}"
LEGO_VERSION="${LEGO_VERSION:-v4.20.4}"

usage() {
  cat <<EOF
Usage: $0 [options]
  --prefix DIR        Install directory (default: /opt/gatedagent, or \$HOME/.local/gatedagent if non-root)
  --with-rqlite       Download & install upstream rqlited (${RQLITE_VERSION}, MIT license)
  --with-lego         Download & install upstream lego ACME client (${LEGO_VERSION}, MIT license)
  --init DIR          Run \`gatedagent init --out DIR\` and \`gatedagent doctor --dir DIR\`
  --domain FQDN       Portal FQDN for --init (default: approve.example.com)
  --admin USER        Admin principal for --init (default: admin)
  --peers N           Signing peers per enclave for --init (default: 1; use 3 for HA)
  --hubs N            Hub count for --init (default: 1; use 2 or 3 for HA)
  -h, --help          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="$2"; shift 2 ;;
    --with-rqlite) WITH_RQLITE=1; shift ;;
    --with-lego) WITH_LEGO=1; shift ;;
    --init) RUN_INIT=1; INIT_DIR="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --admin) ADMIN="$2"; shift 2 ;;
    --peers) PEERS="$2"; shift 2 ;;
    --hubs) HUBS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "${EUID:-$(id -u)}" -ne 0 && "${PREFIX}" == "/opt/gatedagent" ]]; then
  PREFIX="${HOME}/.local/gatedagent"
fi

echo "==> Installing GatedAgent into ${PREFIX}"
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 (>=3.11) is required." >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3, 11), f"Python >=3.11 required, found {sys.version}"'

mkdir -p "${PREFIX}/bin"
python3 -m venv "${PREFIX}/venv"
"${PREFIX}/venv/bin/pip" install --upgrade pip >/dev/null
"${PREFIX}/venv/bin/pip" install "${REPO_ROOT}" >/dev/null

for cmd in gatedagent gatedagent-hub gatedagent-cert-renew gatedagent-claim gatedagent-worker gatedagent-ledger gatedagent-gateway gatedagent-test-proposer hitl; do
  ln -sf "${PREFIX}/venv/bin/${cmd}" "${PREFIX}/bin/${cmd}"
done

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) GOARCH="${ARCH}" ;;
esac

WORKDIR_TMP="$(mktemp -d)"
trap 'rm -rf "${WORKDIR_TMP}"' EXIT

if [[ "${WITH_RQLITE}" -eq 1 ]]; then
  echo "==> Downloading upstream rqlite ${RQLITE_VERSION} (MIT) for ${OS}/${GOARCH}"
  mkdir -p "${WORKDIR_TMP}/rqlite"
  URL="https://github.com/rqlite/rqlite/releases/download/${RQLITE_VERSION}/rqlite-${RQLITE_VERSION}-${OS}-${GOARCH}.tar.gz"
  curl -fsSL "${URL}" -o "${WORKDIR_TMP}/rqlite.tar.gz"
  tar -xzf "${WORKDIR_TMP}/rqlite.tar.gz" -C "${WORKDIR_TMP}/rqlite"
  cp "${WORKDIR_TMP}"/rqlite/rqlite-*/rqlited "${WORKDIR_TMP}"/rqlite/rqlite-*/rqlite "${PREFIX}/bin/"
  chmod 0755 "${PREFIX}/bin/rqlited" "${PREFIX}/bin/rqlite"
fi

if [[ "${WITH_LEGO}" -eq 1 ]]; then
  echo "==> Downloading upstream lego ${LEGO_VERSION} (MIT) for ${OS}/${GOARCH}"
  mkdir -p "${WORKDIR_TMP}/lego"
  URL="https://github.com/go-acme/lego/releases/download/${LEGO_VERSION}/lego_${LEGO_VERSION}_${OS}_${GOARCH}.tar.gz"
  curl -fsSL "${URL}" -o "${WORKDIR_TMP}/lego.tar.gz"
  tar -xzf "${WORKDIR_TMP}/lego.tar.gz" -C "${WORKDIR_TMP}/lego"
  cp "${WORKDIR_TMP}/lego/lego" "${PREFIX}/bin/lego"
  chmod 0755 "${PREFIX}/bin/lego"
fi

export PATH="${PREFIX}/bin:${PATH}"

if [[ "${RUN_INIT}" -eq 1 ]]; then
  echo "==> Initializing deployment bundle in ${INIT_DIR}"
  "${PREFIX}/bin/gatedagent" init \
    --out "${INIT_DIR}" \
    --domain "${DOMAIN}" \
    --admin "${ADMIN}" \
    --peers "${PEERS}" \
    --hubs "${HUBS}"
  "${PREFIX}/bin/gatedagent" doctor --dir "${INIT_DIR}"
else
  "${PREFIX}/bin/gatedagent" doctor
fi

echo "==> Done! Add '${PREFIX}/bin' to your PATH to run 'gatedagent', 'gatedagent-hub', and 'hitl'."
