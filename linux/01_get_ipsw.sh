#!/usr/bin/env bash
set -euo pipefail

WORKSPACE="${HOME}/reims-workspace"
GG_REPO_DIR="${WORKSPACE}/reims-golden-gate"
IPSW_DIR="${WORKSPACE}/ipsw"
IPSW_URL="${1:-}"

mkdir -p "${WORKSPACE}" "${IPSW_DIR}"

if [ ! -d "${GG_REPO_DIR}" ]; then
    echo "Cloning tqmane/reims-golden-gate..."
    git clone https://github.com/tqmane/reims-golden-gate.git "${GG_REPO_DIR}"
else
    echo "Updating existing reims-golden-gate repository..."
    git -C "${GG_REPO_DIR}" pull --ff-only || true
fi

if [ -n "${IPSW_URL}" ]; then
    FILENAME=$(basename "${IPSW_URL%%\?*}")
    [[ "${FILENAME}" == *.ipsw ]] || FILENAME="macos-golden-gate.ipsw"
    echo "Downloading IPSW to ${IPSW_DIR}/${FILENAME}..."
    curl -fL --continue-at - -o "${IPSW_DIR}/${FILENAME}" "${IPSW_URL}"
fi

IPSW_FILE=$(find "${IPSW_DIR}" -maxdepth 2 -name "*.ipsw" | head -n 1)

if [ -z "${IPSW_FILE}" ]; then
    echo ""
    echo "No .ipsw file found in ${IPSW_DIR}."
    echo "Place your macOS 27 .ipsw file in ${IPSW_DIR}/ or run:"
    echo "  ./01_get_ipsw.sh \"<direct-ipsw-url>\""
    exit 1
fi

echo ""
echo "Found IPSW ready for Step 2:"
ls -lh "${IPSW_FILE}"
