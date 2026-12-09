#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

WORKSPACE="${HOME}/reims-workspace"
GG_REPO_DIR="${WORKSPACE}/reims-golden-gate"
IPSW_DIR="${WORKSPACE}/ipsw"
BUILD_DIR="${WORKSPACE}/gg-build"
OUT_QCOW2="${BUILD_DIR}/macos-golden-gate.qcow2"
OUT_OC_DIR="${BUILD_DIR}/.gg-oc"

mkdir -p "${BUILD_DIR}" "${OUT_OC_DIR}"

IPSW_FILE=$(find "${IPSW_DIR}" -maxdepth 2 -name "*.ipsw" | head -n 1)
if [ -z "${IPSW_FILE}" ] || [ ! -f "${IPSW_FILE}" ]; then
    echo "ERROR: No .ipsw file found in ${IPSW_DIR}. Run ./01_get_ipsw.sh first."
    exit 1
fi

# Prefer custom reims QEMU binary if present, otherwise system qemu-system-x86_64
QEMU_EXE=$(find "${WORKSPACE}" -maxdepth 4 -type f -executable \( -name "qemu-reims-vgpu" -o -name "qemu-system-x86_64" \) 2>/dev/null | head -n 1)
QEMU_EXE="${QEMU_EXE:-$(command -v qemu-system-x86_64 || true)}"
QEMU_IMG=$(command -v qemu-img || true)

if [ -z "${QEMU_EXE}" ] || [ ! -x "${QEMU_EXE}" ]; then
    echo "ERROR: Could not find a QEMU executable. Install qemu-system-x86 or build reims-vgpu first."
    exit 1
fi

if [ -z "${QEMU_IMG}" ] || [ ! -x "${QEMU_IMG}" ]; then
    echo "ERROR: Could not find qemu-img. Install qemu-utils first."
    exit 1
fi

echo "Using IPSW       : ${IPSW_FILE}"
echo "Using QEMU_EXE   : ${QEMU_EXE}"
echo "Using QEMU_IMG   : ${QEMU_IMG}"
echo "Output QCOW2     : ${OUT_QCOW2}"
echo "Output OC Dir    : ${OUT_OC_DIR}"

python3 "${GG_REPO_DIR}/tools/ipsw_builder.py" \
    --ipsw "${IPSW_FILE}" \
    --out-qcow2 "${OUT_QCOW2}" \
    --out-oc-dir "${OUT_OC_DIR}" \
    --qemu-exe "${QEMU_EXE}" \
    --qemu-img "${QEMU_IMG}" \
    --cache-dir "${WORKSPACE}/gg-cache"

echo ""
echo "Build artifacts in ${BUILD_DIR}:"
ls -lh "${BUILD_DIR}"
find "${OUT_OC_DIR}" -maxdepth 3 -ls
