#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

WORKSPACE="${HOME}/reims-workspace"
BUILD_DIR="${WORKSPACE}/gg-build"
VM_NAME="${1:-macos-gg}"

if ! command -v reims-ctl >/dev/null 2>&1; then
    echo "ERROR: reims-ctl not found in PATH. Ensure reims-vgpu is built and ~/.local/bin is in PATH."
    exit 1
fi

# Locate the built macOS disk (.qcow2) and OpenCore image/directory
DISK_IMG=$(find "${BUILD_DIR}" -maxdepth 1 -name "*.qcow2" ! -iname "*opencore*" ! -iname "*ovmf*" | head -n 1)
# The OpenCore image make_gg_opencore.sh builds from the disk's own EFI partition (.gg-oc/ is only a kit for
# Reims Manager on Windows; reims-ctl wants an image with OVMF_CODE.fd / OVMF_VARS.fd beside it).
OC_PATH="${BUILD_DIR}/opencore/OpenCore.qcow2"
if [ ! -f "${OC_PATH}" ] || [ "${DISK_IMG:-}" -nt "${OC_PATH}" ]; then
    "$(dirname "$0")/make_gg_opencore.sh" "$(find "${BUILD_DIR}" -maxdepth 1 -name "*.qcow2" | head -n 1)" "${BUILD_DIR}/opencore"
fi

if [ -z "${DISK_IMG}" ] || [ ! -f "${DISK_IMG}" ]; then
    echo "ERROR: Could not find built .qcow2 disk inside ${BUILD_DIR}."
    exit 1
fi

if [ -z "${OC_PATH}" ]; then
    echo "ERROR: Could not find OpenCore image or .gg-oc directory inside ${BUILD_DIR}."
    exit 1
fi

echo "Disk image : ${DISK_IMG}"
echo "OpenCore   : ${OC_PATH}"
echo "VM Name    : ${VM_NAME}"

reims-ctl doctor || true

# reims-ctl refuses its own GPU (reims-vgpu) on Linux older than 7.2 (udmabuf over huge pages). Unless GRAPHICS is
# set, use VMware SVGA there (a display without reims-vgpu's acceleration) and reims-vgpu on 7.2 or later.
if [ -z "${GRAPHICS:-}" ]; then
    read -r KMAJ KMIN < <(uname -r | awk -F'[.-]' '{print $1, $2}')
    if [ "${KMAJ}" -lt 7 ] || { [ "${KMAJ}" -eq 7 ] && [ "${KMIN}" -lt 2 ]; }; then
        GRAPHICS=vmware-svga
        echo "NOTE: Linux $(uname -r) < 7.2: using --graphics vmware-svga (no reims-vgpu acceleration)."
        echo "      Install Linux 7.2+ and run: reims-ctl set ${VM_NAME} --graphics reims-vgpu"
    else
        GRAPHICS=reims-vgpu
    fi
fi
echo "Graphics   : ${GRAPHICS}"

sg kvm -c "reims-ctl create \"${VM_NAME}\" --disk \"${DISK_IMG}\" --opencore \"${OC_PATH}\" --graphics ${GRAPHICS} --start"
