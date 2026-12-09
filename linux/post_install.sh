#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"
VM_NAME="macos-tahoe"
VM_BASE_DIR="${HOME}/.local/share/reims-ctl/vms/${VM_NAME}"

echo "=== [1/4] Ejecting macOS Recovery/Installer Media ==="
# Queues installer ejection so subsequent boots go straight into macOS
reims-ctl eject "${VM_NAME}" || echo "Installer already ejected or VM not found."

echo "=== [2/4] Verifying Host & vGPU Health ==="
reims-ctl doctor

echo "=== [3/4] Creating Clean Baseline QCOW2 Snapshot ==="
echo "Stopping VM cleanly if running..."
reims-ctl stop "${VM_NAME}" 2>/dev/null || true
sleep 3

DISK_IMG=$(find "${VM_BASE_DIR}" -maxdepth 1 -name "*.qcow2" ! -name "*opencore*" | head -n 1)

if [ -n "${DISK_IMG}" ] && [ -f "${DISK_IMG}" ]; then
    SNAPSHOT_NAME="clean-base-$(date +%Y%m%d)"
    echo "Creating snapshot '${SNAPSHOT_NAME}' on ${DISK_IMG}..."
    qemu-img snapshot -c "${SNAPSHOT_NAME}" "${DISK_IMG}"
    qemu-img snapshot -l "${DISK_IMG}"
else
    echo "Warning: Could not automatically locate main .qcow2 disk in ${VM_BASE_DIR}."
    echo "Check your VM folder and run: qemu-img snapshot -c clean-base <disk.qcow2>"
fi

echo "=== [4/4] Cleaning Cached Installer Downloads (Optional Space Reclaim) ==="
INSTALLER_CACHE="${HOME}/.local/share/reims-ctl/installers"
if [ -d "${INSTALLER_CACHE}" ]; then
    CACHE_SIZE=$(du -sh "${INSTALLER_CACHE}" | cut -f1)
    echo "Installer cache (${CACHE_SIZE}) is stored at: ${INSTALLER_CACHE}"
    echo "Run 'rm -rf ${INSTALLER_CACHE}/*' if you don't plan to build another VM soon."
fi

cat << EOF

========================================================================
POST-INSTALLATION COMPLETE!
- Start your VM anytime with:  reims-ctl start ${VM_NAME}
- Or open the TUI manager:     reims-ctl
- Inside macOS:
  * Check "About This Mac" -> Graphics to verify Reims vGPU is active.
  * Disable automatic macOS major updates in System Settings -> General
    -> Software Update so an unpatched kernel update doesn't break boot.
  * If an update ever breaks booting, restore your snapshot on Ubuntu:
    qemu-img snapshot -a ${SNAPSHOT_NAME:-clean-base} <disk.qcow2>
========================================================================
EOF
