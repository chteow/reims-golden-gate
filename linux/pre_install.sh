#!/usr/bin/env bash
set -euo pipefail

# Configuration
WORK_DIR="${HOME}/reims-workspace"
REPO_URL="https://github.com/steelbrain/reims-vgpu.git"
VM_NAME="macos-tahoe"
MACOS_VERSION="tahoe" # Native x86-64 macOS 26 (best performance on Ubuntu KVM)

echo "=== [1/6] Checking Hardware Virtualization & Kernel ==="
if ! grep -Eq '(vmx|svm)' /proc/cpuinfo; then
    echo "ERROR: Hardware virtualization (VT-x/AMD-V) is not enabled in BIOS."
    exit 1
fi

echo "Kernel version: $(uname -r) (Note: Reims vGPU recommends Linux 6.13+ for full udmabuf/Vulkan support)"

echo "=== [2/6] Installing Host Dependencies (KVM, Vulkan, QEMU Build Tools) ==="
sudo apt-get update
sudo apt-get install -y \
    git curl build-essential clang lld meson ninja-build pkg-config \
    libglib2.0-dev libpixman-1-dev libslirp-dev libusb-1.0-0-dev \
    qemu-system-x86 qemu-utils ovmf \
    vulkan-tools mesa-vulkan-drivers libvulkan-dev \
    cpu-checker

echo "=== [3/6] Configuring KVM, udmabuf & Kernel Memory Limits ==="
# Ensure kvm and udmabuf modules are loaded
sudo modprobe kvm
sudo modprobe udmabuf || echo "Warning: udmabuf module not loaded; ensure kernel >= 6.13"

# Add current user to kvm and render groups for /dev/kvm and /dev/udmabuf access
sudo usermod -aG kvm,render "${USER}"

# Create udev rule so /dev/udmabuf is owned by kvm group across reboots
echo 'KERNEL=="udmabuf", GROUP="kvm", MODE="0660"' | sudo tee /etc/udev/rules.d/99-udmabuf.rules > /dev/null
sudo udevadm control --reload-rules && sudo udevadm trigger

# Raise vm.max_map_count (prevents slow memory copies on NVIDIA/Vulkan GPUs)
CURRENT_MAP_COUNT=$(sysctl -n vm.max_map_count)
TARGET_MAP_COUNT=1048576
if [ "${CURRENT_MAP_COUNT}" -lt "${TARGET_MAP_COUNT}" ]; then
    echo "vm.max_map_count=${TARGET_MAP_COUNT}" | sudo tee /etc/sysctl.d/99-reims-vgpu.conf > /dev/null
    sudo sysctl --system
fi

echo "=== [4/6] Verifying Vulkan GPU Detection ==="
if ! vulkaninfo --summary >/dev/null 2>&1; then
    echo "ERROR: Vulkan is not working on this host. Install NVIDIA/AMD/Intel Vulkan drivers first."
    exit 1
fi
vulkaninfo --summary | grep -E "deviceName|driverName" || true

echo "=== [5/6] Cloning & Building reims-vgpu + Custom QEMU ==="
mkdir -p "${WORK_DIR}"
cd "${WORK_DIR}"

if [ ! -d "reims-vgpu" ]; then
    git clone "${REPO_URL}"
fi
cd reims-vgpu

# Run official installer script (compiles reims-ctl, option ROMs, and QEMU-reims-vgpu)
chmod +x scripts/install-ctl.sh
./scripts/install-ctl.sh

# Ensure ~/.local/bin or cargo bin is in PATH for this session
export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

echo "=== [6/6] Running Diagnostics & Creating macOS VM ==="
reims-ctl doctor || true
reims-ctl gpus

echo ""
echo "Creating VM '${VM_NAME}' (macOS ${MACOS_VERSION})..."
echo "NOTE: If group permissions just changed, you may need to log out/in or run via 'sg kvm'."
sg kvm -c "reims-ctl create ${VM_NAME} --macos ${MACOS_VERSION} --start"

cat << 'EOF'

========================================================================
PRE-INSTALLATION COMPLETE — NEXT MANUAL STEPS IN THE VM WINDOW:
1. When the VM boots into macOS Recovery, open "Disk Utility".
2. Select "View -> Show All Devices", pick the largest virtual disk
   (~137 GB QEMU HARDDISK Media), and click "Erase" (Format: APFS, Scheme: GUID).
3. Close Disk Utility and select "Reinstall macOS".
4. Let macOS install and reboot until you reach the Country/Setup screen.
5. Once macOS reaches the desktop, run ./post_install.sh on Ubuntu!
========================================================================
EOF
