#!/usr/bin/env bash
# make_gg_opencore.sh — turn the Golden Gate disk's own OpenCore into an image reims-ctl can boot.
#
# The build (02) leaves the OpenCore that hao-patcher generated for this exact disk on the disk's EFI
# partition (BootKC-bound kernel patches, IntelCommpage, HaoExec, CryptexFixup, apfs driver, SMBIOS).
# `<disk>.gg-oc/` is only a kit for Reims Manager on Windows, not an image. This script:
#   1. copies the disk's EFI partition out and unpacks EFI/,
#   2. puts reims-vgpu's own guest kexts (Graft, ReimsGraphics, RgfxGate, as set.toml lists them)
#      into it and adds them to Kernel > Add after the disk's kexts,
#   3. writes a GPT + FAT32 image -> OpenCore.qcow2, with OVMF_CODE.fd / OVMF_VARS.fd beside it
#      (from reims-util), so `reims-ctl create --opencore` takes it.
#
# Usage: make_gg_opencore.sh [DISK.qcow2] [OUT_DIR]
set -euo pipefail
export PATH="${HOME}/.local/bin:${HOME}/.cargo/bin:${PATH}"

WORKSPACE="${HOME}/reims-workspace"
DISK="${1:-${WORKSPACE}/gg-build/macos-golden-gate.qcow2}"
OUT="${2:-${WORKSPACE}/gg-build/opencore}"
TOOLS="${WORKSPACE}/reims-golden-gate/tools"
HERE="$(cd "$(dirname "$0")" && pwd)"
# reims-vgpu's checkout (its guest kexts): REIMS_VGPU, else beside this script or two levels up (the repo's linux/
# folder inside a folder that also holds reims-vgpu), else the workspace's
if [ -z "${REIMS_VGPU:-}" ]; then
    for c in "${HERE}/reims-vgpu" "${HERE}/../../reims-vgpu" "${WORKSPACE}/reims-vgpu"; do
        [ -f "$c/guest/prebuilt/set.toml" ] && { REIMS_VGPU="$(cd "$c" && pwd)"; break; }
    done
fi
REIMS_VGPU="${REIMS_VGPU:-${HERE}/reims-vgpu}"
PREBUILT="${REIMS_VGPU}/guest/prebuilt"

[ -f "$DISK" ] || { echo "ERROR: no disk at $DISK"; exit 1; }
[ -f "$PREBUILT/set.toml" ] || { echo "ERROR: no reims-vgpu guest kexts at $PREBUILT"; exit 1; }
for t in qemu-img 7z reims-util python3; do command -v "$t" >/dev/null || { echo "ERROR: $t not found"; exit 1; }; done

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

echo "==> Copying the EFI partition out of $DISK"
python3 -I - "$TOOLS" "$DISK" "$TMP/esp.img" <<'PY'
import sys; from pathlib import Path
sys.path.insert(0, sys.argv[1])
import oc_extract
print(oc_extract.extract_esp_partition_image(Path(sys.argv[2]), Path('qemu-img'), Path(sys.argv[3]))['name'])
PY
mkdir "$TMP/root"
# the ESP's root also holds a zero-length "EFI" volume-label entry; take only what is below EFI/
# 7z warns "Unexpected end of archive" (the copy stops at the partition's end) and exits 2; the check below decides
7z x -y -tfat -o"$TMP/root" "$TMP/esp.img" 'EFI/*' -r >/dev/null 2>&1 || true
[ -f "$TMP/root/EFI/OC/config.plist" ] || { echo "ERROR: the disk's EFI partition has no EFI/OC/config.plist"; exit 1; }
cp "$TMP/root/EFI/OC/config.plist" "$OUT/config.disk.plist"

echo "==> Adding reims-vgpu's guest kexts"
python3 -I - "$TMP/root/EFI/OC" "$PREBUILT" <<'PY'
import os, plistlib, shutil, sys, tomllib
from pathlib import Path
oc, pre = Path(sys.argv[1]), Path(sys.argv[2])
cfg_path = oc / 'config.plist'
cfg = plistlib.loads(cfg_path.read_bytes())
kexts = tomllib.loads((pre / 'set.toml').read_text())['kext']
add = cfg['Kernel']['Add']
for k in kexts:
    dst = oc / 'Kexts' / k['BundlePath']
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(pre / k['BundlePath'], dst)          # the bundles this reims-ctl's device speaks to
    add[:] = [e for e in add if e.get('BundlePath') != k['BundlePath']]
    add.append({'Arch': k.get('Arch', 'Any'), 'BundlePath': k['BundlePath'], 'Comment': k.get('Comment', ''),
                'Enabled': True, 'ExecutablePath': k.get('ExecutablePath', ''), 'MaxKernel': k.get('MaxKernel', ''),
                'MinKernel': k.get('MinKernel', ''), 'PlistPath': k.get('PlistPath', 'Contents/Info.plist')})
# A VM has no Intel power-management hardware: AppleIntelCPUPowerManagement(Client), which the generic config
# injects for 27 (it has no Intel PM of its own), spins all vCPUs in its thread with APIC writes and the boot never
# reaches launchd. Leave both out and let OpenCore's DummyPowerManagement stand in (GG_KEEP_CPUPM=1 keeps them).
if os.environ.get('GG_KEEP_CPUPM') != '1':
    for e in add:
        if e.get('BundlePath', '').startswith('AppleIntelCPUPowerManagement'):
            e['Enabled'] = False
    cfg['Kernel'].setdefault('Emulate', {})['DummyPowerManagement'] = True
    print('    AppleIntelCPUPowerManagement off, DummyPowerManagement on')
extra = os.environ.get('GG_BOOT_ARGS_EXTRA', '').split()
if extra:   # e.g. GG_BOOT_ARGS_EXTRA="-v" shows the kernel's messages instead of the Apple logo
    nv = cfg['NVRAM']['Add']['7C436110-AB2A-4BBB-A880-FE41995C9F82']
    args = nv.get('boot-args', '').split()
    nv['boot-args'] = ' '.join(args + [a for a in extra if a not in args])
    cfg['NVRAM'].setdefault('Delete', {})['7C436110-AB2A-4BBB-A880-FE41995C9F82'] = sorted(
        set(cfg['NVRAM'].get('Delete', {}).get('7C436110-AB2A-4BBB-A880-FE41995C9F82', [])) | {'boot-args'})
    print('    boot-args:', nv['boot-args'])
cfg_path.write_bytes(plistlib.dumps(cfg))
print('    Kernel > Add:', ', '.join(e['BundlePath'] for e in add))
print('    Kernel > Patch:', len(cfg['Kernel']['Patch']), 'entries')
PY
cp "$TMP/root/EFI/OC/config.plist" "$OUT/config.plist"

echo "==> Writing the OpenCore image"
python3 -I "$TOOLS/gpt_fat32.py" "$TMP/root" "$TMP/OpenCore.img" --label OPENCORE --min-mib 128
qemu-img convert -f raw -O qcow2 "$TMP/OpenCore.img" "$OUT/OpenCore.qcow2"

echo "==> OVMF (from reims-util)"
reims-util opencore -o "$TMP/ovmf-ref/OpenCore.qcow2" >/dev/null
cp "$TMP/ovmf-ref/OVMF_CODE.fd" "$TMP/ovmf-ref/OVMF_VARS.fd" "$OUT/"

ls -la "$OUT"
echo "Done: $OUT/OpenCore.qcow2"
