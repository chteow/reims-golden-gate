"""In-guest macOS orchestrator for building a Golden Gate (26B131) disk image from an IPSW.

Runs inside a local Reims macOS VM (or real Mac) against a blank secondary disk or directory.
Streams the IPSW and GoldenGateKit from the Windows host HTTP bridge, runs hao-patcher's
generic-26B131 assembly + ReimsGraphics overlay, binds OpenCore to BootKernelExtensions.kc,
and uploads the resulting OpenCore bundle back to the host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request


def run(cmd: list[str], cwd: Path | None = None, env: dict | None = None) -> None:
    print('+', ' '.join(str(x) for x in cmd), flush=True)
    subprocess.run([str(x) for x in cmd], cwd=cwd, env=env, check=True)


def fetch(url: str, dest: Path, expected_sha256: str | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f'==> Downloading {url} -> {dest}', flush=True)
    part = dest.with_suffix(dest.suffix + '.part')
    urllib.request.urlretrieve(url, part)
    shutil.move(part, dest)
    if expected_sha256:
        actual = hashlib.sha256(dest.read_bytes()).hexdigest()
        if actual.lower() != expected_sha256.lower():
            raise ValueError(f'SHA256 mismatch for {dest}: {actual} != {expected_sha256}')
    return dest


def find_disk_by_serial(serial: str) -> str:
    raw = subprocess.check_output(['ioreg', '-r', '-c', 'IONVMeController', '-a'])
    # Walk diskutil list -plist for an empty whole physical disk matching serial or last external/secondary NVMe.
    out = subprocess.check_output(['diskutil', 'list', '-plist', 'physical'])
    plist = plistlib.loads(out)
    candidates = []
    for d in plist.get('AllDisksAndPartitions', []):
        dev = d.get('DeviceIdentifier')
        if not dev:
            continue
        info_raw = subprocess.check_output(['diskutil', 'info', '-plist', dev])
        info = plistlib.loads(info_raw)
        media_name = info.get('MediaName', '') + ' ' + info.get('DeviceTreePath', '')
        if serial in str(info) or (dev != 'disk0' and not info.get('Internal', True)):
            candidates.append(dev)
        elif dev != 'disk0' and info.get('TotalSize', 0) > 20 * (1 << 30) and not d.get('Partitions'):
            candidates.append(dev)
    if not candidates:
        raise RuntimeError(f'Could not find attached blank target disk ({serial}) in guest')
    return candidates[-1]


def export_bound_opencore(disk_dev: str, kit_dir: Path, out_tar: Path) -> None:
    """Mount target EFI partition briefly, package apfs.efi + bound kexts + Kernel->Patch JSON."""
    with tempfile.TemporaryDirectory(prefix='gg-export-oc-') as td:
        tmp = Path(td)
        mnt = tmp / 'efi'
        mnt.mkdir()
        run(['diskutil', 'mount', '-mountPoint', str(mnt), f'{disk_dev}s1'])
        try:
            oc_src = mnt / 'EFI' / 'OC'
            stage = tmp / 'oc-stage'
            (stage / 'Drivers').mkdir(parents=True)
            (stage / 'Kexts').mkdir(parents=True)
            apfs = oc_src / 'Drivers' / 'apfs.efi'
            if apfs.is_file():
                shutil.copy2(apfs, stage / 'Drivers' / 'apfs.efi')
            elif Path('/usr/standalone/i386/apfs.efi').is_file():
                shutil.copy2('/usr/standalone/i386/apfs.efi', stage / 'Drivers' / 'apfs.efi')

            for kext in ('HaoExec.kext', 'IntelCommpage.kext', 'CryptexFixup.kext', 'Lilu.kext', 'RestrictEvents.kext'):
                src_k = oc_src / 'Kexts' / kext
                if src_k.is_dir():
                    shutil.copytree(src_k, stage / 'Kexts' / kext)

            for gk in ('Graft.kext', 'ReimsGraphics.kext', 'RgfxGate.kext'):
                src_gk = kit_dir / 'reims-graphics' / 'kexts' / gk
                if src_gk.is_dir():
                    dst_gk = stage / 'Kexts' / gk
                    shutil.copytree(src_gk, dst_gk)
                    shutil.copytree(src_gk, oc_src / 'Kexts' / gk, dirs_exist_ok=True)

            cfg_path = oc_src / 'config.plist'
            if cfg_path.is_file():
                cfg = plistlib.loads(cfg_path.read_bytes())
                patches = []
                for item in cfg.get('Kernel', {}).get('Patch', []):
                    if item.get('Enabled'):
                        patches.append({
                            k: (v.hex() if isinstance(v, (bytes, bytearray)) else v)
                            for k, v in item.items()
                        })
                hfs_comment = 'Fix getattrlist ENOTTY for HFS+ disk images on QEMU (Darwin 27)'
                if not any(p.get('Comment') == hfs_comment for p in patches):
                    patches.append({
                        'Arch': 'x86_64',
                        'Base': '',
                        'Comment': hfs_comment,
                        'Count': 1,
                        'Enabled': True,
                        'Find': '48c785b0fcffff000000006641837e72107555488d95b0fcffffbe21412040',
                        'Identifier': 'kernel',
                        'Limit': 0,
                        'Mask': '',
                        'MinKernel': '27.0.0',
                        'MaxKernel': '27.99.99',
                        'Replace': '48c785b0fcffff000000006641837e7210eb55488d95b0fcffffbe21412040',
                        'ReplaceMask': '',
                        'Skip': 0,
                    })
                (stage / 'kernel-patches.json').write_text(
                    json.dumps({'schema': 1, 'patches': patches}, indent=2) + '\n',
                    encoding='utf-8',
                )
        finally:
            subprocess.run(['diskutil', 'unmount', str(mnt)], check=False)

        with tarfile.open(out_tar, 'w:gz') as tf:
            for item in sorted(stage.rglob('*')):
                tf.add(item, arcname=item.relative_to(stage))


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ipsw-url', required=True)
    p.add_argument('--kit-url', required=True)
    p.add_argument('--upload-url', required=True)
    p.add_argument('--installer-url')
    p.add_argument('--target-serial', default='GGTARGET01')
    p.add_argument('--work', type=Path, default=Path('/private/var/tmp/gg-ipsw-build'))
    args = p.parse_args()

    work = args.work
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)

    kit_tgz = fetch(args.kit_url, work / 'GoldenGateKit-macos.tar.gz')
    kit_dir = work / 'kit'
    kit_dir.mkdir()
    with tarfile.open(kit_tgz, 'r:gz') as tf:
        tf.extractall(kit_dir)

    pins = json.loads((kit_dir / 'pins.json').read_text(encoding='utf-8'))
    ipsw_info = pins['ipsw_tool']['macos']
    ipsw_tgz = fetch(ipsw_info['url'], work / ipsw_info['file'], ipsw_info['sha256'])
    ipsw_bin_dir = work / 'ipsw-bin'
    ipsw_bin_dir.mkdir()
    with tarfile.open(ipsw_tgz, 'r:gz') as tf:
        tf.extractall(ipsw_bin_dir)
    os.environ['PATH'] = f"{ipsw_bin_dir}:{os.environ.get('PATH', '')}"

    target_disk = find_disk_by_serial(args.target_serial)
    print(f'==> Target disk: /dev/{target_disk}', flush=True)

    patcher_dir = kit_dir / 'hao-patcher'
    assembly = patcher_dir / 'pipeline' / 'assemblies' / 'generic-26B131.json'
    if not assembly.is_file():
        raise FileNotFoundError(f'Missing assembly definition: {assembly}')

    ipsw_dest = patcher_dir / 'store' / 'inputs' / 'ipsw-27.2.1-26B131' / 'UniversalMac_27.2.1_26B131_Restore.ipsw'
    ipsw_dest.parent.mkdir(parents=True, exist_ok=True)
    local_ipsw = fetch(args.ipsw_url, ipsw_dest)
    py = sys.executable

    env = os.environ.copy()
    env['HAO_LOCAL_IPSW'] = str(local_ipsw)
    env['HAO_DONOR_INSTALLER_URL'] = args.installer_url or pins['golden_gate']['donor_installer_url']
    env['HAO_UNATTENDED_DISK'] = target_disk

    # Build/assemble generic-26B131 using hao-patcher pipeline & install onto target disk.
    cmd = [
        py, '-I', str(patcher_dir / 'tools' / 'hao' / 'hao'),
        'build-disk', f'/dev/{target_disk}',
        '--profile', 'generic',
        '--confirm', target_disk,
        '--work', str(work / 'hao-work'),
    ]
    run(cmd, cwd=patcher_dir, env=env)

    out_tar = work / 'gg-oc.tar.gz'
    export_bound_opencore(f'/dev/{target_disk}', kit_dir, out_tar)

    print(f'==> Uploading bound OpenCore kit to {args.upload_url}', flush=True)
    req = urllib.request.Request(
        args.upload_url,
        data=out_tar.read_bytes(),
        method='POST',
        headers={'Content-Type': 'application/gzip'},
    )
    with urllib.request.urlopen(req, timeout=120) as resp:
        if resp.status not in (200, 201, 204):
            raise RuntimeError(f'Upload failed with HTTP {resp.status}')
    print('GG_GUEST_BUILD_COMPLETE', flush=True)


if __name__ == '__main__':
    main()
