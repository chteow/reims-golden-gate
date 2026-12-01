"""Extract per-disk matched Golden Gate OpenCore elements from a disk image or donor media.

Pure Python standard library plus pinned qemu-img / qemu-io / 7z executables from Reims.
Never ships copyrighted Apple binaries; extracts locally from user-owned disks/ISOs/VMs.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import tempfile

EFI_SYSTEM_GUID_LE = bytes.fromhex('28732ac11ff8d211ba4b00a0c93ec93b')
GPT_SIGNATURE = b'EFI PART'
DARWIN27_PATCH_COMMENTS = (
    'Initialize early VM range before reservation',
    'Pass early kernel-map reservation bounds in ascending order',
    'Preserve bootstrap physical-page aliases: code',
    'Preserve bootstrap physical-page aliases: registration',
    'hao: hardened programs keep the dyld environment policy',
    'Fix getattrlist ENOTTY for HFS+ disk images',
)


def parse_gpt_partitions(read_lba_fn) -> list[dict]:
    """Parse primary GPT partition entries using a callable `read_lba_fn(lba, count) -> bytes`."""
    header = read_lba_fn(1, 1)
    if len(header) < 92 or header[:8] != GPT_SIGNATURE:
        raise ValueError('GPT header not found at LBA 1')
    part_lba, num_entries, entry_size = struct.unpack_from('<QII', header, 72)
    if entry_size < 128 or num_entries == 0 or num_entries > 1024:
        raise ValueError(f'Unsupported GPT table layout: entries={num_entries} size={entry_size}')
    table_bytes = num_entries * entry_size
    sectors = (table_bytes + 511) // 512
    raw = read_lba_fn(part_lba, sectors)
    partitions = []
    for i in range(num_entries):
        off = i * entry_size
        entry = raw[off:off + entry_size]
        if len(entry) < 56:
            break
        type_guid = entry[:16]
        if type_guid == b'\x00' * 16:
            continue
        first_lba, last_lba = struct.unpack_from('<QQ', entry, 32)
        name_raw = entry[56:128]
        name = name_raw.decode('utf-16-le', errors='ignore').rstrip('\x00')
        partitions.append({
            'index': i + 1,
            'type_guid_le': type_guid,
            'is_esp': type_guid == EFI_SYSTEM_GUID_LE,
            'first_lba': first_lba,
            'last_lba': last_lba,
            'sector_count': last_lba - first_lba + 1,
            'name': name,
        })
    return partitions


def extract_kernel_patches_from_plist(plist_bytes: bytes) -> list[dict]:
    """Extract enabled Darwin 27 Kernel -> Patch entries as hex-encoded JSON dicts."""
    doc = plistlib.loads(plist_bytes)
    patches = doc.get('Kernel', {}).get('Patch', [])
    selected = []
    for item in patches:
        if not isinstance(item, dict) or not item.get('Enabled', False):
            continue
        min_k = str(item.get('MinKernel', ''))
        max_k = str(item.get('MaxKernel', ''))
        comment = str(item.get('Comment', ''))
        is_darwin27 = min_k.startswith('27.') or max_k.startswith('27.') or any(
            comment.startswith(prefix) for prefix in DARWIN27_PATCH_COMMENTS
        )
        if not is_darwin27:
            continue
        encoded = {}
        for k, v in item.items():
            encoded[k] = v.hex() if isinstance(v, (bytes, bytearray)) else v
        selected.append(encoded)
    return selected


def _read_disk_lbas_qemu_io(disk_path: Path, qemu_io: Path, lba: int, count: int) -> bytes:
    offset = lba * 512
    length = count * 512
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as tf:
        tmp = Path(tf.name)
    try:
        cmd = [str(qemu_io), '-r', '-f', _probe_format(disk_path), str(disk_path),
               '-c', f'read -v {offset} {length}']
        # Fallback: qemu-io -v prints hex dump; instead write with save via NBD/convert or read raw slices when needed.
        # For large reads, slice via qemu-img dd / raw if raw, or qemu-io -c 'write' to scratch raw? No, read only!
        raise NotImplementedError
    finally:
        tmp.unlink(missing_ok=True)


def _probe_format(disk_path: Path) -> str:
    ext = disk_path.suffix.lower()
    if ext == '.qcow2':
        return 'qcow2'
    if ext == '.vmdk':
        return 'vmdk'
    return 'raw'


def extract_esp_partition_image(disk_path: Path, qemu_img: Path, out_img: Path, qemu_io: Path | None = None) -> dict:
    """Locate the GPT EFI System Partition in `disk_path` and extract it as raw FAT32 `out_img`."""
    # Convert the first 256 MiB via qemu-img dd? Note qemu-img dd supports skip/count on Windows QEMU 9+.
    header_probe = out_img.parent / '.gpt_header.raw'
    fmt = _probe_format(disk_path)
    if fmt == 'raw':
        with disk_path.open('rb') as f:
            def read_raw(lba: int, count: int) -> bytes:
                f.seek(lba * 512)
                return f.read(count * 512)
            parts = parse_gpt_partitions(read_raw)
            esp = next((p for p in parts if p['is_esp']), None)
            if not esp:
                raise FileNotFoundError(f'No EFI System Partition found in {disk_path}')
            f.seek(esp['first_lba'] * 512)
            out_img.write_bytes(f.read(esp['sector_count'] * 512))
            return esp

    # For qcow2 / vmdk: slice initial 512 MiB (enough for GPT + standard <=300MiB ESP) cleanly via qemu-img dd
    try:
        res = subprocess.run(
            [str(qemu_img), 'dd', f'if={disk_path}', f'of={header_probe}', 'bs=512', 'count=64'],
            capture_output=True, text=True, check=False,
        )
        if res.returncode != 0 or not header_probe.is_file() or header_probe.stat().st_size < 4096:
            raise RuntimeError(res.stderr or res.stdout or 'qemu-img dd header probe failed')
        hdr_bytes = header_probe.read_bytes()
        parts = parse_gpt_partitions(lambda lba, cnt: hdr_bytes[lba * 512:(lba + cnt) * 512])
        esp = next((p for p in parts if p['is_esp']), None)
        if not esp:
            raise FileNotFoundError(f'No EFI System Partition found in {disk_path}')
        max_sectors = min(esp['sector_count'], (512 * 1024 * 1024) // 512)
        res2 = subprocess.run(
            [str(qemu_img), 'dd', f'if={disk_path}', f'of={out_img}',
             'bs=512', f'skip={esp["first_lba"]}', f'count={max_sectors}'],
            capture_output=True, text=True, check=False,
        )
        if res2.returncode != 0 or not out_img.is_file():
            raise RuntimeError(res2.stderr or res2.stdout or 'qemu-img dd ESP copy failed')
        return esp
    finally:
        header_probe.unlink(missing_ok=True)


def extract_golden_gate_oc_from_disk(
    disk_path: Path,
    out_dir: Path,
    qemu_img: Path,
    seven_zip: Path,
) -> dict:
    """Extract apfs.efi, HaoExec.kext, IntelCommpage.kext, and Darwin 27 Kernel patches from a disk's ESP."""
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    result = {
        'schema': 1,
        'source_disk': str(disk_path),
        'found_esp': False,
        'extracted': [],
        'kernel_patches': [],
    }

    with tempfile.TemporaryDirectory(prefix='gg-esp-') as td:
        tmp = Path(td)
        esp_img = tmp / 'esp.img'
        unpacked = tmp / 'esp_files'
        unpacked.mkdir()
        try:
            esp_info = extract_esp_partition_image(disk_path, qemu_img, esp_img)
            result['found_esp'] = True
            result['esp_partition'] = {k: v for k, v in esp_info.items() if k != 'type_guid_le'}
            subprocess.run(
                [str(seven_zip), 'x', '-y', f'-o{unpacked}', str(esp_img), 'EFI/OC'],
                capture_output=True, text=True, check=False,
            )
        except Exception as ex:
            result['error'] = str(ex)

        # Fallback: direct FAT/MBR raw OpenCore.img (no GPT table) or sibling OpenCore.img if GPT ESP was empty
        if not (unpacked / 'EFI' / 'OC').is_dir():
            for direct_candidate in (disk_path, disk_path.parent / 'OpenCore.img', disk_path.parent.parent / 'firmware' / 'opencore-1.0.8' / 'OpenCore.img'):
                if direct_candidate.is_file() and direct_candidate.stat().st_size < 1024 * 1024 * 1024:
                    subprocess.run(
                        [str(seven_zip), 'x', '-y', f'-o{unpacked}', str(direct_candidate), 'EFI/OC'],
                        capture_output=True, text=True, check=False,
                    )
                    if (unpacked / 'EFI' / 'OC').is_dir():
                        result['found_esp'] = True
                        result.pop('error', None)
                        break

        oc_root = unpacked / 'EFI' / 'OC'
        if not oc_root.is_dir():
            return result

        apfs = oc_root / 'Drivers' / 'apfs.efi'
        if apfs.is_file():
            dst_drv = out_dir / 'Drivers'
            dst_drv.mkdir(parents=True, exist_ok=True)
            shutil.copy2(apfs, dst_drv / 'apfs.efi')
            result['extracted'].append('Drivers/apfs.efi')

        for kext_name in ('HaoExec.kext', 'IntelCommpage.kext', 'CryptexFixup.kext', 'Lilu.kext', 'RestrictEvents.kext'):
            src_kext = oc_root / 'Kexts' / kext_name
            if src_kext.is_dir():
                dst_kext = out_dir / 'Kexts' / kext_name
                if dst_kext.exists():
                    shutil.rmtree(dst_kext)
                dst_kext.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src_kext, dst_kext)
                result['extracted'].append(f'Kexts/{kext_name}')

        cfg = oc_root / 'config.plist'
        if cfg.is_file():
            patches = extract_kernel_patches_from_plist(cfg.read_bytes())
            result['kernel_patches'] = patches
            if patches:
                (out_dir / 'kernel-patches.json').write_text(
                    json.dumps({'schema': 1, 'patches': patches}, indent=2) + '\n',
                    encoding='utf-8',
                )
                result['extracted'].append('kernel-patches.json')

    return result


def extract_apfs_from_media(media_path: Path, seven_zip: Path, out_apfs: Path) -> bool:
    """Locate usr/standalone/i386/apfs.efi inside a macOS .iso / BaseSystem.dmg via 7z."""
    out_apfs.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='gg-apfs-') as td:
        tmp = Path(td)
        res = subprocess.run(
            [str(seven_zip), 'e', '-y', f'-o{tmp}', str(media_path), 'apfs.efi', '-r'],
            capture_output=True, text=True, check=False,
        )
        direct = tmp / 'apfs.efi'
        if res.returncode == 0 and direct.is_file() and direct.stat().st_size > 100_000:
            shutil.copy2(direct, out_apfs)
            return True

        # Check nested BaseSystem.dmg inside an installer .iso
        subprocess.run(
            [str(seven_zip), 'e', '-y', f'-o{tmp}', str(media_path), 'BaseSystem.dmg', '-r'],
            capture_output=True, text=True, check=False,
        )
        base_dmg = tmp / 'BaseSystem.dmg'
        if base_dmg.is_file():
            inner = tmp / 'inner'
            inner.mkdir()
            subprocess.run(
                [str(seven_zip), 'e', '-y', f'-o{inner}', str(base_dmg), 'apfs.efi', '-r'],
                capture_output=True, text=True, check=False,
            )
            nested = inner / 'apfs.efi'
            if nested.is_file() and nested.stat().st_size > 100_000:
                shutil.copy2(nested, out_apfs)
                return True
    return False


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)

    ex = sub.add_parser('extract-disk', help='Extract matched Golden Gate OpenCore elements from a disk image')
    ex.add_argument('--disk', type=Path, required=True)
    ex.add_argument('--out', type=Path, required=True)
    ex.add_argument('--qemu-img', type=Path, required=True)
    ex.add_argument('--seven-zip', type=Path, required=True)

    ap = sub.add_parser('extract-apfs', help='Extract apfs.efi from an .iso or BaseSystem.dmg')
    ap.add_argument('--media', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--seven-zip', type=Path, required=True)

    args = p.parse_args()
    if args.cmd == 'extract-disk':
        report = extract_golden_gate_oc_from_disk(args.disk, args.out, args.qemu_img, args.seven_zip)
        print(json.dumps(report, indent=2))
    elif args.cmd == 'extract-apfs':
        ok = extract_apfs_from_media(args.media, args.seven_zip, args.out)
        if not ok:
            raise SystemExit(f'apfs.efi not found in {args.media}')
        print(str(args.out))


if __name__ == '__main__':
    main()
