"""Pure-Python GPT + FAT32 disk image builder (no admin rights or external mkfs required)."""
from __future__ import annotations

import argparse
import os
import struct
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path

SECTOR_SIZE = 512
RESERVED_SECTORS = 32
NUM_FATS = 2
PART_START_LBA = 2048
GPT_ENTRIES_LBA = 2
GPT_ENTRY_COUNT = 128
GPT_ENTRY_SIZE = 128
ESP_TYPE_GUID = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
EOC = 0x0FFFFFFF


@dataclass
class DirNode:
    name: str
    rel_path: str
    is_dir: bool
    file_size: int = 0
    src_path: Path | None = None
    children: list["DirNode"] = field(default_factory=list)
    sfn11: bytes = b"           "
    needs_lfn: bool = False
    start_cluster: int = 0
    cluster_count: int = 0


def _scan_tree(root_dir: Path, rel: str = "") -> DirNode:
    cur = root_dir / rel if rel else root_dir
    node = DirNode(name=cur.name if rel else "", rel_path=rel, is_dir=True)
    for entry in sorted(cur.iterdir(), key=lambda p: p.name.lower()):
        child_rel = f"{rel}/{entry.name}" if rel else entry.name
        if entry.is_dir():
            node.children.append(_scan_tree(root_dir, child_rel))
        elif entry.is_file():
            node.children.append(
                DirNode(
                    name=entry.name,
                    rel_path=child_rel,
                    is_dir=False,
                    file_size=entry.stat().st_size,
                    src_path=entry,
                )
            )
    return node


def _is_valid_sfn_char(ch: str) -> bool:
    return ("A" <= ch <= "Z") or ("0" <= ch <= "9") or ch in "$%'-_@~`!(){}^#&"


def _make_sfn(name: str, used: set[bytes]) -> tuple[bytes, bool]:
    if "." in name and not name.startswith("."):
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""

    def sanitize(s: str) -> str:
        out = []
        for ch in s.upper():
            if ch == " ":
                continue
            out.append(ch if _is_valid_sfn_char(ch) else "_")
        return "".join(out)

    s_base = sanitize(base)
    s_ext = sanitize(ext)[:3]
    exact_83 = (
        len(base) <= 8
        and len(ext) <= 3
        and base == s_base
        and ext == s_ext
        and len(base) > 0
        and name == name.upper()
    )
    cand_base = (s_base or "FILE")[:8]
    cand = cand_base.encode("ascii").ljust(8, b" ") + s_ext.encode("ascii").ljust(3, b" ")
    if cand not in used:
        used.add(cand)
        return cand, (not exact_83)
    for idx in range(1, 999999):
        suffix = f"~{idx}"
        trimmed = (s_base or "FILE")[: 8 - len(suffix)] + suffix
        cand = trimmed.encode("ascii").ljust(8, b" ") + s_ext.encode("ascii").ljust(3, b" ")
        if cand not in used:
            used.add(cand)
            return cand, True
    raise RuntimeError(f"Cannot allocate SFN for {name!r}")


def _assign_sfns(node: DirNode) -> None:
    used: set[bytes] = set()
    for ch in node.children:
        ch.sfn11, ch.needs_lfn = _make_sfn(ch.name, used)
        if ch.is_dir:
            _assign_sfns(ch)


def _dir_entry_count(node: DirNode, is_root: bool) -> int:
    count = 1 if is_root else 2  # volume label or '.' + '..'
    for ch in node.children:
        if ch.needs_lfn:
            count += (len(ch.name) + 12) // 13
        count += 1
    return count + 1  # end marker


def _allocate_clusters(node: DirNode, cluster_bytes: int, next_cluster: int, is_root: bool) -> int:
    entries = _dir_entry_count(node, is_root)
    dir_bytes = entries * 32
    clusters = max(1, (dir_bytes + cluster_bytes - 1) // cluster_bytes)
    node.start_cluster = next_cluster
    node.cluster_count = clusters
    next_cluster += clusters
    for ch in node.children:
        if ch.is_dir:
            next_cluster = _allocate_clusters(ch, cluster_bytes, next_cluster, is_root=False)
        else:
            if ch.file_size == 0:
                ch.start_cluster = 0
                ch.cluster_count = 0
            else:
                fc = (ch.file_size + cluster_bytes - 1) // cluster_bytes
                ch.start_cluster = next_cluster
                ch.cluster_count = fc
                next_cluster += fc
    return next_cluster


def _populate_fat(node: DirNode, fat: list[int]) -> None:
    for c in range(node.cluster_count):
        cur = node.start_cluster + c
        fat[cur] = cur + 1 if c + 1 < node.cluster_count else EOC
    for ch in node.children:
        if ch.is_dir:
            _populate_fat(ch, fat)
        elif ch.cluster_count > 0:
            for c in range(ch.cluster_count):
                cur = ch.start_cluster + c
                fat[cur] = cur + 1 if c + 1 < ch.cluster_count else EOC


def _compute_payload_estimate(node: DirNode, sec_per_clus: int) -> int:
    clus_bytes = sec_per_clus * SECTOR_SIZE
    total = max(clus_bytes, 64 * 1024)
    for ch in node.children:
        if ch.is_dir:
            total += _compute_payload_estimate(ch, sec_per_clus)
        else:
            total += ((ch.file_size + clus_bytes - 1) // clus_bytes) * clus_bytes
    return total


def _choose_geometry(root: DirNode, min_bytes: int = 64 * 1024 * 1024) -> tuple[int, int, int, int]:
    """Select an aligned image size and FAT32 cluster size with >= 65536 data clusters."""
    base_est = _compute_payload_estimate(root, 16)
    target = max(min_bytes, int(base_est * 1.08) + 16 * 1024 * 1024)
    align = 16 * 1024 * 1024
    image_bytes = ((target + align - 1) // align) * align

    for spc in (8, 16, 32, 64, 4, 2, 1):
        min_part_sectors = PART_START_LBA + 34 + RESERVED_SECTORS + 2 * 512 + 65600 * spc
        cand_bytes = max(image_bytes, ((min_part_sectors * SECTOR_SIZE + align - 1) // align) * align)
        total_sectors = cand_bytes // SECTOR_SIZE
        part_sectors = (total_sectors - 34) - PART_START_LBA + 1
        fat_sectors = 0
        for _ in range(8):
            avail = part_sectors - RESERVED_SECTORS - NUM_FATS * fat_sectors
            clusters = avail // spc
            needed_fat = ((2 + clusters) * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE
            if needed_fat == fat_sectors:
                break
            fat_sectors = needed_fat
        data_clusters = (part_sectors - RESERVED_SECTORS - NUM_FATS * fat_sectors) // spc
        if 65536 <= data_clusters < 0x0FFFFFF5:
            nc = _allocate_clusters(root, spc * SECTOR_SIZE, 2, is_root=True)
            if (nc - 2) <= data_clusters:
                return cand_bytes, spc, fat_sectors, data_clusters
    raise RuntimeError("Could not choose valid FAT32 geometry")


def _lfn_checksum(sfn11: bytes) -> int:
    s = 0
    for b in sfn11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _encode_lfn_entries(name: str, sfn11: bytes) -> bytes:
    chk = _lfn_checksum(sfn11)
    u16_raw = name.encode("utf-16-le")
    u16 = list(struct.unpack(f"<{len(u16_raw) // 2}H", u16_raw))
    rem = len(u16) % 13
    if rem != 0:
        u16.append(0x0000)
        while len(u16) % 13 != 0:
            u16.append(0xFFFF)
    chunks = [u16[i : i + 13] for i in range(0, len(u16), 13)]
    out = bytearray()
    n = len(chunks)
    for rev_idx in range(n, 0, -1):
        seq = rev_idx | (0x40 if rev_idx == n else 0)
        vals = chunks[rev_idx - 1]
        out += struct.pack(
            "<B10sBBB12sH4s",
            seq,
            struct.pack("<5H", *vals[0:5]),
            0x0F,
            0,
            chk,
            struct.pack("<6H", *vals[5:11]),
            0,
            struct.pack("<2H", *vals[11:13]),
        )
    return bytes(out)


def _sfn_entry(sfn11: bytes, attr: int, start_cluster: int, file_size: int) -> bytes:
    dos_time = 0
    dos_date = ((2026 - 1980) << 9) | (1 << 5) | 1
    hi = (start_cluster >> 16) & 0xFFFF
    lo = start_cluster & 0xFFFF
    return struct.pack(
        "<11sBBBHHHHHHHL",
        sfn11,
        attr,
        0,
        0,
        dos_time,
        dos_date,
        dos_date,
        hi,
        dos_time,
        dos_date,
        lo,
        file_size,
    )


def _write_gpt(f, total_sectors: int, part_start: int, part_end: int, disk_guid: uuid.UUID, part_guid: uuid.UUID) -> None:
    mbr = bytearray(SECTOR_SIZE)
    mbr_part_sectors = min(0xFFFFFFFF, total_sectors - 1)
    struct.pack_into("<B3sB3sII", mbr, 446, 0x00, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, mbr_part_sectors)
    mbr[510] = 0x55
    mbr[511] = 0xAA
    f.seek(0)
    f.write(mbr)

    entries = bytearray(GPT_ENTRY_COUNT * GPT_ENTRY_SIZE)
    name_u16 = "EFI System Partition".encode("utf-16-le").ljust(72, b"\x00")
    struct.pack_into(
        "<16s16sQQQ72s",
        entries,
        0,
        ESP_TYPE_GUID.bytes_le,
        part_guid.bytes_le,
        part_start,
        part_end,
        0,
        name_u16,
    )
    entries_crc = zlib.crc32(entries) & 0xFFFFFFFF

    def build_hdr(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
        hdr = bytearray(SECTOR_SIZE)
        struct.pack_into(
            "<8sIIIIQQQQ16sQIII",
            hdr,
            0,
            b"EFI PART",
            0x00010000,
            92,
            0,
            0,
            my_lba,
            alt_lba,
            PART_START_LBA,
            total_sectors - 34,
            disk_guid.bytes_le,
            entries_lba,
            GPT_ENTRY_COUNT,
            GPT_ENTRY_SIZE,
            entries_crc,
        )
        hdr_crc = zlib.crc32(hdr[:92]) & 0xFFFFFFFF
        struct.pack_into("<I", hdr, 16, hdr_crc)
        return bytes(hdr)

    pri_hdr = build_hdr(1, total_sectors - 1, GPT_ENTRIES_LBA)
    bak_hdr = build_hdr(total_sectors - 1, 1, total_sectors - 33)

    f.seek(SECTOR_SIZE)
    f.write(pri_hdr)
    f.seek(GPT_ENTRIES_LBA * SECTOR_SIZE)
    f.write(entries)
    f.seek((total_sectors - 33) * SECTOR_SIZE)
    f.write(entries)
    f.seek((total_sectors - 1) * SECTOR_SIZE)
    f.write(bak_hdr)


def build_gpt_fat32(
    source_root: Path,
    dest_img: Path,
    volume_label: str = "RECOVERY",
    min_bytes: int = 64 * 1024 * 1024,
) -> dict[str, int]:
    """Build an atomic raw GPT + single FAT32 EFI System Partition image from ``source_root``."""
    root = _scan_tree(source_root)
    _assign_sfns(root)
    image_bytes, sec_per_clus, fat_sectors, data_clusters = _choose_geometry(root, min_bytes=min_bytes)
    cluster_bytes = sec_per_clus * SECTOR_SIZE
    next_cluster = _allocate_clusters(root, cluster_bytes, 2, is_root=True)
    used_clusters = next_cluster - 2

    fat = [0] * (2 + data_clusters)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    _populate_fat(root, fat)

    total_sectors = image_bytes // SECTOR_SIZE
    part_end = total_sectors - 34
    part_sectors = part_end - PART_START_LBA + 1
    part_offset = PART_START_LBA * SECTOR_SIZE

    vol11 = volume_label.upper()[:11].ljust(11).encode("ascii", errors="replace")
    disk_guid = uuid.uuid4()
    part_guid = uuid.uuid4()
    vol_id = uuid.uuid4().int & 0xFFFFFFFF

    dest_img.parent.mkdir(parents=True, exist_ok=True)
    partial = dest_img.with_suffix(dest_img.suffix + ".partial")
    if partial.exists():
        partial.unlink()

    with partial.open("wb") as f:
        f.truncate(image_bytes)
        _write_gpt(f, total_sectors, PART_START_LBA, part_end, disk_guid, part_guid)

        bpb = bytearray(SECTOR_SIZE)
        struct.pack_into(
            "<3s8sHBHBHHBHHHII",
            bpb,
            0,
            b"\xEB\x58\x90",
            b"MSDOS5.0",
            SECTOR_SIZE,
            sec_per_clus,
            RESERVED_SECTORS,
            NUM_FATS,
            0,
            0,
            0xF8,
            0,
            63,
            255,
            PART_START_LBA,
            part_sectors,
        )
        struct.pack_into(
            "<IHHIHH12sBBBI11s8s",
            bpb,
            36,
            fat_sectors,
            0,
            0,
            2,
            1,
            6,
            b"\x00" * 12,
            0x80,
            0,
            0x29,
            vol_id,
            vol11,
            b"FAT32   ",
        )
        bpb[510] = 0x55
        bpb[511] = 0xAA

        fsinfo = bytearray(SECTOR_SIZE)
        struct.pack_into("<I", fsinfo, 0, 0x41615252)
        struct.pack_into(
            "<III",
            fsinfo,
            484,
            0x61417272,
            data_clusters - used_clusters,
            next_cluster if used_clusters < data_clusters else 0xFFFFFFFF,
        )
        struct.pack_into("<I", fsinfo, 508, 0xAA550000)

        f.seek(part_offset)
        f.write(bpb)
        f.seek(part_offset + SECTOR_SIZE)
        f.write(fsinfo)
        f.seek(part_offset + 6 * SECTOR_SIZE)
        f.write(bpb)
        f.seek(part_offset + 7 * SECTOR_SIZE)
        f.write(fsinfo)

        fat_bytes = struct.pack(f"<{len(fat)}I", *fat).ljust(fat_sectors * SECTOR_SIZE, b"\x00")
        fat1_off = part_offset + RESERVED_SECTORS * SECTOR_SIZE
        fat2_off = fat1_off + fat_sectors * SECTOR_SIZE
        f.seek(fat1_off)
        f.write(fat_bytes)
        f.seek(fat2_off)
        f.write(fat_bytes)

        data_off = part_offset + (RESERVED_SECTORS + NUM_FATS * fat_sectors) * SECTOR_SIZE

        def write_dir(node: DirNode, parent_cluster: int) -> None:
            buf = bytearray(node.cluster_count * cluster_bytes)
            pos = 0
            if parent_cluster == 0:
                buf[pos : pos + 32] = _sfn_entry(vol11, 0x08, 0, 0)
                pos += 32
            else:
                buf[pos : pos + 32] = _sfn_entry(b".          ", 0x10, node.start_cluster, 0)
                pos += 32
                p_clus = 0 if parent_cluster == root.start_cluster else parent_cluster
                buf[pos : pos + 32] = _sfn_entry(b"..         ", 0x10, p_clus, 0)
                pos += 32

            for ch in node.children:
                if ch.needs_lfn:
                    lfn = _encode_lfn_entries(ch.name, ch.sfn11)
                    buf[pos : pos + len(lfn)] = lfn
                    pos += len(lfn)
                attr = 0x10 if ch.is_dir else 0x20
                size = 0 if ch.is_dir else ch.file_size
                buf[pos : pos + 32] = _sfn_entry(ch.sfn11, attr, ch.start_cluster, size)
                pos += 32

            f.seek(data_off + (node.start_cluster - 2) * cluster_bytes)
            f.write(buf)

            for ch in node.children:
                if ch.is_dir:
                    write_dir(ch, node.start_cluster)
                elif ch.file_size > 0 and ch.src_path is not None:
                    f.seek(data_off + (ch.start_cluster - 2) * cluster_bytes)
                    with ch.src_path.open("rb") as sf:
                        while True:
                            chunk = sf.read(4 * 1024 * 1024)
                            if not chunk:
                                break
                            f.write(chunk)

        write_dir(root, 0)
        f.flush()
        os.fsync(f.fileno())

    partial.replace(dest_img)
    return {
        "image_bytes": image_bytes,
        "sec_per_clus": sec_per_clus,
        "data_clusters": data_clusters,
        "used_clusters": used_clusters,
    }


def verify_gpt_fat32_header(img_path: Path) -> dict[str, int | str]:
    """Validate protective MBR, primary/backup GPT CRC32s, and FAT32 BPB."""
    size = img_path.stat().st_size
    if size < (PART_START_LBA + 64) * SECTOR_SIZE or size % SECTOR_SIZE != 0:
        raise ValueError(f"Invalid GPT disk size: {size}")
    total_sectors = size // SECTOR_SIZE
    with img_path.open("rb") as f:
        mbr = f.read(SECTOR_SIZE)
        if mbr[510:512] != b"\x55\xAA" or mbr[450] != 0xEE:
            raise ValueError("Invalid protective MBR")
        pri_hdr = bytearray(f.read(SECTOR_SIZE))
        if pri_hdr[:8] != b"EFI PART":
            raise ValueError("Missing primary GPT header")
        stored_crc = struct.unpack_from("<I", pri_hdr, 16)[0]
        pri_hdr[16:20] = b"\x00\x00\x00\x00"
        if (zlib.crc32(pri_hdr[:92]) & 0xFFFFFFFF) != stored_crc:
            raise ValueError("Primary GPT header CRC mismatch")
        entries_crc_expected = struct.unpack_from("<I", pri_hdr, 88)[0]
        f.seek(GPT_ENTRIES_LBA * SECTOR_SIZE)
        entries = f.read(GPT_ENTRY_COUNT * GPT_ENTRY_SIZE)
        if (zlib.crc32(entries) & 0xFFFFFFFF) != entries_crc_expected:
            raise ValueError("GPT entries CRC mismatch")
        f.seek((total_sectors - 1) * SECTOR_SIZE)
        bak_hdr = bytearray(f.read(SECTOR_SIZE))
        if bak_hdr[:8] != b"EFI PART":
            raise ValueError("Missing backup GPT header")
        bak_crc = struct.unpack_from("<I", bak_hdr, 16)[0]
        bak_hdr[16:20] = b"\x00\x00\x00\x00"
        if (zlib.crc32(bak_hdr[:92]) & 0xFFFFFFFF) != bak_crc:
            raise ValueError("Backup GPT header CRC mismatch")
        part_start, part_end = struct.unpack_from("<QQ", entries, 32)
        f.seek(part_start * SECTOR_SIZE)
        bpb = f.read(SECTOR_SIZE)
        if bpb[510:512] != b"\x55\xAA" or bpb[82:90] != b"FAT32   ":
            raise ValueError("Invalid FAT32 BPB")
        sec_per_clus = bpb[13]
        fat_sectors = struct.unpack_from("<I", bpb, 36)[0]
        vol_label = bpb[71:82].decode("ascii", errors="replace").strip()
    return {
        "total_sectors": total_sectors,
        "part_start": part_start,
        "part_end": part_end,
        "sec_per_clus": sec_per_clus,
        "fat_sectors": fat_sectors,
        "volume_label": vol_label,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a raw GPT + FAT32 disk image")
    parser.add_argument("source_dir", type=Path)
    parser.add_argument("dest_img", type=Path)
    parser.add_argument("--label", default="RECOVERY")
    parser.add_argument("--min-mib", type=int, default=64)
    args = parser.parse_args(argv)
    info = build_gpt_fat32(args.source_dir, args.dest_img, volume_label=args.label, min_bytes=args.min_mib * 1024 * 1024)
    verify_gpt_fat32_header(args.dest_img)
    print(f"Built {args.dest_img} ({info['image_bytes'] // (1024 * 1024)} MiB, spc={info['sec_per_clus']}, clusters={info['data_clusters']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
