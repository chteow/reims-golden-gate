import json
import os
from pathlib import Path
import plistlib
import struct
import tempfile
import unittest
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / 'tools'
import sys
sys.path.insert(0, str(TOOLS))

import oc_extract  # noqa: E402
import ipsw_builder  # noqa: E402
import ci_package_engine_win  # noqa: E402


class GoldenGateTests(unittest.TestCase):
    def test_pins_manifest_has_expected_fields(self) -> None:
        pins = json.loads((ROOT / 'manifest/pins.json').read_text(encoding='utf-8'))
        self.assertEqual(pins['schema'], 1)
        self.assertEqual(pins['release_repository'], 'tqmane/reims-golden-gate')
        self.assertEqual(pins['golden_gate']['build'], '26B131')
        self.assertEqual(pins['golden_gate']['darwin_version'], '27.2.0')
        for kext in ('Lilu', 'RestrictEvents', 'CryptexFixup'):
            self.assertEqual(len(pins['kexts'][kext]['sha256']), 64)

    def test_parse_gpt_partitions_and_kernel_patches(self) -> None:
        header = bytearray(512)
        header[:8] = oc_extract.GPT_SIGNATURE
        struct.pack_into('<QII', header, 72, 2, 4, 128)
        table = bytearray(512)
        table[:16] = oc_extract.EFI_SYSTEM_GUID_LE
        struct.pack_into('<QQ', table, 32, 40, 409639)
        table[56:56 + 6] = 'EFI'.encode('utf-16-le')

        blocks = {1: bytes(header), 2: bytes(table)}
        parts = oc_extract.parse_gpt_partitions(lambda lba, cnt: b''.join(blocks.get(lba + i, b'\x00' * 512) for i in range(cnt)))
        self.assertEqual(len(parts), 1)
        self.assertTrue(parts[0]['is_esp'])
        self.assertEqual(parts[0]['first_lba'], 40)
        self.assertEqual(parts[0]['sector_count'], 409600)

        plist_bytes = plistlib.dumps({
            'Kernel': {
                'Patch': [
                    {
                        'Arch': 'x86_64',
                        'Comment': 'Initialize early VM range before reservation',
                        'Enabled': True,
                        'Find': b'\x48\xc7\x05',
                        'Replace': b'\x50\x48\x8d',
                        'Identifier': 'kernel',
                        'MinKernel': '27.2.0',
                        'MaxKernel': '27.2.0',
                    },
                    {
                        'Arch': 'x86_64',
                        'Comment': 'Fix getattrlist ENOTTY for HFS+ disk images on QEMU (Darwin 27)',
                        'Enabled': True,
                        'Find': bytes.fromhex('48c785b0fcffff000000006641837e72107555488d95b0fcffffbe21412040'),
                        'Replace': bytes.fromhex('48c785b0fcffff000000006641837e7210eb55488d95b0fcffffbe21412040'),
                        'Identifier': 'kernel',
                        'MinKernel': '27.0.0',
                        'MaxKernel': '27.99.99',
                    },
                    {
                        'Arch': 'x86_64',
                        'Comment': 'Unrelated Tahoe patch',
                        'Enabled': True,
                        'Find': b'\x90\x90',
                        'Replace': b'\xc3\x90',
                        'Identifier': 'kernel',
                        'MinKernel': '25.0.0',
                        'MaxKernel': '25.99.99',
                    },
                ]
            }
        })
        extracted = oc_extract.extract_kernel_patches_from_plist(plist_bytes)
        self.assertEqual(len(extracted), 2)
        self.assertEqual(extracted[0]['Find'], '48c705')
        self.assertEqual(extracted[0]['Replace'], '50488d')
        self.assertIn('getattrlist ENOTTY', extracted[1]['Comment'])

    def test_validate_ipsw_and_http_range_server(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ipsw = tmp / 'test_26B131.ipsw'
            payload_data = b'0123456789ABCDEF' * 16
            with zipfile.ZipFile(ipsw, 'w') as zf:
                zf.writestr('Restore.plist', plistlib.dumps({
                    'ProductVersion': '27.2.1',
                    'ProductBuildVersion': '26B131',
                }))
                zf.writestr('dummy.bin', payload_data)

            meta = ipsw_builder.validate_ipsw(ipsw)
            self.assertEqual(meta['product_build'], '26B131')

            upload_dest = tmp / 'uploaded.tgz'
            with ipsw_builder.IPSWBridgeServer({'/source.ipsw': ipsw}, upload_dest) as srv:
                req = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/source.ipsw',
                    headers={'Range': 'bytes=0-15'},
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    self.assertEqual(resp.status, 206)
                    self.assertEqual(len(resp.read()), 16)

                post = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/upload-oc',
                    data=b'hello-oc',
                    method='POST',
                )
                with urllib.request.urlopen(post, timeout=10) as resp2:
                    self.assertEqual(resp2.status, 200)
                self.assertEqual(upload_dest.read_bytes(), b'hello-oc')

    def test_collect_dlls_allows_windows_drv_imports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sys_dir = tmp / 'System32'
            sys_dir.mkdir()
            (sys_dir / 'winspool.drv').write_bytes(b'')
            (sys_dir / 'kernel32.dll').write_bytes(b'')

            # Minimal PE32+ image importing winspool.drv and kernel32.dll
            section_rva = 0x1000
            names = b'winspool.drv\x00kernel32.dll\x00'
            desc = struct.pack('<IIIII', 0, 0, 0, section_rva + 60, 0)
            desc += struct.pack('<IIIII', 0, 0, 0, section_rva + 60 + 13, 0)
            desc += b'\x00' * 20
            section_data = (desc + names).ljust(0x200, b'\x00')

            pe_off = 0x80
            opt_size = 0xf0
            sec_off = pe_off + 24 + opt_size
            file_off = 0x200
            buf = bytearray(file_off + len(section_data))
            buf[0:2] = b'MZ'
            struct.pack_into('<I', buf, 0x3c, pe_off)
            buf[pe_off:pe_off + 4] = b'PE\0\0'
            struct.pack_into('<HH', buf, pe_off + 4, 0x8664, 1)
            struct.pack_into('<H', buf, pe_off + 20, opt_size)
            struct.pack_into('<H', buf, pe_off + 24, 0x20b)
            struct.pack_into('<II', buf, pe_off + 24 + 112 + 8, section_rva, 60)
            struct.pack_into('<IIII', buf, sec_off + 8, len(section_data), section_rva, len(section_data), file_off)
            buf[file_off:] = section_data

            pe_path = tmp / 'sample.dll'
            pe_path.write_bytes(bytes(buf))
            self.assertEqual(ci_package_engine_win.pe_imports(pe_path), {'winspool.drv', 'kernel32.dll'})

            out_dir = tmp / 'out'
            out_dir.mkdir()
            collected = ci_package_engine_win.collect_dlls([pe_path], out_dir, [], sys_dir)
            self.assertEqual(collected, ['sample.dll'])


if __name__ == '__main__':
    unittest.main()
