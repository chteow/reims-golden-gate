import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import struct
import tempfile
import unittest
from unittest import mock
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / 'tools'
import sys
sys.path.insert(0, str(TOOLS))

import gpt_fat32  # noqa: E402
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
        self.assertEqual(len(pins['golden_gate']['ipsw_sha256']), 64)
        self.assertEqual(pins['sources']['hao_runtime']['commit'], 'f3abab48c2a6022c2bd1a24aede6ba42fdb7076e')
        self.assertIn('third_party_downloads', pins)
        self.assertEqual(len(pins['third_party_downloads']['python_site_wheels']), 13)
        for kext in ('Lilu', 'RestrictEvents', 'CryptexFixup'):
            self.assertEqual(len(pins['kexts'][kext]['sha256']), 64)

        sha_re = re.compile(r'^[a-f0-9]{64}$')
        checked = 0

        def walk(obj, path: str) -> None:
            nonlocal checked
            if isinstance(obj, dict):
                for k, v in obj.items():
                    sub = f'{path}.{k}' if path else k
                    if 'sha256' in k.lower() and isinstance(v, str):
                        self.assertRegex(v, sha_re, f'Invalid SHA-256 at {sub}: {v!r}')
                        checked += 1
                    else:
                        walk(v, sub)
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    walk(item, f'{path}[{idx}]')

        walk(pins, '')
        for fname, digest in pins['firmware']['files'].items():
            self.assertRegex(digest, sha_re, f'Invalid firmware SHA-256 for {fname}: {digest!r}')
            checked += 1
        self.assertGreaterEqual(checked, 25)

    def test_fetch_apple_recovery_image_protocol(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            seen_requests = []

            class FakeResp:
                def __init__(self, data: bytes) -> None:
                    self._data = data

                def read(self) -> bytes:
                    return self._data

            class FakeOpener:
                def open(self, req, timeout=30):
                    seen_requests.append(req)
                    if isinstance(req, str):
                        return FakeResp(b'OK')
                    return FakeResp(
                        b'AU: https://oscdn.apple.com/BaseSystem.dmg\n'
                        b'AT: asset-token-dmg\n'
                        b'CU: https://oscdn.apple.com/BaseSystem.chunklist\n'
                        b'CT: asset-token-cl\n'
                    )

            dl_calls = []

            def fake_dl(url, dest, expected_sha256=None, label=None, pct_start=None, pct_end=None, extra_headers=None):
                dl_calls.append((url, dest, extra_headers))
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(b'placeholder')
                return dest

            with mock.patch.object(urllib.request, 'build_opener', return_value=FakeOpener()), \
                 mock.patch.object(ipsw_builder, 'download_resumable', side_effect=fake_dl), \
                 mock.patch.object(ipsw_builder, 'verify_chunklist', return_value=None):
                dmg, cl = ipsw_builder.fetch_apple_recovery_image(cache)

            self.assertEqual(dmg, cache / 'recovery' / 'BaseSystem.dmg')
            self.assertEqual(cl, cache / 'recovery' / 'BaseSystem.chunklist')
            post_req = seen_requests[1]
            body = post_req.data.decode('ascii')
            self.assertIn('\nos=latest\n', body)
            self.assertNotIn('&', body)
            self.assertNotIn('os=default', body)
            self.assertEqual(len(dl_calls), 2)
            self.assertEqual(dl_calls[0][0], 'https://oscdn.apple.com/BaseSystem.chunklist')
            self.assertEqual(dl_calls[0][2], {'User-Agent': 'InternetRecovery/1.0', 'Cookie': 'AssetToken=asset-token-cl'})
            self.assertEqual(dl_calls[1][0], 'https://oscdn.apple.com/BaseSystem.dmg')
            self.assertEqual(dl_calls[1][2], {'User-Agent': 'InternetRecovery/1.0', 'Cookie': 'AssetToken=asset-token-dmg'})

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
            no_proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with ipsw_builder.IPSWBridgeServer({'/source.ipsw': ipsw}, upload_dest) as srv:
                req = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/source.ipsw',
                    headers={'Range': 'bytes=0-15'},
                )
                with no_proxy_opener.open(req, timeout=10) as resp:
                    self.assertEqual(resp.status, 206)
                    self.assertEqual(len(resp.read()), 16)

                post = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/upload-oc',
                    data=b'hello-oc',
                    method='POST',
                )
                with no_proxy_opener.open(post, timeout=10) as resp2:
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

    def test_gpt_fat32_build_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            src = tmp / 'esp'
            (src / 'EFI' / 'BOOT').mkdir(parents=True)
            (src / 'EFI' / 'BOOT' / 'BOOTx64.efi').write_bytes(b'MZ' + b'\x00' * 4096)
            (src / 'EFI' / 'BOOT' / '.contentVisibility').write_bytes(b'Disabled')
            (src / 'com.apple.recovery.boot').mkdir(parents=True)
            (src / 'com.apple.recovery.boot' / 'BaseSystem.dmg').write_bytes(b'dmg-payload' * 256)
            img = tmp / 'recovery.img'
            stats = gpt_fat32.build_gpt_fat32(src, img, volume_label='RECOVERY', min_bytes=64 * 1024 * 1024)
            self.assertGreaterEqual(stats['data_clusters'], 65536)
            info = gpt_fat32.verify_gpt_fat32_header(img)
            self.assertEqual(info['volume_label'], 'RECOVERY')
            self.assertGreaterEqual(info['part_start'], 2048)

    def test_verify_chunklist_and_bridge_progress_and_sha_routes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            dmg = tmp / 'BaseSystem.dmg'
            c1 = b'A' * 1024
            c2 = b'B' * 512
            dmg.write_bytes(c1 + c2)
            cl = tmp / 'BaseSystem.chunklist'
            header = struct.pack('<4sIBBBxQQQ', b'CNKL', 36, 1, 1, 1, 2, 36, 36 + 72)
            entries = (
                struct.pack('<I32s', len(c1), hashlib.sha256(c1).digest()) +
                struct.pack('<I32s', len(c2), hashlib.sha256(c2).digest())
            )
            cl.write_bytes(header + entries)
            ipsw_builder.verify_chunklist(dmg, cl)

            sha = hashlib.sha256(c1 + c2).hexdigest()
            upload_dest = tmp / 'up.tgz'
            no_proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with ipsw_builder.IPSWBridgeServer({f'/sha256/{sha}': dmg}, upload_dest) as srv:
                req = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/sha256/{sha}',
                    headers={'Range': 'bytes=1024-1535'},
                )
                with no_proxy_opener.open(req, timeout=10) as resp:
                    self.assertEqual(resp.status, 206)
                    self.assertEqual(resp.read(), c2)

                prog_req = urllib.request.Request(
                    f'http://127.0.0.1:{srv.port}/progress',
                    data=json.dumps({'pct': 55, 'message': 'testing'}).encode('utf-8'),
                    method='POST',
                    headers={'Content-Type': 'application/json'},
                )
                with no_proxy_opener.open(prog_req, timeout=10) as resp2:
                    self.assertEqual(resp2.status, 200)
                self.assertTrue(srv.bridge_active.is_set())

    def test_ppm_menubar_detector(self) -> None:
        w, h = 800, 600
        black = bytearray(w * h * 3)
        self.assertFalse(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(black)))
        white_bar = bytearray(w * h * 3)
        for x in range(80, 600):
            off = (10 * w + x) * 3
            white_bar[off:off + 3] = b'\xeb\xeb\xeb'
        self.assertTrue(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(white_bar)))

    def test_hao_patch_and_guest_agent(self) -> None:
        patch_path = ROOT / 'patches/hao-runtime-electron.patch'
        raw = patch_path.read_bytes()
        self.assertNotIn(b'\r', raw, 'hao-runtime-electron.patch must use LF line endings')
        text = raw.decode('utf-8')
        for needle in ('O_CLOFORK', '_dyld_get_dlopen_image_header', 'empty_hops', 'maybe_inject_chromium_jitless'):
            self.assertIn(needle, text)
        import py_compile
        agent_path = ROOT / 'tools/guest-tools-agent.py'
        self.assertTrue(agent_path.is_file())
        py_compile.compile(str(agent_path), doraise=True)


if __name__ == '__main__':
    unittest.main()
