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
        # Solid WindowServer light-gray splash must NOT trigger
        solid_gray = bytearray([191] * (w * h * 3))
        self.assertFalse(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(solid_gray)))
        # Light-mode menu bar over dark body
        white_bar = bytearray(w * h * 3)
        for x in range(80, 600):
            off = (10 * w + x) * 3
            white_bar[off:off + 3] = b'\xeb\xeb\xeb'
        self.assertTrue(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(white_bar)))
        # Dark-mode Tahoe Recovery menu bar (#1e1e1e bar + crisp bright glyphs at x=16..360)
        dark_rec = bytearray([30] * (w * h * 3))
        for y in range(10, 18):
            for x in range(20, 70):
                off = (y * w + x) * 3
                dark_rec[off:off + 3] = b'\xf0\xf0\xf0'
        self.assertTrue(ipsw_builder.ppm_has_recovery_menubar(w, h, bytes(dark_rec)))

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

    def test_prepare_recovery_boot_image_clean_opencore_plist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            cache = tmp / 'cache'
            work = tmp / 'work'
            work.mkdir()
            dmg = cache / 'recovery' / 'BaseSystem.dmg'
            cl = cache / 'recovery' / 'BaseSystem.chunklist'
            dmg.parent.mkdir(parents=True)
            dmg.write_bytes(b'basesystem-dmg' * 128)
            cl.write_bytes(b'CNKL-stub')

            sample = {
                '#WARNING - 1': 'strip me',
                '#WARNING - 2': 'strip me too',
                'ACPI': {'Add': [{'Path': 'SSDT-PLUG.aml'}], 'Delete': [{'Comment': 'x'}], 'Patch': [{'Comment': 'y'}]},
                'Booter': {'MmioWhitelist': [{'Address': 1}], 'Patch': [{'Comment': 'p'}], 'Quirks': {'EnableWriteUnprotector': True, 'RebuildAppleMemoryMap': False, 'SyncRuntimePermissions': False, 'ResizeAppleGpuBars': 0}},
                'DeviceProperties': {'Add': {'PciRoot(0x0)/Pci(0x1b,0x0)': {'layout-id': b'\x01'}}, 'Delete': {'a': ['b']}},
                'Kernel': {
                    'Add': [{'BundlePath': 'Fake.kext'}],
                    'Block': [{'Identifier': 'x'}],
                    'Emulate': {'DummyPowerManagement': False},
                    'Force': [{'BundlePath': 'y'}],
                    'Patch': [{'Comment': 'sample'}],
                    'Quirks': {'AppleXcpmExtraMsrs': False, 'DisableIoMapper': False, 'XhciPortLimit': False},
                },
                'Misc': {
                    'Boot': {'ShowPicker': True, 'Timeout': 5},
                    'Debug': {'AppleDebug': True, 'ApplePanic': False, 'DisableWatchDog': False, 'Target': 67},
                    'Entries': [{'Path': 'x'}],
                    'Security': {'AllowSetDefault': False, 'DmgLoading': 'Signed', 'ScanPolicy': 17760515, 'SecureBootModel': 'Default', 'Vault': 'Secure'},
                    'Tools': [{'Path': 'OpenShell.efi'}],
                },
                'NVRAM': {'Add': {'7C436110-AB2A-4BBB-A880-FE41995C9F82': {}}, 'Delete': {'7C436110-AB2A-4BBB-A880-FE41995C9F82': []}},
                'PlatformInfo': {'Generic': {'SystemProductName': 'iMac19,1', 'SystemUUID': '', 'ROM': b'\x11\x22\x33\x44\x55\x66'}},
                'UEFI': {
                    'APFS': {'EnableJumpstart': False, 'HideVerbose': False, 'MinDate': -1, 'MinVersion': -1},
                    'Drivers': [{'Arguments': '', 'Comment': 'rt', 'Enabled': True, 'LoadEarly': False, 'Path': 'OpenRuntime.efi'}],
                    'Output': {'Resolution': 'Max'},
                    'Quirks': {'ReleaseUsbOwnership': False, 'UnblockFsConnect': True},
                },
            }

            oc_zip = tmp / 'OpenCore.zip'
            with zipfile.ZipFile(oc_zip, 'w') as zf:
                zf.writestr('X64/EFI/BOOT/BOOTx64.efi', b'MZboot')
                zf.writestr('X64/EFI/OC/OpenCore.efi', b'MZoc')
                zf.writestr('X64/EFI/OC/Drivers/OpenRuntime.efi', b'MZrt')
                zf.writestr('X64/EFI/OC/Drivers/OpenPartitionDxe.efi', b'MZpart')
                zf.writestr('Docs/Sample.plist', plistlib.dumps(sample))

            hfs_efi = tmp / 'HfsPlus.efi'
            hfs_efi.write_bytes(b'MZhfs')

            def make_kext_zip(name: str) -> Path:
                zp = tmp / f'{name}.zip'
                with zipfile.ZipFile(zp, 'w') as zf:
                    zf.writestr(f'{name}.kext/Contents/Info.plist', b'<plist/>')
                    zf.writestr(f'{name}.kext/Contents/MacOS/{name}', b'\xcf\xfa\xed\xfe')
                return zp

            lilu_zip = make_kext_zip('Lilu')
            vsmc_zip = make_kext_zip('VirtualSMC')

            pins = {
                'opencore': {'url': 'https://example/oc.zip', 'sha256': '1' * 64},
                'kexts': {'Lilu': {'url': 'https://example/lilu.zip', 'sha256': '2' * 64}},
                'third_party_downloads': {
                    'ocbinarydata_hfsplus': {'url': 'https://example/hfs.efi', 'sha256': '3' * 64},
                    'virtualsmc_1_3_8': {'url': 'https://example/vsmc.zip', 'sha256': '4' * 64},
                },
            }
            dl_map = {
                '1' * 64: oc_zip,
                '2' * 64: lilu_zip,
                '3' * 64: hfs_efi,
                '4' * 64: vsmc_zip,
            }

            def fake_dl(url, dest, expected_sha256=None, **kw):
                return dl_map[expected_sha256]

            with mock.patch.object(ipsw_builder, 'fetch_apple_recovery_image', return_value=(dmg, cl)), \
                 mock.patch.object(ipsw_builder, 'download_resumable', side_effect=fake_dl):
                img = ipsw_builder.prepare_recovery_boot_image(pins, cache, work)

            self.assertTrue(img.is_file())
            cfg = plistlib.loads((work / 'recovery-esp-src/EFI/OC/config.plist').read_bytes())
            self.assertFalse(any(str(k).startswith('#WARNING') for k in cfg.keys()))
            self.assertEqual(cfg['ACPI']['Add'], [])
            self.assertEqual(cfg['Kernel']['Patch'], [])
            self.assertEqual(cfg['Misc']['Tools'], [])
            self.assertEqual(cfg['Misc']['Entries'], [])
            self.assertFalse(cfg['Booter']['Quirks']['EnableWriteUnprotector'])
            self.assertTrue(cfg['Booter']['Quirks']['RebuildAppleMemoryMap'])
            self.assertTrue(cfg['Booter']['Quirks']['SyncRuntimePermissions'])
            self.assertTrue(cfg['Kernel']['Emulate']['DummyPowerManagement'])
            self.assertTrue(cfg['Kernel']['Quirks']['AppleXcpmExtraMsrs'])
            apple_nv = cfg['NVRAM']['Add']['7C436110-AB2A-4BBB-A880-FE41995C9F82']
            self.assertEqual(apple_nv['prev-lang:kbd'], b'en:252')
            drv_paths = [d['Path'] for d in cfg['UEFI']['Drivers']]
            self.assertEqual(drv_paths, ['OpenRuntime.efi', 'OpenPartitionDxe.efi', 'HfsPlus.efi'])
            self.assertEqual(cfg['UEFI']['Output']['Resolution'], '1280x800')

    def test_donor_sudo_failure_falls_back_to_zero_donor_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ipsw_p = tmp / 'test.ipsw'
            with zipfile.ZipFile(ipsw_p, 'w') as zf:
                zf.writestr('Restore.plist', plistlib.dumps({'ProductVersion': '27.2.1', 'ProductBuildVersion': '26B131'}))
            pins_p = ROOT / 'manifest/pins.json'
            fake_qemu = tmp / 'qemu-system-x86_64.exe'
            fake_img = tmp / 'qemu-img.exe'
            fake_kit = tmp / 'kit.tgz'
            fake_fw = tmp / 'OVMF_VARS.fd'
            for p in (fake_qemu, fake_img, fake_kit, fake_fw):
                p.write_bytes(b'stub')
            out_disk = tmp / 'out.qcow2'
            out_oc = tmp / 'out.gg-oc'

            donor = {
                'vm_dir': str(tmp / 'donor'),
                'config': {
                    'firmware_code': str(fake_fw),
                    'firmware_vars': str(fake_fw),
                    'opencore': str(fake_fw),
                    'active_disk': str(fake_fw),
                },
                'guest': {'user': 'nonroot'},
                'key': str(fake_fw),
                'qemu': str(fake_qemu),
            }

            class FakeProc:
                def poll(self):
                    return None
                def terminate(self):
                    pass
                def wait(self, timeout=None):
                    return 0

            def fake_subproc_run(cmd, *a, **kw):
                if str(fake_img) in str(cmd[0]):
                    if len(cmd) >= 5:
                        Path(cmd[4]).write_bytes(b'qcow2')
                    return mock.Mock(returncode=0, stdout='', stderr='')
                if 'echo' in cmd:
                    return mock.Mock(returncode=0, stdout='READY\n', stderr='')
                # Passwordless sudo check fails
                return mock.Mock(returncode=1, stdout='', stderr='sudo: a password is required')

            args = ipsw_builder.argparse.Namespace(
                ipsw=ipsw_p,
                out_qcow2=out_disk,
                out_oc_dir=out_oc,
                disk_gib=100,
                donor_vm_dir=None,
                zero_donor=False,
                qemu_exe=fake_qemu,
                qemu_img=fake_img,
                kit=fake_kit,
                cache_dir=tmp / 'cache',
                pins=pins_p,
                dry_run=False,
            )

            with mock.patch.object(ipsw_builder, 'discover_donor_vm', return_value=donor), \
                 mock.patch.object(ipsw_builder, 'stage_host_mirror_assets', return_value=({}, {})), \
                 mock.patch.object(ipsw_builder.subprocess, 'Popen', return_value=FakeProc()), \
                 mock.patch.object(ipsw_builder.subprocess, 'run', side_effect=fake_subproc_run), \
                 mock.patch.object(ipsw_builder, 'run_zero_donor_recovery_build', return_value=0) as zd_mock:
                rc = ipsw_builder.run_build(args)
            self.assertEqual(rc, 0)
            zd_mock.assert_called_once()


if __name__ == '__main__':
    unittest.main()
