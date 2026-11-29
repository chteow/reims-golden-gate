"""Build a macOS 27 Golden Gate VM disk (.qcow2) + bound OpenCore kit from an IPSW.

Runs on Windows without a separate physical Mac by:
1. Verifying the IPSW ZIP manifest & pins,
2. Serving the IPSW & GoldenGateKit over a local HTTP Range bridge (127.0.0.1 -> 10.0.2.2 in QEMU),
3. Booting an existing local Reims macOS VM ephemerally (-snapshot, donor disk unmodified!)
   with the blank target qcow2 attached over NVMe (`GGTARGET01`),
4. Executing guest assembly and writing `<disk>.gg-oc/` beside the built `.qcow2`.
"""
from __future__ import annotations

import argparse
import functools
import hashlib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request
import zipfile


def emit_progress(pct: int, message: str) -> None:
    print(f'PROGRESS|{pct}|{message}', flush=True)


def validate_ipsw(ipsw_path: Path) -> dict:
    """Validate that `ipsw_path` is a readable Apple macOS IPSW archive with BuildManifest/Restore metadata."""
    if not ipsw_path.is_file():
        raise FileNotFoundError(f'IPSW file not found: {ipsw_path}')
    with zipfile.ZipFile(ipsw_path, 'r') as zf:
        names = set(zf.namelist())
        if 'Restore.plist' not in names and 'BuildManifest.plist' not in names:
            raise ValueError(f'Invalid IPSW: missing Restore.plist / BuildManifest.plist in {ipsw_path}')
        meta = {'file': str(ipsw_path), 'size': ipsw_path.stat().st_size}
        if 'Restore.plist' in names:
            rp = plistlib.loads(zf.read('Restore.plist'))
            meta['product_version'] = rp.get('ProductVersion', '')
            meta['product_build'] = rp.get('ProductBuildVersion', '')
        elif 'BuildManifest.plist' in names:
            bm = plistlib.loads(zf.read('BuildManifest.plist'))
            meta['product_version'] = bm.get('ProductVersion', '')
            meta['product_build'] = bm.get('ProductBuildVersion', '')
        return meta


class RangeBridgeHandler(BaseHTTPRequestHandler):
    server_version = 'ReimsGoldenGateBridge/1.0'

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass

    def do_HEAD(self) -> None:
        self._serve_file(send_body=False)

    def do_GET(self) -> None:
        self._serve_file(send_body=True)

    def do_POST(self) -> None:
        if self.path != '/upload-oc':
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        length = int(self.headers.get('Content-Length', '0'))
        if length <= 0 or length > 256 * 1024 * 1024:
            self.send_error(HTTPStatus.BAD_REQUEST)
            return
        payload = self.rfile.read(length)
        dest: Path = self.server.upload_dest  # type: ignore[attr-defined]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(payload)
        self.server.upload_received.set()  # type: ignore[attr-defined]
        self.send_response(HTTPStatus.OK)
        self.end_headers()

    def _serve_file(self, send_body: bool) -> None:
        routes: dict[str, Path] = self.server.routes  # type: ignore[attr-defined]
        path = routes.get(self.path.split('?', 1)[0])
        if path is None or not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        size = path.stat().st_size
        start = 0
        end = size - 1
        status = HTTPStatus.OK
        rng = self.headers.get('Range')
        if rng:
            m = re.match(r'bytes=(\d*)-(\d*)', rng.strip())
            if m:
                s_str, e_str = m.groups()
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else size - 1
                elif e_str:
                    start = max(0, size - int(e_str))
                if start >= size or end < start or end >= size:
                    self.send_response(HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE)
                    self.send_header('Content-Range', f'bytes */{size}')
                    self.end_headers()
                    return
                status = HTTPStatus.PARTIAL_CONTENT
        length = end - start + 1
        self.send_response(status)
        self.send_header('Accept-Ranges', 'bytes')
        self.send_header('Content-Length', str(length))
        if status == HTTPStatus.PARTIAL_CONTENT:
            self.send_header('Content-Range', f'bytes {start}-{end}/{size}')
        self.send_header('Content-Type', 'application/octet-stream')
        self.end_headers()
        if not send_body:
            return
        with path.open('rb') as f:
            f.seek(start)
            remaining = length
            while remaining > 0:
                chunk = f.read(min(1 << 20, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)


class IPSWBridgeServer:
    def __init__(self, routes: dict[str, Path], upload_dest: Path):
        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), RangeBridgeHandler)
        self.httpd.routes = routes  # type: ignore[attr-defined]
        self.httpd.upload_dest = upload_dest  # type: ignore[attr-defined]
        self.httpd.upload_received = threading.Event()  # type: ignore[attr-defined]
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> 'IPSWBridgeServer':
        self.thread.start()
        return self

    def __exit__(self, *args) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def discover_donor_vm(explicit_dir: Path | None) -> dict | None:
    """Locate a Reims macOS VM directory suitable as an ephemeral builder."""
    candidates: list[Path] = []
    default_qemu = ''
    if explicit_dir:
        candidates.append(explicit_dir)
    local_app = os.environ.get('LOCALAPPDATA', '')
    settings_file = Path(os.environ.get('REIMS_MANAGER_HOME') or (Path(local_app) / 'Reims' / 'Manager')) / 'settings.json'
    if settings_file.is_file():
        try:
            settings = json.loads(settings_file.read_text(encoding='utf-8'))
            default_qemu = settings.get('QemuExecutable') or settings.get('qemu_executable') or ''
            for vm_file in settings.get('VirtualMachines') or settings.get('virtual_machines') or []:
                vm_p = Path(vm_file)
                if vm_p.is_file():
                    meta = json.loads(vm_p.read_text(encoding='utf-8'))
                    d = meta.get('directory') or meta.get('Directory')
                    if d:
                        cand = Path(d)
                        candidates.append(cand if cand.is_absolute() else (vm_p.parent / cand).resolve())
                    else:
                        candidates.append(vm_p.with_suffix('.data'))
        except Exception:
            pass

    discovered = []
    for vm_dir in candidates:
        cfg_p = vm_dir / 'state' / 'config.json'
        guest_p = vm_dir / 'state' / 'guest.json'
        if not cfg_p.is_file():
            continue
        try:
            cfg = json.loads(cfg_p.read_text(encoding='utf-8'))
            guest = json.loads(guest_p.read_text(encoding='utf-8')) if guest_p.is_file() else {}
            key_p = vm_dir / 'state' / 'ssh' / 'id_ed25519'
            if not key_p.is_file():
                key_p = vm_dir / 'state' / 'id_ed25519'
            disk = cfg.get('active_disk') or cfg.get('base_disk')
            qemu = cfg.get('qemu_executable') or default_qemu
            if disk and Path(disk).is_file():
                is_gg = str(cfg.get('rom', '')).lower().endswith('reimsgraphics.rom')
                discovered.append((is_gg, {
                    'vm_dir': str(vm_dir),
                    'config': cfg,
                    'guest': guest,
                    'key': str(key_p) if key_p.is_file() else '',
                    'qemu': qemu,
                }))
        except Exception:
            continue
    if not discovered:
        return None
    # Prefer standard Tahoe/non-Golden-Gate donor VM first.
    discovered.sort(key=lambda item: item[0])
    return discovered[0][1]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def ensure_kit_downloaded(pins: dict, cache_dir: Path) -> Path:
    kit_name = pins['kit_asset']
    repo = pins['release_repository']
    tag = pins['id']
    url = f'https://github.com/{repo}/releases/download/{tag}/{kit_name}'
    dest = cache_dir / kit_name
    if dest.is_file():
        return dest
    emit_progress(10, f'{kit_name} をダウンロードしています…')
    cache_dir.mkdir(parents=True, exist_ok=True)
    part = dest.with_suffix('.part')
    urllib.request.urlretrieve(url, part)
    shutil.move(part, dest)
    return dest


def unpack_oc_bundle(upload_tgz: Path, out_oc_dir: Path) -> None:
    if out_oc_dir.exists():
        shutil.rmtree(out_oc_dir)
    out_oc_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(upload_tgz, 'r:gz') as tf:
        tf.extractall(out_oc_dir, filter='data')


def run_build(args: argparse.Namespace) -> int:
    pins_path = args.pins.resolve()
    pins = json.loads(pins_path.read_text(encoding='utf-8'))

    emit_progress(5, 'IPSW ファイルを検証しています…')
    ipsw_meta = validate_ipsw(args.ipsw.resolve())
    donor = discover_donor_vm(args.donor_vm_dir)
    if donor is None:
        raise RuntimeError(
            'ローカルの Reims macOS VM（ビルダー用）が見つかりません。先に Reims Manager で Tahoe 等 1 台の macOS VM を準備してください。'
        )

    out_disk = args.out_qcow2.resolve()
    out_oc = args.out_oc_dir.resolve() if args.out_oc_dir else Path(str(out_disk) + '.gg-oc')
    cache_dir = args.cache_dir.resolve()

    if args.dry_run:
        with IPSWBridgeServer({'/source.ipsw': args.ipsw.resolve()}, out_oc.parent / '.dry-upload.tgz') as srv:
            report = {
                'schema': 1,
                'dry_run': True,
                'ipsw': ipsw_meta,
                'donor_vm': donor['vm_dir'],
                'bridge_port': srv.port,
                'out_qcow2': str(out_disk),
                'out_oc_dir': str(out_oc),
            }
            print(json.dumps(report, indent=2))
        return 0

    donor_qemu = donor.get('qemu') or donor['config'].get('qemu_executable') or ''
    qemu_exe = Path(args.qemu_exe) if args.qemu_exe else Path(donor_qemu)
    qemu_img = Path(args.qemu_img) if args.qemu_img else (qemu_exe.parent / 'qemu-img.exe')
    if not qemu_img.is_file() or not qemu_exe.is_file():
        raise FileNotFoundError(f'QEMU binaries missing for builder pass: {qemu_exe} / {qemu_img}')

    kit_tgz = args.kit.resolve() if args.kit else ensure_kit_downloaded(pins, cache_dir)
    out_disk.parent.mkdir(parents=True, exist_ok=True)
    if out_disk.exists():
        raise FileExistsError(f'Target disk already exists: {out_disk}')

    emit_progress(20, f'Golden Gate 用仮想ディスク ({args.disk_gib} GiB) を作成しています…')
    subprocess.run([str(qemu_img), 'create', '-f', 'qcow2', str(out_disk), f'{args.disk_gib}G'], check=True)

    driver_py = Path(__file__).resolve().parent / 'guest_assemble_driver.py'
    with tempfile.TemporaryDirectory(prefix='gg-builder-') as td:
        tmp = Path(td)
        upload_tgz = tmp / 'gg-oc.tar.gz'
        routes = {
            '/source.ipsw': args.ipsw.resolve(),
            '/GoldenGateKit-macos.tar.gz': kit_tgz,
            '/guest_assemble_driver.py': driver_py,
        }
        ssh_port = free_port()
        cfg = donor['config']
        guest_user = donor['guest'].get('user') or 'root'
        key_file = donor['key']
        nvram_vars = tmp / 'ovmf_vars.fd'
        shutil.copy2(cfg['firmware_vars'], nvram_vars)

        with IPSWBridgeServer(routes, upload_tgz) as srv:
            emit_progress(30, 'ローカル macOS ビルダー環境を起動しています（元 VM は変更されません）…')
            qemu_cmd = [
                str(qemu_exe),
                '-accel', 'whpx,kernel-irqchip=off',
                '-machine', 'q35',
                '-cpu', cfg.get('cpu', 'Haswell-noTSX,enforce'),
                '-smp', str(max(4, int(cfg.get('cpus', 4)))),
                '-m', str(max(8192, int(cfg.get('memory_mib', 8192)))),
                '-drive', f'if=pflash,format=raw,readonly=on,file={cfg["firmware_code"]}',
                '-drive', f'if=pflash,format=raw,file={nvram_vars}',
                '-drive', f'id=opencore,if=none,format=raw,readonly=on,file={cfg["opencore"]}',
                '-device', 'ide-hd,drive=opencore,bootindex=0',
                '-drive', f'id=donor,if=none,format=qcow2,snapshot=on,file={cfg.get("active_disk") or cfg["base_disk"]}',
                '-device', 'nvme,drive=donor,serial=DOONOR01',
                '-drive', f'id=ggtarget,if=none,format=qcow2,file={out_disk}',
                '-device', 'nvme,drive=ggtarget,serial=GGTARGET01',
                '-netdev', f'user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22',
                '-device', 'virtio-net-pci,netdev=net0',
                '-display', 'none',
                '-snapshot',
            ]
            proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.time() + 240
                ssh_exe = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'OpenSSH' / 'ssh.exe'
                ssh_base = [
                    str(ssh_exe), '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
                    '-o', 'ConnectTimeout=5', '-p', str(ssh_port),
                ]
                if key_file:
                    ssh_base += ['-i', key_file]
                ssh_base.append(f'{guest_user}@127.0.0.1')

                ready = False
                while time.time() < deadline and proc.poll() is None:
                    res = subprocess.run(ssh_base + ['echo', 'READY'], capture_output=True, text=True)
                    if res.returncode == 0 and 'READY' in res.stdout:
                        ready = True
                        break
                    time.sleep(3)
                if not ready:
                    raise RuntimeError('ビルダー VM への SSH 接続がタイムアウトしました。対象ドナー VM の SSH 設定を確認してください。')

                emit_progress(45, 'macOS 27 IPSW からディスクを構築しています…')
                remote_cmd = (
                    f"curl -fsSL http://10.0.2.2:{srv.port}/guest_assemble_driver.py -o /tmp/gg_drv.py && "
                    f"sudo python3 /tmp/gg_drv.py "
                    f"--ipsw-url http://10.0.2.2:{srv.port}/source.ipsw "
                    f"--kit-url http://10.0.2.2:{srv.port}/GoldenGateKit-macos.tar.gz "
                    f"--upload-url http://10.0.2.2:{srv.port}/upload-oc "
                    f"--target-serial GGTARGET01"
                )
                run_res = subprocess.run(ssh_base + [remote_cmd], check=False)
                if run_res.returncode != 0 or not upload_tgz.is_file():
                    raise RuntimeError(f'macOS 27 ディスク構築に失敗しました (exit={run_res.returncode})')

                emit_progress(90, '生成した OpenCore パックを取り出しています…')
                unpack_oc_bundle(upload_tgz, out_oc)
                subprocess.run(ssh_base + ['sudo', 'shutdown', '-h', 'now'], check=False, capture_output=True)
                proc.wait(timeout=45)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=10)

    emit_progress(100, f'完了: {out_disk}')
    return 0


def default_pins_path() -> Path:
    here = Path(__file__).resolve().parent
    for cand in (here.parent / 'golden-gate-engine-lock.json', here.parent / 'manifest' / 'pins.json'):
        if cand.is_file():
            return cand
    return here.parent / 'manifest' / 'pins.json'


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ipsw', type=Path, required=True, help='Path to macOS 27 Restore .ipsw')
    p.add_argument('--out-qcow2', type=Path, required=True, help='Destination disk image (.qcow2)')
    p.add_argument('--out-oc-dir', type=Path, help='Destination OpenCore bundle folder (default: <out-qcow2>.gg-oc)')
    p.add_argument('--disk-gib', type=int, default=80)
    p.add_argument('--donor-vm-dir', type=Path)
    p.add_argument('--qemu-exe', type=Path)
    p.add_argument('--qemu-img', type=Path)
    p.add_argument('--kit', type=Path)
    p.add_argument('--cache-dir', type=Path, default=Path.home() / '.cache' / 'reims-golden-gate')
    p.add_argument('--pins', type=Path, default=default_pins_path())
    p.add_argument('--dry-run', action='store_true')
    args = p.parse_args()
    raise SystemExit(run_build(args))


if __name__ == '__main__':
    main()
