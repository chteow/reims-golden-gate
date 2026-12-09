"""Build a macOS 27 Golden Gate VM disk (.qcow2) + bound OpenCore kit from an IPSW.

Supports two automatic build paths on Windows with zero physical Mac:
1. Zero-Donor Recovery Builder (works on a clean-slate Windows PC with NO prior macOS VM):
   Downloads/verifies Apple BaseSystem.dmg + BaseSystem.chunklist (`osrecovery.apple.com`),
   builds a GPT + FAT32 Recovery boot image in pure Python (`gpt_fat32`), attaches an
   ephemeral APFS work disk (`GGWORK01`) + sized blank target (`GGTARGET01`), serves all
   cached/proxied downloads via an HTTP Range (`HAO_MIRROR`) bridge (`10.0.2.2`),
   drives Recovery Terminal speed-independently via QMP screendumps until the HTTP bridge
   takes over, and exports `<disk>.gg-oc/`.
2. Local Donor VM Builder (fast path when an existing Reims macOS VM with SSH keys exists):
   Boots the donor VM with `-snapshot` (donor disk untouched) and runs guest assembly over SSH.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
from http import HTTPStatus
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gpt_fat32  # noqa: E402

APPLE_OSK = 'ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc'


def emit_progress(pct: int, message: str) -> None:
    print(f'PROGRESS|{pct}|{message}', flush=True)


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            blk = f.read(1 << 22)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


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


def download_resumable(
    url: str,
    dest: Path,
    expected_sha256: str | None = None,
    label: str | None = None,
    pct_start: int | None = None,
    pct_end: int | None = None,
    extra_headers: dict[str, str] | None = None,
) -> Path:
    """Download ``url`` to ``dest`` atomically with HTTP Range (206) resume and optional SHA-256 verification."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        if not expected_sha256 or compute_sha256(dest).lower() == expected_sha256.lower():
            return dest
        dest.unlink()

    partial = dest.with_suffix(dest.suffix + '.partial')
    existing = partial.stat().st_size if partial.is_file() else 0
    base_headers = {'User-Agent': 'ReimsGoldenGate/1.0'}
    if extra_headers:
        base_headers.update(extra_headers)
    headers = dict(base_headers)
    if existing > 0:
        headers['Range'] = f'bytes={existing}-'

    req = urllib.request.Request(url, headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as err:
        if err.code == HTTPStatus.REQUESTED_RANGE_NOT_SATISFIABLE and partial.is_file():
            existing = 0
            partial.unlink()
            resp = urllib.request.urlopen(urllib.request.Request(url, headers=dict(base_headers)), timeout=60)
        else:
            raise

    with resp:
        is_partial = resp.status == HTTPStatus.PARTIAL_CONTENT and existing > 0
        total_len = None
        cr = resp.headers.get('Content-Range', '')
        if is_partial and '/' in cr:
            tail = cr.rsplit('/', 1)[1]
            if tail.isdigit():
                total_len = int(tail)
        elif resp.headers.get('Content-Length', '').isdigit():
            total_len = (existing if is_partial else 0) + int(resp.headers['Content-Length'])

        mode = 'ab' if is_partial else 'wb'
        downloaded = existing if is_partial else 0
        last_pct = -1
        with partial.open(mode) as out:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
                downloaded += len(chunk)
                if label and pct_start is not None and pct_end is not None and total_len:
                    cur = pct_start + int((pct_end - pct_start) * min(1.0, downloaded / total_len))
                    if cur != last_pct:
                        last_pct = cur
                        emit_progress(cur, f'{label} ({downloaded // (1 << 20)} / {total_len // (1 << 20)} MiB)')

    if expected_sha256:
        actual = compute_sha256(partial)
        if actual.lower() != expected_sha256.lower():
            partial.unlink(missing_ok=True)
            raise ValueError(f'SHA256 mismatch for {dest}: {actual} != {expected_sha256}')
    partial.replace(dest)
    return dest


def verify_chunklist(dmg_path: Path, chunklist_path: Path) -> None:
    """Verify Apple CNKL chunklist hashes against a BaseSystem.dmg file."""
    cl = chunklist_path.read_bytes()
    if len(cl) < 36 or cl[:4] != b'CNKL':
        raise ValueError(f'Invalid chunklist magic in {chunklist_path}')
    header_size, file_ver, chunk_method, sig_method = struct.unpack_from('<IBBB', cl, 4)
    chunk_count, chunk_offset, sig_offset = struct.unpack_from('<QQQ', cl, 12)
    if header_size != 36 or file_ver != 1 or chunk_method != 1:
        raise ValueError(f'Unsupported CNKL header in {chunklist_path}')
    pos = chunk_offset
    with dmg_path.open('rb') as f:
        for idx in range(int(chunk_count)):
            if pos + 36 > len(cl):
                raise ValueError(f'Truncated chunklist entry {idx}')
            chunk_size, expected_sha = struct.unpack_from('<I32s', cl, pos)
            pos += 36
            data = f.read(chunk_size)
            if len(data) != chunk_size:
                raise ValueError(f'Truncated DMG at chunk {idx}')
            if hashlib.sha256(data).digest() != expected_sha:
                raise ValueError(f'BaseSystem.dmg chunk {idx} failed CNKL SHA-256 verification')


def fetch_apple_recovery_image(cache_dir: Path, product_board_id: str = 'Mac-CFF7D910A743CAAF') -> tuple[Path, Path]:
    """Ensure verified Apple BaseSystem.dmg and BaseSystem.chunklist exist in ``cache_dir/recovery``."""
    rec_dir = cache_dir / 'recovery'
    dmg_path = rec_dir / 'BaseSystem.dmg'
    cl_path = rec_dir / 'BaseSystem.chunklist'
    if dmg_path.is_file() and cl_path.is_file():
        verify_chunklist(dmg_path, cl_path)
        return dmg_path, cl_path

    rec_dir.mkdir(parents=True, exist_ok=True)
    emit_progress(10, 'Apple リカバリイメージ情報を取得しています (osrecovery.apple.com)…')
    cj = CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    opener.open('http://osrecovery.apple.com/', timeout=30).read()

    cid = secrets.token_hex(8).upper()
    k = secrets.token_hex(32)
    fg = secrets.token_hex(32)
    body = (
        f'cid={cid}\n'
        f'sn=0000000000000000\n'
        f'bid={product_board_id}\n'
        f'k={k}\n'
        f'fg={fg}\n'
        f'os=latest\n'
    ).encode('ascii')
    req = urllib.request.Request(
        'http://osrecovery.apple.com/InstallationPayload/RecoveryImage',
        data=body,
        headers={
            'User-Agent': 'InternetRecovery/1.0',
            'Content-Type': 'text/plain',
        },
        method='POST',
    )
    resp_text = opener.open(req, timeout=30).read().decode('utf-8')
    kv: dict[str, str] = {}
    for line in resp_text.splitlines():
        if ':' in line:
            kk, vv = line.split(':', 1)
            kv[kk.strip()] = vv.strip()
    if not all(key in kv for key in ('AU', 'AT', 'CU', 'CT')):
        raise RuntimeError(f'Unexpected osrecovery response: {resp_text}')

    download_resumable(
        kv['CU'],
        cl_path,
        extra_headers={'User-Agent': 'InternetRecovery/1.0', 'Cookie': f'AssetToken={kv["CT"]}'},
    )
    download_resumable(
        kv['AU'],
        dmg_path,
        label='Apple BaseSystem.dmg をダウンロード中',
        pct_start=11,
        pct_end=18,
        extra_headers={'User-Agent': 'InternetRecovery/1.0', 'Cookie': f'AssetToken={kv["AT"]}'},
    )
    verify_chunklist(dmg_path, cl_path)
    return dmg_path, cl_path


class RangeBridgeHandler(BaseHTTPRequestHandler):
    server_version = 'ReimsGoldenGateBridge/2.0'

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass

    def do_HEAD(self) -> None:
        self._serve(send_body=False)

    def do_GET(self) -> None:
        self._serve(send_body=True)

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        length = int(self.headers.get('Content-Length') or '0')
        data = self.rfile.read(length) if length > 0 else b''

        if path == '/progress':
            ev = getattr(self.server, 'bridge_active', None)
            if ev is not None:
                ev.set()
            try:
                obj = json.loads(data.decode('utf-8'))
                emit_progress(int(obj.get('pct', 50)), str(obj.get('message', '')))
            except Exception:
                pass
            self.send_response(HTTPStatus.OK)
            self.end_headers()
            self.wfile.write(b'OK\n')
            return

        if path != '/upload-oc':
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        dest: Path = self.server.upload_dest  # type: ignore[attr-defined]
        dest.parent.mkdir(parents=True, exist_ok=True)
        part = dest.with_suffix('.part')
        part.write_bytes(data)
        part.replace(dest)
        self.send_response(HTTPStatus.OK)
        self.end_headers()
        self.wfile.write(b'OK\n')
        self.server.upload_received.set()  # type: ignore[attr-defined]

    def _serve(self, send_body: bool) -> None:
        req_path = urllib.parse.urlsplit(self.path).path
        routes: dict[str, Path] = self.server.routes  # type: ignore[attr-defined]
        mem_routes: dict[str, bytes] = getattr(self.server, 'memory_routes', {})
        proxy_map: dict[str, str] = getattr(self.server, 'proxy_sha_map', {})

        if req_path in mem_routes:
            blob = mem_routes[req_path]
            # gg: the guest fetched bootstrap.sh, so Terminal is running it: stop the GUI automation from typing
            # the command again (the first /progress can now come many minutes later, after the CLT download).
            ev = getattr(self.server, 'bridge_active', None)
            if ev is not None and send_body:
                ev.set()
            self.send_response(HTTPStatus.OK)
            self.send_header('Accept-Ranges', 'bytes')
            self.send_header('Content-Length', str(len(blob)))
            self.send_header('Content-Type', 'application/octet-stream')
            self.end_headers()
            if send_body:
                self.wfile.write(blob)
            return

        if req_path not in routes:
            if req_path.startswith('/sha256/'):
                sha_hex = req_path.split('/sha256/', 1)[1].lower()
                if sha_hex in proxy_map:
                    self._proxy_upstream(proxy_map[sha_hex], send_body)
                    return
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        path = routes[req_path]
        if not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        size = path.stat().st_size
        start = 0
        end = size - 1
        status = HTTPStatus.OK
        range_hdr = self.headers.get('Range')
        if range_hdr:
            m = re.match(r'^bytes=(\d*)-(\d*)$', range_hdr.strip())
            if m and size > 0:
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

    def _proxy_upstream(self, url: str, send_body: bool) -> None:
        hdrs = {'User-Agent': 'ReimsGoldenGate/2.0'}
        if 'Range' in self.headers:
            hdrs['Range'] = self.headers['Range']
        req = urllib.request.Request(url, headers=hdrs, method='GET' if send_body else 'HEAD')
        try:
            with urllib.request.urlopen(req, timeout=60) as up:
                self.send_response(up.status)
                for h in ('Content-Length', 'Content-Range', 'Accept-Ranges', 'Content-Type'):
                    v = up.headers.get(h)
                    if v:
                        self.send_header(h, v)
                if not up.headers.get('Accept-Ranges'):
                    self.send_header('Accept-Ranges', 'bytes')
                self.end_headers()
                if send_body:
                    while True:
                        blk = up.read(1 << 20)
                        if not blk:
                            break
                        self.wfile.write(blk)
        except urllib.error.HTTPError as err:
            self.send_error(err.code, str(err.reason))
        except Exception as err:
            self.send_error(HTTPStatus.BAD_GATEWAY, str(err))


class IPSWBridgeServer:
    def __init__(
        self,
        routes: dict[str, Path],
        upload_dest: Path,
        memory_routes: dict[str, bytes] | None = None,
        proxy_sha_map: dict[str, str] | None = None,
    ):
        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), RangeBridgeHandler)
        self.httpd.routes = routes  # type: ignore[attr-defined]
        self.httpd.memory_routes = memory_routes or {}  # type: ignore[attr-defined]
        self.httpd.proxy_sha_map = proxy_sha_map or {}  # type: ignore[attr-defined]
        self.httpd.upload_dest = upload_dest  # type: ignore[attr-defined]
        self.httpd.upload_received = threading.Event()  # type: ignore[attr-defined]
        self.httpd.bridge_active = threading.Event()  # type: ignore[attr-defined]
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def bridge_active(self) -> threading.Event:
        return self.httpd.bridge_active  # type: ignore[attr-defined]

    @property
    def upload_received(self) -> threading.Event:
        return self.httpd.upload_received  # type: ignore[attr-defined]

    def __enter__(self) -> 'IPSWBridgeServer':
        self.thread.start()
        return self

    def __exit__(self, *args) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class QmpClient:
    """Minimal synchronous TCP QMP helper for headless QEMU UI automation & screendumps."""

    def __init__(self, host: str, port: int, timeout: float = 15.0) -> None:
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b''
        _ = self._read_msg()
        self.cmd('qmp_capabilities')

    def _read_msg(self) -> dict:
        while True:
            while b'\n' in self.buf:
                line, self.buf = self.buf.split(b'\n', 1)
                if line.strip():
                    return json.loads(line.decode('utf-8'))
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError('QMP socket closed')
            self.buf += chunk

    def cmd(self, execute: str, arguments: dict | None = None) -> dict:
        payload = {'execute': execute}
        if arguments:
            payload['arguments'] = arguments
        self.sock.sendall((json.dumps(payload) + '\n').encode('utf-8'))
        while True:
            msg = self._read_msg()
            if 'event' in msg:
                continue
            if 'error' in msg:
                raise RuntimeError(f'QMP {execute} failed: {msg["error"]}')
            return msg.get('return', {})

    def screendump(self, ppm_path: Path) -> tuple[int, int, bytes]:
        self.cmd('screendump', {'filename': str(ppm_path)})
        raw = ppm_path.read_bytes()
        if not raw.startswith(b'P6'):
            raise ValueError('Expected P6 PPM screendump')
        # Parse header skipping comments
        idx = 2
        tokens: list[bytes] = []
        while len(tokens) < 3:
            while idx < len(raw) and raw[idx] in b' \t\r\n':
                idx += 1
            if raw[idx : idx + 1] == b'#':
                while idx < len(raw) and raw[idx] != 10:
                    idx += 1
                continue
            start = idx
            while idx < len(raw) and raw[idx] not in b' \t\r\n':
                idx += 1
            tokens.append(raw[start:idx])
        idx += 1  # single whitespace byte before pixel data
        w, h, _maxv = int(tokens[0]), int(tokens[1]), int(tokens[2])
        return w, h, raw[idx:]

    def click_abs(self, x: int, y: int, width: int = 1024, height: int = 768) -> None:
        qx = int(x * 32767 / max(1, width - 1))
        qy = int(y * 32767 / max(1, height - 1))
        self.cmd('input-send-event', {'events': [
            {'type': 'abs', 'data': {'axis': 'x', 'value': qx}},
            {'type': 'abs', 'data': {'axis': 'y', 'value': qy}},
        ]})
        time.sleep(0.05)
        self.cmd('input-send-event', {'events': [
            {'type': 'btn', 'data': {'button': 'left', 'down': True}},
        ]})
        time.sleep(0.06)
        self.cmd('input-send-event', {'events': [
            {'type': 'btn', 'data': {'button': 'left', 'down': False}},
        ]})

    def send_key(self, qcodes: list[str], hold_time_ms: int = 35) -> None:
        keys = [{'type': 'qcode', 'data': q} for q in qcodes]
        self.cmd('send-key', {'keys': keys, 'hold-time': hold_time_ms})

    def type_text(self, text: str, hold_time_ms: int = 35, sleep_sec: float = 0.08) -> None:
        shift_map = {
            ':': 'semicolon', '/': 'slash', '.': 'dot', '-': 'minus', '_': 'minus',
            '|': 'backslash', '~': 'grave_accent', '+': 'equal', '&': '7',
        }
        needs_shift = set(':_|+&~')
        char_map = {
            ' ': 'spc', '\n': 'ret', '/': 'slash', '.': 'dot', '-': 'minus',
            '=': 'equal', ';': 'semicolon', '\\': 'backslash', '`': 'grave_accent',
        }
        for ch in text:
            if 'A' <= ch <= 'Z':
                self.send_key(['shift', ch.lower()], hold_time_ms=hold_time_ms)
            elif 'a' <= ch <= 'z' or '0' <= ch <= '9':
                self.send_key([ch], hold_time_ms=hold_time_ms)
            elif ch in needs_shift:
                self.send_key(['shift', shift_map[ch]], hold_time_ms=hold_time_ms)
            elif ch in char_map:
                self.send_key([char_map[ch]], hold_time_ms=hold_time_ms)
            else:
                raise ValueError(f'Unsupported character for QMP typing: {ch!r}')
            time.sleep(sleep_sec)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def ppm_has_recovery_menubar(w: int, h: int, pixels: bytes) -> bool:
    """Detect macOS Recovery GUI (dark-mode Tahoe or light-mode) while rejecting black/gray/verbose screens."""
    if len(pixels) < w * h * 3 or w < 640 or h < 480:
        return False
    # 1. Light-mode menu bar: bright strip at y=10 with clear contrast against y=60 body
    bar_vals: list[int] = []
    body_vals: list[int] = []
    for x in range(80, min(w - 80, 600), 8):
        off = (10 * w + x) * 3
        bar_vals.append((pixels[off] + pixels[off + 1] + pixels[off + 2]) // 3)
        off2 = (60 * w + x) * 3
        body_vals.append((pixels[off2] + pixels[off2 + 1] + pixels[off2 + 2]) // 3)
    if bar_vals:
        avg_bar = sum(bar_vals) / len(bar_vals)
        avg_body = sum(body_vals) / len(body_vals)
        if avg_bar > 150 and (avg_bar - avg_body) > 25:
            return True

    # 2. Dark-mode Tahoe Recovery menu bar: non-black dark bar (#1a..#46) with crisp bright menu text at x=16..360
    #    and uniform empty dark bar across the middle (x=420..min(w-80, 700))
    mid_vals: list[int] = []
    for x in range(420, min(w - 80, 700), 8):
        off = (14 * w + x) * 3
        mid_vals.append((pixels[off] + pixels[off + 1] + pixels[off + 2]) // 3)
    if not mid_vals:
        return False
    mid_min = min(mid_vals)
    mid_max = max(mid_vals)
    if not (12 <= mid_min and mid_max <= 75 and (mid_max - mid_min) < 20):
        return False

    bar_bright = 0
    bar_dark = 0
    for y in range(8, 22):
        row = y * w
        for x in range(16, min(w, 360)):
            off = (row + x) * 3
            luma = (pixels[off] + pixels[off + 1] + pixels[off + 2]) // 3
            if luma > 165:
                bar_bright += 1
            elif luma < 75:
                bar_dark += 1
    return bar_bright >= 250 and bar_dark >= 1500


def build_bootstrap_sh(bridge_port: int, python_sha: str, target_serial: str, work_serial: str) -> bytes:
    """Generate the small Recovery shell bootstrapper that unlocks Python 3.12 and invokes guest_assemble_driver.py."""
    script = f"""#!/bin/bash
set -euo pipefail
BRIDGE="http://10.0.2.2:{bridge_port}"
# Pick the GGWORK disk: exact serial match, else the SMALLEST blank physical disk >= 20 GiB
# (work qcow2 = 90G, target = 100G). The old 'External|Virtual' grep matched every disk
# ("Virtual: No"), so it could erase the small Recovery boot disk as GGWORK -> ENOSPC.
# Reuse a GGWORK volume from an earlier run (persistent work disk): mount it, never erase it.
[ -d /Volumes/GGWORK ] || diskutil mount GGWORK >/dev/null 2>&1 || true
WORK_DEV=""
best=0
[ -d /Volumes/GGWORK ] && echo "GGWORK volume already present: reusing it" || \
for d in $(diskutil list physical | grep -oE '^/dev/disk[0-9]+' | sed 's#/dev/##'); do
  info="$(diskutil info "$d" 2>/dev/null || true)"
  echo "$info" | grep -qi '{target_serial}' && continue
  if echo "$info" | grep -qi '{work_serial}'; then WORK_DEV="$d"; break; fi
  size="$(diskutil info -plist "$d" | plutil -extract TotalSize raw -o - - 2>/dev/null || echo 0)"
  [ "$size" -ge 21474836480 ] 2>/dev/null || continue
  diskutil list "$d" | grep -qE '^ +[1-9][0-9]*:' && continue
  if [ "$best" = 0 ] || [ "$size" -lt "$best" ]; then best="$size"; WORK_DEV="$d"; fi
done
echo "GGWORK disk selected: ${{WORK_DEV:-<none>}}"
if [ -n "$WORK_DEV" ] && [ ! -d /Volumes/GGWORK ]; then
  diskutil eraseDisk APFS GGWORK "/dev/$WORK_DEV"
fi
ROOT="/Volumes/GGWORK"
[ -d "$ROOT" ] || ROOT="/private/var/tmp/gg-boot"
mkdir -p "$ROOT/bootpy"
curl -fsSL "$BRIDGE/sha256/{python_sha}" -o "$ROOT/py.tar.gz"
tar -xzf "$ROOT/py.tar.gz" -C "$ROOT/bootpy" --strip-components=1

# Weaken libpanel / libncurses / libedit so CPython 3.12 runs under NetBoot BaseSystem.dmg
/usr/bin/perl -e '
for my $f (@ARGV) {{
  open my $fh, "+<:raw", $f or die "open $f: $!";
  local $/; my $d = <$fh>;
  substr($d, 0, 4) eq "\\xcf\\xfa\\xed\\xfe" or next;
  my $nc = unpack("V", substr($d, 16, 4));
  my $off = 32;
  my $ch = 0;
  for (1..$nc) {{
    my ($cmd, $sz) = unpack("VV", substr($d, $off, 8));
    if ($cmd == 0x0c) {{
      my $no = unpack("V", substr($d, $off + 8, 4));
      my $name = (split(/\\0/, substr($d, $off + $no, $sz - $no)))[0];
      if ($name =~ /libedit|libncurses|libpanel/) {{
        substr($d, $off, 4, pack("V", 0x80000018));
        $ch++;
      }}
    }}
    $off += $sz;
  }}
  if ($ch) {{
    seek($fh, 0, 0); print $fh $d; truncate($fh, length($d));
  }}
  close $fh;
}}
' "$ROOT/bootpy/bin/python3.12" "$ROOT/bootpy/lib/libpython3.12.dylib" || true
/usr/bin/codesign -f -s - "$ROOT/bootpy/bin/python3.12" "$ROOT/bootpy/lib/libpython3.12.dylib" || true

curl -fsSL "$BRIDGE/guest_assemble_driver.py" -o "$ROOT/gg_drv.py"
exec "$ROOT/bootpy/bin/python3.12" -X utf8 "$ROOT/gg_drv.py" \\
  --bridge-url "$BRIDGE" \\
  --target-serial "{target_serial}" \\
  --work-serial "{work_serial}"
"""
    return script.encode('utf-8')


def prepare_recovery_boot_image(pins: dict, cache_dir: Path, work_dir: Path) -> Path:
    """Download/verify OpenCore + BaseSystem and emit a pure-Python GPT+FAT32 Recovery boot image."""
    dmg_path, cl_path = fetch_apple_recovery_image(cache_dir)

    oc_info = pins['opencore']
    oc_zip = download_resumable(oc_info['url'], cache_dir / 'sha256' / oc_info['sha256'], oc_info['sha256'])
    hfs_info = pins['third_party_downloads']['ocbinarydata_hfsplus']
    hfs_efi = download_resumable(hfs_info['url'], cache_dir / 'sha256' / hfs_info['sha256'], hfs_info['sha256'])
    lilu_info = pins['kexts']['Lilu']
    lilu_zip = download_resumable(lilu_info['url'], cache_dir / 'sha256' / lilu_info['sha256'], lilu_info['sha256'])
    vsmc_info = pins['third_party_downloads']['virtualsmc_1_3_8']
    vsmc_zip = download_resumable(vsmc_info['url'], cache_dir / 'sha256' / vsmc_info['sha256'], vsmc_info['sha256'])

    stage = work_dir / 'recovery-esp-src'
    if stage.exists():
        shutil.rmtree(stage)
    (stage / 'EFI' / 'BOOT').mkdir(parents=True)
    (stage / 'EFI' / 'OC' / 'Drivers').mkdir(parents=True)
    (stage / 'EFI' / 'OC' / 'Kexts').mkdir(parents=True)
    (stage / 'com.apple.recovery.boot').mkdir(parents=True)

    with zipfile.ZipFile(oc_zip, 'r') as zf:
        names = set(zf.namelist())
        for src, dst in (
            ('X64/EFI/BOOT/BOOTx64.efi', stage / 'EFI/BOOT/BOOTx64.efi'),
            ('X64/EFI/OC/OpenCore.efi', stage / 'EFI/OC/OpenCore.efi'),
            ('X64/EFI/OC/Drivers/OpenRuntime.efi', stage / 'EFI/OC/Drivers/OpenRuntime.efi'),
            ('X64/EFI/OC/Drivers/OpenPartitionDxe.efi', stage / 'EFI/OC/Drivers/OpenPartitionDxe.efi'),
        ):
            if src in names:
                dst.write_bytes(zf.read(src))
        sample_member = next(
            (cand for cand in ('Docs/Sample.plist', 'Docs/SampleCustom.plist', 'X64/Docs/Sample.plist', 'X64/Docs/SampleCustom.plist') if cand in names),
            None,
        )
        if sample_member is None:
            raise FileNotFoundError(f'OpenCore sample plist not found in {oc_zip}')
        sample_plist = plistlib.loads(zf.read(sample_member))
    (stage / 'EFI/BOOT/.contentVisibility').write_bytes(b'Disabled')
    shutil.copy2(hfs_efi, stage / 'EFI/OC/Drivers/HfsPlus.efi')

    def extract_kext_from_zip(zpath: Path, name: str) -> None:
        with zipfile.ZipFile(zpath, 'r') as zf:
            prefix = next((n.split(f'{name}.kext/')[0] + f'{name}.kext/' for n in zf.namelist() if f'{name}.kext/Contents/' in n), None)
            if not prefix:
                raise FileNotFoundError(f'{name}.kext missing in {zpath}')
            for member in zf.infolist():
                if member.filename.startswith(prefix) and not member.is_dir():
                    rel = member.filename[len(prefix):]
                    out_p = stage / 'EFI/OC/Kexts' / f'{name}.kext' / rel
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_bytes(zf.read(member.filename))

    extract_kext_from_zip(lilu_zip, 'Lilu')
    extract_kext_from_zip(vsmc_zip, 'VirtualSMC')

    # Configure clean auto-booting OpenCore config.plist for BaseSystem Recovery
    # (matches proven QEMU/WHPX base.py profile; QEMU provides isa-applesmc so no VirtualSMC/Lilu kexts needed)
    cfg = copy.deepcopy(sample_plist)
    for warn_key in [k for k in list(cfg.keys()) if str(k).startswith('#WARNING')]:
        del cfg[warn_key]
    for section, keys in (
        ('ACPI', ('Add', 'Delete', 'Patch')),
        ('Booter', ('MmioWhitelist', 'Patch')),
        ('Kernel', ('Add', 'Block', 'Force', 'Patch')),
        ('Misc', ('Entries', 'Tools')),
    ):
        sec = cfg.setdefault(section, {})
        for key in keys:
            sec[key] = []
    cfg.setdefault('DeviceProperties', {})['Add'] = {'PciRoot(0x0)/Pci(0x3,0x0)': {'built-in': b'\x01'}}
    cfg['DeviceProperties']['Delete'] = {}

    cfg.setdefault('Booter', {}).setdefault('Quirks', {}).update({
        'SetupVirtualMap': True,
        'EnableWriteUnprotector': False,
        'RebuildAppleMemoryMap': True,
        'SyncRuntimePermissions': True,
    })
    cfg['Kernel'].setdefault('Emulate', {})['DummyPowerManagement'] = True
    cfg['Kernel'].setdefault('Quirks', {}).update({
        'AppleXcpmExtraMsrs': True,
        'DisableLinkeditJettison': False,
        'ForceSecureBootScheme': False,
        'ProvideCurrentCpuInfo': True,
    })
    cfg['Misc']['Boot'].update({'ShowPicker': False, 'Timeout': 0, 'HideAuxiliary': False, 'PollAppleHotKeys': True, 'PickerMode': 'Builtin'})
    cfg['Misc']['Debug'].update({'AppleDebug': False, 'ApplePanic': True, 'DisableWatchDog': True, 'Target': 0})
    cfg['Misc']['Security'].update({'AllowSetDefault': True, 'DmgLoading': 'Any', 'ScanPolicy': 0, 'SecureBootModel': 'Disabled', 'Vault': 'Optional'})
    apple_guid = '7C436110-AB2A-4BBB-A880-FE41995C9F82'
    nvram_add = cfg['NVRAM'].setdefault('Add', {}).setdefault(apple_guid, {})
    nvram_add.update({
        'boot-args': '-v debug=0x100 keepsyms=1 serial=3 debug=0x108 -no_compat_check amfi_get_out_of_my_way=1',
        'csr-active-config': b'\x03\x00\x00\x00',
        'prev-lang:kbd': b'en:252',
        'run-efi-updater': 'No',
    })
    nvram_del = cfg['NVRAM'].setdefault('Delete', {}).setdefault(apple_guid, [])
    for key in ('boot-args', 'prev-lang:kbd'):
        if key not in nvram_del:
            nvram_del.append(key)
    cfg['PlatformInfo']['Generic'].update({
        'SystemProductName': 'iMac20,1',
        'SystemUUID': str(uuid.uuid4()).upper(),
        'ROM': b'\x02REIMS',
        'AdviseFeatures': True,
        'MaxBIOSVersion': True,
    })
    cfg['UEFI']['APFS'].update({'EnableJumpstart': True, 'HideVerbose': True, 'MinDate': 0, 'MinVersion': 0})
    drv_template = next(
        (d for d in cfg['UEFI'].get('Drivers', []) if isinstance(d, dict) and d.get('Path') == 'OpenRuntime.efi'),
        {'Arguments': '', 'Comment': '', 'Enabled': True, 'LoadEarly': False, 'Path': 'OpenRuntime.efi'},
    )
    drivers: list[dict] = []
    for drv_path, drv_comment in (
        ('OpenRuntime.efi', 'OpenRuntime'),
        ('OpenPartitionDxe.efi', 'Apple partition map support'),
        ('HfsPlus.efi', 'HFS+ driver'),
    ):
        if (stage / 'EFI/OC/Drivers' / drv_path).is_file():
            entry = copy.deepcopy(drv_template)
            entry['Path'] = drv_path
            entry['Comment'] = drv_comment
            entry['Enabled'] = True
            entry['LoadEarly'] = False
            drivers.append(entry)
    cfg['UEFI']['Drivers'] = drivers
    cfg['UEFI'].setdefault('Output', {})['Resolution'] = '1280x800'
    cfg['UEFI']['Quirks'].update({'ReleaseUsbOwnership': True, 'UnblockFsConnect': False})
    (stage / 'EFI/OC/config.plist').write_bytes(plistlib.dumps(cfg, sort_keys=False))

    shutil.copy2(dmg_path, stage / 'com.apple.recovery.boot/BaseSystem.dmg')
    shutil.copy2(cl_path, stage / 'com.apple.recovery.boot/BaseSystem.chunklist')

    img_path = work_dir / 'recovery-boot.img'
    gpt_fat32.build_gpt_fat32(stage, img_path, volume_label='RECOVERY', min_bytes=64 * 1024 * 1024)
    return img_path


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
            if disk and Path(disk).is_file() and key_p.is_file():
                is_gg = str(cfg.get('rom', '')).lower().endswith('reimsgraphics.rom')
                is_root = (guest.get('user') or 'root') == 'root'
                discovered.append((not is_root, is_gg, {
                    'vm_dir': str(vm_dir),
                    'config': cfg,
                    'guest': guest,
                    'key': str(key_p),
                    'qemu': qemu,
                }))
        except Exception:
            continue
    if not discovered:
        return None
    discovered.sort(key=lambda item: (item[0], item[1]))
    return discovered[0][2]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return int(s.getsockname()[1])


def ensure_kit_downloaded(pins: dict, cache_dir: Path) -> Path:
    repo = pins['release_repository']
    asset = pins['kit_asset']
    expected_sha = (pins.get('kit_sha256') or '').strip().lower() or None
    tag = (pins.get('id') or '').strip()
    dest = cache_dir / asset
    if dest.is_file():
        if not expected_sha or compute_sha256(dest).lower() == expected_sha:
            return dest
        dest.unlink(missing_ok=True)
    emit_progress(15, f'{repo} から GoldenGateKit をダウンロードしています…')
    urls = []
    if tag:
        urls.append(f'https://github.com/{repo}/releases/download/{tag}/{asset}')
    urls.append(f'https://github.com/{repo}/releases/latest/download/{asset}')
    last_err: Exception | None = None
    for url in urls:
        try:
            download_resumable(url, dest, expected_sha256=expected_sha, label='GoldenGateKit', pct_start=15, pct_end=19)
            return dest
        except urllib.error.HTTPError as err:
            last_err = err
            if err.code == HTTPStatus.NOT_FOUND and url != urls[-1]:
                continue
            raise RuntimeError(f'GoldenGateKit download failed ({err}) from {url}') from err
        except ValueError as err:
            last_err = err
            if url != urls[-1]:
                continue
            raise RuntimeError(f'GoldenGateKit verification failed ({err}) from {url}') from err
    raise RuntimeError(f'GoldenGateKit download failed ({last_err})')


def _locate_guest_tools_agent() -> Path | None:
    here = Path(__file__).resolve().parent
    for cand in (here.parent / 'guest-tools-agent.py', here / 'guest-tools-agent.py'):
        if cand.is_file():
            return cand
    return None


def unpack_oc_bundle(upload_tgz: Path, out_oc_dir: Path) -> None:
    if out_oc_dir.exists():
        shutil.rmtree(out_oc_dir)
    out_oc_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(upload_tgz, 'r:gz') as tf:
        tf.extractall(out_oc_dir, filter='data')


def resolve_qemu_tools(args: argparse.Namespace, donor: dict | None) -> tuple[Path, Path]:
    if args.qemu_exe:
        qemu_exe = Path(args.qemu_exe)
    elif donor and (donor.get('qemu') or donor['config'].get('qemu_executable')):
        qemu_exe = Path(donor.get('qemu') or donor['config'].get('qemu_executable'))
    else:
        raise FileNotFoundError('QEMU executable not specified (--qemu-exe)')
    qemu_img = Path(args.qemu_img) if args.qemu_img else (qemu_exe.parent / 'qemu-img.exe')
    if not qemu_exe.is_file() or not qemu_img.is_file():
        raise FileNotFoundError(f'QEMU binaries missing: {qemu_exe} / {qemu_img}')
    return qemu_exe, qemu_img


def resolve_ovmf_firmware(qemu_exe: Path, cache_dir: Path, pins: dict) -> tuple[Path, Path]:
    """Locate OVMF code/vars in engine tree or cache."""
    candidates = [
        (qemu_exe.parent.parent / 'share' / 'qemu' / 'edk2-x86_64-code.fd', qemu_exe.parent.parent / 'share' / 'qemu' / 'edk2-i386-vars.fd'),
        (qemu_exe.parent.parent / 'share' / 'OVMF' / 'edk2-x86_64-code.fd', qemu_exe.parent.parent / 'share' / 'OVMF' / 'edk2-i386-vars.fd'),
        (qemu_exe.parent.parent / 'share' / 'edk2-x86_64-code.fd', qemu_exe.parent.parent / 'share' / 'edk2-i386-vars.fd'),
        (qemu_exe.parent / 'share' / 'qemu' / 'edk2-x86_64-code.fd', qemu_exe.parent / 'share' / 'qemu' / 'edk2-i386-vars.fd'),
        (qemu_exe.parent / 'share' / 'edk2-x86_64-code.fd', qemu_exe.parent / 'share' / 'edk2-i386-vars.fd'),
        (qemu_exe.parent.parent / 'firmware' / 'edk2-x86_64-code.fd', qemu_exe.parent.parent / 'firmware' / 'edk2-i386-vars.fd'),
        (qemu_exe.parent.parent / 'firmware' / 'OVMF_CODE.fd', qemu_exe.parent.parent / 'firmware' / 'OVMF_VARS.fd'),
    ]
    for code, vars_f in candidates:
        if code.is_file() and vars_f.is_file():
            return code, vars_f
    raise FileNotFoundError(f'Could not find OVMF edk2 firmware beside {qemu_exe}')


def stage_host_mirror_assets(pins: dict, cache_dir: Path) -> tuple[dict[str, Path], dict[str, str]]:
    """Cache small/medium third-party packages locally and map large Apple URLs for transparent Range proxying."""
    sha_routes: dict[str, Path] = {}
    proxy_map: dict[str, str] = {}

    tp = pins['third_party_downloads']
    items = [
        pins['ipsw_tool']['macos'],
        tp['opencore_1_0_5'],
        tp['ocbinarydata_hfsplus'],
        tp['virtualsmc_1_3_8'],
        tp['psp_2_0_5'],
        tp['python_x86_64'],
        tp['python_arm64'],
        *tp['python_site_wheels'],
    ]
    for it in items:
        sha = it['sha256'].lower()
        p = download_resumable(it['url'], cache_dir / 'sha256' / sha, sha)
        sha_routes[f'/sha256/{sha}'] = p

    gg = pins['golden_gate']
    kdk_sha = gg['donor_kdk_sha256'].lower()
    kdk_local = cache_dir / 'sha256' / kdk_sha
    if kdk_local.is_file():
        sha_routes[f'/sha256/{kdk_sha}'] = kdk_local
    else:
        proxy_map[kdk_sha] = gg['donor_kdk_url']

    inst_sha = gg['donor_installer_sha256'].lower()
    inst_local = cache_dir / 'sha256' / inst_sha
    if inst_local.is_file():
        sha_routes[f'/sha256/{inst_sha}'] = inst_local
    else:
        proxy_map[inst_sha] = gg['donor_installer_url']
    return sha_routes, proxy_map


def run_zero_donor_recovery_build(
    args: argparse.Namespace,
    pins: dict,
    qemu_exe: Path,
    qemu_img: Path,
    kit_tgz: Path,
    out_disk: Path,
    out_oc: Path,
    cache_dir: Path,
) -> int:
    """Boot clean-slate Apple BaseSystem.dmg via QMP and execute Golden Gate installation."""
    fw_code, fw_vars_tpl = resolve_ovmf_firmware(qemu_exe, cache_dir, pins)
    driver_py = Path(__file__).resolve().parent / 'guest_assemble_driver.py'

    with tempfile.TemporaryDirectory(prefix='gg-zdonor-') as td:
        tmp = Path(td)
        emit_progress(22, 'Apple BaseSystem と Recovery EFI を検証・作成しています…')
        rec_img = prepare_recovery_boot_image(pins, cache_dir, tmp)
        nvram_vars = tmp / 'ovmf_vars.fd'
        shutil.copy2(fw_vars_tpl, nvram_vars)
        # gg: keep the work disk between runs (resume cache, Command Line Tools, decrypted images live on it).
        # GG_FRESH_WORK=1 discards it.
        work_qcow2 = cache_dir / 'gg-work.qcow2'
        if os.environ.get('GG_FRESH_WORK') == '1' and work_qcow2.exists():
            work_qcow2.unlink()
        if work_qcow2.exists():
            print(f'Reusing persistent work disk {work_qcow2}', flush=True)
        else:
            subprocess.run([str(qemu_img), 'create', '-f', 'qcow2', str(work_qcow2), '90G'], check=True)

        emit_progress(26, 'ホスト側パッケージキャッシュと HTTP Range ブリッジを準備しています…')
        sha_routes, proxy_map = stage_host_mirror_assets(pins, cache_dir)
        ipsw_sha = pins['golden_gate']['ipsw_sha256'].lower()
        ipsw_path = args.ipsw.resolve()
        routes: dict[str, Path] = {
            '/source.ipsw': ipsw_path,
            f'/sha256/{ipsw_sha}': ipsw_path,
            '/GoldenGateKit-macos.tar.gz': kit_tgz,
            '/guest_assemble_driver.py': driver_py,
            **sha_routes,
        }
        gta = _locate_guest_tools_agent()
        if gta is not None:
            routes['/guest-tools-agent.py'] = gta
        clt_tgz = cache_dir / 'clt.tar.gz'  # from prepare_clt.sh (Apple Command Line Tools for the Recovery VM)
        if clt_tgz.is_file():
            routes['/clt.tar.gz'] = clt_tgz

        upload_tgz = tmp / 'gg-oc.tar.gz'
        qmp_port = free_port()
        with IPSWBridgeServer(routes, upload_tgz, proxy_sha_map=proxy_map) as srv:
            py_sha = pins['third_party_downloads']['python_x86_64']['sha256'].lower()
            mem = {'/bootstrap.sh': build_bootstrap_sh(srv.port, py_sha, 'GGTARGET01', 'GGWORK01')}
            srv.httpd.memory_routes = mem  # type: ignore[attr-defined]

            serial_log = tmp / 'recovery-serial.log'
            scr_ppm = tmp / 'rec-screen.ppm'
            fw_dir = fw_code.parent
            emit_progress(28, 'ゼロドナー macOS Recovery ビルダーを起動しています…')
            qemu_cmd = [
                str(qemu_exe),
                '-L', str(fw_dir),
                '-accel', 'kvm',
                '-machine', 'q35,memory-backend=ram,max-ram-below-4g=1G',
                '-object', 'memory-backend-ram,id=ram,size=8192M',
                '-cpu', 'Haswell-noTSX,stepping=3,kvm=on,vendor=GenuineIntel,+invtsc,vmware-cpuid-freq=on,+ssse3,+sse4.2,+popcnt,+avx,+avx2,+aes,+xsave,+xsaveopt',
                '-smp', '4',
                '-global', 'ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off',
                '-global', 'ICH9-LPC.disable_s3=1',
                '-global', 'ICH9-LPC.disable_s4=1',
                '-device', f'isa-applesmc,osk={APPLE_OSK}',
                '-drive', f'if=pflash,format=raw,readonly=on,file={fw_code}',
                '-drive', f'if=pflash,format=raw,file={nvram_vars}',
                '-smbios', 'type=2',
                '-device', 'ich9-ahci,id=sata,addr=0x2',
                '-drive', f'id=recov,if=none,format=raw,snapshot=on,file={rec_img}',
                '-device', 'ide-hd,bus=sata.2,drive=recov,bootindex=1',
                '-device', 'qemu-xhci,id=xhci,addr=0x5,p2=8,p3=6',
                '-device', 'usb-kbd,id=kbd,bus=xhci.0',
                '-device', 'usb-tablet,id=tablet,bus=xhci.0',
                '-drive', f'id=ggwork,if=none,format=qcow2,file={work_qcow2}',
                '-device', 'nvme,drive=ggwork,serial=GGWORK01',
                '-drive', f'id=ggtarget,if=none,format=qcow2,file={out_disk}',
                '-device', 'nvme,drive=ggtarget,serial=GGTARGET01',
                '-netdev', 'user,id=net0',
                '-device', 'virtio-net-pci,netdev=net0',
                '-vga', 'std',
                '-display', 'none',
                '-serial', f'file:{serial_log}',
                '-vnc', ':2',
                '-qmp', f'tcp:127.0.0.1:{qmp_port},server=on,wait=off',
            ]
            qemu_stderr_log = tmp / 'recovery-qemu-stderr.log'
            with qemu_stderr_log.open('wb') as ferr:
                proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=ferr)
            try:
                qmp = None
                qmp_deadline = time.time() + 60
                while time.time() < qmp_deadline and proc.poll() is None:
                    try:
                        qmp = QmpClient('127.0.0.1', qmp_port)
                        break
                    except OSError:
                        time.sleep(0.5)
                if qmp is None:
                    tail = '\n'.join(qemu_stderr_log.read_text(encoding='utf-8', errors='replace').splitlines()[-20:])
                    raise RuntimeError(f'Zero-Donor Recovery QEMU QMP port did not open (rc={proc.poll()}): {tail}')

                try:
                    # Speed-independent readiness wait via screendump polling
                    ui_deadline = time.time() + 480
                    ui_ready = False
                    sent_lang_ret = False
                    screen_w, screen_h = 1280, 800
                    while time.time() < ui_deadline and proc.poll() is None:
                        try:
                            w, h, px = qmp.screendump(scr_ppm)
                            if ppm_has_recovery_menubar(w, h, px):
                                screen_w, screen_h = w, h
                                ui_ready = True
                                break
                            # If stuck on language selector (~bright center box without top bar) >120s, press Return
                            if not sent_lang_ret and time.time() > ui_deadline - 300:
                                qmp.send_key(['ret'])
                                sent_lang_ret = True
                        except Exception:
                            pass
                        time.sleep(3)
                    if not ui_ready:
                        raise RuntimeError('macOS Recovery UI did not become ready in time')

                    emit_progress(30, 'Recovery Terminal から自動インストーラーを起動しています…')
                    fetch_cmd = f'curl -fsSL http://10.0.2.2:{srv.port}/bootstrap.sh -o /tmp/b.sh\n'
                    run_cmd = 'bash /tmp/b.sh\n'
                    # The menubar appears before Recovery is ready for input; clicks that land too early can
                    # open Recovery's Web Browser / Help instead of Utilities > Terminal. Let it settle first.
                    time.sleep(20)
                    for attempt in range(1, 4):
                        # Dismiss any open menu/sheet left over from a previous attempt.
                        qmp.send_key(['esc'])
                        time.sleep(0.5)
                        qmp.send_key(['esc'])
                        time.sleep(0.5)
                        qmp.click_abs(242, 16, width=screen_w, height=screen_h)
                        time.sleep(1.5)
                        qmp.type_text('ter\n', hold_time_ms=35, sleep_sec=0.1)
                        time.sleep(2.5)
                        qmp.click_abs(screen_w // 2, screen_h // 2, width=screen_w, height=screen_h)
                        time.sleep(0.6)
                        qmp.type_text(fetch_cmd, hold_time_ms=35, sleep_sec=0.06)
                        time.sleep(1.5)
                        qmp.type_text(run_cmd, hold_time_ms=35, sleep_sec=0.06)
                        if srv.bridge_active.wait(timeout=30):
                            break
                        if attempt == 3:
                            print('', flush=True)
                            print('*** Automatic Terminal launch failed. Finish it by hand in VNC (localhost:5902):', flush=True)
                            print('***   1. Quit any other app (e.g. Web Browser: Cmd+Q)', flush=True)
                            print('***   2. Menu bar: Utilities > Terminal', flush=True)
                            print(f'***   3. Type: curl -fsSL http://10.0.2.2:{srv.port}/bootstrap.sh -o /tmp/b.sh && bash /tmp/b.sh', flush=True)
                            print('*** Waiting up to 20 minutes...', flush=True)
                            if srv.bridge_active.wait(timeout=1200):
                                break
                            raise RuntimeError('Recovery Terminal failed to contact host HTTP bridge after 3 attempts')
                finally:
                    qmp.close()

                # Wait for completion from guest
                # gg: default 8 h (was 2 h); GG_BUILD_HOURS overrides. Meanwhile you can re-run bash /tmp/b.sh in VNC.
                build_deadline = time.time() + 3600 * float(os.environ.get('GG_BUILD_HOURS', '8'))
                while time.time() < build_deadline and proc.poll() is None:
                    if srv.upload_received.wait(timeout=5):
                        break
                if not srv.upload_received.is_set() or not upload_tgz.is_file():
                    raise RuntimeError('Golden Gate guest assembly timed out or failed before uploading OpenCore bundle')

                emit_progress(96, '生成した OpenCore パックを展開しています…')
                unpack_oc_bundle(upload_tgz, out_oc)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
    return 0


def run_build(args: argparse.Namespace) -> int:
    pins_path = args.pins.resolve()
    pins = json.loads(pins_path.read_text(encoding='utf-8'))

    emit_progress(5, 'IPSW ファイルを検証しています…')
    ipsw_meta = validate_ipsw(args.ipsw.resolve())
    donor = None if args.zero_donor else discover_donor_vm(args.donor_vm_dir)

    out_disk = args.out_qcow2.resolve()
    out_oc = args.out_oc_dir.resolve() if args.out_oc_dir else Path(str(out_disk) + '.gg-oc')
    cache_dir = args.cache_dir.resolve()

    if args.dry_run:
        with IPSWBridgeServer({'/source.ipsw': args.ipsw.resolve()}, out_oc.parent / '.dry-upload.tgz') as srv:
            report = {
                'schema': 2,
                'dry_run': True,
                'mode': 'donor-vm' if donor else 'zero-donor-recovery',
                'ipsw': ipsw_meta,
                'donor_vm': donor['vm_dir'] if donor else None,
                'bridge_port': srv.port,
                'out_qcow2': str(out_disk),
                'out_oc_dir': str(out_oc),
            }
            print(json.dumps(report, indent=2))
        return 0

    qemu_exe, qemu_img = resolve_qemu_tools(args, donor)
    kit_tgz = args.kit.resolve() if args.kit else ensure_kit_downloaded(pins, cache_dir)
    out_disk.parent.mkdir(parents=True, exist_ok=True)
    if out_disk.exists():
        raise FileExistsError(f'Target disk already exists: {out_disk}')

    emit_progress(20, f'Golden Gate 用仮想ディスク ({args.disk_gib} GiB) を作成しています…')
    subprocess.run([str(qemu_img), 'create', '-f', 'qcow2', str(out_disk), f'{args.disk_gib}G'], check=True)

    if donor is None:
        rc = run_zero_donor_recovery_build(args, pins, qemu_exe, qemu_img, kit_tgz, out_disk, out_oc, cache_dir)
        emit_progress(100, f'完了: {out_disk}')
        return rc

    # Donor VM fast path (-snapshot) with automatic fallback to Zero-Donor Recovery
    try:
        driver_py = Path(__file__).resolve().parent / 'guest_assemble_driver.py'
        sha_routes, proxy_map = stage_host_mirror_assets(pins, cache_dir)
        ipsw_sha = pins['golden_gate']['ipsw_sha256'].lower()
        with tempfile.TemporaryDirectory(prefix='gg-builder-') as td:
            tmp = Path(td)
            upload_tgz = tmp / 'gg-oc.tar.gz'
            routes = {
                '/source.ipsw': args.ipsw.resolve(),
                f'/sha256/{ipsw_sha}': args.ipsw.resolve(),
                '/GoldenGateKit-macos.tar.gz': kit_tgz,
                '/guest_assemble_driver.py': driver_py,
                **sha_routes,
            }
            gta = _locate_guest_tools_agent()
            if gta is not None:
                routes['/guest-tools-agent.py'] = gta
            ssh_port = free_port()
            cfg = donor['config']
            guest_user = donor['guest'].get('user') or 'root'
            key_file = donor['key']
            nvram_vars = tmp / 'ovmf_vars.fd'
            shutil.copy2(cfg['firmware_vars'], nvram_vars)
            work_qcow2 = tmp / 'gg-work.qcow2'
            subprocess.run([str(qemu_img), 'create', '-f', 'qcow2', str(work_qcow2), '90G'], check=True)
            donor_stderr_log = tmp / 'donor-qemu-stderr.log'

            with IPSWBridgeServer(routes, upload_tgz, proxy_sha_map=proxy_map) as srv:
                emit_progress(30, 'ローカル macOS ビルダー環境を起動しています（元 VM は変更されません）…')
                qemu_cmd = [
                    str(qemu_exe),
                    '-L', str(Path(cfg['firmware_code']).parent),
                    '-accel', 'kvm',
                    '-machine', 'q35,memory-backend=ram,max-ram-below-4g=1G',
                    '-object', f'memory-backend-ram,id=ram,size={max(8192, int(cfg.get("memory_mib", 8192)))}M',
                    '-cpu', cfg.get('cpu', 'Haswell-noTSX'),
                    '-smp', str(max(4, int(cfg.get('cpus', 4)))),
                    '-global', 'ICH9-LPC.acpi-pci-hotplug-with-bridge-support=off',
                    '-global', 'ICH9-LPC.disable_s3=1',
                    '-global', 'ICH9-LPC.disable_s4=1',
                    '-device', f'isa-applesmc,osk={APPLE_OSK}',
                    '-drive', f'if=pflash,format=raw,readonly=on,file={cfg["firmware_code"]}',
                    '-drive', f'if=pflash,format=raw,file={nvram_vars}',
                    '-smbios', 'type=2',
                    '-device', 'ich9-ahci,id=sata,addr=0x2',
                    '-drive', f'id=opencore,if=none,format=raw,snapshot=on,file={cfg["opencore"]}',
                    '-device', 'ide-hd,bus=sata.2,drive=opencore,bootindex=1',
                    '-drive', f'id=donor,if=none,format=qcow2,snapshot=on,file={cfg.get("active_disk") or cfg["base_disk"]}',
                    '-device', 'ide-hd,bus=sata.3,drive=donor,rotation_rate=1',
                    '-drive', f'id=ggwork,if=none,format=qcow2,file={work_qcow2}',
                    '-device', 'nvme,drive=ggwork,serial=GGWORK01',
                    '-drive', f'id=ggtarget,if=none,format=qcow2,file={out_disk}',
                    '-device', 'nvme,drive=ggtarget,serial=GGTARGET01',
                    '-netdev', f'user,id=net0,hostfwd=tcp:127.0.0.1:{ssh_port}-:22',
                    '-device', 'virtio-net-pci,netdev=net0',
                    '-display', 'none',
                    '-snapshot',
                ]
                with donor_stderr_log.open('wb') as ferr:
                    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=ferr)
                try:
                    deadline = time.time() + 240
                    ssh_exe = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'OpenSSH' / 'ssh.exe'
                    null_known_hosts = 'NUL' if os.name == 'nt' else '/dev/null'
                    ssh_base = [
                        str(ssh_exe), '-o', 'StrictHostKeyChecking=no', '-o', f'UserKnownHostsFile={null_known_hosts}',
                        '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', '-p', str(ssh_port), '-i', key_file,
                        f'{guest_user}@127.0.0.1',
                    ]
                    ready = False
                    while time.time() < deadline and proc.poll() is None:
                        res = subprocess.run(ssh_base + ['echo', 'READY'], capture_output=True, text=True)
                        if res.returncode == 0 and 'READY' in res.stdout:
                            ready = True
                            break
                        time.sleep(3)
                    if not ready:
                        tail = '\n'.join(donor_stderr_log.read_text(encoding='utf-8', errors='replace').splitlines()[-20:])
                        raise RuntimeError(f'ドナー VM への SSH 接続がタイムアウトしました (rc={proc.poll()}): {tail}')

                    priv_check = subprocess.run(
                        ssh_base + ['sh -c "id -u | grep -qx 0 || sudo -n true"'],
                        capture_output=True, text=True, timeout=15,
                    )
                    if priv_check.returncode != 0:
                        raise RuntimeError(f'ドナー VM ({guest_user}) でパスワードなし sudo/root を使用できません。')

                    emit_progress(45, 'macOS 27 IPSW からディスクを構築しています…')
                    py_sha = pins['third_party_downloads']['python_x86_64']['sha256'].lower()
                    sudo_prefix = '' if guest_user == 'root' else 'sudo -n '
                    remote_cmd = (
                        f"set -e; "
                        f"PY=''; "
                        f"for cand in /usr/local/lib/hao/python/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do "
                        f"  if [ -x \"$cand\" ] && \"$cand\" -c 'import urllib.request' >/dev/null 2>&1; then PY=\"$cand\"; break; fi; "
                        f"done; "
                        f"if [ -z \"$PY\" ]; then "
                        f"  mkdir -p /tmp/gg-py && curl -fsSL http://10.0.2.2:{srv.port}/sha256/{py_sha} -o /tmp/gg-py.tgz && "
                        f"  tar -xzf /tmp/gg-py.tgz -C /tmp/gg-py --strip-components=1 && PY=/tmp/gg-py/bin/python3.12; "
                        f"fi; "
                        f"curl -fsSL http://10.0.2.2:{srv.port}/guest_assemble_driver.py -o /tmp/gg_drv.py && "
                        f"{sudo_prefix}\"$PY\" -X utf8 /tmp/gg_drv.py "
                        f"--bridge-url http://10.0.2.2:{srv.port} "
                        f"--target-serial GGTARGET01 --work-serial GGWORK01"
                    )
                    run_res = subprocess.run(ssh_base + [remote_cmd], check=False)
                    if run_res.returncode != 0 or not upload_tgz.is_file():
                        raise RuntimeError(f'macOS 27 ディスク構築に失敗しました (exit={run_res.returncode})')

                    emit_progress(95, '生成した OpenCore パックを取り出しています…')
                    unpack_oc_bundle(upload_tgz, out_oc)
                    subprocess.run(ssh_base + [f'{sudo_prefix}shutdown -h now'], check=False, capture_output=True)
                    proc.wait(timeout=45)
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=10)
    except Exception as donor_err:
        if args.donor_vm_dir is not None:
            raise
        emit_progress(21, f'ローカルドナー VM を使えないためゼロドナー Recovery ビルダーへ切り替えます ({donor_err})…')
        out_disk.unlink(missing_ok=True)
        subprocess.run([str(qemu_img), 'create', '-f', 'qcow2', str(out_disk), f'{args.disk_gib}G'], check=True)
        rc = run_zero_donor_recovery_build(args, pins, qemu_exe, qemu_img, kit_tgz, out_disk, out_oc, cache_dir)
        emit_progress(100, f'完了: {out_disk}')
        return rc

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
    p.add_argument('--disk-gib', type=int, default=100)
    p.add_argument('--donor-vm-dir', type=Path)
    p.add_argument('--zero-donor', action='store_true', help='Force clean-slate Apple Recovery builder (no local donor VM required)')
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
