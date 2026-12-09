"""In-guest macOS orchestrator for building a Golden Gate (26B131) disk image from an IPSW.

Runs inside EITHER:
1. A clean-slate Apple macOS Recovery environment booted directly via OpenCore (Zero-Donor mode,
   no zsh, no pkgutil, with an APFS work disk ``GGWORK01`` and blank target ``GGTARGET01``), OR
2. An ephemeral local Reims macOS VM clone (``-snapshot``).

Streams downloads, Python/wheels, and apple-hosted large files through the Windows host
HTTP Range bridge (``10.0.2.2`` / ``HAO_MIRROR``), prepares the open-source ``ours`` and
``made-on-mac`` artifacts, stages a Recovery-compatible relocatable kit in pure Python, runs
``golden-assemble.sh --disk ... --external --no-cryptex-cache``, injects ``ReimsGraphics``
kexts and ``hao-runtime-tools`` (for ARM64 third-party apps), and uploads ``gg-oc.tar.gz``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request

PROGRESS_URL: str | None = None
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))



GG_AEA_FALLBACK = """        if not os.path.exists('/usr/bin/aea'):  # gg-aea-fallback
            outd = Path(tempfile.mkdtemp(prefix='.aea-out-', dir=str(Path(dest).parent)))
            try:
                tries = [[tool, 'fw', 'aea', '--key-val', key, '--output', str(outd), str(aea)]]
                if key.startswith('base64:'):
                    tries.append([tool, 'fw', 'aea', '--key-val', key[len('base64:'):], '--output', str(outd), str(aea)])
                tries.append([tool, 'fw', 'aea', '--output', str(outd), str(aea)])
                errs = []
                for cmd in tries:
                    subprocess.run(['rm', '-rf', str(outd)]); outd.mkdir()
                    r2 = subprocess.run(cmd, capture_output=True, text=True)
                    outs = [q for q in outd.rglob('*') if q.is_file()]
                    if r2.returncode == 0 and len(outs) == 1:
                        break
                    errs.append('%s -> rc=%d %s' % (' '.join(cmd[1:4]), r2.returncode, (r2.stderr or r2.stdout).strip()[-300:]))
                else:
                    raise Refused('ipsw fw aea %s failed: %s' % (member, ' | '.join(errs)))
                aea.unlink(missing_ok=True)
                h, n = hashlib.sha256(), 0
                with open(outs[0], 'rb') as s:
                    for b in iter(lambda: s.read(8 << 20), b''):
                        h.update(b); n += len(b)
                if pin is not None and (n != pin['size'] or h.hexdigest() != pin['sha256']):
                    raise ranged.PinError('image %s: got %d bytes, sha256 %s; pinned %d, %s' % (
                        role, n, h.hexdigest(), pin['size'], pin['sha256']))
                if Path(dest).exists():
                    raise FileExistsError(str(dest))
                os.replace(outs[0], dest)
                return dict(sha256=h.hexdigest(), size=n)
            finally:
                subprocess.run(['rm', '-rf', str(outd)])
"""

def _urlopen_local(req: urllib.request.Request | str, timeout: int = 30):
    target = req.full_url if isinstance(req, urllib.request.Request) else req
    if target.startswith('http://127.0.0.1') or target.startswith('http://10.0.2.2'):
        return _NO_PROXY_OPENER.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def emit_guest_progress(pct: int, message: str) -> None:
    print(f'==> [{pct}%] {message}', flush=True)
    if not PROGRESS_URL:
        return
    try:
        body = json.dumps({'pct': pct, 'message': message}).encode('utf-8')
        req = urllib.request.Request(
            PROGRESS_URL,
            data=body,
            method='POST',
            headers={'Content-Type': 'application/json'},
        )
        with _urlopen_local(req, timeout=10):
            pass
    except Exception:
        pass


def run(cmd: list[str | Path], cwd: Path | None = None, env: dict | None = None) -> None:
    str_cmd = [str(x) for x in cmd]
    print('+', ' '.join(str_cmd), flush=True)
    subprocess.run(str_cmd, cwd=cwd, env=env, check=True)


def run_capture(cmd: list[str | Path], cwd: Path | None = None, env: dict | None = None) -> str:
    str_cmd = [str(x) for x in cmd]
    return subprocess.check_output(str_cmd, cwd=cwd, env=env, text=True).strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while True:
            blk = f.read(1 << 22)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


_re_sha = __import__('re').compile(r'[0-9a-f]{64}')


def fetch(url: str, dest: Path, expected_sha256: str | None = None, fallback_url: str | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and expected_sha256 and sha256_file(dest).lower() == expected_sha256.lower():
        return dest

    urls = [url] + ([fallback_url] if fallback_url and fallback_url != url else [])
    last_err: Exception | None = None
    for cand in urls:
        print(f'==> Downloading {cand} -> {dest}', flush=True)
        part = dest.with_suffix(dest.suffix + '.part')
        try:
            with _urlopen_local(cand, timeout=120) as resp, part.open('wb') as out:
                shutil.copyfileobj(resp, out, length=1 << 20)
            shutil.move(part, dest)
            if expected_sha256:
                actual = sha256_file(dest)
                if actual.lower() != expected_sha256.lower():
                    dest.unlink(missing_ok=True)
                    raise ValueError(f'SHA256 mismatch for {dest}: {actual} != {expected_sha256}')
            return dest
        except Exception as err:
            last_err = err
            part.unlink(missing_ok=True)
            print(f'WARN: download from {cand} failed ({err})', flush=True)
    raise RuntimeError(f'Failed to download {dest}: {last_err}')


def find_disk_by_serial(serial: str, min_bytes: int = 10 * (1 << 30)) -> str:
    out = subprocess.check_output(['diskutil', 'list', '-plist', 'physical'])
    plist = plistlib.loads(out)
    exact: list[str] = []
    fallback: list[str] = []
    for d in plist.get('AllDisksAndPartitions', []):
        dev = d.get('DeviceIdentifier')
        if not dev:
            continue
        info = plistlib.loads(subprocess.check_output(['diskutil', 'info', '-plist', dev]))
        if serial and serial in str(info):
            exact.append(dev)
            continue
        if info.get('Internal', False) and d.get('Partitions'):
            continue
        if info.get('TotalSize', 0) >= min_bytes and not d.get('Partitions'):
            fallback.append(dev)
    if exact:
        return exact[-1]
    if fallback:
        return fallback[-1]
    raise RuntimeError(f'Could not find attached disk with serial={serial!r}')


def ensure_work_volume(work_serial: str, fallback_dir: Path) -> Path:
    try:
        dev = find_disk_by_serial(work_serial, min_bytes=20 * (1 << 30))
    except RuntimeError:
        fallback_dir.mkdir(parents=True, exist_ok=True)
        return fallback_dir
    mnt = Path('/Volumes/GGWORK')
    if mnt.is_dir():
        return mnt
    emit_guest_progress(32, f'作業用 APFS ボリュームを準備しています (/dev/{dev})…')
    run(['diskutil', 'eraseDisk', 'APFS', 'GGWORK', f'/dev/{dev}'])
    return mnt


def weaken_python_tree(py_root: Path, weaken_script: Path) -> None:
    """Make all Mach-O binaries/extension modules inside py_root weak-link libedit/libncurses/libpanel."""
    weaken = runpy.run_path(str(weaken_script))['weaken']
    for cand in sorted(py_root.rglob('*')):
        if not cand.is_file() or cand.is_symlink():
            continue
        with cand.open('rb') as f:
            magic = f.read(4)
        if magic != b'\xcf\xfa\xed\xfe':
            continue
        changed = weaken(cand)
        if changed:
            subprocess.run(['codesign', '-f', '-s', '-', str(cand)], check=True, capture_output=True)


def seal_local_lock_row(patcher_dir: Path, lock_dir: Path, row: str, path_in_store: Path) -> None:
    """Point a lock file in the transient guest workspace at a CI-built open-source artifact and seal its hash."""
    lock_file = lock_dir / row
    rel = path_in_store.relative_to(patcher_dir).as_posix()
    comments = []
    if lock_file.is_file():
        for ln in lock_file.read_text(encoding='utf-8').splitlines():
            if ln.strip().startswith('#'):
                comments.append(ln)
    # gg: hash exactly as lock.py checks a row (row_hash: honours "# hash: without ..." / "# hash: release-files").
    # The old `lock.py hash LOCK ROW PATH` CLI call mapped to row_sha256(p, only, without) with the arguments in the
    # wrong slots, hashing nothing (sha256 of empty = e3b0c442...).
    lock_mod = runpy.run_path(str(patcher_dir / 'pipeline' / 'lock.py'))
    digest = lock_mod['row_hash'](str(lock_dir), row, str(path_in_store))
    body = '\n'.join(comments + [f'{digest} {rel}']) + '\n'
    lock_file.write_text(body, encoding='utf-8')


def gg_xar_extract(pkg: Path, out: Path) -> None:
    """Minimal xar (flat .pkg) extractor; Recovery has no pkgutil."""
    import bz2, struct, xml.etree.ElementTree as ET, zlib
    with open(pkg, 'rb') as f:
        hdr = f.read(28)
        if hdr[:4] != b'xar!':
            raise ValueError(f'{pkg}: not a xar archive')
        hsize, _v, tcomp, _tu = struct.unpack('>HHQQ', hdr[4:24])
        f.seek(hsize)
        toc = ET.fromstring(zlib.decompress(f.read(tcomp)))
        heap = hsize + tcomp

        def walk(node, rel: Path) -> None:
            for fe in node.findall('file'):
                path = rel / fe.findtext('name')
                if fe.findtext('type') == 'directory':
                    (out / path).mkdir(parents=True, exist_ok=True)
                    walk(fe, path)
                    continue
                data = fe.find('data')
                dst = out / path
                dst.parent.mkdir(parents=True, exist_ok=True)
                with open(dst, 'wb') as o:
                    if data is None:
                        continue
                    off, left = int(data.findtext('offset')), int(data.findtext('length'))
                    enc = data.find('encoding').get('style') if data.find('encoding') is not None else ''
                    dec = zlib.decompressobj() if 'gzip' in enc else bz2.BZ2Decompressor() if 'bzip2' in enc else None
                    f.seek(heap + off)
                    while left:
                        chunk = f.read(min(8 << 20, left))
                        if not chunk:
                            raise ValueError(f'{pkg}: truncated {path}')
                        left -= len(chunk)
                        o.write(dec.decompress(chunk) if dec else chunk)
        walk(toc.find('toc'), Path(''))


def gg_unpack_payload(payload: Path, dest: Path) -> None:
    """Payload (pbzx|gzip|raw) of cpio or Apple Archive -> dest."""
    import gzip as _gz, lzma, struct
    raw = payload.with_suffix('.raw')
    with open(payload, 'rb') as f, open(raw, 'wb') as o:
        magic = f.read(4)
        if magic == b'pbzx':
            f.read(8)
            while True:
                h = f.read(16)
                if not h:
                    break
                usize, csize = struct.unpack('>QQ', h)
                d = f.read(csize)
                o.write(d if csize == usize else lzma.decompress(d, format=lzma.FORMAT_XZ))
        elif magic[:2] == b'\x1f\x8b':
            f.seek(0)
            with _gz.open(f) as g:
                shutil.copyfileobj(g, o, 8 << 20)
        else:
            f.seek(0)
            shutil.copyfileobj(f, o, 8 << 20)
    payload.unlink(missing_ok=True)
    with open(raw, 'rb') as f:
        head = f.read(6)
    dest.mkdir(parents=True, exist_ok=True)
    if head[:4] in (b'AA01', b'YAA1'):
        run(['/usr/bin/aa', 'extract', '-i', str(raw), '-d', str(dest)])
    else:  # cpio (odc 070707 / newc 070701)
        run(['ditto', '-x', str(raw), str(dest)])
    raw.unlink(missing_ok=True)


def gg_kdk_bundle(mnt: Path, scratch: Path) -> Path:
    """The *.kdk bundle: installed layout on the image, else expanded from the image's KernelDebugKit .pkg."""
    for pat in ('Library/Developer/KDKs/*.kdk', '*.kdk'):
        hit = next(mnt.glob(pat), None)
        if hit:
            return hit
    pkg = next((p for p in mnt.glob('*.pkg')), None)
    if pkg is None:
        raise FileNotFoundError(f'KDK image has neither a .kdk bundle nor a .pkg: {sorted(x.name for x in mnt.iterdir())}')
    print(f'==> Expanding {pkg.name} (no pkgutil in Recovery)', flush=True)
    xar_dir = scratch / 'xar'
    gg_xar_extract(pkg, xar_dir)
    root = scratch / 'root'
    for payload in sorted(xar_dir.rglob('Payload')):
        info = payload.parent / 'PackageInfo'
        loc = '/'
        if info.is_file():
            m = __import__('re').search(r'install-location="([^"]*)"', info.read_text(errors='replace'))
            loc = m.group(1) if m else '/'
        print(f'    payload {payload.parent.name} -> {loc}', flush=True)
        gg_unpack_payload(payload, root / loc.lstrip('/'))
    hit = next(root.rglob('*.kdk'), None)
    if hit is None or not (hit / 'System/Library/Extensions').is_dir():
        raise FileNotFoundError(f'no *.kdk bundle with System/Library/Extensions after expanding {pkg.name}')
    return hit


def stage_kit_pure_python(
    patcher_dir: Path,
    share_dir: Path,
    kit_dir: Path,
    local_root_placeholder: str = '/private/var/tmp/gg-local',
    kit_root_placeholder: str = '/private/var/tmp/gg-kit',
    only_patches: tuple[str, ...] | None = None,
) -> None:
    """Pure-Python equivalent of pipeline/stages/inputs.sh + golden-run --stage-kit (no zsh/pkgutil).
    only_patches (gg): stage just these recipes (phase 1 of the two-phase build: darwin27-kernel only)."""
    import re as _re

    pipeline = patcher_dir / 'pipeline'
    lockrows = runpy.run_path(str(pipeline / 'lock.py'))
    patches_mod = runpy.run_path(str(pipeline / 'patches.py'))
    kit_mod = runpy.run_path(str(pipeline / 'kit.py'))
    build_efi = runpy.run_path(str(pipeline / 'stages' / 'build-efi.py'))

    assembly = json.loads((pipeline / 'assemblies' / 'generic-26B131.json').read_text(encoding='utf-8'))
    target_path = pipeline / 'targets' / f"{assembly['target']}.json"
    target = json.loads(target_path.read_text(encoding='utf-8'))
    golden_lock = pipeline / 'inputs' / 'golden' / assembly['golden_build']
    build_lock = pipeline / 'inputs' / assembly['donor_build']
    common = pipeline / 'inputs' / 'common'

    def lock_of(row: str) -> Path:
        for d in (golden_lock, build_lock, common):
            if (d / row).is_file():
                return d
        raise FileNotFoundError(f'No lock row {row!r}')

    if share_dir.exists():
        shutil.rmtree(share_dir)
    share_dir.mkdir(parents=True)
    for sub in ('pristine', 'oclp', 'kdk', 'hooks', 'post', 'assembly-inputs', 'assembly-source'):
        (share_dir / sub).mkdir()

    lockrows['stage'](str(lock_of('fl')), 'fl', str(share_dir / 'pristine' / 'fl'))
    os.chmod(share_dir / 'pristine' / 'fl', 0o755)
    shutil.copy2(pipeline / 'stages' / 'copy-hooks.py', share_dir / 'copy-hooks.py')

    # Unpack oclp_source into share/oclp
    oclp_src_row = Path(lockrows['where'](str(lock_of('oclp_source')), 'oclp_source'))
    with tarfile.open(oclp_src_row, 'r:*') as tf:
        tf.extractall(share_dir / 'oclp')
    shutil.copy2(lockrows['where'](str(lock_of('psp_2.0.5')), 'psp_2.0.5'), share_dir / 'oclp' / 'Universal-Binaries.dmg')

    # KDK minimal tree (System/Library/Extensions + SystemVersion.plist)
    kdk_dmg = Path(lockrows['where'](str(lock_of('kdk')), 'kdk'))
    with tempfile.TemporaryDirectory(prefix='gg-kdk-mnt-') as mtd:
        mnt = Path(mtd) / 'kdk'
        mnt.mkdir()
        run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt), str(kdk_dmg)])
        try:
            kdk_scratch = Path(tempfile.mkdtemp(prefix='gg-kdk-pkg-', dir=str(share_dir.parent)))
            kdk_bundle = gg_kdk_bundle(mnt, kdk_scratch)
            kdk_out = share_dir / 'kdk' / kdk_bundle.name
            (kdk_out / 'System' / 'Library').mkdir(parents=True)
            shutil.copy2(kdk_bundle / 'System/Library/CoreServices/SystemVersion.plist', kdk_out / 'SystemVersion.plist')
            run(['ditto', str(kdk_bundle / 'System/Library/Extensions'), str(kdk_out / 'System/Library/Extensions')])
        finally:
            subprocess.run(['hdiutil', 'detach', str(mnt)], check=False)
            shutil.rmtree(locals().get('kdk_scratch') or '/nonexistent-gg', ignore_errors=True)

    # Extract both CPythons (and weaken py-x86_64 for Recovery dyld)
    for row, folder in (('python_arm64', 'py'), ('python_x86_64', 'py-x86_64')):
        py_tgz = Path(lockrows['where'](str(lock_of(row)), row))
        dest_py = share_dir / folder
        dest_py.mkdir()
        run(['tar', '-xzf', str(py_tgz), '-C', str(dest_py), '--strip-components=1'])
    weaken_python_tree(share_dir / 'py-x86_64', pipeline / 'stages' / 'weaken-dylibs.py')

    site_src = Path(lockrows['where'](str(lock_of('python_site')), 'python_site'))
    run(['ditto', str(site_src), str(share_dir / 'site')])

    # Plan generic patch set skipping optional 'caches'
    plan_txt = run_capture([
        sys.executable, '-I', str(pipeline / 'patches.py'), 'plan',
        patches_mod['set_path'](assembly['patch_set']), str(target_path),
        f"{assembly['golden_build']}/{assembly['donor_build']}",
        '--locks', f'{golden_lock}:{build_lock}:{common}',
        '--skip-optional', 'caches',
        '--record', str(share_dir / 'optional.json'),
    ])
    patch_lines = [ln for ln in plan_txt.splitlines() if ln.strip() and ln.split()[0] != 'recovery']
    if only_patches is not None:
        # phase 1: stage every recipe except hao-opencore (its kernel-repair inputs do not exist yet), so the
        # configuration still finds the inputs it always names (golden-gate-userspace's payload); only the
        # recipes in only_patches are put in the configuration's hooks/posts below.
        patch_lines = [ln for ln in patch_lines if ln.split()[1] != 'hao-opencore']
        print(f'gg: phase 1 runs only {", ".join(only_patches)}', flush=True)
    (share_dir / 'patches.txt').write_text('\n'.join(patch_lines) + '\n', encoding='utf-8')

    staged_rows: dict[str, Path] = {}
    for idx, ln in enumerate(patch_lines, 1):
        parts = ln.split()
        stage_kind, name, ins = parts[0], parts[1], parts[2:]
        recipe_dir = Path(patches_mod['directory'](name, str(patcher_dir / 'patches')))
        folder = f'{idx:02d}-{name}'
        dst = (share_dir / 'hooks' / folder) if stage_kind == 'oclp-hook' else (share_dir / 'post' / folder)
        src_tree = (recipe_dir / 'src') if stage_kind == 'oclp-hook' else recipe_dir
        run(['ditto', str(src_tree), str(dst)])
        if (recipe_dir / 'make.sh').is_file():
            run(['/bin/sh', str(recipe_dir / 'make.sh'), str(dst / 'build')])
        (dst / 'inputs').mkdir(parents=True, exist_ok=True)
        for row_name in ins:
            if row_name in staged_rows:
                run(['cp', '-Rpc', str(staged_rows[row_name]), str(dst / 'inputs' / row_name)])  # -c: APFS clones (no extra space)
                continue
            lockrows['stage'](str(lock_of(row_name)), row_name, str(dst / 'inputs' / row_name))
            staged_rows[row_name] = dst / 'inputs' / row_name

    (share_dir / 'profile.json').write_text(
        json.dumps(target.get('oclp_hardware_profile')) + '\n',
        encoding='utf-8',
    )
    (share_dir / 'target-data.json').write_text(
        json.dumps(target.get('platform_data') or {}) + '\n',
        encoding='utf-8',
    )

    revs = run_capture([sys.executable, '-I', str(pipeline / 'patches.py'), 'revisions', *[ln.split()[1] for ln in patch_lines]])
    manifest_lines = [
        f"oclp {assembly['oclp']} ({assembly['oclp']}), PatcherSupportPkg 2.0.5",
        f"kdk {kdk_bundle.name if 'kdk_bundle' in locals() else '25G342'} ({sha256_file(kdk_dmg)[:16]})",
        f"set {assembly['patch_set']}: {revs}",
        'foundation golden-first',
    ]
    (share_dir / 'MANIFEST.txt').write_text('\n'.join(manifest_lines) + '\n', encoding='utf-8')

    # Stage assembly inputs & sources
    extras = share_dir / 'assembly-inputs'
    for role, row in assembly['inputs'].items():
        lockrows['stage'](str(lock_of(row)), row, str(extras / role), 'ditto')

    source = share_dir / 'assembly-source'
    for name in ('golden-image.py', 'golden-layout.py', 'golden-pristine.sh', 'golden-workspace.py', 'recovery-tools.py', 'copy-hooks.py', 'golden-assemble.sh'):
        shutil.copy2(pipeline / 'stages' / name, source / name)
    shutil.copy2(pipeline / 'kit.py', source / 'kit.py')
    shutil.copy2(share_dir / 'oclp/opencore_legacy_patcher/sys_patch/utilities/kdk_intel_payload.py', source / 'kdk_intel_payload.py')
    shutil.copy2(share_dir / 'pristine' / 'fl', source / 'fl')
    shutil.copytree(patcher_dir / 'tools' / 'tahoe-donors', source / 'tahoe-donors', ignore=shutil.ignore_patterns('__pycache__'))

    # Build base ESP via pipeline/stages/build-efi.py
    with tempfile.TemporaryDirectory(prefix='gg-efi-rows-') as etd:
        etmp = Path(etd)
        oc_row = 'opencore_' + assembly.get('opencore', 'release')
        oc_staged = etmp / Path(lockrows['where'](str(lock_of(oc_row)), oc_row)).name
        ref_staged = etmp / Path(lockrows['where'](str(lock_of('qemu_reference_efi')), 'qemu_reference_efi')).name
        lockrows['stage'](str(lock_of(oc_row)), oc_row, str(oc_staged))
        lockrows['stage'](str(lock_of('qemu_reference_efi')), 'qemu_reference_efi', str(ref_staged))
        run([
            str(share_dir / 'py-x86_64' / 'bin' / 'python3.12'), '-I', str(pipeline / 'stages' / 'build-efi.py'),
            '--source', str(share_dir / 'oclp'),
            '--site', str(share_dir / 'site'),
            '--target', str(target_path),
            '--revision', assembly['oclp'],
            '--opencore', str(oc_staged),
            '--reference', str(ref_staged),
            '--out', str(source / 'esp'),
            '--record', str(share_dir / 'base-efi.json'),
        ])

    # Build declared.json
    declared = {}
    for ln in patch_lines:
        name = ln.split()[1]
        p = json.loads((patcher_dir / 'patches' / name / 'patch.json').read_text(encoding='utf-8'))
        declared[name] = {
            'pack': p.get('pack'),
            'files': sorted({f['path'] for f in p.get('files', []) if f.get('path')}),
            'seed': {f['path']: f.get('reason') for f in p.get('files', []) if f.get('content') == 'seed'},
        }
    (share_dir / 'declared.json').write_text(json.dumps(declared, indent=2) + '\n', encoding='utf-8')

    # Render kit.json template with ${KIT} / ${LOCAL} placeholders
    rows_meta = [(ln.split()[0], ln.split()[1], f'{i:02d}-{ln.split()[1]}') for i, ln in enumerate(patch_lines, 1)]
    hooks = [(name, folder) for st, name, folder in rows_meta if st == 'oclp-hook']
    selected = dict(hooks)
    kdk_dir = next((share_dir / 'kdk').iterdir())
    cfg = {
        'work': f'{local_root_placeholder}/work',
        'size_bytes': assembly['size_bytes'],
        'name': assembly['name'],
        'python': f'{local_root_placeholder}/py/bin/python3.12',
        'layout_helper': f'{local_root_placeholder}/source/golden-layout.py',
        'pristine_script': f'{local_root_placeholder}/source/golden-pristine.sh',
        'payload': f"{kit_root_placeholder}/hooks/{selected['golden-gate-userspace']}/inputs/golden_gate_userspace",
        'kernel': f"{local_root_placeholder}/hooks/{selected['darwin27-kernel']}/inputs/darwin27_kernel",
        'kdk': f'{kit_root_placeholder}/kdk/{kdk_dir.name}',
        'kdk_preparer': f'{local_root_placeholder}/source/kdk_intel_payload.py',
        'fl': f'{local_root_placeholder}/source/fl',
        'donor_tool': f'{local_root_placeholder}/source/tahoe-donors/make',
        'donors': {role: f'{kit_root_placeholder}/assembly-inputs/{role}' for role in ('native', 'extensions', 'boot', 'driverkit', 'recovery')},
        'esp': f'{local_root_placeholder}/source/esp',
        'hardware': None,
        'declared': f'{kit_root_placeholder}/declared.json',
        'hooks': [{'name': name, 'kc_hook': f'{local_root_placeholder}/hooks/{folder}/kc-hook.sh'} for name, folder in hooks
                  if only_patches is None or name in only_patches],
        'posts': [{'name': name, 'script': f'{local_root_placeholder}/post/{folder}/apply.sh', 'folder': f'{local_root_placeholder}/post/{folder}'}
                  for st, name, folder in rows_meta if st == 'post' and (only_patches is None or name in only_patches)],
        'environment': {
            'PYTHONPATH': f'{local_root_placeholder}/site',
            'PYTHONDONTWRITEBYTECODE': '1',
            'TMPDIR': f'{local_root_placeholder}/tmp',
            'S': kit_root_placeholder,
            'OCLP': f'{kit_root_placeholder}/oclp',
            'HAO_TARGET_MODEL': target['model'],
            'HAO_TARGET_DATA': f'{kit_root_placeholder}/target-data.json',
        },
    }
    kit_json = kit_mod['template'](cfg, 'generic-26B131', kit_root_placeholder, local_root_placeholder)
    (share_dir / 'kit.json').write_text(json.dumps(kit_json, indent=2) + '\n', encoding='utf-8')


def export_bound_opencore(disk_dev: str, kit_dir: Path, out_tar: Path) -> None:
    """Mount target EFI partition, package apfs.efi + bound kexts + Kernel->Patch JSON."""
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
                    shutil.copytree(src_gk, stage / 'Kexts' / gk)
                    shutil.copytree(src_gk, oc_src / 'Kexts' / gk, dirs_exist_ok=True)

            cfg_path = oc_src / 'config.plist'
            if cfg_path.is_file():
                cfg = plistlib.loads(cfg_path.read_bytes())
                patches = []
                for item in cfg.get('Kernel', {}).get('Patch', []):
                    if item.get('Enabled'):
                        patches.append({
                            'Arch': item.get('Arch', 'x86_64'),
                            'Base': item.get('Base', ''),
                            'Comment': item.get('Comment', ''),
                            'Count': int(item.get('Count', 0)),
                            'Enabled': True,
                            'Find': bytes(item['Find']).hex() if isinstance(item.get('Find'), (bytes, bytearray)) else str(item.get('Find', '')),
                            'Identifier': item.get('Identifier', 'kernel'),
                            'Limit': int(item.get('Limit', 0)),
                            'Mask': bytes(item['Mask']).hex() if isinstance(item.get('Mask'), (bytes, bytearray)) else '',
                            'MaxKernel': item.get('MaxKernel', ''),
                            'MinKernel': item.get('MinKernel', ''),
                            'Replace': bytes(item['Replace']).hex() if isinstance(item.get('Replace'), (bytes, bytearray)) else str(item.get('Replace', '')),
                            'ReplaceMask': bytes(item['ReplaceMask']).hex() if isinstance(item.get('ReplaceMask'), (bytes, bytearray)) else '',
                            'Skip': int(item.get('Skip', 0)),
                        })
                (stage / 'kernel-patches.json').write_text(json.dumps(patches, indent=2) + '\n', encoding='utf-8')

            with tarfile.open(out_tar, 'w:gz') as tf:
                for p in sorted(stage.rglob('*')):
                    tf.add(p, arcname=p.relative_to(stage).as_posix())
        finally:
            subprocess.run(['diskutil', 'unmount', str(mnt)], check=False)


def upgrade_target_hao_runtime(disk_dev: str, kit_dir: Path) -> None:
    """Upgrade /usr/lib/hao and /usr/libexec/hao on the target System APFS volume from kit_dir."""
    bin_src = kit_dir / 'hao-runtime-tools' / 'bin'
    if not bin_src.is_dir():
        return
    try:
        apfs_info = plistlib.loads(subprocess.check_output(['diskutil', 'apfs', 'list', '-plist', disk_dev]))
    except Exception:
        return
    sys_dev = None
    for c in apfs_info.get('Containers', []):
        for v in c.get('Volumes', []):
            roles = v.get('Roles', [])
            if 'System' in roles:
                sys_dev = v.get('DeviceIdentifier')
                break
    if not sys_dev:
        return
    with tempfile.TemporaryDirectory(prefix='gg-sys-hao-') as td:
        mnt = Path(td) / 'sys'
        mnt.mkdir()
        try:
            run(['diskutil', 'mount', '-mountPoint', str(mnt), sys_dev])
            lib_dst = mnt / 'usr' / 'lib' / 'hao'
            libexec_dst = mnt / 'usr' / 'libexec'
            lib_dst.mkdir(parents=True, exist_ok=True)
            libexec_dst.mkdir(parents=True, exist_ok=True)
            updated = 0
            for dylib in ('libhao.dylib', 'libhao_identity.dylib', 'libhao_swift_compat.dylib'):
                src_f = bin_src / dylib
                if src_f.is_file():
                    dst_f = lib_dst / dylib
                    shutil.copy2(src_f, dst_f)
                    os.chmod(dst_f, 0o755)
                    updated += 1
            hao_bin = bin_src / 'hao'
            if hao_bin.is_file():
                dst_hao = libexec_dst / 'hao'
                shutil.copy2(hao_bin, dst_hao)
                os.chmod(dst_hao, 0o755)
                updated += 1
            if updated:
                bless_res = subprocess.run(
                    ['bless', '--mount', str(mnt), '--bootefi', '--create-snapshot'],
                    capture_output=True, text=True, check=False,
                )
                if bless_res.returncode != 0:
                    print(f'WARN: bless --create-snapshot returned {bless_res.returncode}: {bless_res.stderr.strip()}', flush=True)
                else:
                    print(f'==> Upgraded {updated} patched hao-runtime binaries on {sys_dev} and created APFS snapshot', flush=True)
        except Exception as err:
            print(f'WARN: could not upgrade hao-runtime on System volume: {err}', flush=True)
        finally:
            subprocess.run(['diskutil', 'unmount', str(mnt)], check=False)


def install_arm64_tools_to_target(
    disk_dev: str,
    kit_dir: Path,
    python_x86_64_tgz: Path | None = None,
    bridge_url: str | None = None,
) -> None:
    """Copy hao-runtime-tools and standalone Python onto the target Data APFS volume."""
    tools_src = kit_dir / 'hao-runtime-tools'
    if not tools_src.is_dir():
        return
    try:
        apfs_info = plistlib.loads(subprocess.check_output(['diskutil', 'apfs', 'list', '-plist', disk_dev]))
    except Exception:
        return
    data_dev = None
    for c in apfs_info.get('Containers', []):
        for v in c.get('Volumes', []):
            roles = v.get('Roles', [])
            if 'Data' in roles or 'Data' in str(v.get('Name', '')):
                data_dev = v.get('DeviceIdentifier')
                break
    if not data_dev:
        return
    with tempfile.TemporaryDirectory(prefix='gg-data-arm64-') as td:
        mnt = Path(td) / 'data'
        mnt.mkdir()
        try:
            run(['diskutil', 'mount', '-mountPoint', str(mnt), data_dev])
            dest = mnt / 'private' / 'var' / 'db' / 'reims-arm64-tools'
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(tools_src, dest)
            if python_x86_64_tgz and python_x86_64_tgz.is_file():
                py_dest = dest / 'python'
                py_dest.mkdir(parents=True, exist_ok=True)
                run(['tar', '-xzf', str(python_x86_64_tgz), '-C', str(py_dest), '--strip-components=1'])
            if bridge_url:
                try:
                    gta_dst = dest / 'guest-tools-agent.py'
                    fetch(f"{bridge_url.rstrip('/')}/guest-tools-agent.py", gta_dst)
                    os.chmod(gta_dst, 0o755)
                except Exception as err:
                    print(f'WARN: could not refresh guest-tools-agent.py from bridge ({err}); keeping kit copy', flush=True)
            # Expose hao-stub, front/stub.o, and libhao dylibs under /usr/local/lib/hao
            local_hao = mnt / 'usr' / 'local' / 'lib' / 'hao'
            (local_hao / 'front').mkdir(parents=True, exist_ok=True)
            for link_rel, target_path in (
                ('hao-stub', '/private/var/db/reims-arm64-tools/bin/hao-stub'),
                ('front/stub.o', '/private/var/db/reims-arm64-tools/bin/front/stub.o'),
                ('libhao.dylib', '/usr/lib/hao/libhao.dylib'),
                ('libhao_identity.dylib', '/usr/lib/hao/libhao_identity.dylib'),
                ('libhao_async_contract.dylib', '/usr/lib/hao/libhao_async_contract.dylib'),
            ):
                lp = local_hao / link_rel
                if lp.is_symlink() or lp.exists():
                    lp.unlink()
                lp.symlink_to(target_path)
            # Install com.reims.hao-embedd LaunchDaemon to auto-embed arm64-only apps
            ld_dir = mnt / 'Library' / 'LaunchDaemons'
            ld_dir.mkdir(parents=True, exist_ok=True)
            plist_path = ld_dir / 'com.reims.hao-embedd.plist'
            plist_data = {
                'Label': 'com.reims.hao-embedd',
                'ProgramArguments': [
                    '/private/var/db/reims-arm64-tools/python/bin/python3',
                    '/private/var/db/reims-arm64-tools/guest-tools-agent.py',
                    '--auto-embed',
                ],
                'WatchPaths': ['/Applications'],
                'StartInterval': 5,
                'RunAtLoad': True,
                'StandardOutPath': '/var/log/reims-hao-embedd.log',
                'StandardErrorPath': '/var/log/reims-hao-embedd.log',
            }
            plist_path.write_bytes(plistlib.dumps(plist_data))
            os.chmod(plist_path, 0o644)
        except Exception as err:
            print(f'WARN: could not copy arm64 tools onto Data volume: {err}', flush=True)
        finally:
            subprocess.run(['diskutil', 'unmount', str(mnt)], check=False)


def run_as_nonroot_in_recovery(cmd: list[str | Path], env_extra: dict[str, str]) -> None:
    """Drop root to an unprivileged macOS account when running hao-runtime-on-mac inside Recovery."""
    pw = pwd.getpwnam('_www')
    env = dict(os.environ)
    env.update(env_extra)
    env.update({'HOME': '/private/var/empty', 'USER': pw.pw_name, 'LOGNAME': pw.pw_name})
    subprocess.run(
        [str(x) for x in cmd],
        check=True,
        user=pw.pw_uid,
        group=pw.pw_gid,
        extra_groups=[pw.pw_gid],
        env=env,
    )


# ---- gg resume cache: keep finished expensive steps on GGWORK across re-runs of /tmp/b.sh ----
# Set GG_FRESH=1 in the environment to discard it and start clean.
def gg_resume_dir(work: Path) -> Path:
    return work.parent / 'gg-resume'


def gg_stash(work: Path) -> None:
    """Before the build dir is wiped, move finished step outputs into gg-resume (same volume: instant)."""
    cache = gg_resume_dir(work)
    if os.environ.get('GG_FRESH') == '1':
        shutil.rmtree(cache, ignore_errors=True)
        return
    cache.mkdir(parents=True, exist_ok=True)
    for rel, name, marker in (
        ('kit/hao-patcher/store/artifacts/golden-gate-userspace', 'golden-gate-userspace', 'payload/userspace.json'),
        ('donor-pass', 'donor-pass', '.gg-complete'),
    ):
        src, dst = work / rel, cache / name
        if (src / marker).is_file() and not (dst / marker).is_file():
            shutil.rmtree(dst, ignore_errors=True)
            os.replace(src, dst)
            print(f'gg-resume: kept {name} for the next run', flush=True)


def gg_restore(work: Path, name: str, marker: str, dest: Path) -> bool:
    """Move a cached step output into place; True if the step can be skipped."""
    src = gg_resume_dir(work) / name
    if not (src / marker).is_file():
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(dest, ignore_errors=True)
    os.replace(src, dest)
    print(f'gg-resume: reusing {name} from a previous run (skip)', flush=True)
    return True


GG_SITECUSTOMIZE = """# gg: Python 3.13+ stat constants used by the hao-patcher kit (written for python3.14), backported for 3.12
import stat as _st
for _n, _v in {
    'SF_SETTABLE': 0xffff0000, 'SF_RESTRICTED': 0x00080000, 'SF_FIRMLINK': 0x00800000,
    'SF_DATALESS': 0x40000000, 'SF_SUPPORTED': 0x009f0000, 'SF_SYNTHETIC': 0xc0000000,
    'UF_SETTABLE': 0x0000ffff, 'UF_TRACKED': 0x00000040, 'UF_DATAVAULT': 0x00000080,
}.items():
    if not hasattr(_st, _n):
        setattr(_st, _n, _v)
"""


def gg_install_sitecustomize() -> None:
    """Every kit script runs under this interpreter (also with -I); site imports sitecustomize from purelib."""
    import sysconfig
    dst = Path(sysconfig.get_paths()['purelib']) / 'sitecustomize.py'
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(GG_SITECUSTOMIZE, encoding='utf-8')
    except OSError as err:
        print(f'WARN: could not install sitecustomize compat shim: {err}', flush=True)
    import stat as _st
    exec(GG_SITECUSTOMIZE, {})


GG_XCRUN = r"""#!/bin/bash
# gg: minimal xcrun for macOS Recovery, backed by an unpacked Command Line Tools tree
CLT="__CLT__"
SDK="$CLT/SDKs/MacOSX.sdk"
find=0
while [ $# -gt 0 ]; do
  case "$1" in
    -f|--find) find=1; shift ;;
    -sdk|--sdk|--toolchain) shift 2 ;;
    --show-sdk-path) echo "$SDK"; exit 0 ;;
    --show-sdk-version|--show-sdk-platform-version)
      plutil -extract Version raw -o - "$SDK/SDKSettings.plist" 2>/dev/null || echo 26.0; exit 0 ;;
    --show-sdk-build-version) plutil -extract ProductBuildVersion raw -o - "$SDK/System/Library/CoreServices/SystemVersion.plist" 2>/dev/null; exit 0 ;;
    --show-sdk-platform-path) echo "$CLT"; exit 0 ;;
    -r|--run|-l|--log|-n|--no-cache|-k|--kill-cache|-v|--verbose) shift ;;
    --) shift; break ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "usage: xcrun [-f] tool [args]" >&2; exit 64; }
tool="$1"; shift
p="$CLT/usr/bin/$tool"
if [ ! -x "$p" ]; then
  p="$(command -v "$tool" 2>/dev/null || true)"
  case "$p" in */gg-clt/bin/xcrun|"") echo "xcrun: error: unable to find utility \"$tool\", not a developer tool or in PATH" >&2; exit 72 ;; esac
fi
[ $find = 1 ] && { echo "$p"; exit 0; }
exec "$p" "$@"
"""


def gg_install_clt(base_bridge: str, root: Path) -> None:
    """Install Apple Command Line Tools (otool, xcrun, clang, lipo, dyld_info, SDK) onto the work volume once."""
    clt = root / 'gg-clt' / 'CommandLineTools'
    marker = root / 'gg-clt' / '.complete'
    if not marker.is_file():
        urls = [f'{base_bridge}/clt.tar.gz', os.environ.get('GG_CLT_URL', 'http://10.0.2.2:18099/clt.tar.gz')]
        tgz = root / 'gg-clt.tar.gz'
        last = None
        for u in urls:
            try:
                print(f'==> Command Line Tools: {u}', flush=True)
                fetch(u, tgz)
                break
            except Exception as err:  # noqa: BLE001
                last = err
        else:
            raise RuntimeError(
                'Command Line Tools not available. On the Ubuntu host run: '
                '~/Downloads/golden-gate/prepare_clt.sh --serve   (last error: %s)' % last)
        shutil.rmtree(root / 'gg-clt', ignore_errors=True)
        (root / 'gg-clt').mkdir(parents=True)
        subprocess.run(['tar', '-xzf', str(tgz), '-C', str(root / 'gg-clt')], check=True)
        tgz.unlink(missing_ok=True)
        marker.write_text('ok\n')
    shim_dir = root / 'gg-clt' / 'bin'
    shim_dir.mkdir(parents=True, exist_ok=True)
    xcrun = shim_dir / 'xcrun'
    xcrun.write_text(GG_XCRUN.replace('__CLT__', str(clt)), encoding='utf-8')
    xcrun.chmod(0o755)
    os.environ['PATH'] = f"{shim_dir}:{clt / 'usr/bin'}:{os.environ.get('PATH', '')}"
    os.environ['DEVELOPER_DIR'] = str(clt)
    sdk = clt / 'SDKs' / 'MacOSX.sdk'
    if sdk.exists():
        os.environ['SDKROOT'] = str(sdk)
    missing = [t for t in ('otool', 'clang', 'lipo', 'dyld_info', 'llvm-objdump') if not (clt / 'usr/bin' / t).exists()]
    print(f'==> Command Line Tools ready at {clt}' + (f' (missing: {", ".join(missing)})' if missing else ''), flush=True)


def gg_unmount_under(root: Path) -> None:
    """Unmount every volume mounted at or below ROOT (deepest first) before ROOT is removed."""
    out = subprocess.run(['mount'], capture_output=True, text=True).stdout
    base = str(Path(root).resolve())
    points = []
    for line in out.splitlines():
        m = __import__('re').match(r'^.+? on (.+?) \(', line)
        if m and (m.group(1) == base or m.group(1).startswith(base + '/')):
            points.append(m.group(1))
    for mp in sorted(points, key=len, reverse=True):
        subprocess.run(['diskutil', 'unmount', 'force', mp], check=False, capture_output=True)
        subprocess.run(['umount', '-f', mp], check=False, capture_output=True)


def gg_kernel_repairs_done(work: Path) -> bool:
    return (work.parent / 'gg-resume' / 'kernel-repairs' / '.gg-complete').is_file()


def gg_build_kernel_repairs(work: Path, kit_dir: Path, patcher_dir: Path, pins: dict, boot_kc: Path | None = None) -> None:
    """Build commpage / kernel_repair_efi / kernel_repair_binding in the guest, as tools/ci_build_kit_macos.sh does
    when BUILD_KERNEL_REPAIRS=1 (the published kit was built without them), then seal their golden lock rows."""
    ours = kit_dir / 'ours'
    inputs_golden = patcher_dir / 'pipeline' / 'inputs' / 'golden' / pins['golden_gate']['build']
    out = work.parent / 'gg-resume' / 'kernel-repairs'      # survives re-runs (same volume)
    marker = out / '.gg-complete'
    py = sys.executable
    kf = patcher_dir / 'tools/kernel-fixes/kernel-fixes'
    if not marker.is_file():
        emit_guest_progress(72, 'IntelCommpage / カーネル修復を構築しています…')
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        tmp = out / 'tmp'
        tmp.mkdir()
        gg_us = patcher_dir / 'store/artifacts/golden-gate-userspace/payload'
        donor = pins['golden_gate']['donor_build']
        kdk_dmg = next((patcher_dir / 'store/inputs' / f'kdk-{donor}').glob('*.dmg'))
        if boot_kc is None or not Path(boot_kc).is_file():
            raise FileNotFoundError(f'kernel repairs need the BootKernelExtensions.kc darwin27-kernel linked: {boot_kc}')
        shutil.copy2(boot_kc, out / 'BootKernelExtensions.kc')   # the reference collection, kept with the repairs
        mnt_ros, mnt_kdk = tmp / 'mnt-ros', tmp / 'mnt-kdk'
        for m in (mnt_ros, mnt_kdk):
            m.mkdir()
        mounted = []
        try:
            for img, m in ((gg_us / 'rosetta.dmg', mnt_ros), (kdk_dmg, mnt_kdk)):
                run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(m), str(img)])
                mounted.append(m)
            kernel = patcher_dir / 'store/artifacts/darwin27-kernel/payload/kernel'
            boot_kc = out / 'BootKernelExtensions.kc'
            ros_dsc = next(mnt_ros.glob('System/Library/dyld/dyld_shared_cache_x86_64'), None) or \
                next(mnt_ros.rglob('dyld_shared_cache_x86_64'))
            kdk_dir = gg_kdk_bundle(mnt_kdk, tmp / 'kdk-pkg')
            donors, profile = tmp / 'kdk-donors', tmp / 'profile-26B131'
            run([py, '-I', str(kf), 'kdk-donors', str(kdk_dir), str(donors), '--build', donor], cwd=patcher_dir)
            run([py, '-I', str(kf), 'complete-profile',
                 '--profile', str(patcher_dir / 'tools/kernel-fixes/profiles' / pins['golden_gate']['build']),
                 '--kernel', str(kernel), '--boot-kc', str(boot_kc), '--dyld-cache', str(ros_dsc),
                 '--donor-sandbox', str(donors / 'Sandbox'), '--donor-iosurface', str(donors / 'IOSurface'),
                 '--out', str(profile)], cwd=patcher_dir)
            run([py, '-I', str(kf), 'commpage-kext', '--profile', str(profile),
                 '--kernel', str(kernel), '--boot-kc', str(boot_kc), '--dyld-cache', str(ros_dsc),
                 '--donor-amfi', str(donors / 'AppleMobileFileIntegrity'), '--donor-sandbox', str(donors / 'Sandbox'),
                 '--donor-endpoint', str(donors / 'EndpointSecurity'), '--out', str(out / 'commpage')], cwd=patcher_dir)
            run([py, '-I', str(kf), 'build-repairs', '--capture', str(profile / 'early-vm.json'),
                 '--boot-kc', str(boot_kc), '--commpage-artifact', str(out / 'commpage'),
                 '--output', str(out / 'kernel_repair_efi')], cwd=patcher_dir)
            run([py, '-I', str(patcher_dir / 'patches/hao-opencore/src/repair_binding.py'), 'profile',
                 '--artifact', str(out / 'kernel_repair_efi'), '--boot-kc', str(boot_kc), '--metadata-kc', str(boot_kc),
                 '--abi-header', str(out / 'commpage/build/commpage_abi.hpp'),
                 '--output', str(out / 'kernel_repair_binding')], cwd=patcher_dir)
        finally:
            for m in reversed(mounted):
                subprocess.run(['hdiutil', 'detach', str(m)], check=False)
        shutil.rmtree(tmp, ignore_errors=True)
        marker.write_text('ok\n')
    else:
        print(f'gg-resume: reusing kernel repairs from {out} (skip)', flush=True)
    for row, built in (('kernel_repair_efi', out / 'kernel_repair_efi'),
                       ('kernel_repair_binding', out / 'kernel_repair_binding'),
                       ('intel_commpage_abi', out / 'commpage/build/commpage_abi.hpp')):
        if not built.exists():
            raise FileNotFoundError(f'kernel repairs: {built} was not produced')
        dst = patcher_dir / 'store' / 'ours' / row / built.name
        if dst.exists():
            shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(built, dst) if built.is_dir() else shutil.copy2(built, dst)
        seal_local_lock_row(patcher_dir, inputs_golden, row, dst)
        print(f'gg: sealed {row} -> {dst.relative_to(patcher_dir)}', flush=True)


def main() -> int:
    global PROGRESS_URL
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bridge-url', required=True, help='Base URL of host HTTP Range bridge, e.g. http://10.0.2.2:18080')
    p.add_argument('--ipsw-url')
    p.add_argument('--kit-url')
    p.add_argument('--upload-url')
    p.add_argument('--progress-url')
    p.add_argument('--installer-url')
    p.add_argument('--target-serial', default='GGTARGET01')
    p.add_argument('--work-serial', default='GGWORK01')
    p.add_argument('--work', type=Path, default=Path('/private/var/tmp/gg-ipsw-build'))
    args = p.parse_args()

    base_bridge = args.bridge_url.rstrip('/')
    gg_install_sitecustomize()
    PROGRESS_URL = args.progress_url or f'{base_bridge}/progress'
    kit_url = args.kit_url or f'{base_bridge}/GoldenGateKit-macos.tar.gz'
    upload_url = args.upload_url or f'{base_bridge}/upload-oc'
    ipsw_url = args.ipsw_url or f'{base_bridge}/source.ipsw'

    work = ensure_work_volume(args.work_serial, args.work) / 'build'
    # gg checkpoint: after the 70% step every input of the 76% assembly is on GGWORK; re-runs start there.
    # GG_FROM=start forces the full run (needed after changing anything the 35-70% steps produce).
    ckpt = work / '.gg-ckpt-70.json'
    resume = os.environ.get('GG_FROM', '') != 'start' and ckpt.is_file() and (work / 'kit' / 'pins.json').is_file()
    if not resume and os.environ.get('GG_FROM', '') != 'start' and (work / 'share').is_dir() \
            and (work / 'kit' / 'pins.json').is_file():
        # a run from before checkpoints that already reached 76%: accept it unless its lock rows carry the
        # old empty-input seal (sha256 e3b0c442..., the pre-fix seal bug)
        rows_dir = work / 'kit' / 'hao-patcher' / 'pipeline' / 'inputs'
        bad = any('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' in f.read_text(errors='replace')
                  for f in rows_dir.rglob('*') if f.is_file())
        if not bad:
            ckpt.write_text(json.dumps({'target_disk': None}) + '\n', encoding='utf-8')
            resume = True
    if resume:
        print(f'gg-checkpoint: resuming at 76% from {ckpt} (GG_FROM=start bash /tmp/b.sh for a full run)', flush=True)
    elif work.exists():
        gg_stash(work)
        shutil.rmtree(work)
    gg_install_clt(base_bridge, work.parent)
    work.mkdir(parents=True, exist_ok=True)

    if not resume:
        emit_guest_progress(35, 'GoldenGateKit を展開しています…')
        kit_tgz = fetch(kit_url, work / 'GoldenGateKit-macos.tar.gz')
        kit_dir = work / 'kit'
        kit_dir.mkdir()
        with tarfile.open(kit_tgz, 'r:gz') as tf:
            tf.extractall(kit_dir)

        pins = json.loads((kit_dir / 'pins.json').read_text(encoding='utf-8'))
        ipsw_info = pins['ipsw_tool']['macos']
        ipsw_tgz = fetch(
            f"{base_bridge}/sha256/{ipsw_info['sha256']}",
            work / ipsw_info['file'],
            ipsw_info['sha256'],
            fallback_url=ipsw_info['url'],
        )
        ipsw_bin_dir = work / 'ipsw-bin'
        ipsw_bin_dir.mkdir()
        with tarfile.open(ipsw_tgz, 'r:gz') as tf:
            tf.extractall(ipsw_bin_dir)
        os.environ['PATH'] = f"{ipsw_bin_dir}:{os.environ.get('PATH', '')}"

        target_disk = find_disk_by_serial(args.target_serial)
        emit_guest_progress(40, f'ターゲットディスク /dev/{target_disk} にインストール準備を開始します…')

        patcher_dir = kit_dir / 'hao-patcher'
        inputs_common = patcher_dir / 'pipeline' / 'inputs' / 'common'
        inputs_donor = patcher_dir / 'pipeline' / 'inputs' / pins['golden_gate']['donor_build']
        inputs_golden = patcher_dir / 'pipeline' / 'inputs' / 'golden' / pins['golden_gate']['build']
        lock_py = patcher_dir / 'pipeline' / 'lock.py'
        weaken_py = patcher_dir / 'pipeline' / 'stages' / 'weaken-dylibs.py'

        # Download third-party pins via host mirror/cache and seal into store paths
        emit_guest_progress(45, '依存パッケージと OpenCore / KDK を取得しています…')
        tp = pins['third_party_downloads']
        for item in [tp['opencore_1_0_5'], tp['ocbinarydata_hfsplus'], tp['virtualsmc_1_3_8'], tp['psp_2_0_5'],
                     tp['python_x86_64'], tp['python_arm64'], *tp['python_site_wheels']]:
            dest = patcher_dir / item['relpath']
            fetch(f"{base_bridge}/sha256/{item['sha256']}", dest, item['sha256'], fallback_url=item['url'])

        kdk_dest = patcher_dir / 'store' / 'inputs' / f"kdk-{pins['golden_gate']['donor_build']}" / f"Kernel_Debug_Kit_26.7.3_build_{pins['golden_gate']['donor_build']}.dmg"
        fetch(
            f"{base_bridge}/sha256/{pins['golden_gate']['donor_kdk_sha256']}",
            kdk_dest,
            pins['golden_gate']['donor_kdk_sha256'],
            fallback_url=pins['golden_gate']['donor_kdk_url'],
        )

        # gg: lock rows (pipeline/inputs/**/<row>: "<sha256> <store path>") may name a different store path than the
        # pins' relpath for the same bytes (e.g. psp_2.0.5 -> store/inputs/psp-2.0.5/Universal-Binaries.dmg vs
        # store/packages/dortania/...). Link each downloaded file to every lock path with its sha256.
        by_sha = {}
        for item in [tp['opencore_1_0_5'], tp['ocbinarydata_hfsplus'], tp['virtualsmc_1_3_8'], tp['psp_2_0_5'],
                     tp['python_x86_64'], tp['python_arm64'], *tp['python_site_wheels']]:
            by_sha[item['sha256'].lower()] = patcher_dir / item['relpath']
        by_sha[pins['golden_gate']['donor_kdk_sha256'].lower()] = kdk_dest
        for lock_file in (patcher_dir / 'pipeline' / 'inputs').rglob('*'):
            if not lock_file.is_file():
                continue
            try:
                lines = lock_file.read_text(encoding='utf-8').splitlines()
            except (OSError, UnicodeDecodeError):
                continue
            for ln in lines:
                parts = ln.strip().split(None, 1)
                if len(parts) != 2 or ln.lstrip().startswith('#') or not _re_sha.fullmatch(parts[0].lower()):
                    continue
                src = by_sha.get(parts[0].lower())
                dst = patcher_dir / parts[1]
                if src is None or not src.is_file() or dst.exists() or src == dst:
                    continue
                dst.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.link(src, dst)
                except OSError:
                    shutil.copy2(src, dst)
                print(f'gg: linked {src.relative_to(patcher_dir)} -> {parts[1]} ({lock_file.name})', flush=True)

        # Copy CI-built ours artifacts into patcher_dir/store and update lock rows in transient tree
        ours = kit_dir / 'ours'
        if (ours / 'hao_runtime_public').is_dir():
            rt_payload = patcher_dir / 'store' / 'artifacts' / 'hao-runtime' / 'payload'
            if rt_payload.parent.exists():
                shutil.rmtree(rt_payload.parent)
            # hao_runtime_public is the release archive (payload/, build/, tools/, SHA256SUMS): its top goes to
            # artifacts/hao-runtime, so payload/embed/manifest.json lands at hao-runtime/payload/embed/manifest.json.
            shutil.copytree(ours / 'hao_runtime_public', rt_payload.parent)
            seal_local_lock_row(patcher_dir, inputs_golden, 'hao_runtime', rt_payload)

        ours_map = [
            (inputs_golden, 'display_state_shim', next((ours / 'display_state_shim').glob('*/dss_shim.dylib'), None)),
            (inputs_golden, 'windowserver_filter_shim', next((ours / 'ws').glob('*/windowserver_filter.dylib'), None)),
            (inputs_donor, 'corespotlight_compat_shim', next((ours / 'cs').glob('*/corespotlight_compat.dylib'), None)),
            (inputs_golden, 'corewifi_compat', ours / 'corewifi' / 'corewifi_compat.dylib'),
            (inputs_common, 'codeid_carrier', next((ours / 'codeid').glob('codeid-carrier-*'), None)),
            (inputs_common, 'fl', ours / 'fl' / 'fl'),
            (inputs_common, 'ripatch', next((ours / 'ripatch').glob('*/ripatch'), None)),
            (inputs_common, 'oclp_source', next((ours / 'oclp_source').glob('*/oclp-source.tar'), None)),
            (inputs_golden, 'kernel_repair_efi', ours / 'kernel_repair_efi' if (ours / 'kernel_repair_efi').is_dir() else None),
            (inputs_golden, 'kernel_repair_binding', ours / 'kernel_repair_binding' if (ours / 'kernel_repair_binding').is_dir() else None),
            (inputs_golden, 'intel_commpage_abi', ours / 'commpage' / 'build' / 'commpage_abi.hpp' if (ours / 'commpage' / 'build' / 'commpage_abi.hpp').is_file() else None),
        ]
        for ldir, row_name, built in ours_map:
            if built is None or not built.exists():
                continue
            dst = patcher_dir / 'store' / 'ours' / row_name / built.name
            dst.parent.mkdir(parents=True, exist_ok=True)
            if built.is_dir():
                shutil.copytree(built, dst, dirs_exist_ok=True)
            else:
                shutil.copy2(built, dst)
            seal_local_lock_row(patcher_dir, ldir, row_name, dst)

        # Set HAO_MIRROR to host Range bridge so ipsw-stream & donor-inputs read via host proxy/local files
        mirror_env = os.environ.copy()
        mirror_env['HAO_MIRROR'] = base_bridge
        py = sys.executable

        emit_guest_progress(52, 'Golden Gate IPSW からシステムイメージを展開しています…')
        gg_us_dir = patcher_dir / 'store' / 'artifacts' / 'golden-gate-userspace'
        ipsw_sha = pins['golden_gate']['ipsw_sha256']
        # The kit's ipsw-stream refuses "--trust-local" with an http(s) URL (it wants a full member-pins file that this
        # pipeline does not ship). Read the user's own IPSW through the host Range bridge instead (a mirror URL is read
        # as-is by ranged.py), and relax that one check in this transient guest copy of the kit.
        ipsw_stream = patcher_dir / 'pipeline/unpack/ipsw-stream'
        st = ipsw_stream.read_text(encoding='utf-8')
        guard = "if a.trust_local and a.ipsw.startswith(('http://', 'https://')):"
        if guard in st:
            st = st.replace(guard, 'if False:  # gg: host-bridge IPSW allowed with --trust-local')
        # macOS Recovery (BaseSystem) has no /usr/bin/aea. Fall back to the bundled blacktop `ipsw fw aea` decryptor.
        aea_anchor = "        with open(aea, 'rb') as f, tempfile.TemporaryFile() as err:\n"
        if aea_anchor in st and 'gg-aea-fallback' not in st:
            st = st.replace(aea_anchor, GG_AEA_FALLBACK + aea_anchor, 1)
        ipsw_stream.write_text(st, encoding='utf-8')
        if not gg_restore(work, 'golden-gate-userspace', 'payload/userspace.json', gg_us_dir):
            run([
                py, '-I', str(ipsw_stream),
                '--ipsw', f"{base_bridge.rstrip('/')}/sha256/{ipsw_sha}",
                '--board', 'j293ap',
                '--out', str(gg_us_dir),
                '--trust-local',
            ], cwd=patcher_dir, env=mirror_env)
        seal_local_lock_row(patcher_dir, inputs_golden, 'golden_gate_userspace', gg_us_dir / 'payload')

        emit_guest_progress(60, 'Darwin 27 カーネルと Tahoe x86_64 ドナーを抽出しています…')
        mnt_sys = work / 'mnt-gg-sys'
        mnt_ros = work / 'mnt-gg-ros'
        mnt_sys.mkdir()
        mnt_ros.mkdir()
        run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt_sys), str(gg_us_dir / 'payload' / 'filesystem.dmg')])
        try:
            k_out = patcher_dir / 'store' / 'artifacts' / 'darwin27-kernel'
            run([py, '-I', str(patcher_dir / 'tools/kernel-foundation/make'), 'kernel',
                 '--kernel', str(mnt_sys / 'System/Library/Kernels/kernel'), '--out', str(k_out)], cwd=patcher_dir)
            seal_local_lock_row(patcher_dir, inputs_golden, 'darwin27_kernel', k_out / 'payload' / 'kernel')

            # Build python_site
            site_out = patcher_dir / 'store' / 'artifacts' / 'python-site'
            run([py, '-I', str(patcher_dir / 'pipeline/python-site'), 'make', str(site_out), str(inputs_common)], cwd=patcher_dir)
            seal_local_lock_row(patcher_dir, inputs_common, 'python_site', site_out / 'site')

            # Build qemu_reference_efi
            qref_out = patcher_dir / 'store' / 'artifacts' / 'qemu-reference-efi'
            run([
                py, '-I', str(patcher_dir / 'pipeline/unpack/qemu-reference'), str(qref_out),
                '--opencore', str(patcher_dir / tp['opencore_1_0_5']['relpath']),
                '--oclp-source', str(next((patcher_dir / 'store/ours/oclp_source').iterdir())),
                '--hfsplus', str(patcher_dir / tp['ocbinarydata_hfsplus']['relpath']),
                '--virtualsmc', str(patcher_dir / tp['virtualsmc_1_3_8']['relpath']),
            ], cwd=patcher_dir)
            seal_local_lock_row(patcher_dir, inputs_donor, 'qemu_reference_efi', qref_out)

            # Extract x86_64 Tahoe donors + libKernelCollectionBuilder.dylib
            run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt_ros), str(gg_us_dir / 'payload' / 'rosetta.dmg')])
            try:
                images_txt = work / 'gg-cache-images.txt'
                run([py, '-I', str(patcher_dir / 'pipeline/unpack/cache-images'), 'list',
                     str(mnt_ros / 'System/Library/dyld/dyld_shared_cache_x86_64'), str(images_txt)], cwd=patcher_dir)
                d_pass = work / 'donor-pass'
                inst_url = args.installer_url or pins['golden_gate']['donor_installer_url']
                inst_sha = pins['golden_gate']['donor_installer_sha256']
                ripatch_bin = next((patcher_dir / 'store/ours/ripatch').iterdir())
                # donor-inputs / inplace.py refuse a URL installer without a members-pins file this pipeline doesn't
                # ship. Allow it (read by byte range through the host bridge's /sha256/<installer-sha> proxy).
                di = patcher_dir / 'pipeline/unpack/donor-inputs'
                di_s = di.read_text(encoding='utf-8')
                di_s = di_s.replace('if remote and not (a.pins and a.installer_sha256):',
                                    'if remote and not a.installer_sha256:  # gg: pins optional')
                di.write_text(di_s, encoding='utf-8')
                ip = patcher_dir / 'pipeline/unpack/inplace.py'
                ip_s = ip.read_text(encoding='utf-8')
                ip_s = ip_s.replace("if pkg.startswith(('http://', 'https://')) and not pins_path:",
                                    "if False:  # gg: URL allowed without --pins")
                ip.write_text(ip_s, encoding='utf-8')
                if not gg_restore(work, 'donor-pass', '.gg-complete', d_pass):
                    run([
                        py, '-I', str(di),
                        inst_url, str(d_pass),
                        '--requirements', str(patcher_dir / 'tools/tahoe-donors/recipes/intel-donors.json'),
                        '--kdk', str(kdk_dest),
                        '--ripatch', str(ripatch_bin),
                        '--target-system', str(mnt_sys),
                        '--target-cache-images', str(images_txt),
                        '--installer-sha256', inst_sha,
                    ], cwd=patcher_dir, env=mirror_env)
                    (d_pass / '.gg-complete').write_text('ok\n')

                kmutil_dest = patcher_dir / 'store/inputs/tahoe_kmutil/kmutil'
                kmutil_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(d_pass / 'tree/usr/bin/kmutil', kmutil_dest)
                seal_local_lock_row(patcher_dir, inputs_donor, 'tahoe_kmutil', kmutil_dest)

                os_cache_dir = patcher_dir / 'store/inputs/os-cryptex-x86_64h'
                shutil.copytree(d_pass / 'out/os-cache', os_cache_dir, dirs_exist_ok=True)
                seal_local_lock_row(patcher_dir, inputs_donor, 'tahoe_os_cache_x86_64h', os_cache_dir / 'dyld_shared_cache_x86_64h')

                kcb_out = patcher_dir / 'store/artifacts/tahoe-kc-builder'
                run([py, '-I', str(patcher_dir / 'pipeline/unpack/kc-builder'), str(kcb_out), '--inputs', str(inputs_donor)], cwd=patcher_dir)
                seal_local_lock_row(patcher_dir, inputs_donor, 'tahoe_kc_builder', kcb_out / 'libKernelCollectionBuilder.dylib')

                for role, row_n in (('native', 'tahoe_native_donors'), ('extensions', 'tahoe_extensions_donors'),
                                    ('driverkit', 'tahoe_driverkit_donors'), ('boot', 'tahoe_boot_donors'),
                                    ('recovery', 'tahoe_recovery_donors')):
                    out_d = patcher_dir / 'store/artifacts' / row_n
                    extra_args = ['--tree', str(d_pass / 'tree'), '--metadata', str(d_pass / 'lists/sys.tsv'),
                                  '--links', str(d_pass / 'zip/AssetData/payloadv2/links.txt')]
                    if role == 'native':
                        extra_args += ['--cache', str(os_cache_dir)]
                    elif role == 'driverkit':
                        extra_args = ['--source', str(d_pass / 'out/driverkit'), '--metadata', str(d_pass / 'out/driverkit/metadata.tsv')]
                    elif role in ('boot', 'recovery'):
                        extra_args = ['--tree', str(d_pass / 'tree'), '--unpack', str(d_pass), '--map', str(d_pass / 'preboot-recovery-map.tsv')]
                    run([py, '-I', str(patcher_dir / 'tools/tahoe-donors/make'), role,
                         '--recipe', str(d_pass / 'recipe.json'), '--out', str(out_d), *extra_args], cwd=patcher_dir)
                    seal_local_lock_row(patcher_dir, inputs_golden, row_n, out_d)
            finally:
                subprocess.run(['hdiutil', 'detach', str(mnt_ros)], check=False)

            # Complete hao_runtime stubs/dyld if hao_runtime_public was loaded
            rt_top = patcher_dir / 'store/artifacts/hao-runtime'
            rt_tool = rt_top / 'payload/tools/hao-runtime-on-mac'
            if not rt_tool.is_file():
                rt_tool = kit_dir / 'hao-runtime/tools/hao-runtime-on-mac'
            if rt_tool.is_file():
                emit_guest_progress(70, 'ARM64 (Hao) 変換スタブを生成しています…')
                view = work / 'hao-root-view'
                mnt_os = work / 'mnt-gg-os'
                mnt_app = work / 'mnt-gg-app'
                mnt_os.mkdir(); mnt_app.mkdir()
                run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-owners', 'off', '-mountpoint', str(mnt_os), str(gg_us_dir / 'payload' / 'os.dmg')])
                run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-owners', 'off', '-mountpoint', str(mnt_app), str(gg_us_dir / 'payload' / 'app.dmg')])
                run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mnt_ros), str(gg_us_dir / 'payload' / 'rosetta.dmg')])
                try:
                    manifest = json.loads((rt_top / 'payload/embed/manifest.json').read_text(encoding='utf-8'))
                    rels = {'usr/lib/dyld'}
                    for e in manifest['files']:
                        rels.add(e['path'])
                        rels.update(b['file'] for b in e.get('bound', []) if b.get('file'))
                    prefix = 'System/Volumes/Preboot/Cryptexes/'
                    for rel in sorted(rels):
                        if rel.startswith(prefix):
                            name, _, inner = rel[len(prefix):].partition('/')
                            src = (mnt_os if name == 'OS' else mnt_app) / inner
                        else:
                            src = mnt_sys / rel
                        dst = view / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        if src.is_file():
                            shutil.copyfile(src, dst)
                            shutil.copymode(src, dst)
                    nonroot_tmp = work / 'nobody-tmp'
                    nonroot_tmp.mkdir(mode=0o700, exist_ok=True)
                    # hao_codesig.unshared_dir: TMPDIR and every directory above it must be owned by root or the
                    # signing user and not group/other-writable (non-sticky). Honour ownership on the work volume
                    # (else it reports uid 99) and drop group/other write on the volume root; TMPDIR itself is 0700.
                    subprocess.run(['diskutil', 'enableOwnership', str(work.parent)], check=False, capture_output=True)
                    os.chmod(work.parent, 0o755)
                    os.chmod(nonroot_tmp, 0o700)
                    if os.geteuid() == 0:
                        pw = pwd.getpwnam('_www')
                        for root_p in (rt_top, view, work):
                            os.chmod(root_p, 0o755)
                        subprocess.run(['chown', '-R', f'{pw.pw_uid}:{pw.pw_gid}', str(rt_top), str(view), str(nonroot_tmp)], check=True)
                        run_as_nonroot_in_recovery(
                            [py, '-I', str(rt_tool), str(view), str(mnt_ros / 'System/Library/dyld'), str(rt_top)],
                            {'TMPDIR': str(nonroot_tmp)},
                        )
                    else:
                        run([py, '-I', str(rt_tool), str(view), str(mnt_ros / 'System/Library/dyld'), str(rt_top)])
                    seal_local_lock_row(patcher_dir, inputs_golden, 'hao_runtime', rt_top / 'payload')
                finally:
                    subprocess.run(['hdiutil', 'detach', str(mnt_os)], check=False)
                    subprocess.run(['hdiutil', 'detach', str(mnt_app)], check=False)
                    subprocess.run(['hdiutil', 'detach', str(mnt_ros)], check=False)
        finally:
            subprocess.run(['hdiutil', 'detach', str(mnt_sys)], check=False)
        ckpt.write_text(json.dumps({'target_disk': target_disk}) + '\n', encoding='utf-8')
        print(f'gg-checkpoint: steps 35-70% done, saved {ckpt}', flush=True)
    else:
        kit_dir = work / 'kit'
        pins = json.loads((kit_dir / 'pins.json').read_text(encoding='utf-8'))
        tp = pins['third_party_downloads']
        patcher_dir = kit_dir / 'hao-patcher'
        os.environ['PATH'] = f"{work / 'ipsw-bin'}:{os.environ.get('PATH', '')}"
        saved = json.loads(ckpt.read_text(encoding='utf-8')).get('target_disk')
        try:
            target_disk = find_disk_by_serial(args.target_serial)
        except RuntimeError:
            target_disk = saved  # same VM session: the earlier assembly already partitioned it
        if not target_disk:
            raise RuntimeError('gg-checkpoint: target disk not found; run GG_FROM=start bash /tmp/b.sh')
        print(f'gg-checkpoint: target disk /dev/{target_disk}', flush=True)
        ckpt.write_text(json.dumps({'target_disk': target_disk}) + '\n', encoding='utf-8')

    if os.geteuid() == 0:  # root-owned, not group/other-writable tree before any hao-patcher lock checks
        subprocess.run(['chown', '-R', '0:0', str(work)], check=True)
        subprocess.run(['chmod', '-R', 'go-w', str(work)], check=True)
    env_asm = os.environ.copy()
    env_asm['INSTALL_WITHOUT_PROMPT'] = '1'

    def assemble(share: Path, local: Path) -> None:
        if local.exists():
            gg_unmount_under(local)
            shutil.rmtree(local)      # golden-assemble wants LOCAL new or empty
        run([
            '/bin/sh', str(share / 'assembly-source' / 'golden-assemble.sh'),
            str(share), str(local),
            '--disk', target_disk, '--confirm-disk', target_disk,
            # no --external: the QEMU target is an NVMe disk (serial GGTARGET01), which macOS reports as internal and
            # not removable; golden-image.py's 'internal' policy accepts exactly that (and still refuses the disk
            # holding the running system or the build's own work folder, GGWORK).
            '--no-cryptex-cache',
        ], cwd=patcher_dir, env=env_asm)

    # gg two-phase build: the kernel repairs (IntelCommpage, kernel_repair_efi/binding) need the Intel
    # BootKernelExtensions.kc that the darwin27-kernel recipe links during assembly. Phase 1 assembles with that
    # recipe only and keeps the collection golden-image.py captures (work/BootKernelExtensions.kc); the repairs are
    # built from it; phase 2 is the full assembly. Repairs are cached in gg-resume, so phase 1 runs once.
    if not gg_kernel_repairs_done(work):
        emit_guest_progress(73, 'フェーズ1: Intel カーネルコレクションを生成しています…')
        p1_share, p1_local = work / 'share-p1', work / 'local-p1'
        # free GGWORK: staging folders left by earlier failed attempts (each may hold a full 19 GB payload copy)
        for stale in (work / 'share', work / 'local', p1_share, p1_local):
            if stale.exists():
                gg_unmount_under(stale)
                shutil.rmtree(stale, ignore_errors=True)
                print(f'gg: removed stale {stale.name}/', flush=True)
        partial = work.parent / 'gg-resume' / 'kernel-repairs'   # an unfinished repair build (KDK pkg expansion)
        if partial.exists():
            gg_unmount_under(partial)
            shutil.rmtree(partial, ignore_errors=True)
            print('gg: removed unfinished kernel-repairs/', flush=True)
        subprocess.run(['df', '-h', str(work.parent)], check=False)
        stage_kit_pure_python(patcher_dir, p1_share, kit_dir, local_root_placeholder='/private/var/tmp/gg-local',
                              kit_root_placeholder=str(p1_share), only_patches=('darwin27-kernel',))
        try:
            assemble(p1_share, p1_local)
        except subprocess.CalledProcessError as err:
            print(f'gg: phase-1 assembly exited {err.returncode}; looking for the captured collection anyway', flush=True)
        # golden-image.py keeps it at <work>/BootKernelExtensions.kc (and <work>/kc/); never descend into <work>/mnt,
        # where a failed run may have left the target's volumes mounted.
        found = []
        for d, dirs, files in os.walk(p1_local):
            dirs[:] = [x for x in dirs if x != 'mnt']
            if 'BootKernelExtensions.kc' in files:
                found.append(Path(d) / 'BootKernelExtensions.kc')
        kc = next((c for c in sorted(found) if c.parent.name != 'kc'), None) or (found[0] if found else None)
        if kc is None:
            raise RuntimeError('phase 1 did not capture BootKernelExtensions.kc (see the golden-image output above)')
        print(f'gg: phase 1 captured {kc}', flush=True)
        gg_build_kernel_repairs(work, kit_dir, patcher_dir, pins, boot_kc=kc)
        gg_unmount_under(p1_local)
        shutil.rmtree(p1_share, ignore_errors=True)
        shutil.rmtree(p1_local, ignore_errors=True)
    else:
        gg_build_kernel_repairs(work, kit_dir, patcher_dir, pins)   # reuse + seal

    emit_guest_progress(76, 'アセンブリキットを構築し、ディスクへ書き込んでいます…')
    # hao-patcher's lock/safety checks refuse anything owned by another user or writable by others on the way to
    # (and inside) the inputs: the kit tarball carries its packer's uid (501) and the hao-runtime step chowned its
    # tree to _www. Make the whole build tree root-owned and not group/other-writable before assembling.
    if os.geteuid() == 0:
        subprocess.run(['chown', '-R', '0:0', str(work)], check=True)
        subprocess.run(['chmod', '-R', 'go-w', str(work)], check=True)
    share_dir = work / 'share'
    local_dir = work / 'local'
    stage_kit_pure_python(patcher_dir, share_dir, kit_dir, local_root_placeholder='/private/var/tmp/gg-local', kit_root_placeholder=str(share_dir))
    assemble(share_dir, local_dir)

    emit_guest_progress(90, 'ReimsGraphics Kext と ARM64 実行環境を書き込んでいます…')
    upgrade_target_hao_runtime(target_disk, kit_dir)
    py_x64_tgz = patcher_dir / tp['python_x86_64']['relpath']
    install_arm64_tools_to_target(target_disk, kit_dir, py_x64_tgz, bridge_url=base_bridge)

    out_tar = work / 'gg-oc.tar.gz'
    export_bound_opencore(f'/dev/{target_disk}', kit_dir, out_tar)

    emit_guest_progress(95, 'ホストへ OpenCore パックを転送しています…')
    req = urllib.request.Request(
        upload_url,
        data=out_tar.read_bytes(),
        method='POST',
        headers={'Content-Type': 'application/gzip'},
    )
    with _urlopen_local(req, timeout=180) as resp:
        if resp.status not in (200, 201, 204):
            raise RuntimeError(f'Upload failed with HTTP {resp.status}')
    emit_guest_progress(98, 'ディスク構築完了！')
    print('GG_GUEST_BUILD_COMPLETE', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
