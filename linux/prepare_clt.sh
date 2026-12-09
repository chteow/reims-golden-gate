#!/usr/bin/env bash
# Get Apple's "Command Line Tools for Xcode" on Linux and pack them as gg-cache/clt.tar.gz
# (CommandLineTools/usr/bin/{otool,clang,lipo,dyld_info,...} + SDKs) for the Golden Gate Recovery builder VM.
#
#   ./prepare_clt.sh                 # download from Apple's public software-update catalog (no Apple ID needed;
#                                    # the same source `xcode-select --install` uses on a Mac)
#   ./prepare_clt.sh --product ID    # pick a specific catalog product (default: newest that supports macOS 26)
#   ./prepare_clt.sh --dmg FILE.dmg  # or use a Command_Line_Tools_for_Xcode_*.dmg you downloaded yourself
#   ./prepare_clt.sh ... --serve     # then serve gg-cache/ on 127.0.0.1:18099 (guest: http://10.0.2.2:18099/clt.tar.gz)
#   ./prepare_clt.sh --force ...     # rebuild clt.tar.gz even if it exists
set -euo pipefail

CACHE="${HOME}/reims-workspace/gg-cache"
OUT="${CACHE}/clt.tar.gz"
WORK="${CACHE}/clt-work"
PKGDIR="${CACHE}/clt-pkgs"
SERVE=0; FORCE=0; DMG=""; PRODUCT=""; GUEST_OS="26.7"
while [ $# -gt 0 ]; do
    case "$1" in
        --serve) SERVE=1; shift ;;
        --force) FORCE=1; shift ;;
        --dmg) DMG="$2"; shift 2 ;;
        --product) PRODUCT="$2"; shift 2 ;;
        --guest-os) GUEST_OS="$2"; shift 2 ;;
        -h|--help) sed -n 2,12p "$0"; exit 0 ;;
        *) echo "unknown argument: $1"; exit 2 ;;
    esac
done
for t in 7z cpio python3 curl; do
    command -v "$t" >/dev/null || { echo "ERROR: $t missing (sudo apt install p7zip-full cpio curl)"; exit 1; }
done
[ "${FORCE}" = 1 ] && rm -f "${OUT}"

if [ ! -s "${OUT}" ]; then
    rm -rf "${WORK}"
    mkdir -p "${WORK}/pkg" "${WORK}/root" "${PKGDIR}"

    XAR_PY="${WORK}/xar_extract.py"
    cat > "${XAR_PY}" <<'EOF'
import bz2, os, struct, sys, zlib, xml.etree.ElementTree as ET
# minimal xar (Apple flat .pkg) extractor: xar_extract.py PKG OUTDIR
pkg, out = sys.argv[1], sys.argv[2]
with open(pkg, 'rb') as f:
    hdr = f.read(28)
    if hdr[:4] != b'xar!':
        sys.exit('%s: not a xar archive' % pkg)
    hsize, _ver, tcomp, _tunc = struct.unpack('>HHQQ', hdr[4:24])
    f.seek(hsize)
    toc = ET.fromstring(zlib.decompress(f.read(tcomp)))
    heap = hsize + tcomp
    def walk(node, rel):
        for fe in node.findall('file'):
            name = fe.findtext('name')
            path = os.path.join(rel, name)
            if fe.findtext('type') == 'directory':
                os.makedirs(os.path.join(out, path), exist_ok=True)
                walk(fe, path)
                continue
            data = fe.find('data')
            dst = os.path.join(out, path)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, 'wb') as o:
                if data is None:
                    continue
                off, length = int(data.findtext('offset')), int(data.findtext('length'))
                enc = (data.find('encoding').get('style') if data.find('encoding') is not None else '')
                f.seek(heap + off)
                left = length
                dec = zlib.decompressobj() if 'gzip' in enc else bz2.BZ2Decompressor() if 'bzip2' in enc else None
                while left:
                    chunk = f.read(min(8 << 20, left)); left -= len(chunk)
                    if not chunk:
                        sys.exit('%s: truncated %s' % (pkg, path))
                    o.write(dec.decompress(chunk) if dec else chunk)
    walk(toc.find('toc'), '')
EOF
    if [ -n "${DMG}" ]; then
        # ---- source A: a .dmg the user downloaded ----
        echo "==> Extracting ${DMG}"
        mkdir -p "${WORK}/dmg"
        7z x -y -o"${WORK}/dmg" "${DMG}" >/dev/null
        for img in $(find "${WORK}/dmg" -maxdepth 2 -type f \( -iname '*.hfs' -o -iname '*.apfs' -o -iname '*.img' \)); do
            7z x -y -o"${WORK}/dmg" "${img}" >/dev/null || true
        done
        PKG=$(find "${WORK}/dmg" -type f -iname '*.pkg' | head -n 1)
        [ -n "${PKG}" ] || { echo "ERROR: no .pkg inside the dmg"; exit 1; }
        echo "==> Expanding $(basename "${PKG}")"
        python3 -I "${XAR_PY}" "${PKG}" "${WORK}/pkg/product"
    else
        # ---- source B: Apple's public software-update catalog ----
        echo "==> Reading Apple software-update catalog"
        python3 -I - "${PKGDIR}" "${PRODUCT}" "${GUEST_OS}" <<'EOF'
import gzip, os, plistlib, re, sys, urllib.request
pkgdir, want, guest = sys.argv[1], sys.argv[2], sys.argv[3]
CAT = ('https://swscan.apple.com/content/catalogs/others/index-26-15-14-13-12-10.16-10.15-10.14-10.13-10.12-'
       '10.11-10.10-10.9-mountainlion-lion-snowleopard-leopard.merged-1.sucatalog.gz')
UA = {'User-Agent': 'Software%20Update (unknown version) CFNetwork/1.0 Darwin/25.0.0'}
def get(u):
    return urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=120).read()
def ver(s):
    return tuple(int(x) for x in re.findall(r'\d+', s)[:3])
cat = plistlib.loads(gzip.decompress(get(CAT)))
cands = []
for pid, p in cat['Products'].items():
    pk = p.get('Packages', [])
    if not any('CLTools_Executables' in x['URL'] for x in pk):
        continue
    if want and pid != want:
        continue
    dist = get(p['Distributions']['English']).decode('utf-8', 'replace')
    lo = re.search(r"compareVersions\(plistKeyValue, '([\d.]+)'\) &lt; 0", dist)
    hi = re.search(r"compareVersions\(plistKeyValue, '([\d.]+)'\) &gt;= 0", dist)
    title = re.search(r'"SU_TITLE"\s*=\s*"([^"]+)"', dist)
    lo, hi = (lo.group(1) if lo else '0'), (hi.group(1) if hi else '999')
    ok = want or (ver(lo) <= ver(guest) < ver(hi))
    cands.append((p.get('PostDate'), pid, p, lo, hi, title.group(1) if title else '?', ok))
cands.sort(key=lambda c: c[0])
for d, pid, _, lo, hi, t, ok in cands[-5:]:
    print('   %s %s  %s  (macOS %s..<%s)%s' % (d, pid, t, lo, hi, '' if ok else '  [skip]'))
good = [c for c in cands if c[6]]
if not good:
    sys.exit('ERROR: no Command Line Tools product supports macOS %s (use --product ID)' % guest)
d, pid, p, lo, hi, title, _ = good[-1]
print('==> Using %s: %s (posted %s)' % (pid, title, d))
SKIP = ('DevSDK_Remove', 'SwiftBackDeploy')
for x in p['Packages']:
    name = x['URL'].rsplit('/', 1)[1]
    if any(s in name for s in SKIP):
        continue
    dest = os.path.join(pkgdir, name)
    if os.path.isfile(dest) and os.path.getsize(dest) == x.get('Size', -1):
        print('   cached  %s' % name); continue
    print('   download %s (%.0f MB)' % (name, x.get('Size', 0) / 1e6), flush=True)
    rc = os.system('curl -fL --retry 5 -C - -o "%s.part" "%s"' % (dest, x['URL']))
    if rc or os.path.getsize(dest + '.part') != x.get('Size', os.path.getsize(dest + '.part')):
        sys.exit('ERROR: download failed: %s' % name)
    os.replace(dest + '.part', dest)
open(os.path.join(pkgdir, 'PRODUCT'), 'w').write('%s %s\n' % (pid, title))
EOF
        for p in "${PKGDIR}"/*.pkg; do
            n=$(basename "${p}" .pkg)
            echo "==> Expanding ${n}.pkg"
            python3 -I "${XAR_PY}" "${p}" "${WORK}/pkg/${n}"
        done
    fi

    # ---- unpack every component Payload into root/<install-location> ----
    PBZX_PY="${WORK}/pbzx_stream.py"
    cat > "${PBZX_PY}" <<'EOF'
import lzma, struct, sys
with open(sys.argv[1], 'rb') as f:           # streaming pbzx -> stdout (low memory)
    if f.read(4) != b'pbzx':
        sys.exit('not pbzx')
    f.read(8)
    out = sys.stdout.buffer
    while True:
        hdr = f.read(16)
        if not hdr:
            break
        usize, csize = struct.unpack('>QQ', hdr)
        data = f.read(csize)
        out.write(data if csize == usize else lzma.decompress(data, format=lzma.FORMAT_XZ))
EOF
    find "${WORK}/pkg" -type f -name Payload | sort | while read -r pl; do
        comp=$(dirname "${pl}")
        loc="/"
        if [ -f "${comp}/PackageInfo" ]; then
            loc=$(python3 -I -c "import re,sys;m=re.search(r'install-location=\"([^\"]*)\"',open(sys.argv[1],errors='replace').read());print(m.group(1) if m else '/')" "${comp}/PackageInfo")
        fi
        dest="${WORK}/root/${loc#/}"
        mkdir -p "${dest}"
        echo "==> Payload ${comp#${WORK}/pkg/} -> ${loc}"
        if [ "$(head -c 4 "${pl}")" = "pbzx" ]; then
            python3 -I "${PBZX_PY}" "${pl}" | (cd "${dest}" && cpio -idm --quiet 2>/dev/null || true)
        else
            (gzip -dc "${pl}" 2>/dev/null || cat "${pl}") | (cd "${dest}" && cpio -idm --quiet 2>/dev/null || true)
        fi
    done

    CLT_DIR="${WORK}/root/Library/Developer/CommandLineTools"
    [ -d "${CLT_DIR}/usr/bin" ] || CLT_DIR=$(dirname "$(dirname "$(find "${WORK}/root" -type f -path '*/usr/bin/otool' | head -n 1)")")
    [ -d "${CLT_DIR}/usr/bin" ] || { echo "ERROR: CommandLineTools tree not found after unpack"; find "${WORK}/root" -maxdepth 4 | head -30; exit 1; }
    echo "==> CommandLineTools at ${CLT_DIR#${WORK}/root}"
    for t in otool clang lipo llvm-objdump dyld_info install_name_tool codesign_allocate; do
        [ -e "${CLT_DIR}/usr/bin/$t" ] && echo "   ok  $t" || echo "   --  $t (missing)"
    done
    if [ ! -e "${CLT_DIR}/SDKs/MacOSX.sdk" ]; then
        newest=$(ls -d "${CLT_DIR}"/SDKs/MacOSX[0-9]*.sdk 2>/dev/null | sort -V | tail -n 1)
        [ -n "${newest}" ] && ln -s "$(basename "${newest}")" "${CLT_DIR}/SDKs/MacOSX.sdk"
    fi
    ls -d "${CLT_DIR}"/SDKs/* 2>/dev/null | sed 's#^.*/#   SDK #'
    echo "==> Packing ${OUT}"
    tar -C "$(dirname "${CLT_DIR}")" -czf "${OUT}.part" "$(basename "${CLT_DIR}")"
    mv "${OUT}.part" "${OUT}"
    rm -rf "${WORK}"
fi
ls -lh "${OUT}"

if [ "${SERVE}" = 1 ]; then
    echo "==> Serving ${CACHE} on 127.0.0.1:18099 (guest URL: http://10.0.2.2:18099/clt.tar.gz). Ctrl-C to stop."
    cd "${CACHE}" && exec python3 -m http.server 18099 --bind 127.0.0.1
fi
