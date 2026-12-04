#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$MsysRoot,
    [string]$PinsPath = (Join-Path $PSScriptRoot '..\manifest\pins.json'),
    [string]$OutputDir = (Join-Path $PSScriptRoot '..\artifacts\engine')
)
$ErrorActionPreference = 'Stop'

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$pins = Get-Content -Raw -LiteralPath $PinsPath | ConvertFrom-Json
$msysFull = [IO.Path]::GetFullPath($MsysRoot)

# Avoid spaces in QEMU configure / SDL3 CMake build paths on Windows.
$work = if ($env:RUNNER_TEMP) {
    Join-Path $env:RUNNER_TEMP 'gg-eng-build'
} else {
    Join-Path $repoRoot '.work\engine-build'
}
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
New-Item -ItemType Directory -Path $work | Out-Null
$downloads = Join-Path $work 'downloads'
New-Item -ItemType Directory -Path $downloads | Out-Null

function Get-PinnedFile([string]$Url, [string]$Sha256, [string]$Dest) {
    if (!(Test-Path -LiteralPath $Dest)) {
        Write-Host "==> Downloading $Url"
        Invoke-WebRequest -Uri $Url -OutFile "$Dest.part" -TimeoutSec 1800
        Move-Item -LiteralPath "$Dest.part" -Destination $Dest -Force
    }
    $actual = (Get-FileHash -LiteralPath $Dest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $Sha256.ToLowerInvariant()) {
        throw "Checksum mismatch for $Dest : expected $Sha256, got $actual"
    }
}

function Checkout-Pinned([string]$RepoUrl, [string]$Commit, [string]$Dest) {
    & git.exe init $Dest
    if ($LASTEXITCODE -ne 0) { throw "git init failed for $Dest" }
    & git.exe -C $Dest config core.autocrlf false
    & git.exe -C $Dest remote add origin $RepoUrl
    & git.exe -C $Dest fetch --depth=1 origin $Commit
    if ($LASTEXITCODE -ne 0) {
        & git.exe -C $Dest fetch origin $Commit
        if ($LASTEXITCODE -ne 0) { throw "git fetch failed for $RepoUrl@$Commit" }
    }
    & git.exe -C $Dest checkout --detach FETCH_HEAD
    $head = (& git.exe -C $Dest rev-parse HEAD).Trim()
    if ($head -ne $Commit) { throw "Commit mismatch for $Dest : $head != $Commit" }
}

$reimsSrc = Join-Path $work 'reims'
$qemuSrc = Join-Path $reimsSrc 'vendor/qemu'
Checkout-Pinned $pins.sources.reims.repository $pins.sources.reims.commit $reimsSrc
if (Test-Path -LiteralPath $qemuSrc) { Remove-Item -LiteralPath $qemuSrc -Recurse -Force }
Checkout-Pinned $pins.sources.qemu.repository $pins.sources.qemu.commit $qemuSrc

$cargoToml = Get-Content -Raw -LiteralPath (Join-Path $reimsSrc 'Cargo.toml')
if (!$cargoToml.Contains($pins.sources.metal2vulkan.commit)) {
    throw "reims Cargo.toml does not pin expected metal2vulkan commit $($pins.sources.metal2vulkan.commit)"
}

Get-PinnedFile $pins.opencore.url $pins.opencore.sha256 (Join-Path $downloads $pins.opencore.file)
Get-PinnedFile $pins.seven_zip.url $pins.seven_zip.sha256 (Join-Path $downloads $pins.seven_zip.file)
foreach ($prop in $pins.firmware.files.PSObject.Properties) {
    $url = "https://raw.githubusercontent.com/qemu/qemu/$($pins.firmware.commit)/pc-bios/$($prop.Name)"
    Get-PinnedFile $url $prop.Value (Join-Path $downloads $prop.Name)
}

$host7z = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
if (!(Test-Path -LiteralPath $host7z)) {
    $host7z = (Get-Command 7z.exe -ErrorAction Stop).Source
}
$sevenDir = Join-Path $work '7zip'
& $host7z e '-y' "-o$sevenDir" (Join-Path $downloads $pins.seven_zip.file) '7z.exe' '7z.dll' 'License.txt' 'readme.txt'
if ($LASTEXITCODE -ne 0) { throw '7-Zip extraction failed' }

$toolchainChannel = (Select-String -Path (Join-Path $reimsSrc 'rust-toolchain.toml') -Pattern 'channel\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$rustToolchain = "$toolchainChannel-x86_64-pc-windows-gnullvm"
& rustup.exe toolchain install $rustToolchain --profile minimal
if ($LASTEXITCODE -ne 0) { throw "rustup failed to install $rustToolchain" }

$bash = Join-Path $msysFull 'usr\bin\bash.exe'
if (!(Test-Path -LiteralPath $bash)) { throw "MSYS2 bash not found at $bash" }

$cargoBin = if ($env:CARGO_HOME) { Join-Path $env:CARGO_HOME 'bin' } else { Join-Path $env:USERPROFILE '.cargo\bin' }
$distTarget = Join-Path $work 'target'
$qemuBuild = Join-Path $work 'qemu-build'
$msysPkgList = Join-Path $work 'msys2-packages.txt'

$env:MSYSTEM = 'CLANG64'
$env:CHERE_INVOKING = '1'
$env:MSYS2_PATH_TYPE = 'inherit'
$env:RUSTUP_TOOLCHAIN = $rustToolchain
$env:CARGO_TARGET_DIR = $distTarget

$cargoBinU = & $bash -lc "cygpath -u '$($cargoBin.Replace('\','/'))'"
$reimsU = & $bash -lc "cygpath -u '$($reimsSrc.Replace('\','/'))'"
$targetU = & $bash -lc "cygpath -u '$($distTarget.Replace('\','/'))'"
$qbuildU = & $bash -lc "cygpath -u '$($qemuBuild.Replace('\','/'))'"
$pkgListU = & $bash -lc "cygpath -u '$($msysPkgList.Replace('\','/'))'"

$buildScript = Join-Path $work 'build_clang64.sh'
$scriptBody = @"
#!/usr/bin/env bash
set -euo pipefail
export PATH="${cargoBinU}:/clang64/bin:/usr/bin:`$PATH"
export CC=clang CXX=clang++ AR=llvm-ar CMAKE_GENERATOR='MSYS Makefiles'
export CC_x86_64_pc_windows_gnullvm=clang
export CXX_x86_64_pc_windows_gnullvm=clang++
export AR_x86_64_pc_windows_gnullvm=llvm-ar
export CMAKE_GENERATOR_x86_64_pc_windows_gnullvm='MSYS Makefiles'
pacman -Q > '${pkgListU}'
cd '${reimsU}'
CARGO_TARGET_DIR='${targetU}' cargo xtask dist --platform vulkan
pc_u='${targetU}/dist-vulkan/lib/pkgconfig'
test -f "`$pc_u/reims-vgpu.pc"
test -x '${targetU}/dist-vulkan/bin/reims-vgpu-compile.exe'
mkdir -p '${qbuildU}'
cd '${qbuildU}'
PKG_CONFIG_PATH="`$pc_u`${PKG_CONFIG_PATH:+:`$PKG_CONFIG_PATH}" '${reimsU}/vendor/qemu/configure' \
  --target-list=x86_64-softmmu --enable-whpx --disable-sdl --enable-gtk --enable-slirp \
  --enable-libusb --disable-guest-agent --bindir=bin --enable-reims-vgpu \
  --disable-docs --disable-tests --disable-werror
ninja qemu-system-x86_64.exe qemu-img.exe qemu-io.exe
"@
[IO.File]::WriteAllText($buildScript, ($scriptBody -replace "`r`n", "`n"), [Text.UTF8Encoding]::new($false))
$buildScriptU = & $bash -lc "cygpath -u '$($buildScript.Replace('\','/'))'"
& $bash -l $buildScriptU
if ($LASTEXITCODE -ne 0) { throw 'MSYS2 CLANG64 Golden Gate build failed.' }

$stageDir = Join-Path $work 'package'
$py = Join-Path $msysFull 'clang64\bin\python3.exe'
if (!(Test-Path -LiteralPath $py)) { $py = (Get-Command python.exe -ErrorAction Stop).Source }

& $py -X utf8 (Join-Path $PSScriptRoot 'ci_package_engine_win.py') `
    --reims $reimsSrc `
    --reims-dist (Join-Path $distTarget 'dist-vulkan') `
    --qemu-source $qemuSrc `
    --qemu-build $qemuBuild `
    --msys $msysFull `
    --downloads $downloads `
    --sevenzip $sevenDir `
    --msys-packages $msysPkgList `
    --pins $PinsPath `
    --output $stageDir
if ($LASTEXITCODE -ne 0) { throw 'Engine packaging failed.' }

# Smoke-test the packaged binaries with isolated System32 PATH.
$oldPath = $env:PATH
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
try {
    foreach ($check in @(
        @('bin\qemu-system-x86_64.exe', @('--version'), 'QEMU'),
        @('bin\qemu-img.exe', @('--version'), 'qemu-img'),
        @('bin\qemu-io.exe', @('--version'), 'qemu-io'),
        @('bin\7z.exe', @('i'), '7-Zip'),
        @('bin\qemu-system-x86_64.exe', @('-accel', 'help'), 'whpx'),
        @('bin\qemu-system-x86_64.exe', @('-device', 'help'), 'reims-graphics-pci'),
        @('bin\qemu-system-x86_64.exe', @('-device', 'help'), 'virtio-sound-pci'),
        @('bin\qemu-system-x86_64.exe', @('-device', 'help'), 'usb-host')
    )) {
        $exe = Join-Path $stageDir $check[0]
        $out = (& $exe @($check[1]) 2>&1) -join "`n"
        if ($LASTEXITCODE -ne 0 -or !$out.Contains($check[2])) {
            throw "Engine smoke test failed for $($check[0]) $($check[1] -join ' '): $out"
        }
    }
} finally {
    $env:PATH = $oldPath
}

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$zipPath = Join-Path $OutputDir $pins.asset
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
[IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $zipPath, [IO.Compression.CompressionLevel]::Optimal, $false)
$zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
"$zipHash  $($pins.asset)" | Set-Content -LiteralPath "$zipPath.sha256" -Encoding ascii
Copy-Item -LiteralPath (Join-Path $stageDir 'reims-engine.json') -Destination $OutputDir -Force
Write-Host "Golden Gate engine archive ready: $zipPath ($zipHash)"
