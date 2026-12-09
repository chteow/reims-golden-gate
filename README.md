# reims-golden-gate

Automated **macOS 27 Golden Gate (`26B131`)** build pipeline, OpenCore runtime kit, and Windows `reims-graphics-pci` QEMU engine packaging for [Reims Manager](https://github.com/tqmane/reims-manager).

## What This Repo Builds & Publishes

1. **`GoldenGateEngine-win-x64.zip`** (GitHub Actions `windows-latest` / MSYS2 CLANG64):
   - Pinned [`tqmane/reims-vgpu`](https://github.com/tqmane/reims-vgpu) + [`tqmane/qemu-reims-vgpu`](https://github.com/tqmane/qemu-reims-vgpu) with `reims-graphics-pci`, `reims-vgpu-compile.exe`, `vulkan-1.dll`, VA-API (`vaon12_drv_video.dll`), `ReimsGraphics.rom`, and guest kexts (`Graft.kext`, `ReimsGraphics.kext`, `RgfxGate.kext`).
   - Packaged with `reims-engine.json` + SHA-256 verification compatible with `ReimsManager`.
2. **`GoldenGateKit-macos.tar.gz` & `GoldenGateOpenCorePack-win.zip`** (GitHub Actions `macos-latest`):
   - Built strictly from open-source components: compiled unstamped `HaoExec.kext` (`lythka/hao-runtime`), `hao-patcher` `generic-26B131` recipes & `kc-binder`, `Lilu 1.7.2`, `RestrictEvents 1.1.6`, `CryptexFixup 1.0.5`, and `ReimsGraphics` overlay.
   - Contains **no copyrighted Apple binaries** (`apfs.efi`, IPSWs, and donor system files stay local to the user's machine and are extracted directly from the user's `.ipsw` / macOS donor VM / disk).
3. **IPSW -> Golden Gate `.qcow2` & OpenCore Automation (`tools/`)**:
   - `tools/ipsw_builder.py`: accepts a macOS 27 `.ipsw` (or downloads the public Apple `26B131` IPSW), orchestrates a local macOS donor VM in Reims over QMP/SSH + localhost HTTP bridge (no separate Mac required), runs `hao-patcher`'s `generic-26B131` + `ReimsGraphics` assembly onto a target `.qcow2`, and exports the BootKC-bound OpenCore kit (`<disk>.gg-oc/`).
   - `tools/oc_extract.py`: extracts per-disk matched OpenCore elements (`apfs.efi`, `HaoExec.kext`, `IntelCommpage.kext`, Darwin 27 `Kernel -> Patch` entries) directly from an imported `.qcow2`/`.img` EFI partition or donor ISO/VM so standalone disk imports boot seamlessly.

## Ubuntu / Linux KVM (reims-ctl)

To run the zero-donor build on a native Ubuntu host with KVM and boot the result with
[reims-vgpu](https://github.com/steelbrain/reims-vgpu)'s `reims-ctl`, use the scripts in [`linux/`](linux/README.md):
`01_get_ipsw.sh` → `prepare_clt.sh` → `02_build_golden_gate.sh` → `03_create_vm.sh`. The
[Linux README](linux/README.md) covers the host requirements (`kvm.ignore_msrs=1`, Linux 7.2+ for reims-vgpu's GPU),
how a build resumes after a failure, and the OpenCore image `make_gg_opencore.sh` makes for `reims-ctl`.
