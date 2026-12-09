# Golden Gate on Ubuntu (KVM, reims-ctl)

Host scripts that run the zero-donor Golden Gate build on a native Ubuntu host with KVM, then boot the result with
[reims-vgpu](https://github.com/steelbrain/reims-vgpu)'s `reims-ctl`. They expect `~/reims-workspace` as the workspace.

| Step | Script | What it does |
|---|---|---|
| 0 | `pre_install.sh` | Host checks and reims-vgpu install |
| 1 | `01_get_ipsw.sh [URL]` | Puts the macOS 27 `.ipsw` in `~/reims-workspace/ipsw` |
| — | `prepare_clt.sh [--serve]` | Fetches Apple's Command Line Tools from the public software-update catalog into `gg-cache/clt.tar.gz` (the Recovery has no `otool`/`clang`, which the kit's steps need) |
| 2 | `02_build_golden_gate.sh` | `tools/ipsw_builder.py` in zero-donor Recovery mode → `gg-build/macos-golden-gate.qcow2` |
| 3 | `03_create_vm.sh [NAME]` | Builds the OpenCore image (below) and `reims-ctl create … --start` |
| — | `make_gg_opencore.sh` | Turns the disk's own EFI partition into `gg-build/opencore/OpenCore.qcow2` (+ OVMF) for reims-ctl |
| — | `post_install.sh` | After install: eject media, doctor, baseline snapshot |

## Host requirements

- `kvm.ignore_msrs=1` (`/etc/modprobe.d/kvm-macos.conf`: `options kvm ignore_msrs=1 report_ignored_msrs=0`),
  or the Recovery hangs at `EXITBS:START`.
- reims-vgpu's GPU needs **Linux 7.2 or later** (reims-ctl refuses older). On Ubuntu 24.04 use a mainline kernel
  (`kernel.ubuntu.com/mainline`): install only `linux-image-unsigned` + `linux-modules` (the headers need `libssl4`);
  their maintainer scripts pass two folders to `run-parts`, which 24.04's refuses, so install them with a temporary
  `/usr/local/sbin/run-parts` wrapper that runs each folder in turn. Older kernels: `03_create_vm.sh` falls back to
  `--graphics vmware-svga`.

## What the build changes (tools/)

`ipsw_builder.py`
- Recovery VM CPU `Haswell-noTSX` + AVX2 flags and OpenCore `ProvideCurrentCpuInfo` (the Recovery would hang at boot).
- Work disk picker: reuses `GGWORK`, else the smallest blank disk ≥ 20 GiB (never the target).
- Persistent work disk `gg-cache/gg-work.qcow2` (resume across runs; `GG_FRESH_WORK=1` starts over); build deadline
  `GG_BUILD_HOURS` (default 8).
- Terminal automation: settle delay, Esc before typing, manual fallback (type `bash /tmp/b.sh` yourself).
- Serves `gg-cache/clt.tar.gz` to the guest.

`guest_assemble_driver.py` (runs in the Recovery)
- `/usr/bin/aea` missing: decrypts with the pinned `ipsw` tool; streams the IPSW over the host bridge.
- `stat.SF_*` constants via `sitecustomize`; Command Line Tools + `xcrun` shim (`gg-clt/`).
- KDK `.pkg` inside the dmg: xar / pbzx / Apple Archive expansion; downloads hard-linked to their lock rows by sha256.
- Lock rows sealed with `lock.py row_hash` (the old call hashed nothing: `e3b0…`).
- Checkpoint at 70% (`.gg-ckpt-70.json`): a rerun of `bash /tmp/b.sh` resumes there (`GG_FROM=start` forces a full run).
- **Two-phase assembly**: the kit carries no kernel repairs (published with `BUILD_KERNEL_REPAIRS=0`), and they need the
  Intel `BootKernelExtensions.kc` that only `darwin27-kernel` links. Phase 1 assembles with that recipe only, the
  repairs (`kdk-donors`, `complete-profile`, `commpage-kext`, `build-repairs`, `repair_binding.py`) are built from the
  captured collection and cached in `gg-resume/kernel-repairs`, then phase 2 is the full assembly.
- Target is QEMU NVMe (internal): assembled without `--external`. Shared inputs cloned (`cp -c`); stale staging
  folders removed before phase 1 (GGWORK fills up otherwise).

## OpenCore for reims-ctl (`make_gg_opencore.sh`)

`<disk>.gg-oc/` is a kit for Reims Manager (Windows), not an image. The script takes the OpenCore that the assembly
wrote to the disk's EFI partition and:
- adds reims-vgpu's own guest kexts (Graft, ReimsGraphics, RgfxGate) from `reims-vgpu/guest/prebuilt`;
- **disables `AppleIntelCPUPowerManagement(Client)` and enables `DummyPowerManagement`**: in a VM that kext spins every
  vCPU in the kernel and the boot never reaches launchd (`GG_KEEP_CPUPM=1` keeps it);
- `GG_BOOT_ARGS_EXTRA="-v"` adds boot arguments (verbose boot).

reims-vgpu's checkout is found via `REIMS_VGPU`, beside the script, two folders up, or in `~/reims-workspace`.
