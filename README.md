# Kernel64Patcher
An ARM and ARM64 Mach-O kernel patcher for iOS, tvOS, and watchOS.

## Compiling

```sh
gcc Kernel64Patcher.c -o Kernel64Patcher
```

## Usage

Use a decompressed Mach-O kernelcache:

```sh
./Kernel64Patcher kcache.raw kcache.patched -a
```

Use `--list-patches` to list independent long options. On ARM64, `-a` selects AMFI trust, SHA-1 policy, launch constraints, and Developer Mode patches. On ARM32, it selects AMFI trust, code-signing enforcement, and library validation. ARM32 kernels whose AMFI has no static trust-cache lookup (iPhone OS 2 to iOS 5, iOS 10 beta 1) get AMFI's `amfi_allow_any_signature` boot-arg parse forced instead.

Flags can be combined:

- `-a`: Patch AMFI.
- `-j`: Apply every jailbreak patch validated for this kernel: `--tfp0`, `--task-conversion-eval`, `--convert-port-to-map`, `--rootfs-remount`, `--apfs-remount`, `--apfs-mount-auth`, `--sandbox`, `--vm-map-protection`, `--vm-fault-cs`, `--apfs-root-snapshot`, `--get-task-allow`, `--lwvm-rw`, `--vm-map-enter`, `--dounmount-vnode-rele`, `--nosuid`, `--apfs-sealed-livefs`, `--csops`, `--protobox`.
  - A member that is unsupported on the kernel is reported and skipped; naming it explicitly makes it mandatory.
  - Combine with `-a` for code signing.
  - Static kernel patches only take effect on boot paths that skip KPP/KTRR enforcement, such as checkm8 or patched-iBoot boots.
- `-f`: Bypass AppleFirmwareUpdate IMG4 signature validation.
- `-s`: Bypass the SPU firmware-validation failure guard.
- `-p`: Bypass the AMFI local-signing-key acquisition panic (iOS 15+).
- `-u`: Bypass the unencrypted data-volume panic guard.
- `-r`: Bypass the rootvp authentication panic (iOS 15+).
- `-o`: Bypass personalized root-hash authentication (iOS 15+).
- `--apfs-mount-auth`: Bypass the validated APFS kernel-task mount authorization check.
- `--apfs-remount`: Bypass the validated APFS root-volume read/write remount check.
- `--fairplay-validation`: Bypass the validated legacy FairPlay executable-validation path.
- `--vm-map-protection`: Keep execute permission on write+execute `mprotect`/`mach_vm_protect` requests. This patches the W^X execute strip in `vm_map_protect`, and in `vm_map_enter` where it is reached or inlined. ARM64 (iOS 7+ and tvOS) also clears `map_disallow_new_exec`. ARM32 support covers iPhone OS 2.0 to iOS 10 and watchOS 1–8, except watchOS 4. Earlier kernels have no strip. On iPhone OS 2.0, Pwnage's `vm_map_enter` patch bytes are kept.
- `--vm-map-enter`: Keep execute permission on new writable mappings: the W^X execute strip in `vm_map_enter`, reached from `mach_vm_allocate`, `mach_vm_map` or `mmap` (iPhone OS 2.0+, watchOS 1+, ARM64 iOS 7+ and tvOS).
- `--vm-fault-cs`: Take `vm_fault_enter`'s code-signing bypass path for every page (ARM64 iOS 12+ and tvOS). On ARM64 iOS 7–11, tvOS 11, ARM32 iPhone OS 2 to iOS 10 and watchOS 1–8, the `cs_invalid_page` CS_KILL and CS_HARD tests are disabled instead, so invalid pages are neither rejected nor fatal.
- `--amfi-vnode-validation`: Bypass the validated legacy AMFI vnode-signature checks.
- `--legacy-cs-validation`: Bypass the validated legacy code-signature result path.
- `--nvram-kernel-only`: Permit reads and writes of kernel-only NVRAM variables.
- `--iomfb-ap-bics`: Use AP burn-in compensation so the display works without sepOS (iOS 14+, A11+).
- `--tfp0`: Allow `task_for_pid(0)` to return the kernel task. The trap is located through `mach_trap_table`.
- `--task-conversion-eval`: Let any caller convert the kernel task port. This patches every inlined `task_conversion_eval` (iOS 10.3+, watchOS 3.2+).
- `--convert-port-to-map`: Stop the "userspace has control access to a kernel map" panic, so a kernel task port can resolve the kernel map (iOS 14+, watchOS 7+).
- `--rootfs-remount`: Allow union mounts and a read/write mount of `/` in `__mac_mount`. Not needed before iOS 7 or on watchOS 1.0, whose kernels do not reject it.
- `--dounmount-vnode-rele`: Keep `dounmount`'s reference on the covered vnode, so mounting over and then unmounting `/` (for example a tmpfs or bind-mount overlay) does not panic (ARM64 iOS 7+ and tvOS, ARM32 iPhone OS 2 to iOS 10, watchOS 1–8).
- `--nosuid`: Stop `mount_common` from forcing `MNT_NOSUID` on every mount, so setuid binaries work on remounted volumes (iOS/tvOS 11+, watchOS 5+; earlier kernels do not force it).
- `--sandbox`: Make the Sandbox (Seatbelt) file, mount, process and IOKit check hooks return 0. Label and execve-transition hooks keep containers intact; on iPhone OS 3 and early iOS 4 the execve hook no longer kills binaries outside a container. Hook slots come from xnu's ABI-stable `mac_policy_ops`; chained and PAC pointer metadata is preserved.
- `--apfs-root-snapshot`: Boot the APFS live filesystem instead of the `com.apple.os.update-` snapshot (iOS/tvOS 11-14, watchOS 4-7). Not applicable on sealed-system-volume kernels.
- `--apfs-sealed-livefs`: On sealed-system-volume kernels (iOS/tvOS 15+), skip the "Rooting from the live fs of a sealed volume" and "root volume seal is broken" panics, so a modified system volume can boot. On watchOS 7–8, which have only the broken-seal panic, that one is skipped.
- `--cs-enforcement`: Make `cs_enforcement` (iOS 12+: `cs_process_enforcement`, `cs_process_global_enforcement`, `cs_system_enforcement`) return 0; ARM32 kernels with the `cs_enforcement_disable` global get it set instead. Stripped iOS/tvOS 12+ kernels are handled by the shape of the `kern_cs.c` predicate block. On stripped ARM32 iOS 4–6 kernels, AMFI's `cs_enforcement_disable` boot-arg parse is forced to set its flag. Stripped ARM64 iOS 7–11 kernels and ARMv6 iOS 4.2.1 need symbols.
- `--library-validation`: Make `cs_require_lv` and `cs_system_require_lv` return 0, with the same stripped iOS/tvOS 12+ support.
- `--csops`: Let `csops` return the entitlements, code-signature blob, identity and team ID of processes that lost `CS_VALID` (for example after a debugger or a hooking library invalidated them). Every `CS_VALID|CS_DEBUGGED` guard in `csops_internal`, found through `sysent`, is disabled (iOS 6+, watchOS 1+, ARM64 iOS 7+ and tvOS; earlier kernels have no guard).
- `--protobox`: Stop Sandbox protobox from filtering syscalls. Sandbox's setter passes a NULL mask to `proc_set_syscall_filter_mask`, which means no filter, for Unix syscalls, Mach traps and kernel-object calls (iOS 15.7+, tvOS 26; the filter is unused before iOS 16 and absent before iOS 15).
- `--persona`: Let non-root callers `posix_spawn` with a persona whose uid or gid is 0. Both checks in `spawn_validate_persona` become NOPs (iOS 17.6+, tvOS 26; not in `-j`).
- `--platform-binary`: Mark every executed process as a platform binary. Each return of AMFI's `cred_label_update_execve` hook branches to a small stub, placed in the zero padding at the end of the kernel's executable text, that ORs `CS_PLATFORM_BINARY` into `*csflags` and returns with the original `ret`/`retab` (ARM64 iOS 8+ and tvOS). On ARM32 (iOS 8–10, watchOS 1–8) the hook's entry branches to a wrapper at the end of kernel `__TEXT` that calls the hook and then ORs the flag into `*csflags`. Kernels before iOS 8 have no platform-binary flag. Not in `-j`.
- `--setuid`: Honour setuid/setgid bits at exec on every mount. `exec_check_permissions` no longer clears them for `MNT_NOSUID` mounts; traced processes still lose them (ARM64 iOS 7+ and tvOS, ARM32 iPhone OS 2 to iOS 10, watchOS 1–8; not in `-j`).
- `--tfp-anyone`: Let any process get any task port: the AMFI and Sandbox `proc_check_get_task*` / `expose_task` hooks return 0. AMFI's hook functions are found from its `mac_policy_ops` initialisation code.
- `--get-task-allow`: Let any process debug any process: the AMFI and Sandbox `proc_check_debug` hooks return 0.
- `--lwvm-rw`: Point LightweightVolumeManager's `PE_i_can_has_kernel_configuration` import at a return-all-ones gadget, so the system partition stays writable (iOS 9.3.2+, watchOS 2.2+). Needs the kernel symbol.
- `--nand-preserve`: Reject automatic NAND epoch/signature migration and formatting when booting SSH ramdisks. On A5/A6 PPN NAND, the kernel ignores the `nand-enable-reformat` boot-arg.
- `--ppn-pools`: Let an iOS 5 iPhone 4S kernelcache use the single-CE PPN NAND of late units, whose partition table is major version 1 with pool partitions; also matches the iOS 5 kernels of iPad 2 and iPad 3. `IOFlashStorage` accepts PTAB major 0 and 1 and sizes a pool partition by its own width, the PPN FTL's whole-device personality (`AppleSwissPPNFTL`, or `ApplePPNFTL` on the iPad2,1-2,3 models of iPad 2) gets its own `IOMatchCategory`, and `AppleIOPFMI` skips an FMI bus with no chip on wake. Refuses unless every site matches once; an already patched kernel is refused.
- `--ppn-reformat`: Let an iOS 4 kernelcache format PPN NAND whose signature is newer than its driver accepts (late iPhone 4 CDMA units that ran iOS 5+). `WMR_Start` reports the NAND as unformatted, so `nand-enable-reformat` formats it.
- `--dry-run`: Report changes without writing a kernel.
- `--report <path>`: Write a JSON report with patch status, file offsets, virtual addresses and original/replacement bytes.
- `--no-symbols`: Disable symbol-table assistance during discovery.

A flag whose target check is absent reports that it is not applicable. An unsupported or unresolved requested patch fails without writing a kernel. Changes are checked together for conflicts before output is written.

## Credits/Thanks

* xerub for patchfinder64
* iH8sn0w for code
* KPlooshFinder for reference AMFI patch behavior
