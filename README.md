# Kernel64Patcher

An ARM and ARM64 kernel patcher for iOS, tvOS and watchOS.

## Compiling

```sh
gcc Kernel64Patcher.c -o Kernel64Patcher
```

## Usage

The input must be a decompressed Mach-O kernelcache. Flags can be combined.

```sh
./Kernel64Patcher kcache.raw kcache.patched -a
```

If a patch doesn't apply to the kernel, it is skipped. If a requested patch can't be found, nothing is written.

| Flag | Patch |
| --- | --- |
| `-a` | AMFI and code signing: run modified, fakesigned and unsigned binaries, no boot-args needed |
| `-j` | All jailbreak patches below that the kernel supports |
| `-f` | AppleFirmwareUpdate IMG4 validation |
| `-s` | SPU firmware validation |
| `-p` | AMFI local signing key panic (iOS 15+) |
| `-u` | Unencrypted data volume panic |
| `-r` | rootvp authentication panic (iOS 15+) |
| `-o` | Root hash authentication (iOS 15+) |

### Jailbreak patches (included in `-j`)

| Flag | Effect |
| --- | --- |
| `--tfp0` | Allow `task_for_pid(0)` |
| `--task-conversion-eval` | Let any process use the kernel task port (iOS 10.3+) |
| `--convert-port-to-map` | Let the kernel task port reach the kernel map (iOS 14+) |
| `--get-task-allow` | Let any process debug any other |
| `--sandbox` | Disable Sandbox file, mount, process and IOKit checks |
| `--protobox` | Disable Sandbox syscall filters (iOS 15.7+) |
| `--csops` | Keep `csops` working for processes that lost `CS_VALID` (iOS 6+) |
| `--vm-fault-cs` | Allow pages that fail code signing (also in `-a`) |
| `--vm-map-protection` | Allow write+execute in `mprotect` |
| `--vm-map-enter` | Allow write+execute in new mappings |
| `--rootfs-remount` | Allow remounting `/` read/write |
| `--lwvm-rw` | Allow writes to the system partition (iOS 9.3.2-10) |
| `--nosuid` | Don't force `nosuid` on mounts (iOS 11+) |
| `--dounmount-vnode-rele` | Fix the panic when unmounting something mounted over `/` |
| `--apfs-remount` | Allow remounting the APFS root volume read/write |
| `--apfs-mount-auth` | Bypass the APFS mount authorization check |
| `--apfs-root-snapshot` | Boot the live filesystem instead of the snapshot (iOS 11-14) |
| `--apfs-sealed-livefs` | Allow booting a modified sealed system volume (iOS 14+) |

### Other patches

| Flag | Effect |
| --- | --- |
| `--cs-enforcement` | Turn off code signing enforcement |
| `--library-validation` | Turn off library validation (iOS 8+) |
| `--tfp-anyone` | Let any process get any task port |
| `--platform-binary` | Mark every process as a platform binary (iOS 8+) |
| `--setuid` | Honour setuid binaries on every mount |
| `--persona` | Let non-root processes spawn as uid 0 (iOS 17.6+) |
| `--nvram-kernel-only` | Allow access to kernel-only NVRAM variables |
| `--iomfb-ap-bics` | Make the display work without sepOS (iOS 14+, A11+) |
| `--img4-firmware` | Load coprocessor firmware that isn't signed for the device (iOS 14+) |
| `--cryptex` | Accept cryptexes that aren't signed for the device (iOS 15+) |
| `--aks-errors` | Ignore AppleKeyStore errors (iOS 11+) |
| `--keybag-identity` | Ignore a failed keybag identity load (iOS 16+) |
| `--biometric-sep` | Disable Touch ID and Face ID (iOS 13, 15+) |
| `--sep-failures` | Don't panic when the SEP fails (iOS 11-13) |
| `--nand-preserve` | Stop the kernel from migrating or formatting the NAND |
| `--ppn-pools` | Support the PPN NAND of late iPhone 4S, iPad 2 and iPad 3 units on iOS 5 |
| `--ppn-reformat` | Let iOS 4+ format PPN NAND last used by a newer iOS |

Run with `--list-patches` for the full list.

### Options

| Option | Effect |
| --- | --- |
| `--dry-run` | Don't write the output |
| `--report <path>` | Write a JSON report of the changes |
| `--no-symbols` | Don't use the symbol table to find patches |

## Credits/Thanks

* xerub for patchfinder64
* iH8sn0w for code
* KPlooshFinder for reference AMFI patch behavior
