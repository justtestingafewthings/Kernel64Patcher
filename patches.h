/* Shared patch selection, transaction and machine-readable diagnostics. */
#ifndef KERNEL_PATCHES_H
#define KERNEL_PATCHES_H
#include <inttypes.h>
#include "atomic_file.h"

enum kp_id {
    KP_AMFI_TRUST, KP_AMFI_SHA1, KP_LAUNCH_CONSTRAINTS, KP_DEVELOPER_MODE,
    KP_FIRMWARE, KP_SPU, KP_ROOTVP, KP_ROOT_HASH, KP_LOCAL_SIGNING,
    KP_UNENCRYPTED, KP_CS_ENFORCEMENT, KP_LIBRARY_VALIDATION,
    KP_APFS_MOUNT_AUTH, KP_APFS_REMOUNT, KP_FAIRPLAY_VALIDATION,
    KP_VM_MAP_PROTECTION, KP_AMFI_VNODE_VALIDATION, KP_LEGACY_CS_VALIDATION,
    KP_NAND_PRESERVE, KP_PPN_POOLS, KP_PPN_REFORMAT, KP_STORAGE_KEYS, KP_NOR_READ_BRIDGE, KP_NOR_IMAGE_VALIDATION, KP_SERIAL_GETC_ZERO, KP_NVRAM_KERNEL_ONLY, KP_DEBUGGER,
    KP_AMFI_GET_OUT_OF_MY_WAY, KP_IOMFB_AP_BICS, KP_TFP0, KP_TASK_CONVERSION,
    KP_CONVERT_PORT_TO_MAP, KP_ROOTFS_REMOUNT, KP_SANDBOX, KP_VM_FAULT_CS,
    KP_APFS_ROOT_SNAPSHOT, KP_TFP_ANYONE, KP_GET_TASK_ALLOW, KP_LWVM_RW,
    KP_VM_MAP_ENTER, KP_DOUNMOUNT_VNODE_RELE, KP_NOSUID, KP_APFS_SEALED_LIVEFS, KP_CSOPS, KP_PROTOBOX, KP_PERSONA, KP_PLATFORM_BINARY, KP_SETUID,
    KP_IMG4_FIRMWARE, KP_CRYPTEX, KP_AKS_ERRORS, KP_KEYBAG_IDENTITY, KP_BIOMETRIC_SEP, KP_SEP_FAILURES, KP_COUNT
};
struct kp_descriptor { const char *id, *description; };
static const struct kp_descriptor kp_catalog[KP_COUNT] = {
    {"amfi-trust", "AMFI trust-cache lookup"},
    {"amfi-sha1", "AMFI SHA-1 policy"},
    {"launch-constraints", "AMFI launch constraints"},
    {"developer-mode", "AMFI Developer Mode preservation"},
    {"firmware-validation", "AppleFirmwareUpdate IMG4 validation"},
    {"spu-validation", "SPU firmware-validation failure guard"},
    {"rootvp-auth", "Root vnode authentication panic guard"},
    {"root-hash-auth", "Personalized root-hash authentication"},
    {"local-signing-key", "AMFI local-signing-key panic guard"},
    {"unencrypted-data", "Unencrypted data-volume panic guard"},
    {"cs-enforcement", "Make the kernel code-signing enforcement predicates return 0"},
    {"library-validation", "Make the kernel library-validation predicates return 0"},
    {"apfs-mount-auth", "APFS kernel-task mount authorization"},
    {"apfs-remount", "APFS root-volume read/write remount guard"},
    {"fairplay-validation", "legacy FairPlay executable validation"},
    {"vm-map-protection", "vm_map_protect W^X execute strip"},
    {"amfi-vnode-validation", "legacy AMFI vnode-signature validation"},
    {"legacy-cs-validation", "legacy code-signature result path"},
    {"nand-preserve", "Stop the kernel from migrating or formatting the NAND"},
    {"ppn-pools", "iOS 5 support for PPN NAND pool partitions (late iPhone 4S, iPad 2, iPad 3)"},
    {"ppn-reformat", "Let nand-enable-reformat format PPN NAND whose signature is newer than the driver"},
    {"storage-keys", "Legacy ARM64 UID AES and ART storage access"},
    {"nor-read-bridge", "Bounded ARM32 NOR read access"},
    {"nor-image-validation", "AppleImage3NORAccess img3 signature, constraint and LLB SHSH checks"},
    {"serial-getc-zero", "serial_getc returns 0 instead of -1 without a UART or input (ARM-mode kernels)"},
    {"nvram-kernel-only", "Permit NVRAM KernelOnly reads and writes"},
    {"debugger", "Make PE_i_can_has_debugger() report an allowed debugger"},
    {"amfi-get-out-of-my-way", "Force AMFI's amfi_get_out_of_my_way boot-arg flag on"},
    {"iomfb-ap-bics", "AP IOMFB burn-in compensation without sepOS"},
    {"tfp0", "Allow task_for_pid(0) to return the kernel task"},
    {"task-conversion-eval", "Let any caller convert the kernel task port"},
    {"convert-port-to-map", "Allow userspace control of the kernel map (iOS 14+)"},
    {"rootfs-remount", "Allow union mounts and a read/write mount of /"},
    {"sandbox", "Make the Sandbox file, mount, process and IOKit checks return 0"},
    {"vm-fault-cs", "Take vm_fault_enter's code-signing bypass path for every page"},
    {"apfs-root-snapshot", "Boot the APFS live filesystem instead of the update snapshot"},
    {"tfp-anyone", "Let any process get any task port (AMFI/Sandbox task checks return 0)"},
    {"get-task-allow", "Let any process debug any process (AMFI/Sandbox proc_check_debug returns 0)"},
    {"lwvm-rw", "Let LwVM write the system partition (iOS 9.3.2-10)"},
    {"vm-map-enter", "Keep execute on new writable mappings (vm_map_enter W^X strip)"},
    {"dounmount-vnode-rele", "Keep dounmount's covered-vnode reference so unmounting over / does not panic"},
    {"nosuid", "Stop mount_common forcing MNT_NOSUID, so setuid binaries work on new mounts"},
    {"apfs-sealed-livefs", "Allow booting the live filesystem of a sealed APFS volume and a broken seal"},
    {"csops", "Let csops return entitlements, blobs and identity of processes without CS_VALID"},
    {"protobox", "Install no Sandbox syscall filter masks, so protobox never filters syscalls (iOS 15.7+)"},
    {"persona", "Let non-root callers spawn with a uid or gid 0 persona (iOS 17.6+)"},
    {"platform-binary", "Mark every executed process as a platform binary (AMFI execve hook)"},
    {"setuid", "Honour setuid/setgid bits at exec even on nosuid mounts"},
    {"img4-firmware", "Load coprocessor firmware that fails AppleImage4 authentication (iOS 14+)"},
    {"cryptex", "Accept cryptexes whose IMG4 manifest does not match the device (iOS 15+)"},
    {"aks-errors", "Report failed AppleKeyStore requests as successful"},
    {"keybag-identity", "Ignore a failed AppleKeyStore identity load (iOS 16+)"},
    {"biometric-sep", "Stop the Touch ID and Face ID SEP channel from starting (iOS 13, 15+)"},
    {"sep-failures", "Keep running when the SEP fails or never answers (iOS 11-13)"}
};
enum kp_status { KP_PENDING, KP_PLANNED, KP_ALREADY, KP_ABSENT, KP_UNSUPPORTED, KP_FAILED };
struct kp_result { enum kp_status status; const char *reason; size_t matches, changes; };
struct kp_edit {
    enum kp_id patch;
    size_t off, size;
    uint64_t address;
    unsigned char before[32], after[32];
    const char *name;
    int data;
};
static struct {
    unsigned char *image;
    size_t length, image_offset;
    enum kp_id active;
    uint64_t selection, optional;
    size_t active_first_edit;
    struct kp_result results[KP_COUNT];
    struct kp_edit edits[4096];
    size_t count;
    int dry_run, output_written;
} kp;
static int kp_ignore_symbols;
#define KP_BIT(id) (UINT64_C(1) << (id))
#define KP_AMFI_BUNDLE (KP_BIT(KP_AMFI_TRUST) | KP_BIT(KP_AMFI_SHA1) | \
                        KP_BIT(KP_LAUNCH_CONSTRAINTS) | KP_BIT(KP_DEVELOPER_MODE))
#define KP_JB_BUNDLE (KP_BIT(KP_TFP0) | KP_BIT(KP_TASK_CONVERSION) | KP_BIT(KP_CONVERT_PORT_TO_MAP) | \
                      KP_BIT(KP_ROOTFS_REMOUNT) | KP_BIT(KP_APFS_REMOUNT) | KP_BIT(KP_APFS_MOUNT_AUTH) | \
                      KP_BIT(KP_SANDBOX) | KP_BIT(KP_VM_MAP_PROTECTION) | KP_BIT(KP_VM_FAULT_CS) | \
                      KP_BIT(KP_APFS_ROOT_SNAPSHOT) | KP_BIT(KP_GET_TASK_ALLOW) | KP_BIT(KP_LWVM_RW) | KP_BIT(KP_VM_MAP_ENTER) | \
                      KP_BIT(KP_DOUNMOUNT_VNODE_RELE) | KP_BIT(KP_NOSUID) | KP_BIT(KP_APFS_SEALED_LIVEFS) | \
                      KP_BIT(KP_CSOPS) | KP_BIT(KP_PROTOBOX))

static void kp_begin(enum kp_id id) { kp.active=id;kp.active_first_edit=kp.count; }
static void kp_absent(const char *reason) {
    kp.results[kp.active].status=KP_ABSENT;
    kp.results[kp.active].reason=reason;
}
static int kp_unsupported(const char *reason) {
    kp.results[kp.active].status=KP_UNSUPPORTED;
    kp.results[kp.active].reason=reason;
    return -1;
}
/* Returns whether any selected patch was attempted. */
static int kp_fail_pending(void) {
    int attempted=0;
    for(unsigned i=0;i<KP_COUNT;i++) if(kp.selection&KP_BIT(i)) {
        if(kp.results[i].status!=KP_PENDING) { attempted=1;continue; }
        kp.results[i].status=KP_FAILED;
        kp.results[i].reason="not attempted";
    }
    return attempted;
}
static int kp_add(size_t off,uint64_t address,const void *bytes,size_t size,
                  const char *name,int data) {
    if(!size || size>sizeof(kp.edits[0].before) || off>kp.length || size>kp.length-off)
        return -1;
    struct kp_result *r=&kp.results[kp.active];
    for(size_t i=0;i<kp.count;i++) {
        const struct kp_edit *e=&kp.edits[i];
        if(off<e->off+e->size && e->off<off+size) {
            if(off!=e->off || size!=e->size || memcmp(bytes,e->after,size)) {
                fprintf(stderr,"Conflicting patches: %s and %s.\n",e->name,name);
                return -1;
            }
            /* Shared identical edits still count toward each requested patch. */
            r->matches++;
            r->changes+=memcmp(kp.image+off,bytes,size)!=0;
            return 0;
        }
    }
    if(kp.count==sizeof(kp.edits)/sizeof(*kp.edits)) return -1;
    struct kp_edit *e=&kp.edits[kp.count++];
    e->patch=kp.active;e->off=off;e->size=size;e->address=address;e->name=name;e->data=data;
    memcpy(e->before,kp.image+off,size);memcpy(e->after,bytes,size);
    r->matches++;r->changes+=memcmp(e->before,e->after,size)!=0;
    return 0;
}
static int kp_finish(int result) {
    struct kp_result *r=&kp.results[kp.active];
    if(result) {
        if(r->status!=KP_UNSUPPORTED) r->status=KP_FAILED;
        if(!r->reason) r->reason="Patch discovery or validation failed";
        /* Bundle members that are unsupported on this kernel are dropped, not fatal. */
        if(r->status==KP_UNSUPPORTED && (kp.optional&KP_BIT(kp.active))) {
            kp.count=kp.active_first_edit;r->matches=r->changes=0;
            return 0;
        }
        return -1;
    }
    if(r->matches) {
        if(r->status==KP_ABSENT) r->reason=NULL;
        r->status=r->changes?KP_PLANNED:KP_ALREADY;
    }
    else if(r->status!=KP_ABSENT && r->status!=KP_ALREADY) {
        r->status=KP_FAILED;r->reason="Finder produced no validated result";return -1;
    }
    return 0;
}
static const char *kp_status_name(enum kp_status s) {
    static const char *names[]={"pending","planned","already_patched","not_applicable","unsupported","failed"};
    return names[s];
}
static void kp_list(FILE *stream) {
    for(unsigned i=0;i<KP_COUNT;i++)
        fprintf(stream,"  --%-22s %s\n",kp_catalog[i].id,kp_catalog[i].description);
}
static void kp_print(void) {
    for(unsigned i=0;i<KP_COUNT;i++) if(kp.selection&KP_BIT(i)) {
        const struct kp_result *r=&kp.results[i];
        if(r->reason) printf("%s: %s (%s)\n",kp_catalog[i].id,kp_status_name(r->status),r->reason);
        else printf("%s: %s\n",kp_catalog[i].id,kp_status_name(r->status));
    }
    for(size_t i=0;i<kp.count;i++) {
        const struct kp_edit *e=&kp.edits[i];
        printf("%s: VA 0x%" PRIx64 ", file 0x%zx: %s\n",e->name,e->address,
               kp.image_offset+e->off,!memcmp(e->before,e->after,e->size)?"already patched":
               kp.dry_run?"would patch":"planned");
    }
}
static void kp_json_string(FILE *f,const char *s) {
    fputc('"',f);
    for(const unsigned char *p=(const unsigned char *)(s?s:"");*p;p++) {
        if(*p=='"' || *p=='\\') { fputc('\\',f);fputc(*p,f); }
        else if(*p<32) fprintf(f,"\\u%04x",*p);
        else fputc(*p,f);
    }
    fputc('"',f);
}
static void kp_json_bytes(FILE *f,const unsigned char *b,size_t n) {
    fputc('"',f);for(size_t i=0;i<n;i++) fprintf(f,"%02x",b[i]);fputc('"',f);
}
static int kp_report(const char *path,int success) {
    if(!path) return 0;
    struct atomic_file output;
    if(atomic_file_open(&output,path)) { perror(path);return -1; }
    FILE *f=output.stream;
    fprintf(f,"{\"schema_version\":1,\"success\":%s,\"dry_run\":%s,\"output_written\":%s,\"image_offset\":%zu,\"patches\":[",
            success?"true":"false",kp.dry_run?"true":"false",kp.output_written?"true":"false",kp.image_offset);
    int comma=0;
    for(unsigned i=0;i<KP_COUNT;i++) if(kp.selection&KP_BIT(i)) {
        const struct kp_result *r=&kp.results[i];
        if(comma++) fputc(',',f);
        fputs("{\"id\":",f);kp_json_string(f,kp_catalog[i].id);
        fputs(",\"status\":",f);kp_json_string(f,kp_status_name(r->status));
        fputs(",\"reason\":",f);kp_json_string(f,r->reason);
        fprintf(f,",\"matches\":%zu,\"changes\":%zu}",r->matches,r->changes);
    }
    fputs("],\"edits\":[",f);
    for(size_t i=0;i<kp.count;i++) {
        const struct kp_edit *e=&kp.edits[i];
        if(i) fputc(',',f);
        fputs("{\"patch\":",f);kp_json_string(f,kp_catalog[e->patch].id);
        fprintf(f,",\"offset\":%zu,\"image_offset\":%zu,\"address\":\"0x%" PRIx64 "\",\"size\":%zu,\"data\":%s,\"name\":",
                kp.image_offset+e->off,e->off,e->address,e->size,e->data?"true":"false");
        kp_json_string(f,e->name);fputs(",\"original\":",f);kp_json_bytes(f,e->before,e->size);
        fputs(",\"replacement\":",f);kp_json_bytes(f,e->after,e->size);fputc('}',f);
    }
    fputs("]}\n",f);
    return atomic_file_finish(&output,0);
}
#endif
