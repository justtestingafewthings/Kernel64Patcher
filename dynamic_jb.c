/* ARM64 jailbreak patch discovery: kernel task access, root filesystem,
 * code-signing, sandbox and entitlement relaxations. */

static int dj_fileset(const struct kd_ctx *c) { return kd_word(c,12)==12; }

/* Raw, tagged (iOS 12+) and chained kernel-cache pointers. */
static size_t dj_ptr(const struct kd_ctx *c,uint64_t v) {
    if(!v) return KD_NONE;
    if(v>>48==0xffff) return kd_offset(c,v);
    if((v&UINT64_C(0xffff00000000))==UINT64_C(0xfff000000000)) return kd_offset(c,v|UINT64_C(0xffff000000000000));
    uint64_t base=kd_va(c,0);
    if(base==UINT64_MAX) return KD_NONE;
    uint64_t target=dj_fileset(c)?v&0x3fffffff:(v>>63)?v&0xffffffff:v&((UINT64_C(1)<<43)-1);
    return kd_offset(c,base+target);
}
static size_t dj_slot(const struct kd_ctx *c,size_t p) {
    return p<=c->len && c->len-p>=8 ? dj_ptr(c,kd_u64(c->buf+p)) : KD_NONE;
}
static size_t dj_code_slot(const struct kd_ctx *c,size_t p) {
    size_t t=dj_slot(c,p);
    return t!=KD_NONE && kd_executable(c,t) ? t : KD_NONE;
}
static int dj_data_region(const struct kd_region *r) {
    return !r->executable && strcmp(r->name,"__LINKEDIT") && strcmp(r->name,"__TEXT") &&
           strncmp(r->name,"__PRELINK",9);
}

/* mach_trap_table: argument counts identify traps 0, 31 (mach_msg), 45 and 46. */
static size_t dj_traps(const struct kd_ctx *c,size_t *stride,size_t *field) {
    static const size_t strides[]={16,24,32,40};
    size_t found=KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!dj_data_region(r)) continue;
        for(unsigned si=0;si<4;si++) {
            size_t s=strides[si];
            if(r->size<128*s) continue;
            for(size_t p=(r->off+7)&~(size_t)7;p+128*s<=r->off+r->size;p+=8) {
                const unsigned char *b=c->buf+p;
                if(b[0] || b[31*s]!=7 || b[45*s]!=3 || b[46*s]!=2) continue;
                for(size_t f=8;f<s;f+=8) {
                    size_t invalid=dj_code_slot(c,p+f),t45=dj_code_slot(c,p+45*s+f);
                    if(invalid==KD_NONE || t45==KD_NONE || t45==invalid ||
                       dj_code_slot(c,p+s+f)!=invalid || dj_code_slot(c,p+2*s+f)!=invalid) continue;
                    unsigned n=0;
                    for(;n<128 && dj_code_slot(c,p+n*s+f)!=KD_NONE;n++) {}
                    if(n<128) continue;
                    /* u32-word counts repeat the argument counts later in each entry. */
                    if(found!=KD_NONE && *stride==s && p>found && p-found<s) continue;
                    if(found!=KD_NONE && found!=p) return KD_NONE;
                    found=p;*stride=s;*field=f;
                }
            }
        }
    }
    return found;
}
static size_t dj_trap(const struct kd_ctx *c,unsigned n) {
    size_t s=0,f=0,t=dj_traps(c,&s,&f);
    return t==KD_NONE ? KD_NONE : dj_code_slot(c,t+n*s+f);
}

static uint32_t dj_cbnz_wzr(uint32_t cbz) { return (cbz&0x80ffffe0)|0x3500001f; }
static int dj_is_cbnz_zr(uint32_t w) { return (w&0x7f00001f)==0x3500001f; }

/* task_for_pid: `ldr wP,[args,#8]` (pid) then `cbz wP,fail` rejects the kernel task. */
static int dj_tfp0(struct kd_ctx *c) {
    size_t fn=dj_trap(c,45);
    if(fn==KD_NONE) fn=dp_symbol(c,"_task_for_pid");
    if(fn==KD_NONE) return kp_unsupported("No unique task_for_pid mach trap");
    size_t end;
    if(!kd_exec_bounds(c,fn,NULL,&end)) return -1;
    unsigned pid=32;
    for(size_t q=fn;q<fn+0x60 && q+4<=end;q+=4) {
        uint32_t w=kd_word(c,q);
        if(pid==32) {
            if((w&0xffc00000)==0xb9400000 && ((w>>10)&0xfff)==2) pid=w&31;
            continue;
        }
        if((w&0xffffffe0)==(0x2a0003e0|(pid<<16))) { pid=w&31;continue; }
        if((w&0xff00001f)==(0x34000000|pid)) return kd_add_word(c,q,dj_cbnz_wzr(w),"task_for_pid pid 0 rejection");
        if(dj_is_cbnz_zr(w)) return kd_add_word(c,q,w,"task_for_pid pid 0 rejection");
        if(da_bl(w)) break;
    }
    return kp_unsupported("task_for_pid has no validated pid 0 rejection");
}

static int patch_jailbreak(struct kd_ctx *c,enum kp_id id) {
    switch(id) {
    case KP_TFP0:return dj_tfp0(c);
    default:return kp_unsupported("This jailbreak patch has no ARM64 finder");
    }
}
