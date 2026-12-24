/* ARM64 jailbreak patch discovery: kernel task access, root filesystem,
 * code-signing, sandbox and entitlement relaxations. */

static int dj_fileset(const struct kd_ctx *c) { return kd_word(c,12)==12; }
static uint64_t dj_va64(const void *c,size_t p) { return kd_va((const struct kd_ctx *)c,p); }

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
    /* Legacy prelinked kexts keep their data inside the non-executable __PRELINK_TEXT
     * container; their code sections are separate executable regions. */
    return !r->executable && strcmp(r->name,"__LINKEDIT") && strcmp(r->name,"__TEXT") &&
           strcmp(r->name,"__PRELINK_INFO");
}

static int dj_in_data(const struct kd_ctx *c,size_t p,size_t n) {
    if(kd_exec_bounds(c,p,NULL,NULL) || kd_exec_bounds(c,p+n-1,NULL,NULL)) return 0;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(dj_data_region(r) && p>=r->off && p-r->off<r->size && n<=r->off+r->size-p) return 1;
    }
    return 0;
}
/* Point a raw, tagged or chained pointer slot at `target`, keeping the chain
 * link, authentication key and diversity bits of chained fixups. */
static int dj_retarget(struct kd_ctx *c,size_t slot,size_t target,const char *name) {
    if(!dj_in_data(c,slot,8) || dj_slot(c,slot)==KD_NONE) return -1;
    uint64_t v=kd_u64(c->buf+slot),va=kd_va(c,target),base=kd_va(c,0),out;
    if(va==UINT64_MAX || base==UINT64_MAX || va<base) return -1;
    if(v>>48==0xffff) out=va;
    else if((v&UINT64_C(0xffff00000000))==UINT64_C(0xfff000000000)) out=(v&~UINT64_C(0xffffffffffff))|(va&UINT64_C(0xffffffffffff));
    else {
        uint64_t mask=dj_fileset(c)?0x3fffffff:(v>>63)?0xffffffff:(UINT64_C(1)<<43)-1;
        if(va-base>mask) return -1;
        out=(v&~mask)|(va-base);
    }
    unsigned char b[8];
    for(unsigned i=0;i<8;i++) b[i]=(unsigned char)(out>>(8*i));
    if(dj_slot(c,slot)!=target && dj_ptr(c,out)!=target) return -1;
    return kp_add(slot,kd_va(c,slot),b,8,name,1);
}
/* `mov x0|w0,#0; ret` in kernel text. */
static size_t dj_ret0(const struct kd_ctx *c) {
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+8<=r->off+r->size;p+=4) {
            uint32_t w=kd_word(c,p);
            if((w==0xd2800000 || w==0x52800000) && kd_word(c,p+4)==0xd65f03c0) return p;
        }
    }
    return KD_NONE;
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

static int dj_cmp_regs(uint32_t w,unsigned *n,unsigned *m) {
    if((w&0xffe0fc1f)!=0xeb00001f) return 0;
    *n=(w>>5)&31;*m=(w>>16)&31;return 1;
}
/* `adrp xK; ldr xK,[xK,#imm]` or `ldr xK,literal`: returns the global's VA,
 * which may be zero-fill without a file offset. */
static uint64_t dj_global_load(const struct kd_ctx *c,size_t q,unsigned *reg) {
    uint32_t w=kd_word(c,q),n=kd_word(c,q+4);
    uint64_t pc=kd_va(c,q);
    if(pc==UINT64_MAX) return UINT64_MAX;
    if((w&0x9f000000)==0x90000000 && (n&0xffc00000)==0xf9400000 &&
       ((n>>5)&31)==(w&31) && (n&31)==(w&31)) {
        int64_t imm=kd_signed(((uint64_t)(w>>5)&0x7ffff)<<2|((w>>29)&3),21);
        *reg=w&31;
        return (pc&~UINT64_C(4095))+(uint64_t)imm*4096+((n>>10)&0xfff)*8;
    }
    if((w&0xff000000)==0x58000000) {
        *reg=w&31;
        return pc+(uint64_t)kd_signed((w>>5)&0x7ffff,19)*4;
    }
    return UINT64_MAX;
}
/* Conservative: loads, data-processing results and calls that may overwrite xK. */
static int dj_writes(uint32_t w,unsigned k) {
    if(da_bl(w) || (w&0xfffffc1f)==0xd63f0000 || (w&0xfffff800)==0xd73f0800) return k<=18;
    if((w&0x0a000000)==0x08000000 && (w&0x00400000)) return (w&31)==k || (((w>>10)&31)==k && (w&0x3a000000)==0x28000000);
    if((w&0x1c000000)==0x10000000 || (w&0x0e000000)==0x0a000000) return (w&31)==k && !dj_cmp_regs(w,&(unsigned){0},&(unsigned){0});
    return 0;
}
/* Compare of xK with xR (or a `mov` copy of it) on some forward path. */
static int dj_compares_from(const struct kd_ctx *c,size_t from,size_t to,unsigned k,uint32_t alias,unsigned depth) {
    for(size_t q=from;q<to;q+=4) {
        uint32_t w=kd_word(c,q);unsigned n,m;
        if(dj_writes(w,k) || da_ret(w)) return 0;
        if((w&0xffe0ffe0)==0xaa0003e0 && (alias>>((w>>16)&31)&1)) { alias|=1u<<(w&31);continue; }
        if(dj_cmp_regs(w,&n,&m) || (w&0xffe00c10)==0xfa400000) {
            n=(w>>5)&31;m=(w>>16)&31;
            if((n==k && (alias>>m&1)) || ((alias>>n&1) && m==k)) return 1;
        }
        size_t t=kd_branch(c,q);
        if(t==KD_NONE || da_bl(w)) continue;
        if(t>q && t<to && depth<3 && dj_compares_from(c,t,to,k,alias,depth+1)) return 1;
        if(da_b(w)) return 0;
    }
    return 0;
}
static int dj_compares(const struct kd_ctx *c,size_t from,size_t to,unsigned k,unsigned r) {
    return dj_compares_from(c,from,to,k,1u<<r,0);
}
/* A TF_PLATFORM accessor returns `ubfx w0,w8,#10|#7,#1` before its first return. */
static int dj_platform_helper(const struct kd_ctx *c,size_t p) {
    if(p==KD_NONE || !kd_executable(c,p)) return 0;
    for(size_t q=p;q<p+48*4 && kd_executable(c,q);q+=4) {
        uint32_t w=kd_word(c,q);
        if(w==0x530a2900 || w==0x53071d00) return 1;
        if(da_ret(w)) return 0;
    }
    return 0;
}
/* Inline `tbz wA,#10` + `tbnz wB,#10`, or two calls to one TF_PLATFORM accessor. */
static int dj_platform_test(const struct kd_ctx *c,size_t p,size_t end) {
    uint32_t w=kd_word(c,p);
    if((w&0xfff80000)==0x36500000) {
        for(size_t z=p+4;z<p+16 && z+4<=end;z+=4) if((kd_word(c,z)&0xfff80000)==0x37500000) return 1;
        return 0;
    }
    if(!da_bl(w)) return 0;
    size_t h=kd_branch(c,p);
    if(!dj_platform_helper(c,h)) return 0;
    for(size_t z=p+4;z<p+28 && z+4<=end;z+=4) if(da_bl(kd_word(c,z)) && kd_branch(c,z)==h) return 1;
    return 0;
}
/* Registers compared with kernel_task (global `at`, loaded into xK) in [from,to). */
static unsigned dj_kernel_peers(const struct kd_ctx *c,size_t from,size_t to,unsigned k,unsigned *peers,unsigned count,unsigned depth) {
    for(size_t z=from;z<to;z+=4) {
        uint32_t w=kd_word(c,z);unsigned n,m;
        if(dj_writes(w,k)) break;
        size_t t=da_bl(w)?KD_NONE:kd_branch(c,z);
        if(t!=KD_NONE && t>z && t<to && depth<3) count=dj_kernel_peers(c,t,to,k,peers,count,depth+1);
        if(!dj_cmp_regs(w,&n,&m) && (w&0xffe00c10)!=0xfa400000) continue;
        n=(w>>5)&31;m=(w>>16)&31;
        unsigned o=n==k?m:m==k?n:32;
        if(o>=31) continue;
        if(count<2 && (!count || peers[0]!=o)) peers[count++]=o;
    }
    return count;
}
/* A `cmp caller,victim` (or the patched `cmp xzr,xzr`) followed by comparisons
 * of the kernel_task global with two task registers. */
static int dj_ccmp_ne(uint32_t w) { return (w&0xffe00c10)==0xfa400000 && ((w>>12)&15)==1; }
/* iOS 15.7.1+: `ldr xK,kernel_task; cmp xC,xK; ccmp xC,xV,#n,ne; b.eq|ne`. */
static int dj_task_pair(const struct kd_ctx *c,size_t q,size_t lo,uint64_t global,uint64_t *seen) {
    unsigned a,b;uint32_t n=kd_word(c,q+4),br=kd_word(c,q+8);
    if(!dj_cmp_regs(kd_word(c,q),&a,&b) || !dj_ccmp_ne(n) || (br&0xff00001e)!=0x54000000) return 0;
    unsigned cn=(n>>5)&31,cm=(n>>16)&31;
    for(size_t back=4;back<=32 && q>=lo+back;back+=4) {
        size_t g=q-back;unsigned k;
        uint64_t at=dj_global_load(c,g,&k);
        if(at==UINT64_MAX || (global!=UINT64_MAX && at!=global)) continue;
        size_t loaded=g+((kd_word(c,g)&0xff000000)==0x58000000?4:8);
        if(loaded>q) continue;
        int clobbered=0;
        for(size_t z=loaded;z<q;z+=4) clobbered|=dj_writes(kd_word(c,z),k);
        unsigned other=a==k?b:a;
        int shape=(a==31 && b==31) || ((a==k)!=(b==k) && (cn==other || cm==other) && cn!=k && cm!=k);
        if(!clobbered && shape) { *seen=at;return 1; }
    }
    return 0;
}
static int dj_task_triple(const struct kd_ctx *c,size_t q,size_t lo,size_t hi,uint64_t global,uint64_t *seen) {
    unsigned a,b;
    if(dj_task_pair(c,q,lo,global,seen)) return 1;
    if(!dj_cmp_regs(kd_word(c,q),&a,&b) || (a==31)!=(b==31) || (a==b && a!=31)) return 0;
    for(size_t g=lo;g+8<=hi;g+=4) {
        unsigned k,peers[2];uint64_t at=dj_global_load(c,g,&k);
        if(at==UINT64_MAX || k==a || k==b || (global!=UINT64_MAX && at!=global)) continue;
        size_t loaded=g+((kd_word(c,g)&0xff000000)==0x58000000?4:8),from=loaded>q?loaded:q+4;
        int clobbered=0;
        for(size_t z=loaded;z<q;z+=4) clobbered|=dj_writes(kd_word(c,z),k);
        if(clobbered) continue;
        if(a==31) { if(dj_kernel_peers(c,from,hi,k,peers,0,0)<2) continue; }
        else if(!dj_compares(c,from,hi,k,a) || !dj_compares(c,from,hi,k,b)) continue;
        *seen=at;return 1;
    }
    return 0;
}
/* kernel_task from task_conversion_eval_internal's "pineapple" panic (iOS 16+)
 * or from the compare chain before the TF_PLATFORM tbz/tbnz #10 test (iOS 10.3-15). */
static uint64_t dj_kernel_task(const struct kd_ctx *c) {
    uint64_t found=UINT64_MAX,at;size_t string,ref=KD_NONE;
    if(da_strings(c,"Just like pineapple on pizza, this task/thread port",&string,1)==1 &&
       da_refs(c,string,&ref,1)!=1) return UINT64_MAX;
    if(ref!=KD_NONE) {
        size_t fn=kd_function(c,ref);
        if(fn==KD_NONE) return UINT64_MAX;
        for(size_t q=fn;q<ref;q+=4)
            if(dj_task_triple(c,q,q,q+64<ref?q+64:ref,UINT64_MAX,&at)) {
                if(found!=UINT64_MAX && found!=at) return UINT64_MAX;
                found=at;
            }
        return found;
    }
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+16<=r->off+r->size;p+=4) {
            if(p<r->off+0xc0 || !dj_platform_test(c,p,r->off+r->size)) continue;
            for(size_t q=p-0xc0;q<p;q+=4)
                if(dj_task_triple(c,q,q>=r->off+64?q-64:r->off,p,UINT64_MAX,&at)) {
                    if(found!=UINT64_MAX && found!=at) return UINT64_MAX;
                    found=at;
                }
        }
    }
    return found;
}
/* iOS 10.3 has no TF_PLATFORM test: `cmp victim,kernel_task; b.eq far`, where
 * `far: mrs xC,tpidr_el1; ldr xC,[xC,#task]; ...; cmp xC,kernel_task; b.eq back`. */
static size_t dj_task_conversion_103(const struct kd_ctx *c,size_t *sites,size_t cap) {
    size_t count=0;uint64_t global=UINT64_MAX;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+0x10+3)&~(size_t)3;p+8<=r->off+r->size;p+=4) {
            unsigned a,b;uint32_t br=kd_word(c,p+4),adrp=kd_word(c,p-8),ldr=kd_word(c,p-4);
            if((br&0xff00001f)!=0x54000000 || !dj_cmp_regs(kd_word(c,p),&a,&b) || a==31) continue;
            if((adrp&0x9f000000)!=0x90000000 || (ldr&0xffc00000)!=0xf9400000 || ((ldr>>5)&31)!=(adrp&31) || (ldr&31)!=b) continue;
            uint64_t at=(kd_va(c,p-8)&~UINT64_C(4095))+(uint64_t)(kd_signed(((uint64_t)(adrp>>5)&0x7ffff)<<2|((adrp>>29)&3),21)*4096)+((ldr>>10)&0xfff)*8;
            size_t t=kd_branch(c,p+4),end;
            if(t==KD_NONE || !kd_exec_bounds(c,t,NULL,&end) || end-t<32) continue;
            uint32_t mrs=kd_word(c,t),task=kd_word(c,t+4);
            if((mrs&0xffffffe0)!=0xd538d080 || (task&0xffc00000)!=0xf9400000 ||
               ((task>>5)&31)!=(mrs&31) || (task&31)!=(mrs&31)) continue;
            for(size_t q=t+8;q<=t+16;q+=4) {
                unsigned n,m;
                if(!dj_cmp_regs(kd_word(c,q),&n,&m)) continue;
                if((n!=(mrs&31) && n!=31) || kd_word(c,q+4)>>24!=0x54 || (kd_word(c,q+4)&31) || kd_branch(c,q+4)!=p+8) break;
                if((global!=UINT64_MAX && global!=at) || count==cap) return 0;
                global=at;sites[count++]=q;
                break;
            }
        }
    }
    /* convert_port_to_task and two other converters inline it. */
    return count==3?count:0;
}
/* task_conversion_eval: forcing `caller == victim` makes every caller allowed. */
static int dj_task_conversion(struct kd_ctx *c) {
    uint64_t global=dj_kernel_task(c),at;size_t sites[32],count=0;
    if(global==UINT64_MAX && c->xnu==3789 && (count=dj_task_conversion_103(c,sites,32))) {
        for(size_t i=0;i<count;i++) if(kd_add_word(c,sites[i],0xeb1f03ff,"task_conversion_eval caller == kernel_task")) return -1;
        return 0;
    }
    if(global==UINT64_MAX) {
        if(jb_before_task_conversion(c->xnu,c->buf,c->len)) { kp_absent("This XNU generation predates task_conversion_eval");return 0; }
        return kp_unsupported("No unique kernel_task global in task_conversion_eval");
    }
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        size_t end=r->off+r->size;
        for(size_t q=(r->off+3)&~(size_t)3;q+4<=end;q+=4) {
            if(!dj_task_triple(c,q,q>r->off+64?q-64:r->off,q+128<end?q+128:end,global,&at)) continue;
            if(count==32) return kp_unsupported("Too many task_conversion_eval candidates");
            sites[count++]=q;
        }
    }
    if(!count) return kp_unsupported("No validated task_conversion_eval kernel_task comparison");
    for(size_t i=0;i<count;i++) if(kd_add_word(c,sites[i],0xeb1f03ff,"task_conversion_eval caller == victim")) return -1;
    return 0;
}

static int dj_conditional(uint32_t w) {
    return (w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000 || (w&0x7e000000)==0x36000000;
}
/* convert_port_to_map_with_flavor panics with "userspace has control access to a
 * kernel map" when the map's pmap is kernel_pmap. Its `cmp pmap,kernel_pmap`
 * feeds `b.eq panic` or `b.ne past-panic`; `cmn xzr,#1` forces not-equal. */
static int dj_convert_port_to_map(struct kd_ctx *c) {
    size_t strings[4],refs[8],guards=0;
    size_t ns=da_strings(c,"userspace has control access to a",strings,4);
    if(ns==KD_NONE) return kp_unsupported("Ambiguous kernel-map conversion diagnostic");
    if(!ns) { kp_absent("This kernel predates the kernel-map conversion panic");return 0; }
    for(size_t s=0;s<ns;s++) {
        size_t nr=da_refs(c,strings[s],refs,8);
        if(nr==KD_NONE || !nr) return kp_unsupported("No reference to the kernel-map conversion diagnostic");
        for(size_t i=0;i<nr;i++) {
            size_t start,end,block=refs[i];
            if(!kd_exec_bounds(c,block,&start,&end)) return -1;
            while(block>start+4 && refs[i]-block<96) {
                uint32_t w=kd_word(c,block-4);
                if(da_bl(w) || da_b(w) || da_ret(w) || dj_conditional(w) || (w&0xffe0001f)==0xd4200000) break;
                block-=4;
            }
            size_t edges[4],nedges=0;
            uint32_t before=kd_word(c,block-4);
            if((before&0xff00001f)==0x54000001 && kd_branch(c,block-4)>block) edges[nedges++]=block-4;
            size_t lo=block>start+0x4000?block-0x4000:start,hi=block+0x4000<end?block+0x4000:end;
            for(size_t q=lo;q<hi;q+=4) {
                uint32_t w=kd_word(c,q);
                if(!dj_conditional(w) || kd_branch(c,q)!=block) continue;
                if(nedges==4) return kp_unsupported("Too many kernel-map conversion guards");
                edges[nedges++]=q;
            }
            if(!nedges) return kp_unsupported("No validated kernel-map conversion guard");
            for(size_t e=0;e<nedges;e++) {
                size_t guard=edges[e];uint32_t w=kd_word(c,guard);
                if((w&0x7e000000)==0x34000000) {
                    /* CBZ/CBNZ into the panic: CBNZ ZR never branches. */
                    if(kd_add_word(c,guard,(w&0x80ffffe0)|0x3500001f,"convert_port_to_map kernel map edge")) return -1;
                    continue;
                }
                unsigned a,b;uint32_t flags=kd_word(c,guard-4);
                if((w&0xff00001e)!=0x54000000) return kp_unsupported("Kernel-map conversion guard is not an equality branch");
                if(flags!=0xb10007ff && !dj_cmp_regs(flags,&a,&b)) return kp_unsupported("Kernel-map conversion guard does not follow a register compare");
                if(kd_add_word(c,guard-4,0xb10007ff,"convert_port_to_map kernel_pmap check")) return -1;
                size_t ok=(w&1)?kd_branch(c,guard):guard+4;
                uint32_t w0=kd_word(c,ok),w1=kd_word(c,ok+4),w2=kd_word(c,ok+8);
                if((w0&0xfffffe1f)==0x52800000 && (w1&0xffffe0ff)==0x52800001 && (da_bl(w2) || w2==0xd503201f))
                    if(kd_add_word(c,ok+8,0xd503201f,"convert_port_to_map zone_require")) return -1;
            }
            guards++;
        }
    }
    return guards?0:kp_unsupported("No validated kernel-map conversion guard");
}

static int dj_tb(uint32_t w,unsigned bit,int nonzero) {
    return (w&0x7f000000)==(nonzero?0x37000000u:0x36000000u) && (((w>>19)&31)|((w>>26)&32))==bit;
}
static int dj_eperm(uint32_t w) { return (w&0xffffffe0)==0x52800020 || (w&0xffffffe0)==0x320003e0; }
/* __mac_mount on release kernels:
 *   tbnz wF,#5,EPERM              ; no MNT_UNION mounts (absent before iOS 9,
 *                                 ; a nested-union walk with CONFIG_UNION_MOUNTS)
 *   tbz  wV,#0,..                 ; vp->v_flag & VROOT
 *   ldrb/ldr; tbz wM,#6|#14,..    ; mnt_flag & MNT_ROOTFS
 *   tbnz wF,#0,ok; mov wE,#1      ; else "/" may not be mounted read/write */
static int dj_rootfs_remount(struct kd_ctx *c) {
    /* [0]: ROOTFS test right before the check; [1]: out-of-line form, used only without [0]. */
    size_t found[2]={KD_NONE,KD_NONE},unions[2]={KD_NONE,KD_NONE};int ambiguous[2]={0,0};
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        size_t end=r->off+r->size;
        for(size_t p=(r->off+0x80+3)&~(size_t)3;p+16<=end;p+=4) {
            uint32_t w=kd_word(c,p);
            int eperm=0,zr=(w&31)==31;
            /* `tbnz wF,#0,ok` (or its patched `b ok`) falls into EPERM; `tbz wF,#0`
             * (or its patched `tbnz wzr,#0`) branches to it. */
            if((dj_tb(w,0,1) && !zr) || da_b(w)) for(size_t q=p+4;q<p+16;q+=4) eperm|=dj_eperm(kd_word(c,q));
            else if((dj_tb(w,0,0) || (dj_tb(w,0,1) && zr)) && kd_branch(c,p)>p)
                /* iOS 7 sets the error first: `mov wE,#EPERM; tbz wF,#0,out`. */
                eperm=dj_eperm(kd_word(c,kd_branch(c,p))) || dj_eperm(kd_word(c,p-4)) || dj_eperm(kd_word(c,p-8));
            if(!eperm) continue;
            size_t rootfs=KD_NONE,vroot=KD_NONE;
            for(size_t q=p-4;q>=p-0x30;q-=4) if(dj_tb(kd_word(c,q),6,0) || dj_tb(kd_word(c,q),14,0)) { rootfs=q;break; }
            int far=0;
            if(rootfs==KD_NONE) {
                /* iOS 26+: `tbnz wM,#6,head` jumps to an out-of-line `orr #MNT_UPDATE; tbnz wF,#0`. */
                size_t head=(kd_word(c,p-4)&0x7f800000)==0x32000000?p-4:p;
                size_t lo=p>=r->off+0x800?p-0x800:r->off,hi=p+0x800<end?p+0x800:end;
                for(size_t q=lo;q<hi;q+=4) {
                    uint32_t u=kd_word(c,q);
                    if((dj_tb(u,6,1) || dj_tb(u,14,1)) && kd_branch(c,q)==head) { rootfs=q;far=1;break; }
                }
            }
            /* A patched `b ok` directly follows the ROOTFS test, or the `orr #MNT_UPDATE`, and precedes EPERM. */
            if(rootfs==KD_NONE || (da_b(w) && (!dj_eperm(kd_word(c,p+4)) ||
               !(far || p-rootfs==4 || (p-rootfs<=0x14 && (kd_word(c,p-4)&0xffe0fc00)==0x1a800000) || (p-rootfs==8 && (kd_word(c,p-4)&0x7f800000)==0x32000000))))) continue;
            /* PAC authentication of vp->v_mount can separate the two tests. */
            for(size_t q=rootfs-4;q>=rootfs-0x48;q-=4) if(dj_tb(kd_word(c,q),0,0)) { vroot=q;break; }
            if(vroot==KD_NONE) continue;
            /* vp->v_flag and the mount flags are both live, so they never share a register. */
            if(!da_b(w) && !zr && (kd_word(c,vroot)&31)==(w&31)) continue;
            if(da_b(w) && kd_branch(c,p)<=p) continue;
            if(found[far]!=KD_NONE) ambiguous[far]=1;
            found[far]=p;
            unsigned flags=da_b(w)?32:w&31;
            for(size_t q=vroot-4;q>=vroot-0x40;q-=4) {
                uint32_t u=kd_word(c,q);
                size_t t=kd_branch(c,q);
                if(dj_tb(u,5,1) && ((u&31)==flags || (u&31)==31 || flags==32) && t!=KD_NONE && dj_eperm(kd_word(c,t))) { unions[far]=q;break; }
            }
        }
    }
    int pick=found[0]!=KD_NONE?0:1;
    if(ambiguous[pick]) return kp_unsupported("Ambiguous __mac_mount root filesystem checks");
    size_t rdonly=found[pick],union_site=unions[pick];
    if(rdonly==KD_NONE) return kp_unsupported("No validated __mac_mount root filesystem checks");
    uint32_t ro=kd_word(c,rdonly);
    if(union_site!=KD_NONE && kd_add_word(c,union_site,(kd_word(c,union_site)&0xffffffe0)|31,"__mac_mount MNT_UNION rejection")) return -1;
    if(dj_tb(ro,0,0) || (ro&0x7f00001f)==0x3700001f)
        /* `tbz wF,#0,EPERM` (iOS 7-8) becomes `tbnz wzr,#0`, which never branches. */
        return kd_add_word(c,rdonly,(ro&0xffffffe0)|0x0100001f,"__mac_mount read/write root rejection");
    if(!da_b(ro)) {
        size_t ok=kd_branch(c,rdonly);
        int64_t d=(int64_t)kd_va(c,ok)-(int64_t)kd_va(c,rdonly);
        ro=0x14000000|((uint32_t)(d>>2)&0x03ffffff);
    }
    return kd_add_word(c,rdonly,ro,"__mac_mount read/write root rejection");
}

/* Sandbox's mac_policy_conf {name, fullname, labelnames, labelname_count, ops, ...}
 * is the data slot pair pointing at "Sandbox" and "Seatbelt sandbox policy". */
static size_t dj_policy_ops(const struct kd_ctx *c,const char *full,const char *shortname) {
    size_t found=KD_NONE,fl=strlen(full)+1,sl=strlen(shortname)+1;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!dj_data_region(r)) continue;
        for(size_t p=(r->off+15)&~(size_t)7;p+40<=r->off+r->size;p+=8) {
            size_t s=dj_slot(c,p);
            if(s==KD_NONE || c->len-s<fl || memcmp(c->buf+s,full,fl)) continue;
            size_t n=dj_slot(c,p-8);
            if(n==KD_NONE || c->len-n<sl || memcmp(c->buf+n,shortname,sl)) continue;
            size_t ops=dj_slot(c,p+24);
            if(ops==KD_NONE || !dj_in_data(c,ops,JB_MPO_COUNT*8)) continue;
            if(found!=KD_NONE && found!=ops) return KD_NONE;
            found=ops;
        }
    }
    return found;
}
/* Point the policy's applicable hooks at a return-zero gadget; returns how many. */
static int dj_retarget_hooks(struct kd_ctx *c,size_t ops,const struct jb_hook *hooks,size_t n,const char *name) {
    size_t gadget=dj_ret0(c);
    if(gadget==KD_NONE) return kp_unsupported("No return-zero gadget in kernel text");
    if(dj_code_slot(c,ops+JB_MPO_CRED_LABEL_UPDATE_EXECVE*8)==KD_NONE && kd_u64(c->buf+ops+JB_MPO_CRED_LABEL_UPDATE_EXECVE*8))
        return kp_unsupported("mac_policy_ops layout is not the validated one");
    int hooked=0;
    for(size_t i=0;i<n;i++) {
        if(!jb_hook_applies(&hooks[i],c->xnu)) continue;
        size_t slot=ops+(size_t)hooks[i].index*8;
        if(!kd_u64(c->buf+slot)) continue;
        if(dj_code_slot(c,slot)==KD_NONE) return kp_unsupported("mac_policy_ops hook slot is not a code pointer");
        if(dj_retarget(c,slot,gadget,name)) return -1;
        hooked++;
    }
    return hooked;
}
static int dj_sandbox(struct kd_ctx *c) {
    if(!memmem(c->buf,c->len,"Seatbelt sandbox policy",23)) { kp_absent("This kernel has no Sandbox policy");return 0; }
    size_t ops=dj_policy_ops(c,"Seatbelt sandbox policy","Sandbox");
    if(ops==KD_NONE) return kp_unsupported("No unique Sandbox mac_policy_ops table");
    if(dj_code_slot(c,ops+JB_MPO_CRED_LABEL_UPDATE_EXECVE*8)==KD_NONE)
        return kp_unsupported("Sandbox mac_policy_ops layout is not the validated one");
    int hooked=dj_retarget_hooks(c,ops,jb_sandbox_hooks,sizeof(jb_sandbox_hooks)/sizeof(*jb_sandbox_hooks),"Sandbox mac_policy_ops check hook");
    if(hooked<0) return -1;
    return hooked>=8?0:kp_unsupported("Too few Sandbox check hooks in mac_policy_ops");
}
/* Value of xR just before `at`: `adrp; add` (address) or `adrp; ldr` (a
 * function-pointer slot), optionally signed by PACIZA. */
static size_t dj_reg_code(const struct kd_ctx *c,size_t at,unsigned r,size_t lo) {
    for(size_t q=at-4;q+4>lo && q>=at-24;q-=4) {
        uint32_t w=kd_word(c,q);
        if((w&0xffffc000)==0xdac10000 && (w&31)==r) continue; /* PAC* xR[, xModifier] */
        if((w&31)!=r || ((w&0x0a000000)==0x08000000 && !(w&0x00400000))) continue; /* stores keep xR */
        size_t t;unsigned rd;
        if((w&0x9f000000)==0x10000000 && kd_address(c,q,&rd,&t) && rd==r) return kd_executable(c,t)?t:KD_NONE;
        if(kd_address(c,q-4,&rd,&t) && rd==r && kd_executable(c,t)) return t;
        uint32_t p=kd_word(c,q-4);
        if((w&0xffc00000)==0xf9400000 && (p&0x9f000000)==0x90000000 && (p&31)==((w>>5)&31)) {
            uint64_t pc=kd_va(c,q-4);
            int64_t imm=kd_signed(((uint64_t)(p>>5)&0x7ffff)<<2|((p>>29)&3),21);
            size_t slot=kd_offset(c,(pc&~UINT64_C(4095))+(uint64_t)imm*4096+((w>>10)&0xfff)*8);
            return slot==KD_NONE?KD_NONE:dj_code_slot(c,slot);
        }
        return KD_NONE;
    }
    return KD_NONE;
}
/* `str xT,[xB,#imm]` or `stp xT,xT2,[xB,#imm]`: stored register for slot `index`. */
static unsigned dj_store_slot(uint32_t w,unsigned *base,unsigned index,int any,unsigned *slot) {
    if((w&0xffc00000)==0xf9000000) {
        *base=(w>>5)&31;*slot=(w>>10)&0xfff;
        return (any || *slot==index) ? (w&31) : 32;
    }
    if((w&0xffc00000)==0xa9000000) {
        int imm=(int)((w>>15)&0x7f);if(imm&0x40) imm-=0x80;
        if(imm<0) return 32;
        *base=(w>>5)&31;*slot=(unsigned)imm;
        if(any || *slot==index) return w&31;
        if(*slot+1==index) { *slot=index;return (w>>10)&31; }
    }
    return 32;
}
/* AMFI fills its mac_policy_ops at start with `str|stp xHook,[xOps,#index*8]`
 * stores; the ops base is the register with the most such stores. */
static size_t dj_amfi_hook(const struct kd_ctx *c,const struct ka_scope *s,unsigned index,unsigned *base_out) {
    unsigned counts[32]={0},b,slot;
    for(size_t p=s->code+8;p+4<=s->code_end;p+=4) {
        unsigned t=dj_store_slot(kd_word(c,p),&b,0,1,&slot);
        if(t<32 && slot<JB_MPO_COUNT && dj_reg_code(c,p,t,s->code)!=KD_NONE) counts[b]++;
    }
    /* Stack stores of callbacks are not the ops table. */
    unsigned base=0;counts[31]=0;
    for(unsigned r=1;r<31;r++) if(counts[r]>counts[base]) base=r;
    if(counts[base]<12) return KD_NONE;
    *base_out=base;
    /* iOS 8 keeps the ops table inside a larger struct addressed by the base:
     * `add xD,xConf,#imm` builds base+start and stores it as mpc_ops. Track
     * registers that hold base+offset and take the stored offset whose
     * cred_label_update_execve slot holds a hook. */
    unsigned stored[512];size_t nstored=0;
    uint64_t pointers[16];size_t npointers=0;
    uint64_t rel[32]={0};size_t relpos[32];unsigned relvalid=1u<<base;
    for(unsigned r=0;r<32;r++) relpos[r]=s->code;
    for(size_t p=s->code+8;p+4<=s->code_end;p+=4) {
        uint32_t w=kd_word(c,p);unsigned t=dj_store_slot(w,&b,0,1,&slot);
        if(t<32 && b==base && slot<JB_MPO_COUNT+64 && dj_reg_code(c,p,t,s->code)!=KD_NONE && nstored<512)
            stored[nstored++]=slot;
        unsigned rd=w&31,rn=(w>>5)&31;
        if((w&0xffe0ffe0)==0xaa0003e0) { /* mov xD,xM */
            unsigned rm=(w>>16)&31;
            relvalid=(relvalid&~(1u<<rd))|((relvalid>>rm&1)<<rd);rel[rd]=rel[rm];relpos[rd]=p;
        } else if((w&0xff800000)==0x91000000 || (w&0xff800000)==0xd1000000) { /* add/sub xD,xN,#imm */
            uint64_t imm=((w>>10)&0xfff)<<((w>>22)&1?12:0);
            relvalid=(relvalid&~(1u<<rd))|((relvalid>>rn&1)<<rd);
            rel[rd]=(w&0x40000000)?rel[rn]-imm:rel[rn]+imm;relpos[rd]=p;
        } else if((w&0xffe00c00)==0xf8000c00) { /* str xT,[xN,#imm]! */
            int64_t imm=(int64_t)((w>>12)&0x1ff);if(imm&0x100) imm-=0x200;
            rel[rn]+=(uint64_t)imm;relpos[rn]=p;
        }
        if((w&0xffc00000)==0xf9000000 && (relvalid>>rd&1) && rd!=base && p-relpos[rd]<=64 && npointers<16)
            pointers[npointers++]=rel[rd];
        if(da_bl(w)) relvalid&=0xfff80000u;
        relvalid|=1u<<base;rel[base]=0;
    }
    uint64_t start=0;unsigned candidates=0;
    for(size_t i=0;i<npointers;i++) {
        uint64_t q=pointers[i];int ok=q && !(q&7) && q<0x1000,execve=0;
        for(size_t j=0;j<nstored && ok;j++) ok=stored[j]>=q/8;
        for(size_t j=0;j<nstored;j++) execve|=stored[j]==q/8+JB_MPO_CRED_LABEL_UPDATE_EXECVE;
        if(!ok || !execve || q==start) continue;
        start=q;candidates++;
    }
    if(candidates>1) return KD_NONE;
    unsigned want=index+(unsigned)(start/8);
    size_t found=KD_NONE;
    for(size_t p=s->code+8;p+4<=s->code_end;p+=4) {
        unsigned t=dj_store_slot(kd_word(c,p),&b,want,0,&slot);
        if(t>=32 || b!=base) continue;
        size_t fn=dj_reg_code(c,p,t,s->code);
        if(fn==KD_NONE) continue;
        if(found!=KD_NONE && found!=fn) return KD_NONE;
        found=fn;
    }
    return found;
}
static int dj_amfi_hooks(struct kd_ctx *c,const struct jb_hook *hooks,size_t n,const char *name) {
    struct ka_scope s;unsigned base=0;int hooked=0;
    if(ka_scope(c,&s)) return kp_unsupported("No AMFI kext code range");
    for(size_t i=0;i<n;i++) {
        if(!jb_hook_applies(&hooks[i],c->xnu)) continue;
        size_t fn=dj_amfi_hook(c,&s,hooks[i].index,&base);
        if(fn==KD_NONE) continue;
        size_t end;
        /* Keep a BTI landing pad; replacing PACIBSP keeps LR unsigned for the `ret`. */
        if((kd_word(c,fn)&0xffffff3f)==0xd503241f) fn+=4;
        if(!kd_exec_bounds(c,fn,NULL,&end) || end-fn<8) return -1;
        if(kd_add_word(c,fn,0xd2800000,name) || kd_add_word(c,fn+4,0xd65f03c0,name)) return -1;
        hooked++;
    }
    return hooked;
}
/* The same MAC hooks in AMFI and Sandbox decide task-port and debugger access. */
static int dj_policy_pair(struct kd_ctx *c,const struct jb_hook *hooks,size_t n,const char *name) {
    size_t sandbox=dj_policy_ops(c,"Seatbelt sandbox policy","Sandbox");
    int a=dj_amfi_hooks(c,hooks,n,name),s=0;
    if(a<0) return -1;
    /* Older AMFI builds register a static mac_policy_conf. */
    size_t amfi=a?KD_NONE:dj_policy_ops(c,"Apple Mobile File Integrity","AMFI");
    if(amfi!=KD_NONE && (a=dj_retarget_hooks(c,amfi,hooks,n,name))<0) return -1;
    if(sandbox!=KD_NONE && (s=dj_retarget_hooks(c,sandbox,hooks,n,name))<0) return -1;
    if(!a && !s) return kp_unsupported("No AMFI or Sandbox implementation of these checks was found");
    return 0;
}

struct dj_mask { uint32_t match, mask; };
static int dj_matches(const struct kd_ctx *c,size_t p,const struct dj_mask *m,size_t n) {
    for(size_t i=0;i<n;i++) if((kd_word(c,p+4*i)&m[i].mask)!=m[i].match) return 0;
    return 1;
}
/* b.ne, or the `b.al` written by a previous run. */
static int dj_bne_or_al(uint32_t w) { return (w&0xff00001f)==0x54000001 || (w&0xff00001f)==0x5400000e; }
static uint32_t dj_bal(uint32_t w) { return (w&0xffffffe0)|0xe; }
/* tb[n]z wN,#bit with N<16, or a previous run's tb[n]z wzr. */
static int dj_tb_low(uint32_t w,unsigned bit) {
    return (w&0xfef80000)==(0x36000000|(bit<<19)) && (!(w&0x10) || (w&31)==31);
}
/* TBNZ -> never taken (`tbnz wzr`); TBZ -> always taken (`tbz wzr`). */
static uint32_t dj_tb_decided(uint32_t w) { return w|31; }

static int dj_wx_from_trap(struct kd_ctx *c,unsigned trap,const char *name);
/* vm_map_protect's W+X fall-through clears VM_PROT_EXECUTE from new_prot: `and wP,wP,#~4`. */
static int dj_strips_exec(const struct kd_ctx *c,size_t p,unsigned prot) {
    /* A W^X log call can precede the strip. */
    for(size_t q=p;q<p+0x80;q+=4) {
        uint32_t w=kd_word(c,q);
        if((w&0xfffffc00)==0x121d7800 && (w&31)==prot && ((w>>5)&31)==prot) return 1;
        if(da_ret(w)) return 0;
    }
    return 0;
}
/* After the W^X branch, `tb[n]z wN,#9` tests map->map_disallow_new_exec. */
static int dj_vm_map_protect_exec(struct kd_ctx *c,size_t target) {
    for(size_t q=target;q<target+32;q+=4)
        if(dj_tb_low(kd_word(c,q),9))
            return kd_add_word(c,q,dj_tb_decided(kd_word(c,q)),"vm_map_protect map_disallow_new_exec");
    return 0;
}
/* vm_map_protect strips VM_PROT_EXECUTE from W+X requests unless the entry is
 * used_for_jit. KPF-derived shapes from iOS 12 to 27: the W+X test's b.ne becomes b.al. */
static int dj_vm_map_protect(struct kd_ctx *c) {
    static const struct dj_mask old[]={{0x121f0600,0xfffffe10},{0x7100181f,0xfffffe1f},{0x54000000,0xff000000},{0x37a80000,0xfff80010}};
    static const struct dj_mask mvn_tbnz[]={{0x2a3003e0,0xfff0fff0},{0x721f041f,0xfffffe1f},{0x54000000,0xff000000},{0x37a80000,0xffe80010}};
    static const struct dj_mask mvn_cbnz[]={{0x2a3003e0,0xfff0fff0},{0x721f041f,0xfffffe1f},{0x54000000,0xff000000},{0x35000000,0xff000010}};
    static const struct dj_mask bics[]={{0x6a30001f,0xfff0fc1f},{0x54000000,0xff000000},{0x37a00000,0xffe00010}};
    static const struct dj_mask tv264[]={{0xf9400800,0xfffffc00},{0x528000c0,0xffffffe0},{0x0a200000,0xffe0fc00},
        {0x120a0000,0xfffffc00},{0x7100001f,0xfffffc1f},{0x7a400800,0xfffffe1f},{0x54000000,0xff000000}};
    static const struct dj_mask v27[]={{0x37280000,0xfff80000},{0x52800000,0xffffffff},{0x14000000,0xfc000000},
        {0x37100000,0xfff80000},{0x52800000,0xffffffff},{0x36080000,0xfff80000}};
    static const struct dj_mask inl[]={{0x2a3003e0,0xfff0fff0},{0x121f0400,0xfffffe10}};
    /* `prot` is the instruction whose Rn (5) or Rm (16) field holds new_prot. */
    static const struct { const struct dj_mask *m; size_t n, branch, prot, shift; } shapes[]={
        {old,4,2,0,5},{mvn_tbnz,4,2,0,16},{mvn_cbnz,4,2,0,16},{bics,3,1,0,16},{tv264,7,6,2,16}};
    /* vm_map_enter can inline the same W^X strip; every validated site is relaxed. */
    size_t sites[4],kinds[4],count=0;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+32<=r->off+r->size;p+=4) {
            for(size_t s=0;s<sizeof(shapes)/sizeof(*shapes);s++)
                if(dj_matches(c,p,shapes[s].m,shapes[s].n) && dj_bne_or_al(kd_word(c,p+4*shapes[s].branch)) &&
                   dj_strips_exec(c,p+4*shapes[s].n,(kd_word(c,p+4*shapes[s].prot)>>shapes[s].shift)&31)) {
                    if(count==4) return kp_unsupported("Too many vm_map W^X checks");
                    sites[count]=p+4*shapes[s].branch;kinds[count++]=1;
                }
            if(dj_matches(c,p,v27,6) || (dj_matches(c,p+4,v27+1,5) && (kd_word(c,p)&0xfff8001f)==0x3728001f)) {
                if(count==4) return kp_unsupported("Too many vm_map W^X checks");
                sites[count]=p;kinds[count++]=100;
            }
            if(dj_matches(c,p,inl,2)) {
                /* iOS 15.2-15.7 inline: [and/tst 0x800000] {orr; and 0xfffffffb; cmp 0 | ccmp; and} csel. */
                size_t q=p+8;uint32_t w=kd_word(c,q);
                /* `used_for_jit` is a single bit whose position moves between releases. */
                if((w&0xff80fc00)==0x12000000 || (w&0xffc0fc1f)==0xf240001f) q+=4;
                if((kd_word(c,q)&0xfff0fe10)==0x2a000000 && (kd_word(c,q+4)&0xfffffe10)==0x121d7a00 &&
                   (kd_word(c,q+8)&0xfffffe1f)==0x7100001f) q+=12;
                else if((kd_word(c,q)&0xfffffe1f)==0x7a400800 && (kd_word(c,q+4)&0xfffffe10)==0x121d7a00) q+=8;
                else continue;
                uint32_t op=kd_word(c,q);unsigned d=op&31,keep;
                if((op&0xfff0fe10)==0x1a900010) keep=(op>>16)&31;
                else if((op&0xfff0fe10)==0x1a801210) keep=(op>>5)&31;
                else if(op==(0x2a0003e0|(d<<16)|d)) keep=d;
                else continue;
                if(keep!=d) continue;
                if(count==4) return kp_unsupported("Too many vm_map W^X checks");
                sites[count]=q;kinds[count++]=200;
            }
        }
    }
    if(!count) {
        /* mach_vm_protect (trap 14) -> vm_map_protect on any release. */
        int rc=dj_wx_from_trap(c,14,"vm_map W^X execute strip");
        if(rc<0) return -1;
        return rc?0:kp_unsupported("No validated vm_map_protect W^X check");
    }
    for(size_t i=0;i<count;i++) {
        size_t site=sites[i];uint32_t w=kd_word(c,site);
        if(kinds[i]==100) { if(kd_add_word(c,site,dj_tb_decided(w),"vm_map W^X check")) return -1;continue; }
        if(kinds[i]==200) {
            unsigned d=w&31;
            if(kd_add_word(c,site,0x2a0003e0|(d<<16)|d,"vm_map W^X execute strip") || dj_vm_map_protect_exec(c,site+4)) return -1;
            continue;
        }
        if(kd_add_word(c,site,dj_bal(w),"vm_map W^X check") || dj_vm_map_protect_exec(c,kd_branch(c,site))) return -1;
    }
    return 0;
}

/* Version-independent W^X strip: `and wT,wP,#~VM_PROT_EXECUTE` near a test of
 * both VM_PROT_WRITE and VM_PROT_EXECUTE in wP (`and #6`, `mvn`+`tst #6`,
 * `bics` with 6, or `tbz` on bits 1 and 2). Rewritten as `orr wT,wP,wzr`,
 * which keeps execute and is never emitted by compilers. */
static int dj_wx_test(const struct kd_ctx *c,size_t q,unsigned p) {
    uint32_t w=kd_word(c,q);
    if((w&0xfffffc00)==0x121f0400 && ((w>>5)&31)==p) return 1;           /* and wX,wP,#6 */
    if((w&0xffe0ffe0)==0x2a2003e0 && ((w>>16)&31)==p) return 1;          /* mvn wX,wP */
    if((w&0x9fe0fc00)==0x0a200000 && ((w>>16)&31)==p) return 1;          /* bic[s] wD,wM,wP (M = 6) */
    return 0;
}
/* A W^X test whose `b.ne` jumps just past the strip at q; spills, copies and
 * the log call in between hide which register was tested. */
static int dj_wx_skips(const struct kd_ctx *c,size_t fn,size_t q) {
    for(size_t z=q>fn+0x180?q-0x180:fn;z<q;z+=4) {
        uint32_t w=kd_word(c,z);
        int test=(w&0xfffffc00)==0x121f0400 || (w&0xffe0ffe0)==0x2a2003e0; /* and wX,wS,#6; mvn wX,wS */
        if((w&0xffe0fc1f)==0x6a20001f)                                     /* mov wM,#6; bics wzr,wM,wS */
            for(size_t y=z>fn+0x100?z-0x100:fn;y<z;y+=4) test|=kd_word(c,y)==(0x528000c0|((w>>5)&31));
        if(!test) continue;
        for(size_t b=z+4;b<z+20 && b<q;b+=4) {
            size_t to=kd_branch(c,b);
            if((kd_word(c,b)&0xff00001f)==0x54000001 && to!=KD_NONE && to>q && to<=q+0x180) return 1;
        }
    }
    return 0;
}
/* iOS 11: `tst wP,#4; ccmp wJ,#0,#0,ne; and wX,wP,#~4; csel wX,wP,wX,ne`. */
static int dj_wx_select(const struct kd_ctx *c,size_t fn,size_t q) {
    uint32_t w=kd_word(c,q);unsigned d=w&31,p=(w>>5)&31;
    return q>=fn+12 && (kd_word(c,q-8)==(0x721e001f|(p<<5)) || kd_word(c,q-12)==(0x721e001f|(p<<5))) && (kd_word(c,q-4)&0xfffffc1f)==0x7a401800 &&
           (kd_word(c,q+4)&0xffffffe0)==(0x1a801000|(d<<16)|(p<<5));
}
static size_t dj_wx_strips(const struct kd_ctx *c,size_t fn,size_t limit,size_t *out,size_t cap) {
    size_t count=0,end;
    if(!kd_exec_bounds(c,fn,NULL,&end)) return 0;
    if(end>fn+limit) end=fn+limit;
    for(size_t q=fn;q+4<=end;q+=4) {
        uint32_t w=kd_word(c,q);unsigned p;
        if((w&0xfffffc00)==0x121d7800) p=(w>>5)&31;
        else if((w&0xfffffc00)==0x2a1f0000) p=(w>>5)&31;  /* already patched */
        else continue;
        int tested=0;
        /* A W^X log call can sit between the test and the strip. */
        for(size_t z=q>fn+0x80?q-0x80:fn;z<q+40 && z+4<=end;z+=4) tested|=dj_wx_test(c,z,p);
        /* Or `tbz wP,#1` and `tbz wP,#2` that both skip past the strip. */
        unsigned skips=0;
        for(size_t z=q>fn+0x100?q-0x100:fn;z<q;z+=4) {
            uint32_t v=kd_word(c,z);size_t to;
            if((v&0xfff8001f)==(0x36080000|p) && (to=kd_branch(c,z))!=KD_NONE && to>q) skips|=2;
            if((v&0xfff8001f)==(0x36100000|p) && (to=kd_branch(c,z))!=KD_NONE && to>q) skips|=4;
        }
        if(!tested && skips!=6) tested=dj_wx_skips(c,fn,q) || dj_wx_select(c,fn,q);
        if(!tested && skips!=6) continue;
        if(count<cap) out[count++]=q;
    }
    return count;
}
/* Direct calls and tail calls made by the function at `fn`. */
static size_t dj_callees(const struct kd_ctx *c,size_t fn,size_t *out,size_t cap) {
    size_t n=0,end;
    if(!kd_exec_bounds(c,fn,NULL,&end)) return 0;
    for(size_t q=fn;q+4<=end && q<fn+0x800 && n<cap;q+=4) {
        uint32_t w=kd_word(c,q),after=kd_word(c,q+4);
        /* Early returns are common; stop only where the next function begins. */
        if(da_ret(w) && (kd_prologue(after) || (after&0xffc003ff)==0xd10003ff)) break;
        if(!da_bl(w) && !da_b(w)) continue;
        size_t t=kd_branch(c,q);
        /* A `b` leaving the function is a tail call. */
        if(t!=KD_NONE && (da_bl(w) || t<fn || t>=fn+0x800)) out[n++]=t;
    }
    return n;
}
/* Relax every W^X strip in a Mach trap's call tree (depth 3); returns how many. */
static int dj_wx_from_trap(struct kd_ctx *c,unsigned trap,const char *name) {
    static size_t level[1024],next[1024],seen[4096];
    size_t nl=1,nn,ns=0,done[32],nd=0;int patched=0;
    level[0]=dj_trap(c,trap);
    if(level[0]==KD_NONE) return 0;
    for(unsigned depth=0;depth<4 && nl;depth++,nl=nn) {
        nn=0;
        for(size_t i=0;i<nl;i++) {
            int dup=0;
            for(size_t j=0;j<ns;j++) dup|=seen[j]==level[i];
            if(dup) continue;
            if(ns<4096) seen[ns++]=level[i];
            size_t strips[8],n=dj_wx_strips(c,level[i],0x2000,strips,8);
            for(size_t j=0;j<n;j++) {
                int again=0;
                for(size_t d=0;d<nd;d++) again|=done[d]==strips[j];
                if(again) continue;
                if(nd<32) done[nd++]=strips[j];
                uint32_t w=kd_word(c,strips[j]);
                if(kd_add_word(c,strips[j],0x2a1f0000|(((w>>5)&31)<<5)|(w&31),name)) return -1;
                patched++;
            }
            size_t calls[128],k=dj_callees(c,level[i],calls,128);
            for(size_t j=0;j<k && nn<1024;j++) next[nn++]=calls[j];
        }
        memcpy(level,next,nn*sizeof(*next));
    }
    return patched;
}

/* vm_fault_enter: `if (cs_bypass) { cs_violation = FALSE; ... }` is guarded by
 * a TBZ/CBZ that skips the bypass block; never taking it bypasses validation. */
static uint32_t dj_never(uint32_t w) {
    if((w&0x7e000000)==0x36000000) return (w|0x01000000)|31;
    return (w&0x80ffffe0)|0x3500001f;
}
static int dj_never_taken(uint32_t w) { return ((w&0x7f000000)==0x37000000 || (w&0x7f000000)==0x35000000) && (w&31)==31; }
/* cs_invalid_page() (standalone or inlined into vm_fault_enter):
 *   tbnz wF,#9 -> CS_KILLED store `orr wF,wF,#0x1000000`, kill, reject
 *   tbnz wF,#8 -> CS_HARD: reject the page
 * with threadsignal(thread, SIGKILL=9, EXC_BAD_ACCESS=1) on the kill path.
 * Both tests become `tbnz wzr` (or `tbz wzr` for inverted skips), so the page
 * is never rejected and the process is never killed. */
static int dj_cs_flag_test(uint32_t w,unsigned bit,unsigned f) {
    return (w&0x7ef8001f)==(0x36000000|(bit<<19)|f) || ((w&0x7ef8001f)==(0x36000000|(bit<<19)|31));
}
static int dj_cs_invalid_page(struct kd_ctx *c) {
    unsigned sites=0;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        size_t lo=r->off,hi=r->off+r->size;
        for(size_t p=(lo+0xa0+3)&~(size_t)3;p+0x100<=hi;p+=4) {
            uint32_t orr=kd_word(c,p);
            if((orr&0xfffffc00)!=0x32080000 || (orr&31)!=((orr>>5)&31)) continue;
            unsigned f=orr&31;int sig=0;
            for(size_t q=p;q<p+0x100;q+=4) {
                uint32_t a=kd_word(c,q),b=kd_word(c,q+4);
                int one=b==0x52800022 || b==0x320003e2 || b==0xd2800022 || b==0xb24003e2; /* EXC_BAD_ACCESS */
                if((a==0x52800121 && one) || (b==0x52800121 && (a==0x52800022 || a==0x320003e2))) sig=1;
                /* iOS 7: psignal_internal(p, NULL, NULL, 0, SIGKILL). */
                if(a==0x52800124 && !sig)
                    for(size_t z=q-12;z<=q+12;z+=4) if(kd_word(c,z)==0x52800003) sig=2;
            }
            if(!sig) continue;
            /* CS_KILL: `tbnz wF,#9,orr` or `tbz wF,#9,skip` falling into it. */
            size_t kill=KD_NONE,hard=KD_NONE,any=KD_NONE;
            /* iOS 9 branches to a block shortly before the store. */
            for(size_t q=p-0xa0;q<p;q+=4) {
                uint32_t w=kd_word(c,q);size_t t=kd_branch(c,q);
                if(!dj_cs_flag_test(w,9,f) || t==KD_NONE) continue;
                any=q;
                if((w&0x01000000)?t>q && t<=p && p-t<=0x40:t>p) kill=q;
            }
            /* iOS 7-8 `tbz wF,#9` jumps back to a no-kill block; TBZ and TBNZ alike
             * are decided by testing wzr, so the last CS_KILL test is the one. */
            if(kill==KD_NONE) kill=any;
            if(kill==KD_NONE) continue;
            for(size_t q=kill-0x20;q<p+0x40;q+=4)
                if(q!=kill && dj_cs_flag_test(kd_word(c,q),8,f) && (kd_word(c,q)&0x01000000)) { hard=q;break; }
            for(size_t q=p;q<p+0x40 && hard==KD_NONE;q+=4)
                if(dj_cs_flag_test(kd_word(c,q),8,f)) hard=q;
            if(sig==2 && hard==KD_NONE) continue;
            for(size_t s=0;s<2;s++) {
                size_t q=s?hard:kill;
                if(q==KD_NONE) continue;
                uint32_t w=kd_word(c,q);
                if(kd_add_word(c,q,(w&0xffffffe0)|31,"cs_invalid_page CS_KILL/CS_HARD test")) return -1;
            }
            sites++;
        }
    }
    return sites?0:kp_unsupported("No validated vm_fault_enter guard or cs_invalid_page");
}
/* iOS 15+: vm_fault_enter calls `cs_invalid_page(vaddr,&cs_killed)`, then `cbz w0,<allow>`,
 * ahead of its "rejecting invalid page" log. Returns that call, or KD_NONE. */
static size_t dj_cs_invalid_page_call(const struct kd_ctx *c) {
    size_t s=kd_string(c,"CODE SIGNING: process %d[%s]: rejecting invalid page"),ref,hit=KD_NONE;
    if(s==KD_NONE || (ref=kd_xref(c,0,c->len,s))==KD_NONE || ref<0x2000 || kd_xref(c,ref+4,c->len,s)!=KD_NONE) return KD_NONE;
    for(size_t p=ref-0x1800;p<ref;p+=4) {
        uint32_t sub=kd_word(c,p-4),call=kd_word(c,p),n=(sub>>10)&0xfff;
        if((sub&0xffc003ff)!=0xd10003a1 || n>0xff || (kd_word(c,p+4)&0xff00001f)!=0x34000000 ||
           ((call&0xfc000000)!=0x94000000 && call!=0x52800000)) continue;
        int cleared=0;
        for(size_t q=p-8;q>=p-0x30;q-=4) cleared|=kd_word(c,q)==(0xb80003bf|(((0x200-n)&0x1ff)<<12));
        if(!cleared) continue;
        if(hit!=KD_NONE) return KD_NONE;
        hit=p;
    }
    return hit;
}
static int dj_vm_fault_cs(struct kd_ctx *c) {
    size_t site=KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        size_t lo=r->off,hi=r->off+r->size;
        for(size_t p=(lo+0x200+3)&~(size_t)3;p+0x60<=hi;p+=4) {
            uint32_t w=kd_word(c,p),n=kd_word(c,p+4),m=kd_word(c,p+8);
            size_t hit=KD_NONE;
            /* iOS 12-13: tbnz #0x13; [cbz]; tbnz #0x12 then tb[n]z #2; the guard precedes the prior `b`.
             * Runs of single-bit tests (flag decoders) are not vm_fault_enter. */
            uint32_t before=kd_word(c,p-4);
            int run=(before&0x7f000000)==0x37000000 && (((before>>19)&31)|((before>>26)&32))==0x14;
            if(c->xnu>=4903 && !run && (w&0xfff80000)==0x37980000 &&
               ((n&0xfff80000)==0x37900000 || ((n&0xff000000)==0x34000000 && (m&0xfff80000)==0x37900000))) {
                int two=0;
                for(size_t q=p;q<p+0x60;q+=4) two|=(kd_word(c,q)&0xfef80000)==0x36100000;
                if(!two) continue;
                size_t b=KD_NONE;
                for(size_t q=p-4;q>=p-0x200;q-=4) if((kd_word(c,q)&0xff000000)==0x14000000) { b=q;break; }
                if(b==KD_NONE) continue;
                for(unsigned k=2;k<20;k++) {
                    size_t t=b+4-4*k;uint32_t g=kd_word(c,t);
                    if(kd_branch(c,t)!=b+4) continue;
                    if(((g&0xff000000)==0x34000000 || (g&0x7f000000)==0x36000000 || dj_never_taken(g))) { hit=t;break; }
                }
            }
            /* iOS 14+: `tbz w16+,#2` lands just before `tbz wN,#3; [mov xD,xS;] mov wM,#0`. */
            if(hit==KD_NONE && c->xnu>=4903 && ((w&0xfff80000)==0x36180000 || (dj_never_taken(w) && ((w>>19)&31)==3)) &&
               ((n&0xffffffe0)==0x52800000 || ((n&0xfffffe10)==0xaa170210 && (m&0xffffffe0)==0x52800000))) {
                for(size_t q=p-4;q>=p-0x80;q-=4) {
                    uint32_t t=kd_word(c,q);
                    if((t&0xfff80010)!=0x36100010) continue;
                    size_t to=kd_branch(c,q);
                    if(to!=KD_NONE && to<=p && p-to<=8) { hit=p;break; }
                }
            }
            if(hit==KD_NONE) continue;
            if(site!=KD_NONE && site!=hit) return kp_unsupported("Ambiguous vm_fault_enter cs_bypass guard");
            site=hit;
        }
    }
    if(site==KD_NONE) {
        size_t call=c->xnu>=8019?dj_cs_invalid_page_call(c):KD_NONE;
        return call==KD_NONE?dj_cs_invalid_page(c):kd_add_word(c,call,0x52800000,"vm_fault_enter cs_invalid_page call");
    }
    uint32_t w=kd_word(c,site);
    return kd_add_word(c,site,dj_never_taken(w)?w:dj_never(w),"vm_fault_enter cs_bypass guard");
}

/* LwVM's import of PE_i_can_has_kernel_configuration (iOS 9.3.2-10) is pointed
 * at a return-all-ones gadget so the system partition stays writable. */
static int dj_lwvm_rw(struct kd_ctx *c) {
    if(!memmem(c->buf,c->len,"com.apple.driver.LightweightVolumeManager",41)) { kp_absent("This kernel has no LightweightVolumeManager");return 0; }
    size_t fn=dp_symbol(c,"_PE_i_can_has_kernel_configuration"),s=kd_string(c,"LwVM::%s - config information invalid");
    if(fn==KD_NONE) {
        if(!memmem(c->buf,c->len,"PE_i_can_has_kernel_configuration",33)) { kp_absent("LwVM predates the kernel-configuration write check");return 0; }
        return kp_unsupported("PE_i_can_has_kernel_configuration has no unique symbol");
    }
    /* The embedded LwVM Mach-O precedes its cstrings inside __PRELINK_TEXT. */
    size_t h=KD_NONE;
    for(size_t p=s&~(size_t)3;s!=KD_NONE && p>=4 && s-p<0x800000;p-=4)
        if(kd_word(c,p)==0xfeedfacf && kd_word(c,p+12)==11) { h=p;break; }
    if(h==KD_NONE) return kp_unsupported("No LightweightVolumeManager Mach-O header");
    /* Imports live in __DATA or a __DATA_CONST GOT. */
    uint64_t lo[4],hi[4];unsigned segs=0;size_t p=h+32;
    for(uint32_t i=0;i<kd_word(c,h+16) && p+72<=c->len && segs<4;i++) {
        if(kd_word(c,p)==0x19 && !memcmp(c->buf+p+8,"__DATA",6)) { lo[segs]=kd_u64(c->buf+p+24);hi[segs]=lo[segs]+kd_u64(c->buf+p+32);segs++; }
        if(kd_word(c,p+4)<8) break;
        p+=kd_word(c,p+4);
    }
    if(!segs) return kp_unsupported("No LightweightVolumeManager data segment");
    size_t gadget=KD_NONE;
    for(size_t i=0;i<c->region_count && gadget==KD_NONE;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t q=(r->off+3)&~(size_t)3;q+8<=r->off+r->size;q+=4)
            if((kd_word(c,q)==0x92800000 || kd_word(c,q)==0x12800000) && kd_word(c,q+4)==0xd65f03c0) { gadget=q;break; }
    }
    if(gadget==KD_NONE) return kp_unsupported("No return-all-ones gadget in kernel text");
    unsigned slots=0;
    for(unsigned g=0;g<segs;g++) for(uint64_t va=lo[g];va+8<=hi[g];va+=8) {
        size_t q=kd_offset(c,va),t=q==KD_NONE?KD_NONE:dj_slot(c,q);
        if(t!=fn && t!=gadget) continue;
        if(dj_retarget(c,q,gadget,"LwVM PE_i_can_has_kernel_configuration import")) return -1;
        slots++;
    }
    /* The import is the check. */
    if(!slots) kp_absent("LwVM does not gate system-partition writes on this kernel");
    return 0;
}

/* dounmount(): `pvp = vnode_getparent(coveredvp); ...; vnode_rele(coveredvp);
 * vnode_put(coveredvp); ...; lock_vnode_and_post(pvp, NOTE_WRITE=2); vnode_put(pvp)`.
 * The rele call is vnode_rele_internal(vp, 0, 0, 0); NOPing it keeps a
 * reference on the covered vnode, so unmounting over / does not panic (KPF). */
static int dj_mov_x0(uint32_t w,unsigned *rn) { if((w&0xffe0ffff)!=0xaa0003e0) return 0; *rn=(w>>16)&31; return 1; }
static int dj_dounmount_vnode_rele(struct kd_ctx *c) {
    size_t site=KD_NONE,strong=KD_NONE;int ambiguous=0,strong_ambiguous=0;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        size_t lo=r->off+0x100,hi=r->off+r->size;
        for(size_t call=(lo+3)&~(size_t)3;call+0x410<=hi;call+=4) {
            /* vnode_rele_internal(vp,0,0,0): `mov w1|w2|w3,#0` and `mov x0,xV` in any order. */
            unsigned rn=32,x,seen=0;
            for(size_t q=call-16;q<call;q+=4) {
                uint32_t w=kd_word(c,q);
                if(w==0x52800001 || w==0x52800002 || w==0x52800003) seen|=1u<<(w&31);
                else if(dj_mov_x0(w,&x)) rn=x;
                else break;
            }
            if(seen!=0xe || rn==32) continue;
            uint32_t cw=kd_word(c,call);
            if(!da_bl(cw) && cw!=0xd503201f) continue;
            /* pvp from `mov x0,xV; bl vnode_getparent; mov xP,x0` shortly before. */
            unsigned parent=32;int getparent=0;
            for(size_t q=call-12;q>=call-0x80 && q>=lo;q-=4) {
                uint32_t w=kd_word(c,q);
                if((w&0xffffffe0)==0xaa0003e0 && da_bl(kd_word(c,q-4)) && dj_mov_x0(kd_word(c,q-8),&x)) { parent=w&31;getparent=x==rn && call-q<=0x18;break; }
            }
            /* `pvp = vnode_getparent(vp)` right before identifies dounmount on its own
             * (iOS 7 follows the release with mount_dropcrossref instead). */
            if(getparent) { if(strong!=KD_NONE && strong!=call) strong_ambiguous=1; strong=call; }
            if(!dj_mov_x0(kd_word(c,call+4),&x) || x!=rn || !da_bl(kd_word(c,call+8))) continue;
            size_t lock=KD_NONE;
            for(size_t q=call+4;q<call+0x400;q+=4) {
                uint32_t w=kd_word(c,q); /* mov w1|x1,#2 */
                if(w==0x52800041 || w==0x321f03e1 || w==0xd2800041 || w==0xb27f03e1) { lock=q;break; }
            }
            if(lock==KD_NONE) continue;
            size_t post;
            if(dj_mov_x0(kd_word(c,lock-4),&x) && da_bl(kd_word(c,lock+4))) post=lock+4;
            else if(dj_mov_x0(kd_word(c,lock+4),&x) && da_bl(kd_word(c,lock+8))) post=lock+8;
            else continue;
            if(parent==32) parent=x;
            if(!dj_mov_x0(kd_word(c,post+4),&x) || x!=parent || !da_bl(kd_word(c,post+8))) continue;
            if(site!=KD_NONE && site!=call) ambiguous=1;
            site=call;
        }
    }
    /* The full dounmount shape is from iOS 9.3 on; iOS 7-8 have only the getparent pairing. */
    if(c->xnu<3248) { site=strong;ambiguous=strong_ambiguous; }
    if(ambiguous) return kp_unsupported("Ambiguous dounmount covered-vnode release");
    if(site==KD_NONE) return kp_unsupported("No validated dounmount covered-vnode release");
    return kd_add_word(c,site,0xd503201f,"dounmount covered-vnode vnode_rele");
}

/* mount_common, xnu-3789.50+: after `mov/movk wK,#0x?27004f6|8; and wT,wFlags,wK;
 * orr wS,wA,wT` comes `orr wD,wS,#MNT_NOSUID` (patched to `mov wD,wS`). */
static int dj_nosuid(struct kd_ctx *c) {
    if(c->xnu<3789) { kp_absent("This kernel predates forced MNT_NOSUID mounts");return 0; }
    size_t site=KD_NONE;int anchors=0;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+0x30<=r->off+r->size;p+=4) {
            uint32_t a=kd_word(c,p),b=kd_word(c,p+4);
            if((a&0xff80001f)!=0x52800000+(a&31) || (b&0xff80001f)!=0x72800000+(a&31)) continue;
            uint32_t k=0;
            unsigned ha=(a>>21)&3,hb=(b>>21)&3;
            if(ha>1 || hb>1 || ha==hb) continue;
            k=(((a>>5)&0xffff)<<(16*ha))|(((b>>5)&0xffff)<<(16*hb));
            if(((k|8)&0x7fffffff)!=0x127004fe) continue;
            anchors++;
            for(size_t q=p+8;q<p+0x28;q+=4) {
                uint32_t w=kd_word(c,q);
                if((w&0xffc00000)==0xb9000000 || (w&0x7ff80000)==0x36d00000) break;
                if((w&0xfffffc00)==0x321d0000 || ((w&0xffe0ffe0)==0x2a0003e0 && (kd_word(c,q-4)&0xffe0fc00)==0x2a000000)) {
                    if(site!=KD_NONE && site!=q) return kp_unsupported("Ambiguous forced MNT_NOSUID");
                    site=q;break;
                }
            }
        }
    }
    if(site==KD_NONE) {
        if(anchors) { kp_absent("This kernel does not force MNT_NOSUID on mounts");return 0; }
        return kp_unsupported("No validated mount_common mount-flag update");
    }
    uint32_t w=kd_word(c,site);
    if((w&0xffe0ffe0)!=0x2a0003e0) w=0x2a0003e0|(((w>>5)&31)<<16)|(w&31);
    return kd_add_word(c,site,w,"mount_common forced MNT_NOSUID");
}

/* Make every path into the block that loads a quoted panic string unreachable:
 * branches to it become never-taken forms that keep their target (`cbnz wzr`,
 * `tbnz wzr`, `cbnz xzr` for b.cond), and a conditional skip over a fall-through
 * block becomes `b`. Returns the number of guarded blocks, or -1. */
static int dj_panic_guard(struct kd_ctx *c,const char *needle,const char *name) {
    size_t strings[4],refs[8];int blocks=0;
    size_t ns=da_strings(c,needle,strings,4);
    if(ns==KD_NONE) return kp_unsupported("Ambiguous panic string");
    for(size_t s=0;s<ns;s++) {
        if(strings[s]==0 || c->buf[strings[s]]!='"') continue;
        size_t nr=da_refs(c,strings[s],refs,8);
        if(nr==KD_NONE) return kp_unsupported("Too many panic string references");
        for(size_t i=0;i<nr;i++) {
            size_t start,end,block=refs[i];
            if(!kd_exec_bounds(c,block,&start,&end)) return -1;
            int edges=0;
            /* A log call can fall through into the panic: if nothing branches to the
             * block, extend it back past that `bl`. */
            for(int ext=0;ext<3 && !edges;ext++) {
            if(ext) { if(!da_bl(kd_word(c,block-4))) break; block-=4; }
            while(block>start+4 && refs[i]-block<64*(size_t)(ext+1)) {
                uint32_t w=kd_word(c,block-4);
                if(da_bl(w) || da_b(w) || da_ret(w) || dj_conditional(w) || (w&0xffe0001f)==0xd4200000) break;
                block-=4;
            }
            uint32_t before=kd_word(c,block-4);
            size_t skip=kd_branch(c,block-4);
            if((dj_conditional(before) || da_b(before)) && skip!=KD_NONE && skip>refs[i]) {
                int64_t d=(int64_t)kd_va(c,skip)-(int64_t)kd_va(c,block-4);
                if(kd_add_word(c,block-4,0x14000000|((uint32_t)(d>>2)&0x03ffffff),name)) return -1;
                edges++;
            }
            /* Panic blocks are often cold code; b.cond/cbz reach +-1MB. */
            size_t lo=block>start+0x100000?block-0x100000:start,hi=block+0x100000<end?block+0x100000:end;
            for(size_t q=lo;q<hi;q+=4) {
                uint32_t w=kd_word(c,q),n;
                if(!dj_conditional(w) || kd_branch(c,q)!=block) continue;
                if((w&0x7c000000)==0x34000000) n=w|0x0100001f; /* cb[n]z / tb[n]z -> cbnz/tbnz zr */
                else n=0xb500001f|(w&0x00ffffe0);
                if(kd_add_word(c,q,n,name)) return -1;
                edges++;
            }
            }
            if(!edges) return kp_unsupported("No validated branch into the panic block");
            blocks++;
        }
    }
    return blocks;
}
/* APFS on sealed system volumes (iOS 14+): booting the live filesystem panics
 * "Rooting from the live fs of a sealed volume is not allowed" (iOS 15+), and a modified
 * system volume panics "root volume seal is broken". */
static int dj_apfs_sealed_livefs(struct kd_ctx *c) {
    if(c->xnu<7195) { kp_absent("This kernel predates sealed system volumes");return 0; }
    int a=dj_panic_guard(c,"Rooting from the live fs of a sealed volume","APFS sealed live-fs root panic");
    if(a<0) return -1;
    int b=dj_panic_guard(c,"root volume seal is broken","APFS root seal broken panic");
    if(b<0) return -1;
    if((!a && c->xnu>=8019) || !b) return kp_unsupported("No validated APFS sealed-volume panic");
    return 0;
}

/* sysent: exit..wait4 take (1,0,3,3,3,1,4) arguments of 4 bytes each, kept in
 * the int16 pair ending every entry; old creat (8) and old execv (11) share nosys. */
static size_t dj_syscall(const struct kd_ctx *c,unsigned n) {
    static const unsigned char nargs[7]={1,0,3,3,3,1,4};
    size_t found=KD_NONE,fs=0;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!dj_data_region(r)) continue;
        for(size_t s=16;s<=40;s+=8) {
            if(r->size<200*s) continue;
            for(size_t p=(r->off+7)&~(size_t)7;p+200*s<=r->off+r->size;p+=8) {
                int ok=1;
                for(unsigned k=0;k<7 && ok;k++) {
                    uint32_t v=read_le32(c->buf+p+(k+1)*s+s-4);
                    ok=v==((uint32_t)nargs[k]|(uint32_t)nargs[k]<<18);
                }
                if(!ok || kd_u64(c->buf+p+8*s)!=kd_u64(c->buf+p+11*s)) continue;
                for(unsigned k=0;k<200 && ok;k++) ok=dj_code_slot(c,p+k*s)!=KD_NONE;
                if(!ok) continue;
                if(found!=KD_NONE) return KD_NONE;
                found=p;fs=s;
            }
        }
    }
    return found==KD_NONE?KD_NONE:dj_code_slot(c,found+n*fs);
}
/* Follow an argument-unpacking thunk's tail branch. */
static size_t dj_tail(const struct kd_ctx *c,size_t fn) {
    for(size_t q=fn;q<fn+0x40;q+=4) {
        uint32_t w=kd_word(c,q);
        if(da_b(w)) return kd_branch(c,q);
        if(da_bl(w) || da_ret(w) || kd_prologue(w)) break;
    }
    return fn;
}
/* The branch target unlocks and returns EINVAL: `mov wE,#22` after at most a
 * register move, an unlock call and unconditional branches. */
static int dj_einval(const struct kd_ctx *c,size_t t) {
    for(unsigned i=0;i<8 && t!=KD_NONE;i++) {
        uint32_t w=kd_word(c,t);
        if((w&0xffffffe0)==0x528002c0) return 1;
        if(da_b(w)) t=kd_branch(c,t);
        else if(da_bl(w) || (w&0xffe0ffe0)==0xaa0003e0) t+=4;
        else return 0;
    }
    return 0;
}
/* `mov wR,#1; movk wR,#0x1000,lsl#16` or `mov wR,#0x10000000; movk wR,#1` ending at q. */
static int dj_cs_valid_mask(const struct kd_ctx *c,size_t q) {
    uint32_t w=kd_word(c,q),v=kd_word(c,q-4);unsigned t=w&31;
    return ((w&0xffffffe0)==0x72a20000 && (v==(0x52800020|t) || v==(0x320003e0|t))) ||
           (w==(0x72800020|t) && v==(0x52a20000|t));
}
/* csops_internal refuses CS_OPS_BLOB, ENTITLEMENTS_BLOB, IDENTITY, TEAMID and
 * DER_ENTITLEMENTS_BLOB with EINVAL unless csflags has CS_VALID|CS_DEBUGGED
 * (0x10000001 built by a mov/movk pair), via `tst; b.eq` or `and; cbz`.
 * Before CS_DEBUGGED (iOS 7-8) the guard is `ldrb wF,[p,#csflags]; tbz wF,#0`.
 * Each guard branch becomes a NOP. */
static int dj_csops(struct kd_ctx *c) {
    size_t fn=dj_syscall(c,169);
    if(fn==KD_NONE) return kp_unsupported("No unique sysent csops entry");
    fn=dj_tail(c,fn);
    if(fn==KD_NONE || kd_function(c,fn)!=fn) return kp_unsupported("No csops_internal function");
    size_t sites[16],n=0,end,stop;
    if(!kd_exec_bounds(c,fn,NULL,&end)) return -1;
    for(stop=fn;stop+8<=end && stop<fn+0x3000 && kd_function(c,stop)==fn;stop+=4) {}
    unsigned mask=0;
    for(size_t q=fn+4;q<stop;q+=4) if(dj_cs_valid_mask(c,q)) mask|=1u<<(kd_word(c,q)&31);
    for(int legacy=0;legacy<2 && !n;legacy++)
        for(size_t q=fn;q<stop;q+=4) {
            uint32_t w=kd_word(c,q),x=kd_word(c,q+4);unsigned r=(w>>16)&31,t=w&31;
            /* A mask built just before the test, or a hoisted one whose guard returns EINVAL. */
            int local=0,hoisted=0;
            if(!legacy && (mask>>r&1)) {
                for(size_t p=q-4;p>fn && q-p<=64 && !local;p-=4) {
                    if(dj_cs_valid_mask(c,p) && (kd_word(c,p)&31)==r) local=1;
                    else if(dj_writes(kd_word(c,p),r) || (kd_word(c,p)&0xffe0ffe0)==(0x2a0003e0|r)) break;
                }
                hoisted=!local && r>=19;
            }
            int test=(local || hoisted) && ((w&0x7f20fc1f)==0x6a00001f || (w&0x7f20fc00)==0x0a000000),guard;
            if(legacy) guard=(w&0xffc00000)==0x39400000 && (x&0xfff8001f)==(0x36000000|t);
            else guard=test && ((w&0x7f20fc1f)==0x6a00001f ? (x&0xff00001f)==0x54000000 : (x&0x7f00001f)==(0x34000000|t));
            size_t to=guard?kd_branch(c,q+4):KD_NONE;
            if(guard) guard=to>q && to<stop && (local || dj_einval(c,to));
            else if(x==0xd503201f) guard=legacy?(w&0xffc00000)==0x39400000:test;
            if(!guard) continue;
            if(n==sizeof(sites)/sizeof(*sites)) return kp_unsupported("Too many csops CS_VALID guards");
            sites[n++]=q+4;
        }
    if(!n) return kp_unsupported("No validated csops CS_VALID guard");
    for(size_t i=0;i<n;i++) if(kd_add_word(c,sites[i],0xd503201f,"csops CS_VALID guard")) return -1;
    return 0;
}

/* Epilogue, an optional arm64e `autibsp; eor x16,x30,x30,lsl#1; tbz x16,#62; brk` LR check, then a tail call. */
static int dj_epilogue_tail(const struct kd_ctx *c,size_t p) {
    for(size_t q=p;q<p+36;q+=4) {
        uint32_t w=kd_word(c,q);
        if(da_b(w)) return 1;
        if((w&0xffc00000)!=0xa9400000 && (w&0xffc00000)!=0xa8c00000 && (w&0xff0003ff)!=0x910003ff &&
           w!=0xd50323ff && w!=0xca1e07d0 && (w&0xffffe01f)!=0xb6f00010 && (w&0xffe0001f)!=0xd4200000) return 0;
    }
    return 0;
}
/* Sandbox's syscall-filter setter tail-calls proc_set_syscall_filter_mask(p,
 * which, mask, masklen[which]): `adrp x8; add x8; ldr x8,[x8,wW,xtw #3];
 * ldr w3,[x8]; mov x0,xP; mov x1,xW; mov x2,xM; ...; b`. A NULL mask means
 * no filter for that syscall class, so `mov x2,xM` becomes `mov x2,xzr`. */
static int dj_protobox(struct kd_ctx *c) {
    if(!memmem(c->buf,c->len,"(apply-protobox)",16)) { kp_absent("This kernel has no Sandbox protobox");return 0; }
    size_t site=KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+0x30<=r->off+r->size;p+=4) {
            uint32_t l=kd_word(c,p+8);
            if((kd_word(c,p)&0x9f00001f)!=0x90000008 || (kd_word(c,p+4)&0xffc003ff)!=0x91000108 ||
               (l&0xffe01fff)!=0xf8601908 || ((l>>13)&3)!=2 || kd_word(c,p+12)!=0xb9400103) continue;
            uint32_t x0=kd_word(c,p+16),x1=kd_word(c,p+20),x2=kd_word(c,p+24);
            if((x0&0xffe0ffff)!=0xaa0003e0 || x1!=(0xaa0003e1|((l>>16)&31)<<16) || (x2&0xffe0ffff)!=0xaa0003e2) continue;
            if(!dj_epilogue_tail(c,p+28)) continue;
            if(site!=KD_NONE) return kp_unsupported("Ambiguous Sandbox syscall-filter setter");
            site=p+24;
        }
    }
    /* iOS 26.0 bounds-checks the masklen pointer first: `csel x10,..; ldr x8,[x10]; ldr w3,[x8]`. */
    for(size_t i=0;i<c->region_count && c->xnu>=12377;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable || site!=KD_NONE) continue;
        for(size_t p=(r->off+7)&~(size_t)3;p+0x44<=r->off+r->size;p+=4) {
            uint32_t sel=kd_word(c,p-4),l=kd_word(c,p),x0=kd_word(c,p+8),x1=kd_word(c,p+12),x2=kd_word(c,p+16);
            if(kd_word(c,p+4)!=0xb9400103 || (l&0xfffffc1f)!=0xf9400008 || (sel&0xffe00c00)!=0x9a800000 || (sel&31)!=((l>>5)&31) ||
               (x0&0xffe0ffff)!=0xaa0003e0 || (x1&0xffe0ffff)!=0xaa0003e1 || (x2&0xffe0ffff)!=0xaa0003e2) continue;
            if(!dj_epilogue_tail(c,p+20)) continue;
            if(site!=KD_NONE) return kp_unsupported("Ambiguous Sandbox syscall-filter setter");
            site=p+16;
        }
    }
    if(site==KD_NONE) {
        if(c->xnu<8792) { kp_absent("Protobox installs no syscall filter mask before iOS 16");return 0; }
        return kp_unsupported("No validated Sandbox syscall-filter setter");
    }
    return kd_add_word(c,site,0xaa1f03e2,"Sandbox syscall filter mask");
}

/* spawn_validate_persona (iOS 17.6+): when the caller's uid
 * (`ldr wU,[xC,#0x18]; cbz wU`) is not 0, a persona with uid
 * (`ldr wN,[xP,#8]; cbz wN`) or gid (`ldr wN,[xP,#0xc]; cbz wN`) 0 is refused.
 * Both persona checks become NOPs. */
static int dj_persona(struct kd_ctx *c) {
    size_t site=KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+24<=r->off+r->size;p+=4) {
            uint32_t w[6];
            for(unsigned k=0;k<6;k++) w[k]=kd_word(c,p+4*k);
            if((w[0]&0xfffffe10)!=0xb9401a00 || (w[1]&0xff00001f)!=(0x34000000|(w[0]&31))) continue;
            if((w[2]&0xffc00000)!=0xb9400000 || ((w[2]>>10)&0xfff)!=2 ||
               (w[4]&0xffc00000)!=0xb9400000 || ((w[4]>>10)&0xfff)!=3 || ((w[2]^w[4])&0x3e0)) continue;
            int ok=1;
            for(unsigned k=3;k<6;k+=2)
                ok&=w[k]==0xd503201f || (w[k]&0xff00001f)==(0x34000000|(w[k-1]&31));
            if(!ok) continue;
            if(site!=KD_NONE) return kp_unsupported("Ambiguous spawn_validate_persona root checks");
            site=p;
        }
    }
    if(site==KD_NONE) {
        if(c->xnu<10063) { kp_absent("spawn_validate_persona has no root persona check before iOS 17.6");return 0; }
        return kp_unsupported("No validated spawn_validate_persona root checks");
    }
    return kd_add_word(c,site+12,0xd503201f,"spawn_validate_persona uid 0 check") ||
           kd_add_word(c,site+20,0xd503201f,"spawn_validate_persona gid 0 check");
}

/* Zero padding between the last section and the end of the kernel's executable
 * text segment (`__TEXT_EXEC`, or `__TEXT` before iOS 10); for filesets, the
 * com.apple.kernel entry's. */
static int dj_cave_region(const struct kd_ctx *c,size_t header,size_t *lo,size_t *hi) {
    if(header>c->len || c->len-header<32) return 0;
    uint32_t n=kd_word(c,header+16),bytes=kd_word(c,header+20);
    size_t p=header+32,end=p+bytes;
    if(bytes>c->len-p) return 0;
    for(uint32_t i=0;i<n && p+8<=end;i++) {
        uint32_t cmd=kd_word(c,p),size=kd_word(c,p+4);
        if(size<8 || size>end-p) return 0;
        if(cmd==0x80000035 && size>=32) {
            size_t name=p+kd_word(c,p+24),entry=(size_t)kd_u64(c->buf+p+16);
            if(name<p+size && !strcmp((const char *)c->buf+name,"com.apple.kernel")) return dj_cave_region(c,entry,lo,hi);
        }
        if(cmd==0x19 && size>=72 && (kd_word(c,p+60)&4)) {
            int exec=!memcmp(c->buf+p+8,"__TEXT_EXEC\0",12),text=!memcmp(c->buf+p+8,"__TEXT\0",7);
            /* Fileset entries record the exact size; the page tail is in vmsize. */
            uint64_t fo=kd_u64(c->buf+p+40),fs=kd_u64(c->buf+p+48),vs=kd_u64(c->buf+p+32);uint32_t ns=kd_word(c,p+64);
            if(vs>fs && fo<=c->len && vs<=c->len-fo) fs=vs;
            if((exec || text) && ns && ns<=(size-72)/80 && fo<=c->len && fs<=c->len-fo) {
                size_t last=0;
                for(uint32_t j=0;j<ns;j++) {
                    size_t s=p+72+(size_t)j*80,o=kd_word(c,s+48),z=(size_t)kd_u64(c->buf+s+40);
                    if(o && o+z>last) last=o+z;
                }
                last=(last+15)&~(size_t)15;
                size_t top=(size_t)(fo+fs);
                while(top>last && !kd_executable(c,top-4)) top-=4;
                if(last>fo && last<top && kd_executable(c,last)) { *lo=last;*hi=top; if(exec) return 1; }
            }
        }
        p+=size;
    }
    return *hi>*lo;
}
/* Before iOS 10 `__TEXT` holds both the Mach-O header and the code, so the
 * padding between the load commands and the first section is executable. */
static int dj_header_gap(const struct kd_ctx *c,size_t *lo,size_t *hi) {
    uint32_t n=kd_word(c,16);
    size_t p=32,end=p+kd_word(c,20),first=KD_NONE;
    if(c->xnu>=3789 || end>c->len) return 0;
    for(uint32_t i=0;i<n && p+8<=end;i++) {
        uint32_t size=kd_word(c,p+4);
        if(size<8 || size>end-p) return 0;
        if(kd_word(c,p)==0x19 && size>=152 && !memcmp(c->buf+p+8,"__TEXT\0",7) && !kd_u64(c->buf+p+40) &&
           (kd_word(c,p+60)&4) && !memcmp(c->buf+p+72,"__text\0",7)) first=kd_word(c,p+72+48);
        p+=size;
    }
    if(first==KD_NONE || first>c->len || end+0x40>=first) return 0;
    *lo=(end+0x3f)&~(size_t)0x3f;*hi=first;return 1;
}
/* Place position-independent code in the cave: reuse an identical copy left by
 * a previous run, else the first zero span no planned edit uses. */
static size_t dj_cave_put(const struct kd_ctx *c,const uint32_t *code,size_t n,const char *name) {
    size_t lo=0,hi=0,bytes=n*4,at=KD_NONE;
    if((!dj_cave_region(c,0,&lo,&hi) || hi-lo<bytes) && (!dj_header_gap(c,&lo,&hi) || hi-lo<bytes)) return KD_NONE;
    for(size_t p=lo;p+bytes<=hi && at==KD_NONE;p+=4) {
        size_t k=0;
        while(k<n && kd_word(c,p+4*k)==code[k]) k++;
        if(k==n) at=p;
    }
    for(size_t p=lo;p+bytes<=hi && at==KD_NONE;p+=4) {
        int free=1;
        for(size_t k=0;k<bytes && free;k++) free=!c->buf[p+k];
        for(size_t e=0;e<kp.count && free;e++) free=kp.edits[e].off>=p+bytes || kp.edits[e].off+kp.edits[e].size<=p;
        if(free) at=p;
    }
    if(at==KD_NONE) return KD_NONE;
    for(size_t k=0;k<n;k+=8) {
        unsigned char b[32];size_t m=n-k<8?n-k:8;
        for(size_t i=0;i<m;i++) for(unsigned j=0;j<4;j++) b[4*i+j]=(unsigned char)(code[k+i]>>(8*j));
        if(kp_add(at+4*k,kd_va(c,at+4*k),b,4*m,name,0)) return KD_NONE;
    }
    return at;
}
static int dj_b(uint64_t from,uint64_t to,uint32_t *w) {
    int64_t d=(int64_t)(to-from);
    if((d&3) || d< -(INT64_C(1)<<27) || d>=(INT64_C(1)<<27)) return -1;
    *w=0x14000000|((uint32_t)(d>>2)&0x03ffffff);
    return 0;
}
/* AMFI's mpo_cred_label_update_execve, from its ops initialisation or static ops. */
static size_t dj_amfi_execve(const struct kd_ctx *c) {
    struct ka_scope s;unsigned base;
    if(!ka_scope(c,&s)) {
        size_t fn=dj_amfi_hook(c,&s,JB_MPO_CRED_LABEL_UPDATE_EXECVE,&base);
        if(fn!=KD_NONE) return fn;
    }
    size_t ops=dj_policy_ops(c,"Apple Mobile File Integrity","AMFI");
    return ops==KD_NONE?KD_NONE:dj_code_slot(c,ops+JB_MPO_CRED_LABEL_UPDATE_EXECVE*8);
}
/* Every return of AMFI's execve hook branches to a stub that ORs
 * CS_PLATFORM_BINARY into *csflags (the 10th argument, at [sp,#8] on return)
 * and then returns with the original `ret`/`retab`. */
static int dj_platform_binary(struct kd_ctx *c) {
    if(c->xnu<2782) { kp_absent("CS_PLATFORM_BINARY arrived with iOS 8");return 0; }
    size_t fn=dj_amfi_execve(c),end;
    if(fn==KD_NONE) return kp_unsupported("No AMFI cred_label_update_execve hook");
    if(!kd_exec_bounds(c,fn,NULL,&end)) return -1;
    uint32_t stub[6]={0xf94007f0,0xb4000090,0xb9400211,0x32060231,0xb9000211,0};
    size_t sites[32],n=0,stubs[2]={KD_NONE,KD_NONE};uint32_t rets[2]={0xd65f03c0,0xd65f0fff};
    /* A `bti c` landing pad sits before the function start the lookup reports. */
    size_t key=kd_function(c,fn+8);
    for(size_t q=fn;q+4<=end && q<fn+0x4000 && (q<fn+8 || kd_function(c,q)==key);q+=4) {
        uint32_t w=kd_word(c,q);
        size_t t=da_b(w)?kd_branch(c,q):KD_NONE;
        int ours=t!=KD_NONE && kd_word(c,t)==stub[0] && kd_word(c,t+4)==stub[1] && kd_word(c,t+16)==stub[4];
        if(!da_ret(w) && !ours) continue;
        if(w==0xd65f0bff) return kp_unsupported("AMFI execve hook returns with retaa");
        if(n==32) return kp_unsupported("Too many AMFI execve hook returns");
        sites[n++]=q;
    }
    if(!n) return kp_unsupported("AMFI execve hook has no validated return");
    for(size_t i=0;i<n;i++) {
        uint32_t w=kd_word(c,sites[i]);
        if(da_b(w)) w=kd_word(c,kd_branch(c,sites[i])+20);
        unsigned k=w==rets[1];
        if(w!=rets[k]) return kp_unsupported("AMFI execve hook return is not ret or retab");
        if(stubs[k]==KD_NONE) {
            stub[5]=w;
            if((stubs[k]=dj_cave_put(c,stub,6,"platform-binary csflags stub"))==KD_NONE)
                return kp_unsupported("No room for the platform-binary stub in kernel text padding");
        }
        uint32_t b;
        if(dj_b(kd_va(c,sites[i]),kd_va(c,stubs[k]),&b)) return kp_unsupported("platform-binary stub is out of branch range");
        if(kd_add_word(c,sites[i],b,"AMFI execve hook return")) return -1;
    }
    return 0;
}

/* exec_check_permissions: `if ((vp->v_mount->mnt_flag & MNT_NOSUID) ||
 * (p->p_lflag & P_LTRACED)) vap->va_mode &= ~(VSUID|VSGID);` compiles to
 * `ldrb wF,[mnt,#flag]; tbnz wF,#3,strip`, a second `tbnz` to the same block, and
 * `and wM,wM,#~0xc00` there. The MNT_NOSUID test becomes `tbnz wzr` (never taken),
 * so setuid/setgid binaries keep their ids on nosuid mounts; traced ones still lose them. */
static int dj_setuid(struct kd_ctx *c) {
    size_t site=KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t q=(r->off+7)&~(size_t)3;q+0x30<=r->off+r->size;q+=4) {
            uint32_t w=kd_word(c,q);int loaded=(w&31)==31;
            for(size_t s=q-12;s<q && !loaded;s+=4) loaded=(kd_word(c,s)&0xffc0001f)==(0x39400000|(w&31));
            if((w&0xfff80000)!=0x37180000 || !loaded) continue;
            size_t t=kd_branch(c,q),strip=KD_NONE;
            if(t==KD_NONE || t<=q || t-q>0x30) continue;
            for(size_t s=t;s<t+12;s+=4) {
                uint32_t a=kd_word(c,s);
                if(((a&0xfffffc00)==0x12147400 && (a&31)==((a>>5)&31)) || (a&0xffffffe0)==0x529e7fe0) strip=s; /* or `mov wK,#0xf3ff` */
            }
            int traced=0;
            /* P_LTRACED: `tbnz` to the strip, or `tbz` past it falling into it. */
            for(size_t s=q+4;s<q+20;s+=4) {
                uint32_t a=kd_word(c,s);
                traced|=((a&0x7f000000)==0x37000000 && kd_branch(c,s)==t) || ((a&0x7f000000)==0x36000000 && s+4==t);
            }
            if(strip==KD_NONE || !traced) continue;
            if(site!=KD_NONE) return kp_unsupported("Ambiguous exec MNT_NOSUID setuid strip");
            site=q;
        }
    }
    if(site==KD_NONE) return kp_unsupported("No validated exec MNT_NOSUID setuid strip");
    return kd_add_word(c,site,kd_word(c,site)|31,"exec MNT_NOSUID setuid strip");
}

static int patch_jailbreak(struct kd_ctx *c,enum kp_id id) {
    switch(id) {
    case KP_TFP0:return dj_tfp0(c);
    case KP_TASK_CONVERSION:return dj_task_conversion(c);
    case KP_CONVERT_PORT_TO_MAP:return dj_convert_port_to_map(c);
    case KP_ROOTFS_REMOUNT:return dj_rootfs_remount(c);
    case KP_SANDBOX:return dj_sandbox(c);
    case KP_VM_FAULT_CS:return dj_vm_fault_cs(c);
    case KP_LWVM_RW:return dj_lwvm_rw(c);
    case KP_DOUNMOUNT_VNODE_RELE:return dj_dounmount_vnode_rele(c);
    case KP_NOSUID:return dj_nosuid(c);
    case KP_APFS_SEALED_LIVEFS:return dj_apfs_sealed_livefs(c);
    case KP_CSOPS:return dj_csops(c);
    case KP_PROTOBOX:return dj_protobox(c);
    case KP_PERSONA:return dj_persona(c);
    case KP_PLATFORM_BINARY:return dj_platform_binary(c);
    case KP_SETUID:return dj_setuid(c);
    case KP_VM_MAP_ENTER: {
        /* mach_vm_allocate (trap 10) -> vm_map_enter's cur_protection W^X strip. */
        int rc=dj_wx_from_trap(c,10,"vm_map W^X execute strip");
        if(!rc) rc=dj_wx_from_trap(c,15,"vm_map W^X execute strip"); /* mach_vm_map */
        if(rc<0) return -1;
        return rc?0:kp_unsupported("No validated vm_map_enter W^X strip");
    }
    case KP_APFS_ROOT_SNAPSHOT:return jb_apfs_root_snapshot(c->buf,c->len,c->xnu,dj_va64,c);
    case KP_TFP_ANYONE:return dj_policy_pair(c,jb_task_hooks,sizeof(jb_task_hooks)/sizeof(*jb_task_hooks),"MAC task-port check hook");
    case KP_GET_TASK_ALLOW:return dj_policy_pair(c,jb_debug_hooks,sizeof(jb_debug_hooks)/sizeof(*jb_debug_hooks),"MAC debug check hook");
    default:return kp_unsupported("This jailbreak patch has no ARM64 finder");
    }
}
