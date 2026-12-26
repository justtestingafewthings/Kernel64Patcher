/* ARM32 jailbreak patch discovery for iPhone OS, iOS and watchOS kernels. */

static int wj_thumb_symbol(const struct wk_image *im,size_t p) {
    for(uint32_t j=0;j<im->nsyms;j++) {
        const unsigned char *sym=im->b+im->symoff+(size_t)j*12;
        uint32_t value=read_le32(sym+8);
        if(!(sym[4]&0xe0) && wk_off(im,value&~1u)==p && ((value&1u) || (sym[6]&8u))) return 1;
    }
    return 0;
}
static int wj_code(const struct wk_image *im,size_t p) { return p!=SIZE_MAX && wk_code(im,p).end; }

/* mach_trap_table: argument counts identify traps 0, 31 (mach_msg), 45 and 46. */
static size_t wj_traps(const struct wk_image *im,size_t *stride,size_t *field) {
    size_t found=SIZE_MAX;
    for(size_t m=0;m<im->nmaps;m++) {
        size_t start=im->maps[m].off,end=start+im->maps[m].size;
        for(size_t s=8;s<=24;s+=4) {
            if(end-start<128*s) continue;
            for(size_t p=(start+3)&~(size_t)3;p+128*s<=end;p+=4) {
                const unsigned char *b=im->b+p;
                if(b[0] || b[31*s]!=7 || b[45*s]!=3 || b[46*s]!=2) continue;
                for(size_t f=4;f<s;f+=4) {
                    uint32_t invalid=read_le32(b+f),t45=read_le32(b+45*s+f);
                    if(!invalid || t45==invalid || read_le32(b+s+f)!=invalid || read_le32(b+2*s+f)!=invalid) continue;
                    unsigned n=0;
                    for(;n<128 && wj_code(im,wk_off(im,read_le32(b+n*s+f)&~1u));n++) {}
                    if(n<128) continue;
                    if(found!=SIZE_MAX && *stride==s && p>found && p-found<s) continue;
                    if(found!=SIZE_MAX && found!=p) return SIZE_MAX;
                    found=p;*stride=s;*field=f;
                }
            }
        }
    }
    return found;
}
static size_t wj_trap(const struct wk_image *im,unsigned n,int *thumb) {
    size_t s=0,f=0,t=wj_traps(im,&s,&f);
    if(t==SIZE_MAX) return SIZE_MAX;
    uint32_t v=read_le32(im->b+t+n*s+f);
    *thumb=v&1;
    return wk_off(im,v&~1u);
}
static size_t wj_function(const struct wk_image *im,unsigned trap,const char *symbol,int *thumb) {
    size_t fn=wj_trap(im,trap,thumb);
    if(fn!=SIZE_MAX) return fn;
    fn=wk_symbol(im,symbol);
    if(fn!=SIZE_MAX) *thumb=wj_thumb_symbol(im,fn);
    return fn;
}
static int wj_low_mov_self(uint16_t h,unsigned r) { return r<8 && h==(0x4600|(r<<3)|r); }
/* Thumb-2 B.W (T4). */
static int wj_bw(const struct wk_image *im,const char *name,size_t from,size_t to) {
    int64_t d=(int64_t)wk_va(im,to)-(int64_t)wk_va(im,from)-4;
    if((d&1) || d< -(1<<24) || d>=(1<<24)) return -1;
    uint32_t v=(uint32_t)d,s=(v>>24)&1,i1=(v>>23)&1,i2=(v>>22)&1;
    uint16_t a=(uint16_t)(0xf000|(s<<10)|((v>>12)&0x3ff));
    uint16_t b=(uint16_t)(0x9000|((!(i1^s))<<13)|((!(i2^s))<<11)|((v>>1)&0x7ff));
    unsigned char bytes[4]={(unsigned char)a,(unsigned char)(a>>8),(unsigned char)b,(unsigned char)(b>>8)};
    return wk_add(im,name,from,bytes,4);
}
/* Remove a conditional Thumb branch: EQ falls through, NE always branches. */
static int wj_thumb_decide(struct wk_image *im,const char *name,size_t br,int equal_fails) {
    const unsigned char nop[2]={0x00,0xbf},nopw[4]={0xaf,0xf3,0x00,0x80};
    uint16_t c=wk_u16(im,br),d=wk_u16(im,br+2);
    int kind;size_t to=wk_branch(im,br,&kind);
    if(c==0xbf00) return wk_add(im,name,br,nop,2);
    if(c==0xf3af && d==0x8000) return wk_add(im,name,br,nopw,4);
    if(kind==2) return wk_add(im,name,br,im->b+br,wk_width(im,br));
    if(kind!=1 || to==SIZE_MAX) return 1;
    unsigned cond=wk_width(im,br)==2?(c>>8)&15:(c>>6)&15;
    if(cond>1) return 1;
    if((cond==0)==equal_fails) return wk_add(im,name,br,wk_width(im,br)==2?nop:nopw,wk_width(im,br));
    return wk_width(im,br)==2?wk_b(im,name,br,to):wj_bw(im,name,br,to);
}

/* Thumb: the pid argument is loaded from args+4 by LDR, LDRD or LDM, then
 * tested with CBZ/CBNZ or CMP #0 + BEQ/BNE before the first call. */
static int wj_tfp0_thumb(struct wk_image *im,size_t fn) {
    const char *name="task_for_pid pid 0 rejection";
    struct wk_range code=wk_code(im,fn);
    unsigned pid=16;
    for(size_t q=fn;q<fn+0x60 && q+4<=code.end;q+=wk_width(im,q)) {
        uint16_t a=wk_u16(im,q),b=wk_u16(im,q+2);
        if(pid==16) {
            if((a&0xffc0)==0x6840) pid=a&7;
            else if((a&0xfff0)==0xf8d0 && (b&0xfff)==4) pid=b>>12;
            else if((a&0xfff0)==0xe9d0 && (b&0xff)==1) pid=b>>12;
            else if((a&0xfff0)==0xe9d0 && (b&0xff)==0) pid=(b>>8)&15;
            else if((a&0xffd0)==0xe890) {
                unsigned seen=0;
                for(unsigned r=0;r<16;r++) if(b&(1u<<r)) { if(seen++==1) { pid=r;break; } }
            }
            continue;
        }
        int kind;size_t to=wk_branch(im,q,&kind);
        if((a&0xff00)==0x4600 && ((a>>3)&15)==pid && !wj_low_mov_self(a,pid)) { pid=(a&7)|((a>>4)&8);continue; }
        if(wj_low_mov_self(a,pid) || kind==2) return wk_add(im,name,q,im->b+q,wk_width(im,q));
        if(pid<8 && (a&0xf507)==(0xb100|pid)) {
            if(a&0x800) return wk_b(im,name,q,to);
            uint16_t m=(uint16_t)(0x4600|(pid<<3)|pid);
            unsigned char bytes[2]={(unsigned char)m,(unsigned char)(m>>8)};
            return wk_add(im,name,q,bytes,2);
        }
        if((pid<8 && a==(0x2800|(pid<<8))) || (a==(0xf1b0|pid) && b==0x0f00)) {
            size_t br=q+wk_width(im,q);
            for(unsigned n=0;n<6 && br+4<=code.end;n++,br+=wk_width(im,br)) {
                uint16_t c=wk_u16(im,br);
                int bk;(void)wk_branch(im,br,&bk);
                if(c==0xbf00 || bk || (c==0xf3af && wk_u16(im,br+2)==0x8000)) {
                    int rc=wj_thumb_decide(im,name,br,1);
                    if(rc<=0) return rc;
                    break;
                }
                /* Only flag-preserving loads, stores and moves may separate the test and branch. */
                if(!((c&0xf000)==0x9000 || (c&0xf000)==0x6000 || (c&0xffe0)==0xe9c0 ||
                     (c&0xffe0)==0xf8c0 || (c&0xfbef)==0xf04f || (c&0xff00)==0x4600)) break;
            }
            break;
        }
        if(kind) break;
    }
    return kp_unsupported("task_for_pid has no validated Thumb pid 0 rejection");
}
/* ARM mode (ARMv6): ldr rP,[rA,#4]; cmp rP,#0; beq fail. */
static int wj_tfp0_arm(struct wk_image *im,size_t fn) {
    struct wk_range code=wk_code(im,fn);
    unsigned pid=16;
    const unsigned char nop[4]={0x00,0x00,0xa0,0xe1};
    for(size_t q=fn;q<fn+0x60 && q+8<=code.end;q+=4) {
        uint32_t w=read_le32(im->b+q),n=read_le32(im->b+q+4);
        size_t t;
        if(pid==16) { if((w&0xfff00fff)==0xe5900004) pid=(w>>12)&15; continue; }
        if((w&0xfffff000)==(0xe1a00000|(pid<<12)) && (w&0xff0)==0 && (w&15)!=pid) { pid=(w>>12)&15;continue; }
        if(wk_arm_cmp_imm(w,pid,0) && (w>>28)==14) {
            if(n==0xe1a00000 || wk_arm_beq(im,q+4,&t)) return wk_add(im,"task_for_pid pid 0 rejection",q+4,nop,4);
            break;
        }
        if((w&0x0f000000)==0x0b000000) break;
    }
    return kp_unsupported("task_for_pid has no validated ARM pid 0 rejection");
}
static int wj_tfp0(struct wk_image *im) {
    int thumb=0;
    size_t fn=wj_function(im,45,"_task_for_pid",&thumb);
    if(fn==SIZE_MAX || !wj_code(im,fn)) return kp_unsupported("No unique task_for_pid mach trap");
    return thumb?wj_tfp0_thumb(im,fn):wj_tfp0_arm(im,fn);
}

/* struct mac_policy_ops slot indexes of the Sandbox check hooks and the first
 * xnu release whose slot holds that hook (earlier, some slots were label hooks
 * or reserved). Derived from security/mac_policy.h, xnu-1228 to xnu-12377.
 * Label, execve-transition and policy-lifecycle hooks are left alone. */
/* `until` is the first xnu where the slot no longer holds the hook (0: none). */
struct jb_hook { unsigned short index, xnu, until; };
#define JB_HOOK(i,x) {i,x,0}
static int jb_hook_applies(const struct jb_hook *h,unsigned xnu) { return xnu>=h->xnu && (!h->until || xnu<h->until); }
static const struct jb_hook jb_sandbox_hooks[]={
    JB_HOOK(36,1228),  /* file_check_mmap */
    JB_HOOK(82,8019),  /* vnode_check_copyfile */
    JB_HOOK(87,1228),JB_HOOK(88,1228),JB_HOOK(90,1228),JB_HOOK(91,1228), /* mount_check_mount, _remount, _stat, _umount */
    JB_HOOK(120,2782), /* vnode_check_rename */
    JB_HOOK(134,4570), /* vnode_check_trigger_resolve */
    JB_HOOK(158,1228),JB_HOOK(162,1228),JB_HOOK(167,1228), /* proc_check_fork, _getauid, _setauid */
    JB_HOOK(245,3789),JB_HOOK(248,3789),                   /* vnode_check_getattr, _clone */
    JB_HOOK(249,3248),JB_HOOK(250,3248),                   /* proc_check_get_cs_info, _set_cs_info */
    JB_HOOK(252,1228),JB_HOOK(253,1228),JB_HOOK(254,1228),JB_HOOK(255,1228),JB_HOOK(256,1228), /* vnode_check_access .. _deleteextattr */
    JB_HOOK(257,1228),JB_HOOK(258,1228),JB_HOOK(259,1228),JB_HOOK(260,1228),JB_HOOK(261,1228), /* _exchangedata .. _ioctl */
    JB_HOOK(264,1228),JB_HOOK(265,1228),JB_HOOK(266,1228),JB_HOOK(267,1228),JB_HOOK(269,1228), /* _link, _listextattr, _lookup, _open, _readdir */
    JB_HOOK(270,1228),JB_HOOK(271,1228),JB_HOOK(272,1228),JB_HOOK(273,1228),                   /* _readlink, _rename_from, _rename_to, _revoke */
    JB_HOOK(275,1228),JB_HOOK(276,1228),JB_HOOK(277,1228),JB_HOOK(278,1228),JB_HOOK(279,1228), /* _setattrlist .. _setowner */
    JB_HOOK(280,1228),JB_HOOK(281,1228),JB_HOOK(282,1228),JB_HOOK(283,1228),JB_HOOK(284,1228), /* _setutimes, _stat, _truncate, _unlink, _write */
    JB_HOOK(303,1228), /* vnode_notify_create */
    JB_HOOK(312,1699),JB_HOOK(316,1699), /* vnode_check_searchfs, _fsgetpath */
    JB_HOOK(323,4570), /* vnode_check_lookup_preflight */
    JB_HOOK(334,2782)  /* iokit_check_get_property */
};
/* Task-port checks (task_for_pid-allow / get-task-allow) and the ptrace check.
 * Removed hooks become reserved slots; slot 125 becomes
 * vnode_check_lookup_postflight in xnu-12377, so ranges are bounded. */
static const struct jb_hook jb_task_hooks[]={
    {160,1228,8792},{159,1228,8792}, /* proc_check_get_task, _get_task_name */
    {125,3247,8792},                 /* proc_check_expose_task */
    {97,7195,0},{98,7195,0},{99,7195,0}, /* _expose_task_with_flavor, _get_task_with_flavor, _task_id_token_get_task */
    {74,8019,0}                      /* proc_check_get_task_special_port */
};
static const struct jb_hook jb_debug_hooks[]={{157,1228,0}}; /* proc_check_debug */
#define JB_MPO_CRED_LABEL_UPDATE_EXECVE 18
#define JB_MPO_COUNT_LEGACY 314
#define JB_MPO_COUNT 335

/* APFS composes the boot snapshot name from "com.apple.os.update-"; renaming
 * the prefix makes the lookup fail so the root stays on the live filesystem.
 * Sealed system volumes (xnu-8019+) must boot their signed snapshot. */
static int jb_apfs_root_snapshot(const unsigned char *b,size_t len,unsigned xnu,
                                 uint64_t (*va)(const void *,size_t),const void *ctx) {
    static const char name[]="com.apple.os.update-";
    if(xnu>=8019) { kp_absent("Sealed system volume kernels boot their signed snapshot");return 0; }
    unsigned found=0;
    for(size_t p=1;p+sizeof(name)-1<=len;p++) {
        if(b[p-1] || (b[p]!='c' && b[p]!='x') || memcmp(b+p+1,name+1,sizeof(name)-2)) continue;
        uint64_t address=va(ctx,p);
        if(address==UINT64_MAX || !address) continue;
        if(kp_add(p,address,"x",1,"APFS root snapshot name prefix",1)) return -1;
        found++;
    }
    if(!found) kp_absent("This kernel boots APFS without an update snapshot");
    return 0;
}
static uint64_t wj_va64(const void *im,size_t p) { return wk_va((const struct wk_image *)im,p); }

/* Second component of "root:xnu-MAJOR.MINOR". */
static unsigned jb_xnu_minor(const unsigned char *b,size_t len) {
    const unsigned char *v=memmem(b,len,"root:xnu-",9);size_t prefix=9;
    if(!v) { v=memmem(b,len,"root:xnu_development-",21);prefix=21; }
    if(!v) return 0;
    size_t p=(size_t)(v-b)+prefix;unsigned minor=0;
    while(p<len && b[p]>='0' && b[p]<='9') p++;
    if(p>=len || b[p++]!='.') return 0;
    while(p<len && b[p]>='0' && b[p]<='9' && minor<100000) minor=minor*10+b[p++]-'0';
    return minor;
}
/* task_conversion_eval arrived in iOS 10.3 / watchOS 3.2 (xnu-3789.50). */
static int jb_before_task_conversion(unsigned xnu,const unsigned char *b,size_t len) {
    return xnu<3789 || (xnu==3789 && jb_xnu_minor(b,len)<50);
}

/* Thumb task_conversion_eval precedes the inline TF_PLATFORM test
 * (`tst.w rX,#0x400` or `lsls rX,rX,#21`, twice) with comparisons of the
 * kernel_task global. Its first one is against the caller and branches to
 * success on equality (`beq`, or `it ne; cmpne` + `bne`). */
struct wj_tce { size_t site; uint32_t global; unsigned caller; };
struct wj_cmp { size_t pos; unsigned n,m; uint32_t gn,gm; };
static int wj_cmp_regs(uint16_t a,unsigned *n,unsigned *m) {
    if((a&0xffc0)==0x4280) { *n=a&7;*m=(a>>3)&7;return 1; }
    if((a&0xff00)==0x4500) { *n=(a&7)|((a>>4)&8);*m=(a>>3)&15;return 1; }
    return 0;
}
static int wj_platform_test(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    return ((a&0xfff0)==0xf410 && b==0x6f80) || ((a&0xffc0)==0x0540 && (a&7)==((a>>3)&7));
}
static int wj_equal_branch(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    return a==0xbf18 || (a&0xff00)==0xd000 || ((a&0xfbc0)==0xf000 && (b&0xd000)==0x8000);
}
static size_t wj_tce_scan(const struct wk_image *im,struct wj_tce *out,size_t cap) {
    size_t count=0;
    for(size_t mi=0;mi<im->nmodules;mi++) {
        struct wk_range code=im->modules[mi].text;
        uint32_t value[16]={0},global[16]={0};unsigned valid=0;
        struct wj_cmp ring[32];size_t nring=0,prologue=code.start,last_anchor=0;
        for(size_t p=code.start;p+8<=code.end;p+=wk_width(im,p)) {
            uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);unsigned rd,n,m;uint32_t v;int high,kind;
            if((a&0xff00)==0xb500) { valid=0;memset(global,0,sizeof(global));nring=0;prologue=p; }
            if(wj_platform_test(im,p) && p-last_anchor>16) {
                int pair=0;
                for(size_t z=p+wk_width(im,p);z<p+16 && z+4<=code.end;z+=wk_width(im,z)) pair|=wj_platform_test(im,z);
                if(pair) {
                    last_anchor=p;
                    for(size_t i=0;i<nring;i++) {
                        const struct wj_cmp *e=&ring[i];
                        if(e->pos<prologue || p-e->pos>0x100) continue;
                        unsigned caller=16;uint32_t g=0;
                        if(e->n==e->m) caller=e->n;
                        else if(!e->gn!=!e->gm) { caller=e->gn?e->m:e->n;g=e->gn?e->gn:e->gm; }
                        if(caller==16) continue;
                        int dup=0;
                        for(size_t j=0;j<count;j++) dup|=out[j].site==e->pos;
                        if(!dup && count<cap) out[count++]=(struct wj_tce){e->pos,g,caller};
                        break;
                    }
                }
            }
            if(wj_cmp_regs(a,&n,&m) && wj_equal_branch(im,p+2)) {
                if(nring==32) { memmove(ring,ring+1,31*sizeof(*ring));nring--; }
                ring[nring++]=(struct wj_cmp){p,n,m,global[n],global[m]};
            }
            (void)wk_branch(im,p,&kind);
            if(wk_mov(a,b,&rd,&v,&high)) {
                value[rd]=high?((valid>>rd&1)?(value[rd]&0xffff):0)|(v<<16):v;valid|=1u<<rd;global[rd]=0;
            } else if((a&0xff78)==0x4478) {
                rd=(a&7)|((a>>4)&8);
                if(valid>>rd&1) value[rd]+=wk_va(im,p)+4;
                global[rd]=0;
            } else if((a&0xf800)==0x4800) {
                rd=(a>>8)&7;size_t q=wk_off(im,((wk_va(im,p)+4)&~3u)+(a&255)*4);
                valid&=~(1u<<rd);
                if(q!=SIZE_MAX && im->len-q>=4) { value[rd]=read_le32(im->b+q);valid|=1u<<rd; }
                global[rd]=0;
            } else if((a&0xffc0)==0x6800 && (valid>>((a>>3)&7)&1)) {
                rd=a&7;global[rd]=value[(a>>3)&7];valid&=~(1u<<rd);
            } else if((a&0xfff0)==0xf8d0 && (b&0xfff)==0 && (valid>>(a&15)&1)) {
                rd=b>>12;global[rd]=value[a&15];valid&=~(1u<<rd);
            } else if((a&0xff00)==0x4600) {
                rd=(a&7)|((a>>4)&8);unsigned rm=(a>>3)&15;
                global[rd]=global[rm];value[rd]=value[rm];valid=(valid&~(1u<<rd))|((valid>>rm&1)<<rd);
            } else if(kind==3) {
                valid&=~0x100fu;for(unsigned r=0;r<4;r++) global[r]=0;
                global[12]=0;
            } else if((a&0xfff0)==0xf8d0 || (a&0xfff0)==0xf850 || (a&0xffe0)==0xf8c0) {
                if(a&0x10) { rd=b>>12;valid&=~(1u<<rd);global[rd]=0; }
            } else if((a&0xe000)==0x0000 || (a&0xf000)==0x6000 || (a&0xf800)==0x9800 || (a&0xf800)==0x2000 || (a&0xf800)==0x3000) {
                /* Low-register ALU, immediate and load forms write a low register. */
                rd=(a&0xf800)==0x2000 || (a&0xf800)==0x3000 || (a&0xf800)==0x9800 ? (a>>8)&7 : a&7;
                if((a&0xf800)!=0x6000 && (a&0xf800)!=0x7000 && (a&0xf800)!=0x8000) { valid&=~(1u<<rd);global[rd]=0; }
            }
        }
    }
    return count;
}
static int wj_ldr_imm(const struct wk_image *im,size_t p,uint16_t op,unsigned *t,unsigned *n,uint32_t *off) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    if((a&0xfff0)!=op) return 0;
    *n=a&15;*t=b>>12;*off=b&0xfff;
    return 1;
}
/* iOS 10.3 has no TF_PLATFORM test: `cmp victim,kernel_task; beq far`, where
 * `far: mrc rC,TPIDRPRW; ldr.w rC,[rC,#task]; ...; cmp rC,rK; beq back`. */
static size_t wj_tce_scan_103(const struct wk_image *im,struct wj_tce *out,size_t cap) {
    size_t count=0;uint32_t task=0;
    struct wk_range code=im->modules[0].text;
    for(size_t p=code.start+4;p+8<=code.end;p+=2) {
        unsigned n,m;int kind;
        /* The preceding instruction loads kernel_task from its global. */
        uint16_t load=wk_u16(im,p-2);
        if(!wj_cmp_regs(wk_u16(im,p),&n,&m) || n==m || (load&0xffc0)!=0x6800 || (load&7u)!=m) continue;
        if((wk_u16(im,p+2)&0xff00)!=0xd000) continue;
        size_t t=wk_branch(im,p+2,&kind);
        if(t==SIZE_MAX || t<code.start || t+0x20>code.end || wk_u16(im,t)!=0xee1d || (wk_u16(im,t+2)&0xfff)!=0xf90) continue;
        unsigned c=wk_u16(im,t+2)>>12,rt,rn;uint32_t off;
        if(!wj_ldr_imm(im,t+4,0xf8d0,&rt,&rn,&off) || rt!=c || rn!=c) continue;
        for(size_t q=t+8;q<=t+0x14;q+=wk_width(im,q)) {
            unsigned x,y;
            if(!wj_cmp_regs(wk_u16(im,q),&x,&y)) continue;
            if(x!=c || (wk_u16(im,q+2)&0xff00)!=0xd000 || wk_branch(im,q+2,&kind)!=p+4) break;
            if((task && task!=off) || count==cap) return 0;
            task=off;out[count++]=(struct wj_tce){q,0,c};
            break;
        }
    }
    return count==3?count:0;
}
static int wj_task_conversion(struct wk_image *im) {
    struct wj_tce sites[256];
    size_t count=wj_tce_scan(im,sites,256);
    uint32_t global=0;
    if(!count && !jb_before_task_conversion(im->xnu,im->b,im->len) && im->xnu==3789) count=wj_tce_scan_103(im,sites,256);
    for(size_t i=0;i<count;i++) if(sites[i].global) {
        if(global && global!=sites[i].global) return kp_unsupported("task_conversion_eval comparisons use different kernel_task globals");
        global=sites[i].global;
    }
    if(!count) {
        if(jb_before_task_conversion(im->xnu,im->b,im->len)) { kp_absent("This XNU generation predates task_conversion_eval");return 0; }
        return kp_unsupported("No validated task_conversion_eval kernel_task comparison");
    }
    for(size_t i=0;i<count;i++) {
        unsigned r=sites[i].caller;
        uint16_t h=(uint16_t)(r<8?0x4280|(r<<3)|r:0x4500|((r>>3)<<7)|(r<<3)|(r&7));
        unsigned char bytes[2]={(unsigned char)h,(unsigned char)(h>>8)};
        if(wk_add(im,"task_conversion_eval caller == kernel_task",sites[i].site,bytes,2)) return -1;
    }
    return 0;
}

/* First instruction of the straight-line block containing `ref`. */
static size_t wj_block(const struct wk_image *im,size_t ref) {
    struct wk_range code=wk_code(im,ref);
    size_t fn=wk_function(im,ref),block=SIZE_MAX;
    if(!code.end || fn==SIZE_MAX) return SIZE_MAX;
    for(size_t p=fn;p<=ref && p+2<=code.end;p+=wk_width(im,p)) {
        int kind;uint16_t a=wk_u16(im,p);
        if(block==SIZE_MAX) block=p;
        (void)wk_branch(im,p,&kind);
        if(kind || (a&0xff00)==0xbd00 || a==0x4770 || (a&0xff00)==0xde00) block=SIZE_MAX;
    }
    return block;
}
/* convert_port_to_map_with_flavor: `cmp map->pmap,&kernel_pmap; beq panic`. */
static int wj_convert_port_to_map(struct wk_image *im) {
    size_t s=wk_string(im,"userspace has control access to a",1),ref;
    if(s==SIZE_MAX) {
        if(!memmem(im->b,im->len,"userspace has control access to a",33)) { kp_absent("This kernel predates the kernel-map conversion panic");return 0; }
        return kp_unsupported("Ambiguous kernel-map conversion diagnostic");
    }
    if(wk_unique(wk_refs_to(im,wk_va(im,s)),&ref)) return kp_unsupported("No unique reference to the kernel-map conversion diagnostic");
    size_t block=wj_block(im,ref),fn=wk_function(im,ref);
    struct wk_range code=wk_code(im,ref);
    if(block==SIZE_MAX || fn==SIZE_MAX) return kp_unsupported("No validated kernel-map conversion panic block");
    const unsigned char nop[2]={0x00,0xbf},nopw[4]={0xaf,0xf3,0x00,0x80};
    size_t edges=0,prev=SIZE_MAX;
    for(size_t p=fn;p<block && p+4<=code.end;prev=p,p+=wk_width(im,p)) {
        int kind;size_t to=wk_branch(im,p,&kind);unsigned n,m;
        uint16_t a=wk_u16(im,p);
        /* `cmp pmap,kernel_pmap` (or the control-flavor `cmp rF,#0`) then `beq panic`. */
        int compare=prev!=SIZE_MAX && (wj_cmp_regs(wk_u16(im,prev),&n,&m) || (wk_u16(im,prev)&0xf800)==0x2800);
        if(kind==1 && to==block) {
            unsigned cond=wk_width(im,p)==2?(a>>8)&15:(a>>6)&15;
            if(cond!=0 || !compare) return kp_unsupported("Kernel-map conversion guard is not cmp + beq");
            if(wk_add(im,"convert_port_to_map kernel_pmap check",p,wk_width(im,p)==2?nop:nopw,wk_width(im,p))) return -1;
            edges++;
        } else if(compare && block-p<0x100 && (a==0xbf00 || (a==0xf3af && wk_u16(im,p+2)==0x8000)) && !edges) {
            if(wk_add(im,"convert_port_to_map kernel_pmap check",p,im->b+p,wk_width(im,p))) return -1;
            edges++;
        }
    }
    return edges?0:kp_unsupported("No validated kernel-map conversion guard");
}

/* `tst.w rN,#imm` for 1, 0x20, 0x40 and 0x4000; returns rN or 16. */
static unsigned wj_tst(const struct wk_image *im,size_t p,uint32_t imm) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    uint16_t want=imm==0x4000?0x4f80:(uint16_t)(0x0f00|imm);
    if(imm==0x4000 ? (a&0xfff0)==0xf410 && b==want : (a&0xfff0)==0xf010 && b==want) return a&15;
    return 16;
}
/* `lsls rD,rM,#(31-bit)` (16- or 32-bit) moving one flag bit into N; returns rM or 16. */
static unsigned wj_lsls(const struct wk_image *im,size_t p,unsigned bit) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);unsigned sh=31-bit;
    if((a&0xf800)==0 && ((a>>6)&31)==sh) return (a>>3)&7;
    if(a==0xea5f && (b&0x8030)==0 && (((b>>12)&7)<<2|((b>>6)&3))==sh) return b&15;
    return 16;
}
static unsigned wj_bit_test(const struct wk_image *im,size_t p,uint32_t imm,unsigned bit) {
    unsigned r=wj_tst(im,p,imm);
    return r!=16?r:wj_lsls(im,p,bit);
}
/* Conditional branch at p (16- or 32-bit) with condition `cond`, or NOP/B already written there. */
static int wj_cond(const struct wk_image *im,size_t p,unsigned cond,size_t *to) {
    int kind;*to=wk_branch(im,p,&kind);
    uint16_t a=wk_u16(im,p);
    if(kind!=1 || (a&0xf000)==0xb000) return 0;
    return (wk_width(im,p)==2?(a>>8)&15:(a>>6)&15)==cond;
}
static int wj_movs1(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    return (a&0xf8ff)==0x2001 || ((a&0xfbef)==0xf04f && (b&0x70ff)==0x0001);
}
static unsigned wj_movs1_rd(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p);
    return (a&0xf800)==0x2000?(a>>8)&7u:(wk_u16(im,p+2)>>8)&15u;
}
/* __mac_mount: `tst.w rF,#0x20; bne EPERM` (MNT_UNION), `tst #1; beq` (VROOT),
 * `tst #0x40|#0x4000; beq` (MNT_ROOTFS), `tst.w rF,#1; bne ok; movs rE,#1`. */
static int wj_rootfs_remount(struct wk_image *im) {
    const unsigned char nop[2]={0x00,0xbf},nopw[4]={0xaf,0xf3,0x00,0x80};
    size_t union_site=SIZE_MAX,rdonly=SIZE_MAX,ok=SIZE_MAX;
    for(size_t mi=0;mi<im->nmodules;mi++) {
        struct wk_range code=im->modules[mi].text;
        for(size_t p=code.start;p+12<=code.end;p+=wk_width(im,p)) {
            unsigned f=wj_bit_test(im,p,1,0);size_t to,br=p+wk_width(im,p),fall;
            if(f==16) continue;
            int kind;size_t target=wk_branch(im,br,&kind);
            uint16_t a=wk_u16(im,br);
            /* iOS 7: `mov rE,#EPERM; ...; tst.w rF,#1; beq out`, patched to a NOP. */
            int early=0;
            /* A `movs rF,#1` feeding the test itself is not the EPERM setup. */
            for(size_t q=p>=code.start+12?p-12:code.start;q<p;q+=2)
                early|=wj_movs1(im,q) && wj_movs1_rd(im,q)!=f;
            int nopped=a==0xbf00 || (a==0xf3af && wk_u16(im,br+2)==0x8000);
            if(early && ((wj_cond(im,br,0,&to) && to>br) || nopped)) {
                fall=br;
            } else {
                early=0;
                if(!(wj_cond(im,br,1,&to) || (kind==2 && (a&0xf800)!=0xf000) || (kind==2 && wk_width(im,br)==4))) continue;
                if(kind==2) to=target;
                fall=br+wk_width(im,br);
                if(!wj_movs1(im,fall)) continue;
            }
            /* The ROOTFS and VROOT tests precede within a few instructions. */
            size_t rootfs=SIZE_MAX,vroot=SIZE_MAX;
            for(size_t q=p>code.start+0x30?p-0x30:code.start;q<p;q+=2) {
                if(wj_bit_test(im,q,0x40,6)!=16 || wj_bit_test(im,q,0x4000,14)!=16) rootfs=q;
                if(rootfs==SIZE_MAX && wj_bit_test(im,q,1,0)!=16) vroot=q;
            }
            if(rootfs==SIZE_MAX) {
                /* watchOS 2.0: `tst #0x40; bne head`, the update/RDONLY block placed out of line. */
                vroot=SIZE_MAX;
                size_t lo=p>code.start+0x400?p-0x400:code.start,hi=p+0x400<code.end?p+0x400:code.end;
                for(size_t q=lo;q+8<=hi && rootfs==SIZE_MAX;q+=2) {
                    size_t t;
                    if(wj_bit_test(im,q,0x40,6)==16 && wj_bit_test(im,q,0x4000,14)==16) continue;
                    if(!wj_cond(im,q+wk_width(im,q),1,&t) || t>p || p-t>0x10) continue;
                    for(size_t v=q>code.start+0x20?q-0x20:code.start;v<q;v+=2) if(wj_bit_test(im,v,1,0)!=16) vroot=v;
                    if(vroot!=SIZE_MAX) rootfs=q;
                }
            }
            if(rootfs==SIZE_MAX || vroot==SIZE_MAX) continue;
            if(rdonly!=SIZE_MAX) return kp_unsupported("Ambiguous __mac_mount root filesystem checks");
            rdonly=br;ok=early?SIZE_MAX:to;
            for(size_t q=vroot>code.start+0x40?vroot-0x40:code.start;q<vroot;q+=2)
                if(wj_bit_test(im,q,0x20,5)==f) {
                    size_t e,u=q+wk_width(im,q);
                    /* `tst.w rF,#0x20; bne` or `lsls rT,rF,#26; bmi`. */
                    unsigned cond=wj_tst(im,q,0x20)==f?1:4;
                    if((wj_cond(im,u,cond,&e) && wj_movs1(im,e)) || wk_u16(im,u)==0xbf00 || (wk_u16(im,u)==0xf3af && wk_u16(im,u+2)==0x8000)) union_site=u;
                }
        }
    }
    if(rdonly==SIZE_MAX) {
        /* xnu-2422 (iOS 7) introduced "Release kernels are not allowed to mount / as rw". */
        if(im->xnu<2422) { kp_absent("This kernel predates the read-only root mount restriction");return 0; }
        /* watchOS 1-2: VROOT and MNT_ROOTFS tests lead straight to `orr rF,rF,#MNT_UPDATE`. */
        for(size_t mi=0;mi<im->nmodules;mi++) {
            struct wk_range code=im->modules[mi].text;
            for(size_t p=code.start+0x10;p+0x20<=code.end;p+=2) {
                if(wj_bit_test(im,p,0x40,6)==16 && wj_bit_test(im,p,0x4000,14)==16) continue;
                int vroot=0;
                for(size_t q=p-0x10;q<p;q+=2) vroot|=wj_bit_test(im,q,1,0)!=16;
                if(!vroot) continue;
                for(size_t q=p+4;q<p+0x20;q+=2) {
                    if(wj_movs1(im,q)) break;
                    uint16_t a=wk_u16(im,q),b=wk_u16(im,q+2);
                    if((a&0xfff0)==0xf440 && (b&0x70ff)==0x3080 && (a&15)==((b>>8)&15)) {
                        kp_absent("This kernel does not reject read/write root mounts");return 0;
                    }
                }
            }
        }
        return kp_unsupported("No validated __mac_mount root filesystem checks");
    }
    if(union_site!=SIZE_MAX && wk_add(im,"__mac_mount MNT_UNION rejection",union_site,wk_width(im,union_site)==2?nop:nopw,wk_width(im,union_site))) return -1;
    if(ok==SIZE_MAX) return wk_add(im,"__mac_mount read/write root rejection",rdonly,wk_width(im,rdonly)==2?nop:nopw,wk_width(im,rdonly));
    return wk_width(im,rdonly)==2?wk_b(im,"__mac_mount read/write root rejection",rdonly,ok):wj_bw(im,"__mac_mount read/write root rejection",rdonly,ok);
}

/* Thumb MOVW/MOVT (top=1) immediate and destination; returns 0 if p is neither. */
static int wj_movwt(const struct wk_image *im,size_t p,int top,unsigned *rd,uint32_t *imm) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    if((a&0xfbf0)!=(top?0xf2c0:0xf240) || (b&0x8000)) return 0;
    *rd=(b>>8)&15;*imm=((a&15)<<12)|((a>>10)&1)<<11|((b>>12)&7)<<8|(b&0xff);
    return 1;
}
/* mount_common, xnu-3789.50+: `mp->mnt_flag |= MNT_NOSUID` between the update-mask
 * `&= ~MASK` and `|= flags & MASK`; MASK is 0x127004fe or 0x927004fe (NOSUID may
 * be dropped from the keep mask). `orr.w|add.w rD,rS,#8` becomes `#0`. */
static int wj_nosuid(struct wk_image *im) {
    if(im->xnu<3789) { kp_absent("This kernel predates forced MNT_NOSUID mounts");return 0; }
    size_t site=SIZE_MAX;int anchors=0;
    for(size_t mi=0;mi<im->nmodules;mi++) {
        struct wk_range code=im->modules[mi].text;
        for(size_t p=code.start+0x10;p+0x40<=code.end;p+=2) {
            unsigned rd,r2;uint32_t hi,lo;
            if(!wj_movwt(im,p,1,&rd,&hi) || (hi&0x7fff)!=0x1270) continue;
            int low=0;
            for(size_t q=p-0x10;q<p;q+=2) if(wj_movwt(im,q,0,&r2,&lo) && r2==rd && (lo|8)==0x4fe) low=1;
            if(!low) continue;
            anchors++;
            size_t q=p+4;
            for(int n=0;n<12 && q+4<=code.end;n++,q+=wk_width(im,q)) {
                uint16_t a=wk_u16(im,q),b=wk_u16(im,q+2);
                if(((a&0xfff0)==0xf010 && b==0x6f80) || wj_lsls(im,q,26)!=16) break; /* MNT_MULTILABEL test */
                if(((a&0xfbf0)==0xf040 || (a&0xfbf0)==0xf100) && !(a&0x0400) && (b&0x8000)==0 && ((b&0x70ff)==8 || (b&0x70ff)==0) && (b&0x0f00)!=0x0f00) {
                    if(site!=SIZE_MAX && site!=q) return kp_unsupported("Ambiguous forced MNT_NOSUID");
                    site=q;break;
                }
            }
        }
    }
    if(site==SIZE_MAX) {
        if(anchors) { kp_absent("This kernel does not force MNT_NOSUID on mounts");return 0; }
        return kp_unsupported("No validated mount_common mount-flag update");
    }
    unsigned char b[4]={im->b[site],im->b[site+1],0x00,im->b[site+3]};
    return wk_add(im,"mount_common forced MNT_NOSUID",site,b,4);
}

static int wj_in_text(const struct wk_image *im,size_t p,size_t n) {
    for(size_t i=0;i<im->nmodules;i++) if(wk_in(im->modules[i].text,p,n)) return 1;
    return 0;
}
static int wj_data_word(const struct wk_image *im,const char *name,size_t p,uint32_t value) {
    if(p==SIZE_MAX || p>im->len || im->len-p<4 || !wk_va(im,p) || wj_in_text(im,p,4)) return -1;
    unsigned char b[4]={(unsigned char)value,(unsigned char)(value>>8),(unsigned char)(value>>16),(unsigned char)(value>>24)};
    return kp_add(p,wk_va(im,p),b,4,name,1);
}
/* Thumb `movs r0,#0; bx lr` or ARM `mov r0,#0; bx lr`, as a callable pointer. */
static uint32_t wj_ret0(const struct wk_image *im,int thumb) {
    for(size_t mi=0;mi<im->nmodules;mi++) {
        struct wk_range t=im->modules[mi].text;
        for(size_t p=(t.start+(thumb?1:3))&~(size_t)(thumb?1:3);p+8<=t.end;p+=thumb?2:4) {
            if(thumb && wk_u16(im,p)==0x2000 && wk_u16(im,p+2)==0x4770) return wk_va(im,p)|1;
            if(!thumb && read_le32(im->b+p)==0xe3a00000 && read_le32(im->b+p+4)==0xe12fff1e) return wk_va(im,p);
        }
    }
    return 0;
}
/* mac_policy_conf {name, fullname, labelnames, count, ops, ...} by its full
 * name; an empty short name skips the mpc_name check. */
static size_t wj_policy_ops(const struct wk_image *im,const char *full,const char *shortname,int *ambiguous) {
    size_t fs=wk_string(im,full,0),ops=SIZE_MAX,shortlen=strlen(shortname)+1;
    *ambiguous=0;
    if(fs==SIZE_MAX) return SIZE_MAX;
    uint32_t fva=wk_va(im,fs);
    for(size_t m=0;m<im->nmaps;m++) {
        size_t start=im->maps[m].off,end=start+im->maps[m].size;
        for(size_t p=(start+7)&~(size_t)3;p+20<=end;p+=4) {
            if(read_le32(im->b+p)!=fva || wj_in_text(im,p,4)) continue;
            size_t n=wk_off(im,read_le32(im->b+p-4));
            uint32_t labels=read_le32(im->b+p+8);
            if(n==SIZE_MAX || labels>8 || (*shortname && (im->len-n<shortlen || memcmp(im->b+n,shortname,shortlen)))) continue;
            size_t o=wk_off(im,read_le32(im->b+p+12));
            if(o==SIZE_MAX || im->len-o<JB_MPO_COUNT_LEGACY*4) continue;
            if(ops!=SIZE_MAX && ops!=o) { *ambiguous=1;return SIZE_MAX; }
            ops=o;
        }
    }
    return ops;
}
/* Point the policy's applicable hooks at a return-zero gadget of the hooks'
 * instruction set; returns how many. */
static int wj_retarget_hooks(struct wk_image *im,size_t ops,const struct jb_hook *hooks,size_t n,const char *name) {
    int hooked=0;uint32_t gadget=0;
    for(size_t i=0;i<n;i++) {
        if(!jb_hook_applies(&hooks[i],im->xnu)) continue;
        size_t slot=ops+(size_t)hooks[i].index*4;
        uint32_t v=read_le32(im->b+slot);
        if(!v || v==gadget) { if(v) hooked+=!wj_data_word(im,name,slot,gadget);continue; }
        if(!wj_code(im,wk_off(im,v&~1u))) return kp_unsupported("mac_policy_ops hook slot is not a code pointer");
        if(!gadget && !(gadget=wj_ret0(im,v&1))) return kp_unsupported("No return-zero gadget in kernel text");
        if(wj_data_word(im,name,slot,gadget)) return -1;
        hooked++;
    }
    return hooked;
}
/* iPhone OS 2-3 call the sandbox "Seatbelt Policy" with mpc_name "mb". */
static size_t wj_sandbox_ops(const struct wk_image *im,int *present) {
    int legacy=!memmem(im->b,im->len,"Seatbelt sandbox policy",23),ambiguous;
    const char *full=legacy?"Seatbelt Policy":"Seatbelt sandbox policy";
    *present=memmem(im->b,im->len,full,strlen(full))!=NULL;
    return wj_policy_ops(im,full,legacy?"":"Sandbox",&ambiguous);
}
/* ARMv6 builds: iOS 2-3 skip the kill with a BNE; iOS 4 predicates it on `cmp; cmpeq rN,#0`. */
static int wj_sandbox_container_kill_arm(struct wk_image *im,size_t ref) {
    static const unsigned char never_equal[4]={0x00,0x00,0x5d,0xe3}; /* cmp sp,#0 */
    uint32_t w=read_le32(im->b+ref),before=ref>=4?read_le32(im->b+ref-4):0;
    if(w>>28==14 && ((before&0xff000000)==0x1a000000 || (before&0xff000000)==0xea000000)) {
        unsigned char b[4]={(unsigned char)before,(unsigned char)(before>>8),(unsigned char)(before>>16),0xea};
        return wk_add(im,"Sandbox execve container kill",ref-4,b,4);
    }
    if(w>>28==0 && (read_le32(im->b+ref+4)&0xff000000)==0x0a000000)
        for(size_t p=ref-4;p+24>=ref;p-=4) {
            uint32_t x=read_le32(im->b+p);
            if((x&0xfff0ffff)==0x03500000 || x==0xe35d0000) return wk_add(im,"Sandbox execve container kill",p,never_equal,4);
            if((x>>28)>1) break;
        }
    return kp_unsupported("Unrecognized ARM-mode Sandbox container kill");
}
/* With a CBZ right before it, the kill becomes `movs rN,#0; b` to the CBZ target, which expects rN zero. */
static int wj_sandbox_container_kill(struct wk_image *im) {
    size_t s=wk_string(im,"outside of container && !i_can_has_debugger",0),ref;
    if(s==SIZE_MAX) return 0;
    struct wk_refs refs=wk_refs_to(im,wk_va(im,s));
    if(!refs.count && !refs.overflow) {
        wk_arm_references(&refs,im,wk_va(im,s));
        if(!wk_unique(refs,&ref)) return wj_sandbox_container_kill_arm(im,ref);
    }
    if(!refs.count && !refs.overflow) { kp_absent("Nothing uses the Sandbox container kill message");return 0; }
    if(wk_unique(refs,&ref)) return kp_unsupported("No unique Sandbox container kill message reference");
    int kind;size_t br=ref-2,to=wk_branch(im,br,&kind);
    uint16_t h=wk_u16(im,br);
    if((h&0xfd00)!=0xb100 || kind!=1 || to==SIZE_MAX || to<=ref+2 || to-ref>=0x40) {
        /* Unoptimized iPhone OS 3 builds skip the kill with a wide conditional branch. */
        to=wk_branch(im,ref-4,&kind);
        if(wk_width(im,ref-4)==4 && kind==1 && to!=SIZE_MAX && to>ref && to-ref<0x40)
            return wk_b(im,"Sandbox execve container kill",ref,to);
        /* Elsewhere the kill is a block of its own that one conditional branch enters. */
        static const unsigned char nop[4]={0x00,0xbf,0x00,0xbf};
        size_t fn=wk_function(im,ref),from=SIZE_MAX;
        struct wk_range code=wk_code(im,ref);
        if(fn==SIZE_MAX) return kp_unsupported("No function around the Sandbox container kill");
        for(size_t p=fn;p<fn+0x1000 && p+4<=code.end;p+=wk_width(im,p)) {
            size_t t=wk_branch(im,p,&kind);
            if(kind!=1 || t==SIZE_MAX || t>ref || ref-t>8 || (p>=t && p<=ref)) continue;
            int leaves=0;
            for(size_t q=t;q<ref;q+=wk_width(im,q)) { int k;wk_branch(im,q,&k);leaves|=k==1||k==2; }
            if(leaves) continue;
            if(from!=SIZE_MAX) return kp_unsupported("Several branches enter the Sandbox container kill");
            from=p;
        }
        if(from==SIZE_MAX) { kp_absent("No branch enters the Sandbox container kill");return 0; }
        return wk_add(im,"Sandbox execve container kill",from,nop,wk_width(im,from));
    }
    uint16_t mov=(uint16_t)(0x2000|((h&7)<<8));
    unsigned char m[2]={(unsigned char)mov,(unsigned char)(mov>>8)};
    if(wk_add(im,"Sandbox execve container kill",ref,m,2)) return -1;
    return wk_b(im,"Sandbox execve container kill",ref+2,to);
}
static int wj_sandbox(struct wk_image *im) {
    int present;size_t ops=wj_sandbox_ops(im,&present);
    if(!present) { kp_absent("This kernel has no Sandbox policy");return 0; }
    if(ops==SIZE_MAX) return kp_unsupported("No unique Sandbox mac_policy_ops table");
    uint32_t execve=read_le32(im->b+ops+JB_MPO_CRED_LABEL_UPDATE_EXECVE*4);
    if(!wj_code(im,wk_off(im,execve&~1u))) return kp_unsupported("Sandbox mac_policy_ops layout is not the validated one");
    int hooked=wj_retarget_hooks(im,ops,jb_sandbox_hooks,sizeof(jb_sandbox_hooks)/sizeof(*jb_sandbox_hooks),"Sandbox mac_policy_ops check hook");
    if(hooked<0) return -1;
    if(hooked<8) return kp_unsupported("Too few Sandbox check hooks in mac_policy_ops");
    return wj_sandbox_container_kill(im);
}
/* AMFI fills its mac_policy_ops at start: `str rHook,[rOps,#index*4]` with
 * rHook from MOVW/MOVT (+ADD pc) or a literal load. Returns the hook for
 * `index` (Thumb bit kept) or 0; the ops base is the register with the most
 * code-pointer stores. */
static uint32_t wj_mimm(uint16_t a,uint16_t b);
static uint32_t wj_amfi_hook(const struct wk_image *im,struct wk_range code,unsigned index) {
    unsigned counts[16]={0};
    uint32_t stored_off[512],stored_val[512];size_t nstored=0;
    uint32_t pointers[16];size_t npointers=0;
    for(int pass=0;pass<2;pass++) {
        unsigned base=0;
        if(pass) {
            for(unsigned r=1;r<16;r++) if(r!=13 && counts[r]>counts[base]) base=r;
            if(base==13 || counts[base]<8) return 0;
        }
        /* rel[r]: r holds base+rel[r] (relvalid). Some kernels (iOS 8, watchOS 1)
         * keep the ops table inside a larger struct; its address is stored as
         * the policy's mpc_ops pointer. */
        uint32_t value[16]={0},rel[16]={0};unsigned valid=0,relvalid=0;
        for(size_t p=code.start;p+4<=code.end;p+=wk_width(im,p)) {
            uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);unsigned rd,rt=16,rn=16,off=0;uint32_t v;int high,kind;
            if((a&0xff00)==0xb500) valid=relvalid=0;
            if(wk_mov(a,b,&rd,&v,&high)) {
                value[rd]=high?((valid>>rd&1)?(value[rd]&0xffff):0)|(v<<16):v;valid|=1u<<rd;
                relvalid=(relvalid&~(1u<<rd))|((unsigned)(pass && rd==base)<<rd);rel[rd]=0;continue;
            }
            if((a&0xff78)==0x4478) { rd=(a&7)|((a>>4)&8);if(valid>>rd&1) value[rd]+=wk_va(im,p)+4;continue; }
            if((a&0xff00)==0x4600) { /* mov rD,rM, e.g. into a high register */
                unsigned rm=(a>>3)&15;rd=(a&7)|((a>>4)&8);
                value[rd]=value[rm];valid=(valid&~(1u<<rd))|((valid>>rm&1)<<rd);
                rel[rd]=rel[rm];relvalid=(relvalid&~(1u<<rd))|((relvalid>>rm&1)<<rd);continue;
            }
            if((a&0xf800)==0x4800) {
                rd=(a>>8)&7;size_t q=wk_off(im,((wk_va(im,p)+4)&~3u)+(a&255)*4);
                if(q!=SIZE_MAX && im->len-q>=4) { value[rd]=read_le32(im->b+q);valid|=1u<<rd; } else valid&=~(1u<<rd);
                relvalid=(relvalid&~(1u<<rd))|((unsigned)(pass && rd==base)<<rd);rel[rd]=0;
                continue;
            }
            if(pass) {
                /* add.w/sub.w rD,rN,#imm; adds/subs rD,rN,#imm3; str rT,[rN,#imm]! */
                if(((a&0xfbe0)==0xf100 || (a&0xfbe0)==0xf1a0) && !(b&0x8000)) {
                    unsigned n=a&15;rd=(b>>8)&15;uint32_t imm=wj_mimm(a,b);
                    rel[rd]=(a&0xfbe0)==0xf100?rel[n]+imm:rel[n]-imm;
                    relvalid=(relvalid&~(1u<<rd))|((relvalid>>n&1)<<rd);valid&=~(1u<<rd);
                } else if((a&0xfc00)==0x1c00) {
                    unsigned n=(a>>3)&7,imm=(a>>6)&7;rd=a&7;
                    rel[rd]=(a&0x200)?rel[n]-imm:rel[n]+imm;
                    relvalid=(relvalid&~(1u<<rd))|((relvalid>>n&1)<<rd);valid&=~(1u<<rd);
                } else if((a&0xfff0)==0xf840 && (b&0x0f00)==0x0f00) { rel[a&15]+=b&255;valid&=~(1u<<(a&15)); }
                uint32_t list=0;unsigned single=16;
                if((a&0xf800)==0x6000) single=a&7;
                else if((a&0xfff0)==0xf8c0 || ((a&0xfff0)==0xf840 && (b&0x0800))) single=b>>12;
                else if((a&0xffd0)==0xe880) list=b;
                else if((a&0xf800)==0xc000) list=a&255;
                if(single<16) list|=1u<<single;
                for(unsigned r=0;r<16;r++)
                    if((list>>r&1) && (relvalid>>r&1) && !(valid>>r&1 && wj_code(im,wk_off(im,value[r]&~1u))) &&
                       npointers<16) pointers[npointers++]=rel[r];
            }
            if((a&0xf800)==0x6000) { rt=a&7;rn=(a>>3)&7;off=((a>>6)&31)*4; }
            else if((a&0xfff0)==0xf8c0) { rt=b>>12;rn=a&15;off=b&0xfff; }
            if(rt<16 && (valid>>rt&1) && wj_code(im,wk_off(im,value[rt]&~1u)) && off/4<JB_MPO_COUNT && !(off&3)) {
                if(!pass) counts[rn]++;
                else if(rn==base && nstored<512) { stored_off[nstored]=off;stored_val[nstored++]=value[rt]; }
            }
            (void)wk_branch(im,p,&kind);
            if(kind==3) valid&=~0x100fu,relvalid&=~0x100fu;
        }
    }
    /* The ops start: base itself, or the one stored base-relative pointer
     * below every hook store. */
    /* AMFI always implements cred_label_update_execve, so a real start has a
     * hook stored at its slot; that also rejects other stored pointers such
     * as mpc_field_off. */
    uint32_t start=0;unsigned candidates=0;
    for(size_t i=0;i<npointers;i++) {
        uint32_t c=pointers[i];int below=c && !(c&3),execve=0;
        for(size_t j=0;j<nstored && below;j++) below=stored_off[j]>=c;
        for(size_t j=0;j<nstored;j++) execve|=stored_off[j]==c+JB_MPO_CRED_LABEL_UPDATE_EXECVE*4;
        if(!below || !execve || c==start) continue;
        start=c;candidates++;
    }
    if(candidates>1) return 0;
    uint32_t found=0;
    for(size_t j=0;j<nstored;j++) if(stored_off[j]==start+index*4) {
        if(found && found!=stored_val[j]) return 0;
        found=stored_val[j];
    }
    return found;
}
static int wj_amfi_hooks(struct wk_image *im,const struct jb_hook *hooks,size_t n,const char *name) {
    size_t s=wk_string(im,"Apple Mobile File Integrity",0);
    struct wk_range code={0,0};
    if(s==SIZE_MAX) return 0;
    for(size_t m=0;m<im->nmodules;m++) if(wk_in(im->modules[m].strings,s,1)) code=im->modules[m].text;
    if(!code.end) {
        /* Flattened kernels: the code that references the name. */
        size_t ref;
        if(wk_unique(wk_refs_to(im,wk_va(im,s)),&ref)) return 0;
        code=wk_code(im,ref);
    }
    int hooked=0;
    for(size_t i=0;i<n;i++) {
        if(!jb_hook_applies(&hooks[i],im->xnu)) continue;
        uint32_t fn=wj_amfi_hook(im,code,hooks[i].index);
        size_t p=fn?wk_off(im,fn&~1u):SIZE_MAX;
        if(p==SIZE_MAX) continue;
        static const unsigned char thumb[4]={0x00,0x20,0x70,0x47},arm[8]={0x00,0x00,0xa0,0xe3,0x1e,0xff,0x2f,0xe1};
        if(fn&1) { if(wk_add(im,name,p,thumb,4)) return -1; }
        else if(wk_add(im,name,p,arm,4) || wk_add(im,name,p+4,arm+4,4)) return -1;
        hooked++;
    }
    return hooked;
}
/* AMFI's mpo_cred_label_update_execve (Thumb bit kept), or 0. */
static uint32_t wj_amfi_execve(const struct wk_image *im) {
    size_t s=wk_string(im,"Apple Mobile File Integrity",0);
    struct wk_range code={0,0};
    if(s==SIZE_MAX) return 0;
    for(size_t m=0;m<im->nmodules;m++) if(wk_in(im->modules[m].strings,s,1)) code=im->modules[m].text;
    if(!code.end) {
        size_t ref;
        if(wk_unique(wk_refs_to(im,wk_va(im,s)),&ref)) return 0;
        code=wk_code(im,ref);
    }
    uint32_t fn=wj_amfi_hook(im,code,JB_MPO_CRED_LABEL_UPDATE_EXECVE);
    if(!fn) {
        int ambiguous=0;size_t ops=wj_policy_ops(im,"Apple Mobile File Integrity","AMFI",&ambiguous);
        if(ops!=SIZE_MAX) fn=read_le32(im->b+ops+JB_MPO_CRED_LABEL_UPDATE_EXECVE*4);
    }
    return fn && wj_code(im,wk_off(im,fn&~1u))?fn:0;
}
/* `ldr rX,[r7,#0x20]` (stack argument 6, u_int *csflags) used for both a load
 * and a store through rX in the hook's first 0xa00 bytes. */
static int wj_csflags_arg(const struct wk_image *im,size_t fn) {
    struct wk_range code=wk_code(im,fn);
    unsigned holders=0,read=0,written=0;
    for(size_t p=fn;p<fn+0xa00 && p+4<=code.end;p+=wk_width(im,p)) {
        uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);int kind;
        if(a==0xf8d7 && (b&0xfff)==0x20) { holders|=1u<<(b>>12);continue; }
        if((a&0xfff8)==0x6a38) { holders|=1u<<(a&7);continue; } /* ldr rX,[r7,#0x20] */
        if((a&0xff00)==0x4600) {
            unsigned rm=(a>>3)&15,rd=(a&7)|((a>>4)&8);
            holders=(holders&~(1u<<rd))|((holders>>rm&1)<<rd);continue;
        }
        unsigned rn=16,load=0;
        if((a&0xfff0)==0xf8d0 && (b&0xfff)==0) { rn=a&15;load=1; }
        else if((a&0xfff0)==0xf8c0 && (b&0xfff)==0) rn=a&15;
        else if((a&0xffc0)==0x6800) { rn=(a>>3)&7;load=1; }
        else if((a&0xffc0)==0x6000) rn=(a>>3)&7;
        if(rn<16 && (holders>>rn&1)) { if(load) read=1; else written=1; }
        (void)wk_branch(im,p,&kind);
        if(kind==3) holders&=~0x100fu;
    }
    return read && written;
}
/* Zero padding at the end of the kernel's own __TEXT, after its last section. */
static size_t wj_text_tail(const struct wk_image *im,size_t need) {
    const unsigned char *b=im->b;
    uint32_t n=read_le32(b+16);size_t p=28;
    for(uint32_t i=0;i<n && p+56<=im->len;i++) {
        uint32_t cmd=read_le32(b+p),size=read_le32(b+p+4);
        if(size<8) return SIZE_MAX;
        if(cmd==1 && !memcmp(b+p+8,"__TEXT\0",7)) {
            uint32_t fo=read_le32(b+p+32),fs=read_le32(b+p+36),ns=read_le32(b+p+48);
            if(fo>im->len || fs>im->len-fo || ns>(size-56)/68) return SIZE_MAX;
            size_t last=fo,end=fo+fs;
            for(uint32_t j=0;j<ns;j++) {
                size_t q=p+56+(size_t)j*68;
                uint32_t at=read_le32(b+q+40),length=read_le32(b+q+36);
                if(at && length && at+(size_t)length>last) last=at+(size_t)length;
            }
            if(end<need) return SIZE_MAX;
            size_t at=(end-need)&~(size_t)3;
            return at>=last?at:SIZE_MAX;
        }
        p+=size;
    }
    return SIZE_MAX;
}
/* AMFI's execve hook gets a wrapper: its `push {r4-r7,lr}; add r7,sp,#12`
 * becomes `b.w stub`. The stub copies 16 stack argument words, calls the
 * relocated prologue (which continues at hook+4), then ORs CS_PLATFORM_BINARY
 * into *csflags, the 7th stack argument, before returning the hook's result. */
static int wj_platform_binary(struct wk_image *im) {
    static const unsigned char stub[184]={
        0x92,0xb0,0xcd,0xf8,0x44,0xe0,0xdd,0xf8,0x60,0xc0,0xcd,0xf8,0x40,0xc0,0xdd,0xf8,
        0x48,0xc0,0xcd,0xf8,0x00,0xc0,0xdd,0xf8,0x4c,0xc0,0xcd,0xf8,0x04,0xc0,0xdd,0xf8,
        0x50,0xc0,0xcd,0xf8,0x08,0xc0,0xdd,0xf8,0x54,0xc0,0xcd,0xf8,0x0c,0xc0,0xdd,0xf8,
        0x58,0xc0,0xcd,0xf8,0x10,0xc0,0xdd,0xf8,0x5c,0xc0,0xcd,0xf8,0x14,0xc0,0xdd,0xf8,
        0x60,0xc0,0xcd,0xf8,0x18,0xc0,0xdd,0xf8,0x64,0xc0,0xcd,0xf8,0x1c,0xc0,0xdd,0xf8,
        0x68,0xc0,0xcd,0xf8,0x20,0xc0,0xdd,0xf8,0x6c,0xc0,0xcd,0xf8,0x24,0xc0,0xdd,0xf8,
        0x70,0xc0,0xcd,0xf8,0x28,0xc0,0xdd,0xf8,0x74,0xc0,0xcd,0xf8,0x2c,0xc0,0xdd,0xf8,
        0x78,0xc0,0xcd,0xf8,0x30,0xc0,0xdd,0xf8,0x7c,0xc0,0xcd,0xf8,0x34,0xc0,0xdd,0xf8,
        0x80,0xc0,0xcd,0xf8,0x38,0xc0,0xdd,0xf8,0x84,0xc0,0xcd,0xf8,0x3c,0xc0,0x00,0xf0,
        0x0f,0xf8,0xdd,0xf8,0x40,0xc0,0xbc,0xf1,0x00,0x0f,0x05,0xd0,0xdc,0xf8,0x00,0x10,
        0x41,0xf0,0x80,0x61,0xcc,0xf8,0x00,0x10,0xdd,0xf8,0x44,0xe0,0x12,0xb0,0x70,0x47,
        0xf0,0xb5,0x03,0xaf,0,0,0,0 /* b.w hook+4 */
    };
    if(im->xnu<2782) { kp_absent("CS_PLATFORM_BINARY arrived with iOS 8");return 0; }
    uint32_t hook=wj_amfi_execve(im);
    size_t fn=hook?wk_off(im,hook&~1u):SIZE_MAX;
    if(fn==SIZE_MAX || !(hook&1)) return kp_unsupported("No Thumb AMFI cred_label_update_execve hook");
    unsigned char body[sizeof stub];memcpy(body,stub,sizeof body);
    size_t cave=SIZE_MAX;
    int kind;size_t existing=wk_branch(im,fn,&kind);
    if(kind==2 && wk_width(im,fn)==4 && existing!=SIZE_MAX && existing+sizeof stub<=im->len &&
       !memcmp(im->b+existing,stub,sizeof stub-4)) cave=existing; /* a previous run */
    else if(wk_u16(im,fn)!=0xb5f0 || wk_u16(im,fn+2)!=0xaf03)
        return kp_unsupported("AMFI execve hook prologue is not push {r4-r7,lr}; add r7,sp,#12");
    else if(!wj_csflags_arg(im,fn)) return kp_unsupported("AMFI execve hook does not update *csflags from [r7,#0x20]");
    else if((cave=wj_text_tail(im,sizeof stub))==SIZE_MAX)
        return kp_unsupported("No room for the platform-binary stub in kernel text padding");
    else for(size_t i=0;i<sizeof stub;i++) if(im->b[cave+i]) return kp_unsupported("Kernel text padding is not zero");
    uint32_t cv=wk_va(im,cave);unsigned char entry[4];
    if(nor_branch32(cv+0xb4,hook+4-1,0,body+0xb4) || nor_branch32(wk_va(im,fn),cv,0,entry))
        return kp_unsupported("platform-binary stub is out of Thumb branch range");
    if(cave==existing && memcmp(im->b+cave,body,sizeof body))
        return kp_unsupported("Existing platform-binary stub does not match this patcher's");
    for(size_t at=0;at<sizeof body;at+=4)
        if(kp_add(cave+at,cv+(uint32_t)at,body+at,4,"platform-binary csflags wrapper",0)) return -1;
    return wk_add(im,"AMFI execve hook entry",fn,entry,4);
}
/* The same MAC hooks in AMFI and Sandbox decide task-port and debugger access. */
static int wj_policy_pair(struct wk_image *im,const struct jb_hook *hooks,size_t n,const char *name) {
    int ambiguous,present;
    size_t sandbox=wj_sandbox_ops(im,&present);
    int a=wj_amfi_hooks(im,hooks,n,name),s=0;
    if(a<0) return -1;
    if(!a) {
        size_t amfi=wj_policy_ops(im,"Apple Mobile File Integrity","AMFI",&ambiguous);
        if(amfi!=SIZE_MAX && (a=wj_retarget_hooks(im,amfi,hooks,n,name))<0) return -1;
    }
    if(sandbox!=SIZE_MAX && (s=wj_retarget_hooks(im,sandbox,hooks,n,name))<0) return -1;
    if(!a && !s) {
        if(!memmem(im->b,im->len,"Apple Mobile File Integrity",27) && !present) { kp_absent("This kernel has no AMFI or Sandbox policy");return 0; }
        return kp_unsupported("No AMFI or Sandbox implementation of these checks was found");
    }
    return 0;
}

/* Data range of the kext whose cstrings contain `needle`, from its own Mach-O header. */
static int wj_kext_data(const struct wk_image *im,const char *needle,uint32_t *lo,uint32_t *hi) {
    size_t s=wk_string(im,needle,1);
    if(s==SIZE_MAX) return 0;
    for(size_t m=0;m<im->nmodules;m++) {
        if(!wk_in(im->modules[m].strings,s,1)) continue;
        size_t h=im->modules[m].header,p=h+28;
        uint32_t n=read_le32(im->b+h+16);
        for(uint32_t i=0;i<n && p+56<=im->len;i++) {
            uint32_t cmd=read_le32(im->b+p),size=read_le32(im->b+p+4);
            if(cmd==1 && !memcmp(im->b+p+8,"__DATA",6)) { *lo=read_le32(im->b+p+24);*hi=*lo+read_le32(im->b+p+28);return 1; }
            if(size<8) return 0;
            p+=size;
        }
    }
    return 0;
}
/* LwVM write-protects the system partition (iOS 9.3.2-10) unless
 * PE_i_can_has_kernel_configuration() allows it; LwVM's import of it is
 * pointed at a return-all-ones gadget. */
static int wj_lwvm_rw(struct wk_image *im) {
    if(!memmem(im->b,im->len,"com.apple.driver.LightweightVolumeManager",41)) { kp_absent("This kernel has no LightweightVolumeManager");return 0; }
    size_t fn=wk_symbol(im,"_PE_i_can_has_kernel_configuration");
    uint32_t lo,hi;
    if(fn==SIZE_MAX) {
        if(!memmem(im->b,im->len,"PE_i_can_has_kernel_configuration",33)) { kp_absent("LwVM predates the kernel-configuration write check");return 0; }
        return kp_unsupported("PE_i_can_has_kernel_configuration has no unique symbol");
    }
    if(!wj_kext_data(im,"LwVM::%s - config information invalid",&lo,&hi)) return kp_unsupported("No LightweightVolumeManager data segment");
    int thumb=wj_thumb_symbol(im,fn);
    uint32_t target=wk_va(im,fn)|(uint32_t)thumb,gadget=0;
    for(size_t mi=0;mi<im->nmodules && !gadget;mi++) {
        struct wk_range t=im->modules[mi].text;
        for(size_t p=(t.start+1)&~(size_t)1;p+8<=t.end;p+=2)
            if(wk_u16(im,p)==0xf04f && wk_u16(im,p+2)==0x30ff && wk_u16(im,p+4)==0x4770) { gadget=wk_va(im,p)|1;break; }
    }
    if(!gadget) return kp_unsupported("No return-all-ones gadget in kernel text");
    unsigned slots=0;
    for(uint32_t va=lo;va+4<=hi;va+=4) {
        size_t p=wk_off(im,va);
        if(p==SIZE_MAX) continue;
        uint32_t v=read_le32(im->b+p);
        if(v!=target && v!=gadget) continue;
        if(wj_data_word(im,"LwVM PE_i_can_has_kernel_configuration import",p,gadget)) return -1;
        slots++;
    }
    /* iOS 10 _mapForIO also checks the partition lock byte (ldrb.w r0,[r0,#0x20]; cbz r0) after the config test */
    size_t s=wk_string(im,"LwVM::%s - failed to map I/O to partition!",1);
    for(size_t m=0;m<im->nmodules && s!=SIZE_MAX;m++) {
        if(!wk_in(im->modules[m].strings,s,1)) continue;
        struct wk_range t=im->modules[m].text;
        for(size_t p=(t.start+1)&~(size_t)1;p+40<=t.end;p+=2) {
            if(wk_u16(im,p)!=0xf010 || wk_u16(im,p+2)!=0x0f01 || (wk_u16(im,p+4)&0xff00)!=0xd000) continue;
            for(size_t q=p+6;q<=p+30;q+=2) {
                uint16_t c=wk_u16(im,q+4);
                if(wk_u16(im,q)!=0xf890 || wk_u16(im,q+2)!=0x0020 || (c&0xfd00)!=0xb100 || (c&7)) continue;
                static const unsigned char zero[4]={0x00,0x20,0x00,0xbf};
                if(kp_add(q,wk_va(im,q),zero,4,"LwVM _mapForIO partition write lock",0)) return -1;
                slots++;
                break;
            }
        }
        break;
    }
    /* The import is the check: LwVM before iOS 9.3.2 / watchOS 2.2 has neither. */
    if(!slots) kp_absent("LwVM does not gate system-partition writes on this kernel");
    return 0;
}

/* XNU 1228 vm_map_enter `ldr r1,[sp,#0xac]; bics r1,r2; str r1,[sp,#0xac]`,
 * patched as Pwnage did (0000) to keep its output byte-identical. */
static int wj_pwnage_wx(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p);
    return im->xnu==1228 && p>=2 && wk_u16(im,p-2)==0x992b && wk_u16(im,p+2)==0x912b && (a==0x4391 || a==0);
}
/* `bic[s].w rD,rS,#4` (1) or its replacement `orr[s].w rD,rS,#0` (2);
 * Thumb-1 `bics rD,rM` (3) or its replacement `orrs rD,rD` (4). */
static int wj_bic_exec(const struct wk_image *im,size_t p,unsigned *d,unsigned *s,unsigned *m) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    *m=16;
    if(wj_pwnage_wx(im,p)) { *d=*s=1;*m=2;return 4; }
    if((a&0xffc0)==0x4380) { *d=*s=a&7;*m=(a>>3)&7;return 3; }
    if((a&0xffc0)==0x4300 && (a&7)==((a>>3)&7)) { *d=*s=a&7;return 4; }
    *d=(b>>8)&15;*s=a&15;
    if(*d>12 || *s>12) return 0;
    if((a&0xffe0)==0xf020 && (b&0xf0ff)==0x0004) return 1;
    if((a&0xffef)==(0xf040|*s) && (b&0xf0ff)==0) return 2;
    return 0;
}
/* `and[s].w/tst.w rN,#imm` with an 8-bit immediate; returns rN or 16. */
static unsigned wj_and_imm(const struct wk_image *im,size_t p,unsigned imm) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    return (a&0xffe0)==0xf000 && (b&0xf0ff)==imm?a&15u:16u;
}
static int wj_mov(const struct wk_image *im,size_t p,unsigned *d,unsigned *m) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    if((a&0xff00)==0x4600) { *d=(a&7)|((a>>4)&8);*m=(a>>3)&15;return 1; }
    if((a&0xffc0)==0) { *d=a&7;*m=(a>>3)&7;return 1; }
    if(a==0xea4f && (b&0xf0f0)==0) { *d=(b>>8)&15;*m=b&15;return 1; }
    return 0;
}
/* LDR/STR{,B,H} rT,[rN,#imm]; returns 1 for a load, 2 for a store. */
static int wj_ldst(const struct wk_image *im,size_t p,unsigned *t,unsigned *n,int32_t *imm) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    if((a&0xf000)==0x6000) { *t=a&7;*n=(a>>3)&7;*imm=((a>>6)&31)*4;return a&0x800?1:2; }
    if((a&0xf000)==0x7000) { *t=a&7;*n=(a>>3)&7;*imm=(a>>6)&31;return a&0x800?1:2; }
    if((a&0xf000)==0x8000) { *t=a&7;*n=(a>>3)&7;*imm=((a>>6)&31)*2;return a&0x800?1:2; }
    if((a&0xf000)==0x9000) { *t=(a>>8)&7;*n=13;*imm=(a&255)*4;return a&0x800?1:2; }
    if((a&0xff80)==0xf880 && (a&0x60)!=0x60) { *t=b>>12;*n=a&15;*imm=b&0xfff;return a&0x10?1:2; }
    if((a&0xff80)==0xf800 && (a&0x60)!=0x60 && (b&0x0f00)==0x0c00) { *t=b>>12;*n=a&15;*imm=-(int32_t)(b&255);return a&0x10?1:2; }
    return 0;
}
/* Instructions of the Thumb function at fn, up to a return followed by a prologue. */
static size_t wj_fn_insns(const struct wk_image *im,size_t fn,size_t *out,size_t cap) {
    struct wk_range r=wk_code(im,fn);
    if(!r.end) return 0;
    size_t end=r.end-fn>0x2000?fn+0x2000:r.end,n=0;
    for(size_t p=fn;p+4<=end && n<cap;p+=wk_width(im,p)) {
        out[n++]=p;
        uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
        if(n>8 && ((a&0xff00)==0xbd00 || (a==0xe8bd && (b&0x8000))) && (wk_u16(im,p+wk_width(im,p))&0xfe00)==0xb400) break;
    }
    return n;
}
static int wj_leaves(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);int kind;
    wk_branch(im,p,&kind);
    return kind==2 || (a&0xff00)==0xbd00 || (a==0xe8bd && (b&0x8000)) || a==0x4770;
}
/* A conditional branch shortly after the test at ins[k] (possibly after
 * further tests, such as used_for_jit) lands just before the strip at
 * ins[j], or falls through to it. */
static int wj_gates(const struct wk_image *im,const size_t *ins,size_t k,size_t j) {
    for(size_t i=k+1;i<j && i<=k+6;i++) {
        int kind;size_t to=wk_branch(im,ins[i],&kind);
        if(kind==3 || wj_leaves(im,ins[i])) return 0;
        if(kind!=1 || to==SIZE_MAX) continue;
        if(to<=ins[j] && to+0x30>=ins[j]) return 1;
        if(ins[j]-ins[i]>0x40) continue;
        int through=1;
        for(size_t q=i+1;q<j && through;q++) through=!wj_leaves(im,ins[q]);
        if(through) return 1;
    }
    return 0;
}
/* Register a 16-bit Thumb instruction writes: 16 none, 17 a call (r0-r3), 18 a register list. */
static unsigned wj_t1_dst(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p);int kind;
    if(wk_width(im,p)==4) { wk_branch(im,p,&kind);return kind==3?17:16; }
    if(a<0x2000) return a&7;
    if(a<0x4000) return (a&0xf800)==0x2800?16:(a>>8)&7;
    if(a<0x4400) { unsigned op=(a>>6)&15;return op==8 || op==10 || op==11?16:a&7; }
    if(a<0x4800) return (a&0xff00)==0x4400 || (a&0xff00)==0x4600?(a&7)|((a>>4)&8):16;
    if(a<0x5000) return (a>>8)&7;
    if(a<0x6000) return ((a>>9)&7)>=3?a&7:16;
    if(a<0x9000) return a&0x800?a&7:16;
    if(a<0xb000) return a<0xa000 && !(a&0x800)?16:(a>>8)&7;
    if((a&0xfe00)==0xbc00 || (a&0xf800)==0xc800) return 18;
    if((a&0xff00)==0xb200 || (a&0xff00)==0xba00) return a&7;
    return 16;
}
/* Where a register's value at ins[k] comes from, following the path back
 * through moves and into the branch that enters a cold block. */
struct wj_val { unsigned kind; uint32_t a; int32_t b; };  /* 1 constant, 2 load slot, 3 other definition */
static struct wj_val wj_t1_origin(const struct wk_image *im,const size_t *ins,size_t lo,size_t hi,size_t k,unsigned r) {
    struct wj_val v={3,(uint32_t)ins[lo],(int32_t)r};
    for(unsigned hops=0;k>lo;) {
        if(wj_leaves(im,ins[k-1])) {
            size_t q=lo;int kind;
            while(q<hi && !(wk_branch(im,ins[q],&kind)==ins[k] && kind==1)) q++;
            if(q==hi || ++hops>4) { v.a=(uint32_t)ins[k];v.b=(int32_t)r;return v; }
            k=q;continue;
        }
        k--;
        unsigned t,m,n;int32_t imm;uint16_t a=wk_u16(im,ins[k]);
        if((a&0xf800)==0x2000 && ((a>>8)&7)==r) { v.kind=1;v.a=a&255;v.b=0;return v; }
        if((a&0xffc0)==0x1c00 && (a&7)==r) { r=(a>>3)&7;continue; }
        if(wj_mov(im,ins[k],&t,&m) && t==r) { r=m;continue; }
        if(wj_ldst(im,ins[k],&t,&n,&imm)==1 && t==r) { v.kind=2;v.a=n;v.b=imm;return v; }
        unsigned w=wj_t1_dst(im,ins[k]);
        if(w==r || (w==17 && r<4) || (w==18 && (a>>r&1))) { v.a=(uint32_t)ins[k];v.b=(int32_t)r;return v; }
    }
    return v;
}
static int wj_same(struct wj_val x,struct wj_val y) { return x.kind==y.kind && x.a==y.a && x.b==y.b; }
/* Thumb-1 (XNU 1228-1504 armv6): `movs rM,#4 ... bics rP,rM`. `movs rX,#4` is also
 * KERN_INVALID_ARGUMENT, so values are traced and the execute test must decide the strip. */
static int wj_wx_strip_t1(const struct wk_image *im,const size_t *ins,size_t lo,size_t j,int form,unsigned s,unsigned bm) {
    struct wj_val src=wj_t1_origin(im,ins,lo,j,j,s);
    if(form==3) { struct wj_val mask=wj_t1_origin(im,ins,lo,j,j,bm);if(mask.kind!=1 || mask.a!=4) return 0; }
    unsigned bits=0,r;
    for(size_t k=lo;k<j;k++) {
        uint16_t a=wk_u16(im,ins[k]);unsigned h=0;
        if((a&0xffc0)==0x4200 || (a&0xffc0)==0x4000) {
            struct wj_val x=wj_t1_origin(im,ins,lo,j,k,a&7),y=wj_t1_origin(im,ins,lo,j,k,(a>>3)&7);
            if(wj_same(x,src) && y.kind==1) h=y.a;
            else if(wj_same(y,src) && x.kind==1) h=x.a;
        }
        else if((r=wj_lsls(im,ins[k],1))<16 && wj_same(wj_t1_origin(im,ins,lo,j,k,r),src)) h=2;
        else if((r=wj_lsls(im,ins[k],2))<16 && wj_same(wj_t1_origin(im,ins,lo,j,k,r),src)) h=4;
        if(h!=2 && h!=4 && h!=6) continue;
        bits|=h;
        if((h&4) && wj_gates(im,ins,k,j)) bits|=8;
    }
    return bits==14;
}
/* vm_map_protect/vm_map_enter clear VM_PROT_EXECUTE from W+X requests with
 * `bic rD,rS,#4` after testing VM_PROT_WRITE and VM_PROT_EXECUTE on rS, a
 * copy of it, or the slot it was loaded from (`and #6`, or bits 1 and 2). */
static int wj_wx_strip(const struct wk_image *im,const size_t *ins,size_t j) {
    unsigned d,s,t,n,m,bm;int32_t imm;
    int form=wj_bic_exec(im,ins[j],&d,&s,&bm);
    if(!form) return 0;
    size_t lo=j;
    while(lo && ins[lo-1]+0xc0>=ins[j]) lo--;
    if(form>2) return wj_wx_strip_t1(im,ins,lo,j,form,s,bm);
    uint32_t regs=1u<<s;
    struct { unsigned n; int32_t imm; } slots[8];size_t ns=0;
    for(size_t k=j;k-->lo;) {
        if(wj_mov(im,ins[k],&t,&m) && (regs>>t&1)) regs|=1u<<m;
        if(wj_ldst(im,ins[k],&t,&n,&imm)==1 && (regs>>t&1) && ns<8) { slots[ns].n=n;slots[ns++].imm=imm; }
    }
    for(size_t k=lo;k<j;k++)
        if(wj_ldst(im,ins[k],&t,&n,&imm)==1)
            for(size_t i=0;i<ns;i++) if(slots[i].n==n && slots[i].imm==imm) regs|=1u<<t;
    /* A struct flag cleared in place (`ldr; bic; str` to the same field) is not a protection. */
    for(size_t k=j+1;k<j+3;k++)
        if(wj_ldst(im,ins[k],&t,&n,&imm)==2 && t==d && n!=13) {
            unsigned t2,n2;int32_t imm2;
            for(size_t i=lo;i<j;i++) if(wj_ldst(im,ins[i],&t2,&n2,&imm2)==1 && n2==n && imm2==imm) return 0;
        }
    unsigned bits=0,r;
    /* A MAC-check fallback that also drops VM_PROT_WRITE is not W^X. */
    for(size_t k=lo;k<j;k++) {
        uint16_t a=wk_u16(im,ins[k]);
        if((a&0xffe0)==0xf020 && (wk_u16(im,ins[k]+2)&0xf0ff)==2 && (regs>>(a&15)&1)) return 0;
    }
    /* The strip must depend on a test: it is IT-conditional, or a test's branch decides it. */
    int gate=0;
    for(size_t i=j>4?j-4:0;i<j;i++) {
        uint16_t a=wk_u16(im,ins[i]);
        if((a&0xff00)==0xbf00 && (a&15)) {
            unsigned len=4;
            while(!(a&(1u<<(4-len)))) len--;
            if(j-i<=len) gate=1;
        }
    }
    for(size_t k=lo;k<j;k++) {
        unsigned h=0;
        if((r=wj_and_imm(im,ins[k],6))<16 && (regs>>r&1)) h=4;
        if(((r=wj_and_imm(im,ins[k],2))<16 || (r=wj_lsls(im,ins[k],1))<16) && (regs>>r&1)) h=1;
        if(((r=wj_and_imm(im,ins[k],4))<16 || (r=wj_lsls(im,ins[k],2))<16) && (regs>>r&1)) h=2;
        if(!h) continue;
        bits|=(h&4?6:0)|(h&1?2:0)|(h&2?4:0);
        gate|=wj_gates(im,ins,k,j);
    }
    return bits==6 && gate;
}
/* sysent: exit..wait4 take (1,0,3,3,3,1,4) arguments, in an int16 that starts
 * (before iOS 8) or ends each entry; old creat (8) and old execv (11) share nosys.
 * Returns syscall n's handler. */
static size_t wj_syscall(const struct wk_image *im,unsigned n,int *thumb) {
    static const uint16_t nargs[7]={1,0,3,3,3,1,4};
    size_t found=SIZE_MAX,fs=0;
    for(size_t mi=0;mi<im->nmaps;mi++) {
        size_t start=im->maps[mi].off,end=start+im->maps[mi].size;
        for(size_t s=12;s<=32;s+=4) {
            if(end-start<202*s) continue;
            for(size_t q=(start+s+1)&~(size_t)1;q+201*s<=end;q+=2) {
                int ok=1;
                for(unsigned k=0;k<7 && ok;k++) ok=wk_u16(im,q+(k+1)*s)==nargs[k];
                if(!ok) continue;
                for(size_t co=q-s+4-((q-s+4)&3);co<q+s;co+=4) {
                    if(co==q || (co<q && q-co<4) || read_le32(im->b+co+8*s)!=read_le32(im->b+co+11*s)) continue;
                    int code=1;
                    for(unsigned i=1;i<200 && code;i++) code=wj_code(im,wk_off(im,read_le32(im->b+co+i*s)&~1u));
                    if(!code) continue;
                    if(found!=SIZE_MAX && found!=co) return SIZE_MAX;
                    found=co;fs=s;
                }
            }
        }
    }
    if(found==SIZE_MAX) return SIZE_MAX;
    uint32_t v=read_le32(im->b+found+n*fs);
    *thumb=v&1;
    return wk_off(im,v&~1u);
}
/* Relax every W^X strip in the call trees (depth 4) of a Mach trap pair,
 * a BSD syscall and a symbol; returns how many. */
static int wj_wx_walk(struct wk_image *im,const unsigned traps[2],unsigned syscall,const char *sym,const char *name) {
    static size_t level[1024],next[1024],seen[4096],ins[4096];
    size_t nl=0,nn,ns=0,done[16],nd=0,f;int thumb;
    for(size_t i=0;i<2;i++) if(traps[i] && (f=wj_trap(im,traps[i],&thumb))!=SIZE_MAX && thumb) level[nl++]=f;
    if((f=wj_syscall(im,syscall,&thumb))!=SIZE_MAX && thumb) level[nl++]=f;
    if((f=wk_symbol(im,sym))!=SIZE_MAX && wj_thumb_symbol(im,f)) level[nl++]=f;
    for(unsigned depth=0;depth<5 && nl;depth++,nl=nn) {
        nn=0;
        for(size_t i=0;i<nl;i++) {
            int dup=0;
            for(size_t k=0;k<ns && !dup;k++) dup=seen[k]==level[i];
            if(dup) continue;
            if(ns<4096) seen[ns++]=level[i];
            size_t n=wj_fn_insns(im,level[i],ins,4096);
            for(size_t j=0;j<n;j++) {
                int kind;size_t to=wk_branch(im,ins[j],&kind);
                if(kind==3 && to!=SIZE_MAX && nn<1024 && depth<4) next[nn++]=to;
                if(!wj_wx_strip(im,ins,j)) continue;
                int again=0;
                for(size_t k=0;k<nd && !again;k++) again=done[k]==ins[j];
                if(again) continue;
                if(nd==16) return kp_unsupported("Too many vm_map W^X strips");
                done[nd++]=ins[j];
            }
        }
        memcpy(level,next,nn*sizeof(*next));
    }
    for(size_t i=0;i<nd;i++) {
        unsigned d,s,m;int form=wj_bic_exec(im,done[i],&d,&s,&m);
        uint16_t a=(uint16_t)(0xf040|(wk_u16(im,done[i])&0x10)|s),b=(uint16_t)(d<<8);
        if(form>2) a=wj_pwnage_wx(im,done[i])?0:(uint16_t)(0x4300|d<<3|d);
        unsigned char bytes[4]={(unsigned char)a,(unsigned char)(a>>8),(unsigned char)b,(unsigned char)(b>>8)};
        if(wk_add(im,name,done[i],bytes,form>2?2:4)) return -1;
    }
    return (int)nd;
}
/* mach_vm_protect / mprotect reach vm_map_protect; mach_vm_allocate,
 * mach_vm_map and mmap reach vm_map_enter. */
static int wj_vm_map_wx(struct wk_image *im,enum kp_id id) {
    static const unsigned protect[2]={14,0},enter[2]={10,15};
    if(im->xnu<1228) { kp_absent("This XNU generation predates the vm_map W^X strip");return 0; }
    int rc=id==KP_VM_MAP_PROTECTION?wj_wx_walk(im,protect,74,"_vm_map_protect","vm_map W^X execute strip"):
                                   wj_wx_walk(im,enter,197,"_vm_map_enter","vm_map W^X execute strip");
    if(rc<0) return -1;
    if(!rc && id==KP_VM_MAP_PROTECTION) {
        /* Some builds (watchOS 4.3.2) strip execute only in vm_map_enter. */
        struct kp_result saved=kp.results[kp.active];size_t mark=kp.count;
        int enter=wj_wx_walk(im,(const unsigned[2]){10,15},197,"_vm_map_enter","vm_map W^X execute strip");
        kp.count=mark;kp.results[kp.active]=saved;
        if(enter>0) { kp_absent("vm_map_protect has no W^X strip on this build; vm_map_enter has one");return 0; }
    }
    return rc?0:kp_unsupported("No validated vm_map W^X strip");
}

/* Thumb-2 modified immediate (ThumbExpandImm). */
static uint32_t wj_mimm(uint16_t a,uint16_t b) {
    uint32_t v=((a>>10)&1u)<<11|((b>>12)&7u)<<8|(b&255u),imm8=b&255u;
    if(!(v>>10)) switch((v>>8)&3) {
        case 0:return imm8;
        case 1:return imm8<<16|imm8;
        case 2:return imm8<<24|imm8<<8;
        default:return imm8*0x01010101u;
    }
    uint32_t x=0x80|(v&0x7f),r=v>>7;
    return x>>r|x<<(32-r);
}
/* Thumb instructions of fn like wj_fn_insns, stepping over TBB/TBH tables
 * bounded by the preceding `cmp #n`. */
static size_t wj_fn_insns_tables(const struct wk_image *im,size_t fn,size_t *out,size_t cap) {
    struct wk_range r=wk_code(im,fn);
    if(!r.end) return 0;
    size_t end=r.end-fn>0x2000?fn+0x2000:r.end,n=0;
    for(size_t p=fn;p+4<=end && n<cap;) {
        out[n++]=p;
        uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
        if(n>8 && ((a&0xff00)==0xbd00 || (a==0xe8bd && (b&0x8000))) && (wk_u16(im,p+wk_width(im,p))&0xfe00)==0xb400) break;
        p+=wk_width(im,p);
        if(a!=0xe8df || (b&0xffe0)!=0xf000) continue;
        /* The index is often a copy or reload of the compared register. */
        unsigned entries=0;
        for(size_t k=n-1;k>0 && k+8>n && !entries;k--) {
            uint16_t c=wk_u16(im,out[k-1]),d=wk_u16(im,out[k-1]+2);
            if((c&0xf800)==0x2800) entries=(c&255)+1;
            else if((c&0xfbf0)==0xf1b0 && (d&0x8f00)==0x0f00) entries=wj_mimm(c,d)+1;
        }
        if(!entries || entries>256) return 0;
        p+=((b&0x10)?2:1)*entries;
        p=(p+1)&~(size_t)1;
    }
    return n;
}
/* `movt rM,#0x1000` at ins[i] after `movs|mov.w|movw rM,#1` (up to two instructions earlier). */
static int wj_cs_valid_mask(const struct wk_image *im,const size_t *ins,size_t i) {
    unsigned m=wk_u16(im,ins[i]+2)>>8;
    if(wk_u16(im,ins[i])!=0xf2c1 || (wk_u16(im,ins[i]+2)&0xf0ff) || m>14) return 0;
    for(size_t k=i;k>0 && k+3>i;k--) {
        uint16_t a=wk_u16(im,ins[k-1]),e=wk_u16(im,ins[k-1]+2);
        if((m<8 && a==(0x2001|m<<8)) || ((a==0xf04f || a==0xf240) && e==(0x0001|m<<8))) return 1;
    }
    return 0;
}
/* csops_internal refuses CS_OPS_BLOB, ENTITLEMENTS_BLOB, IDENTITY and TEAMID
 * with EINVAL unless p_csflags has CS_VALID|CS_DEBUGGED: `ldr.w rF,[p,#csflags];
 * movs rM,#1; movt rM,#0x1000; tst rF,rM`. The test becomes `tst rM,rM`, which
 * is never zero. Before CS_DEBUGGED the guard is `ldrb.w rF,[p,#csflags];
 * tst.w rF,#1` (or `lsls #31`), whose load becomes `movs rF,#1; nop`.
 * The csflags offset comes from CS_OPS_MARKHARD's `orr rC,rF,#0x100` store
 * (absent once csflags moved to proc_ro, watchOS 8). */
static int wj_csops(struct wk_image *im) {
    static size_t ins[4096];
    if(im->xnu<2107) { kp_absent("csops has no CS_VALID query guard before iOS 6");return 0; }
    int thumb=0;
    size_t fn=wj_syscall(im,169,&thumb);
    if(fn==SIZE_MAX || !wj_code(im,fn) || !thumb) return kp_unsupported("No unique Thumb sysent csops entry");
    /* iOS 6+ csops is a thunk ending in a tail call to csops_internal. */
    for(size_t p=fn,i=0;i<16;i++,p+=wk_width(im,p)) {
        int kind;size_t to=wk_branch(im,p,&kind);
        if(kind<2) continue;
        size_t q=p+wk_width(im,p);uint16_t h=wk_u16(im,q);
        if((h&0xff80)==0xb000) h=wk_u16(im,q+2);
        if(kind==2 || (h&0xff00)==0xbd00) fn=to;
        break;
    }
    size_t n=fn==SIZE_MAX?0:wj_fn_insns_tables(im,fn,ins,4096);
    uint32_t csflags=0;unsigned mask=0;
    for(size_t i=0;i+2<n;i++) {
        unsigned t,b;uint32_t off,o2;
        uint16_t c=wk_u16(im,ins[i+1]),d=wk_u16(im,ins[i+1]+2);
        if(wj_cs_valid_mask(im,ins,i)) mask|=1u<<((wk_u16(im,ins[i]+2)>>8)&15);
        if(!wj_ldr_imm(im,ins[i],0xf8d0,&t,&b,&off) || (c&0xfbff)!=(0xf040|t) || (d&0x8000) || wj_mimm(c,d)!=0x100) continue;
        for(size_t k=i+2;k<n && k<i+5;k++) {
            unsigned st,sb;
            if(wj_ldr_imm(im,ins[k],0xf8c0,&st,&sb,&o2) && st==((d>>8)&15u) && sb==b && o2==off) {
                if(csflags && csflags!=off) return kp_unsupported("Ambiguous csops p_csflags offset");
                csflags=off;
            }
        }
    }
    size_t sites[16],ns=0;int legacy;
    for(legacy=0;legacy<(csflags?2:1) && !ns;legacy++)
        for(size_t i=1;i+1<n;i++) {
            unsigned t,b;uint32_t off;
            uint16_t a=wk_u16(im,ins[i]),e=wk_u16(im,ins[i]+2);
            if(legacy) {
                uint16_t x=wk_u16(im,ins[i+1]),y=wk_u16(im,ins[i+1]+2);
                int load=wj_ldr_imm(im,ins[i],0xf890,&t,&b,&off) && off==csflags;
                int done=(a&0xf8ff)==0x2001 && e==0xbf00;
                if(done) t=(a>>8)&7;
                if(load+done==0 || t>7) continue;
                if(done) x=wk_u16(im,ins[i+1]+2),y=wk_u16(im,ins[i+1]+4);
                if(!((x==(0xf010|t) && y==0x0f01) || (x&0xfff8)==(0x07c0|t<<3))) continue;
                if(ns==16) return kp_unsupported("Too many csops CS_VALID guards");
                sites[ns++]=ins[i];
                continue;
            }
            unsigned rn,rm;
            if((a&0xffc0)==0x4200) { rn=a&7;rm=(a>>3)&7; }
            else if((a&0xfff0)==0xea10 && (e&0xfff0)==0x0f00) { rn=a&15;rm=e&15; }
            else continue;
            if(!(mask>>rm&1)) continue;
            /* A mask built just before the test, or a hoisted one tested against p_csflags. */
            int local=0,loaded=0;
            for(size_t k=i;k>0 && k+8>i;k--) {
                if(wj_cs_valid_mask(im,ins,k-1) && wk_u16(im,ins[k-1]+2)==rm<<8) local=1;
                if(csflags && wj_ldr_imm(im,ins[k-1],0xf8d0,&t,&b,&off) && off==csflags && (t==rn || rn==rm)) loaded=1;
            }
            if(!local && (!loaded || rm<4)) continue;
            if(ns==16) return kp_unsupported("Too many csops CS_VALID guards");
            sites[ns++]=ins[i];
        }
    if(!ns) return kp_unsupported("No validated csops CS_VALID guard");
    for(size_t i=0;i<ns;i++) {
        size_t p=sites[i];uint16_t a=wk_u16(im,p),e=wk_u16(im,p+2),h[2]={0,0};size_t w=2;
        if(legacy==2) { h[0]=(uint16_t)(0x2001|((((a&0xf8ff)==0x2001)?(a>>8)&7:e>>12)<<8));h[1]=0xbf00;w=4; }
        else if((a&0xffc0)==0x4200) h[0]=(uint16_t)(0x4200|((a>>3)&7)<<3|((a>>3)&7));
        else { h[0]=(uint16_t)(0xea10|(e&15));h[1]=e;w=4; }
        unsigned char bytes[4]={(unsigned char)h[0],(unsigned char)(h[0]>>8),(unsigned char)h[1],(unsigned char)(h[1]>>8)};
        if(wk_add(im,"csops CS_VALID guard",p,bytes,w)) return -1;
    }
    return 0;
}

/* Register tested for `bit` by `tst.w rF,#(1<<bit)`, `lsls rD,rF,#(31-bit)`, or
 * the `cmp rF,rF` written by a previous run; 16 if none. */
static unsigned wj_flag_test(const struct wk_image *im,size_t p,unsigned bit) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    if((a&0xfbf0)==0xf010 && (b&0x8f00)==0x0f00 && wj_mimm(a,b)==1u<<bit) return a&15;
    if((a&0xfff0)==0xebb0 && b==(0x0f00|(a&15))) return a&15;
    if((a&0xffc0)==0x4280 && (a&7)==((a>>3)&7)) return a&7;
    return wj_lsls(im,p,bit);
}
/* watchOS 8 (csflags in proc_ro): `ands rK,rF,#CS_KILL; bne kill` keeps the
 * send-SIGKILL flag in rK, the kill block ORs CS_KILLED into rF, and `lsls rX,rF,#23`
 * tests CS_HARD on both paths. The `ands` becomes `ands rK,rF,#0` (flag 0, Z set)
 * and the CS_HARD tests `cmp rF,rF`. */
static int wj_cs_invalid_page_ro(struct wk_image *im) {
    size_t kill=SIZE_MAX,hard[2],nh=0;
    struct wk_range code=im->modules[0].text;
    for(size_t p=code.start;p+0x60<=code.end;p+=2) {
        uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
        if((a&0xfbf0)!=0xf010 || (b&0x8f00)==0x0f00 || (b&0x8000)) continue;
        uint32_t imm=wj_mimm(a,b);
        if(imm!=0x200 && !(imm==0 && kill==SIZE_MAX)) continue;
        unsigned f=a&15;int kind;size_t t=wk_branch(im,p+4,&kind);
        if(kind!=1 || t==SIZE_MAX || t<=p || t-p>0x30) continue;
        int killed=0;
        for(size_t q=t;q<t+12;q+=2) {
            uint16_t c=wk_u16(im,q),d=wk_u16(im,q+2);
            killed|=(c&0xfbe0)==0xf040 && (c&15)==f && !(d&0x8000) && wj_mimm(c,d)==0x1000000;
        }
        if(!killed) continue;
        size_t h[2];unsigned n=0;
        for(size_t q=p+6;q<t+0x20 && n<2;q+=2) if(wj_flag_test(im,q,8)==f) h[n++]=q;
        int sig=0;
        for(size_t q=p;q<p+0x100;q+=2) sig|=wk_u16(im,q)==0x2109;
        if(!n || !sig) continue;
        if(kill!=SIZE_MAX) return kp_unsupported("Ambiguous cs_invalid_page");
        kill=p;nh=n;hard[0]=h[0];hard[1]=n>1?h[1]:SIZE_MAX;
    }
    if(kill==SIZE_MAX) return kp_unsupported("No validated inlined cs_invalid_page");
    uint16_t a=wk_u16(im,kill)&~0x0400,b=wk_u16(im,kill+2)&0x0f00;
    unsigned char ands0[4]={(unsigned char)a,(unsigned char)(a>>8),(unsigned char)b,(unsigned char)(b>>8)};
    if(wk_add(im,"cs_invalid_page CS_KILL/CS_HARD test",kill,ands0,4)) return -1;
    unsigned f=wk_u16(im,kill)&15;
    for(size_t i=0;i<nh;i++) {
        if(wk_width(im,hard[i])==4 || f>7) return kp_unsupported("cs_invalid_page CS_HARD test is not a 16-bit low-register test");
        unsigned char c[2]={(unsigned char)(0x80|f<<3|f),0x42};
        if(wk_add(im,"cs_invalid_page CS_KILL/CS_HARD test",hard[i],c,2)) return -1;
    }
    return 0;
}
/* Before CS_KILLED (iPhone OS 2 to iOS 4) cs_invalid_page tests CS_KILL
 * (`tst.w rF,#0x200` / `lsls #22`, kill path calls psignal(p, SIGKILL)), then
 * CS_HARD (`ands rD,rF,#0x100` / `tst` / `lsls #23`), then CS_VALID. The tests
 * become `cmp rF,rF`; the `ands` becomes `movs rD,#0; nop` (its result is the
 * return value), so the page is neither rejected nor fatal. */
static int wj_cs_invalid_page_legacy(struct wk_image *im) {
    size_t kill=SIZE_MAX,hard=SIZE_MAX;
    struct wk_range code=im->modules[0].text;
    for(size_t p=code.start;p+0x20<=code.end;p+=2) {
        unsigned f=wj_flag_test(im,p,9);
        if(f==16) continue;
        size_t q=p+wk_width(im,p);int kind;
        /* iOS 4.3 moves p_csflags to another register before the branch. */
        uint16_t mv=wk_u16(im,q);
        if((mv&0xff00)==0x4600 && ((mv>>3)&15)==f) { f=(mv&7)|((mv>>4)&8);q+=2; }
        wk_branch(im,q,&kind);
        if(kind!=1) continue;
        q+=wk_width(im,q);
        uint16_t a=wk_u16(im,q),b=wk_u16(im,q+2);
        int ands=(a&0xfbff)==(0xf010|f) && (b&0x8f00)!=0x0f00 && wj_mimm(a,b)==0x100;
        int movs0=(a&0xf8ff)==0x2000 && b==0xbf00;
        if(!ands && !movs0 && wj_flag_test(im,q,8)!=f) continue;
        size_t r=q+(movs0?4:wk_width(im,q));
        wk_branch(im,r,&kind);
        if(kind!=1) continue;
        /* then CS_VALID: `ands rE,rF,#1`, `tst.w rF,#1`, or `movs rX,#1; tst rF,rX` */
        r+=wk_width(im,r);
        uint16_t c=wk_u16(im,r),d=wk_u16(im,r+2);
        int valid=((c&0xfbff)==(0xf010|f) && wj_mimm(c,d)==1) || ((c&0xf8ff)==0x2001 && (d&0xffc0)==0x4200 && (d&7)==f);
        if(!valid) continue;
        int sig=0;
        for(size_t s=p;s<p+0x100;s+=2) sig|=wk_u16(im,s)==0x2109;
        if(!sig) continue;
        if(kill!=SIZE_MAX) return kp_unsupported("Ambiguous legacy cs_invalid_page");
        kill=p;hard=q;
    }
    if(kill==SIZE_MAX) return wj_cs_invalid_page_ro(im);
    unsigned f=wj_flag_test(im,kill,9);
    for(int i=0;i<2;i++) {
        size_t q=i?hard:kill;uint16_t a=wk_u16(im,q),b=wk_u16(im,q+2);
        unsigned char out[4];size_t n;
        if(i && ((a&0xfbf0)==0xf010 || ((a&0xf8ff)==0x2000 && b==0xbf00)) && wj_flag_test(im,q,8)==16) {
            unsigned d=(a&0xf8ff)==0x2000?(a>>8)&7:(b>>8)&15;
            if(d>7) return kp_unsupported("cs_invalid_page CS_HARD result is not a low register");
            out[0]=0;out[1]=(unsigned char)(0x20|d);out[2]=0x00;out[3]=0xbf;n=4;
        } else if(wk_width(im,q)==4) {
            out[0]=(unsigned char)(0xb0|f);out[1]=0xeb;out[2]=(unsigned char)f;out[3]=0x0f;n=4;
        } else {
            if(f>7) return kp_unsupported("cs_invalid_page test register is not a low register");
            out[0]=(unsigned char)(0x80|f<<3|f);out[1]=0x42;n=2;
        }
        if(wk_add(im,"cs_invalid_page CS_KILL/CS_HARD test",q,out,n)) return -1;
    }
    return 0;
}
/* vm_fault_enter's inlined cs_invalid_page: `tst rF,#CS_KILL` guarding
 * `orr rD,rF,#CS_KILLED` stored back to p_csflags, `tst rF,#CS_HARD`, and a
 * SIGKILL (threadsignal(…,9,1) or psignal_internal(…,9)). Both tests become
 * `cmp rF,rF`, which reads as "bit clear" to beq/bne and bmi/bpl alike. */
static int wj_vm_fault_cs(struct wk_image *im) {
    size_t edits[8],ne=0;
    if(im->xnu<1228) { kp_absent("iPhone OS 1 has no code-signing page validation");return 0; }
    for(size_t m=0;m<im->nmodules;m++) {
        struct wk_range code=im->modules[m].text;
        for(size_t p=code.start+0x80;p+0x100<=code.end;p+=2) {
            uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
            /* CS_KILLED was 0x10000 before iOS 7. */
            if((a&0xfbe0)!=0xf040 || (b&0x8000) || wj_mimm(a,b)!=(im->xnu<2423?0x10000u:0x1000000u)) continue;
            unsigned f=a&15,d=(b>>8)&15,t,n;uint32_t off;int stored=0;
            for(size_t q=p+4;q<p+0x18;q+=2) stored|=wj_ldr_imm(im,q,0xf8c0,&t,&n,&off) && t==d;
            int sig=0;
            for(size_t q=p;q<p+0x100;q+=2) {
                uint16_t h=wk_u16(im,q);
                sig|=h==0x2109 || h==0x2009 || h==0x2409; /* SIGKILL */
            }
            if(!stored || !sig) continue;
            size_t kill=SIZE_MAX,hard[2],nh=0;
            for(size_t q=p-0x80;q<p;q+=2) if(wj_flag_test(im,q,9)==f) kill=q;
            if(kill==SIZE_MAX) continue;
            /* Each path may test CS_HARD again. */
            for(size_t q=kill+2;q<p+0x60 && nh<2;q+=2) if(wj_flag_test(im,q,8)==f) hard[nh++]=q;
            if(!nh) continue;
            if(ne+1+nh>sizeof(edits)/sizeof(*edits)) return kp_unsupported("Too many cs_invalid_page sites");
            edits[ne++]=kill;
            for(size_t i=0;i<nh;i++) edits[ne++]=hard[i];
        }
    }
    if(!ne) return wj_cs_invalid_page_legacy(im);
    for(size_t i=0;i<ne;i++) {
        size_t q=edits[i];unsigned r=wj_flag_test(im,q,9);
        if(r==16) r=wj_flag_test(im,q,8);
        unsigned char wide[4]={(unsigned char)(0xb0|r),0xeb,(unsigned char)r,(unsigned char)(0x0f)};
        unsigned char narrow[2]={(unsigned char)(0x80|r<<3|r),0x42};
        int w=wk_width(im,q)==4;
        if(!w && r>7) return kp_unsupported("cs_invalid_page test register is not a low register");
        if(wk_add(im,"cs_invalid_page CS_KILL/CS_HARD test",q,w?wide:narrow,w?4:2)) return -1;
    }
    return 0;
}

/* exec_check_permissions: a MNT_NOSUID test (`tst rF,#8` or `lsls rF,#28`), a
 * P_LTRACED test, then `bic rM,rM,#(VSUID|VSGID)` on va_mode. The MNT_NOSUID
 * test becomes `cmp rF,rF`, which reads as "bit clear". */
static int wj_setuid(struct wk_image *im) {
    size_t site=SIZE_MAX;
    if(im->xnu<1228) { kp_absent("iPhone OS 1 predates this exec path");return 0; }
    for(size_t m=0;m<im->nmodules && m<1;m++) {
        struct wk_range code=im->modules[m].text;
        for(size_t p=code.start+0x40;p+4<=code.end;p+=2) {
            uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
            /* `bic rD,rS,#0xc00`, `movw rK,#0xf3ff` or (Thumb-1) a literal 0xfffff3ff
             * load, for a following `ands`. */
            int bic=(a&0xfbe0)==0xf020 && !(b&0x8000) && wj_mimm(a,b)==0xc00;
            int lit=0;
            if((a&0xf800)==0x4800 && (b&0xffc7)==(0x4000|((a>>8)&7))) {
                size_t q=wk_off(im,((wk_va(im,p)+4)&~3u)+(a&255u)*4);
                lit=q!=SIZE_MAX && im->len-q>=4 && (read_le32(im->b+q)|0xffff0000u)==0xfffff3ffu;
            }
            if(!bic && !lit && !(a==0xf24f && (b&0xf0ff)==0x30ff)) continue;
            size_t test=SIZE_MAX;int other=0;
            for(size_t q=p-0x30;q<p;q+=2) {
                if(wj_flag_test(im,q,3)<16) { test=q;other=0; }
                else if(test!=SIZE_MAX && (wk_u16(im,q)&0xfbf0)==0xf010 && (wk_u16(im,q+2)&0x8f00)==0x0f00) other=1;
                else if(test!=SIZE_MAX && (wk_u16(im,q)&0xf800)==0 && ((wk_u16(im,q)>>6)&31)) other=1; /* lsls */
                else if(test!=SIZE_MAX && (wk_u16(im,q)&0xffc0)==0x4200) other=1; /* tst rN,rM */
            }
            if(test==SIZE_MAX) continue;
            /* The test branches to the strip block (`ldrh; bic`), or opens an IT
             * block for the P_LTRACED test in front of it; iOS 3 tests MNT_NOSUID
             * alone and branches over a strip right behind the branch. */
            size_t n=test+wk_width(im,test);
            if((wk_u16(im,n)&0xf800)==0x9000) n+=2; /* iOS 10.3 spills a register in between */
            int kind;size_t t=wk_branch(im,n,&kind);
            uint16_t h=wk_u16(im,n);
            int over=kind==1 && t>p && p>=n+wk_width(im,n) && p-(n+wk_width(im,n))<=8;
            if(!over && (!other || (!(kind==1 && t<=p && p-t<=8) && !((h&0xff00)==0xbf00 && (h&15))))) continue;
            if(site!=SIZE_MAX && site!=test) return kp_unsupported("Ambiguous exec MNT_NOSUID setuid strip");
            site=test;
        }
    }
    if(site==SIZE_MAX) return kp_unsupported("No validated exec MNT_NOSUID setuid strip");
    unsigned r=wj_flag_test(im,site,3);
    unsigned char wide[4]={(unsigned char)(0xb0|r),0xeb,(unsigned char)r,0x0f},narrow[2]={(unsigned char)(0x80|r<<3|r),0x42};
    int w=wk_width(im,site)==4;
    if(!w && r>7) return kp_unsupported("MNT_NOSUID test register is not a low register");
    return wk_add(im,"exec MNT_NOSUID setuid strip",site,w?wide:narrow,w?4:2);
}

/* Thumb panic guard: the block that loads the panic string starts after the
 * previous call, branch or return; every conditional branch into it becomes a
 * NOP, and a conditional skip right before it becomes unconditional. Returns
 * the number of guarded blocks. */
static int wj_panic_guard(struct wk_image *im,const char *needle,const char *name) {
    size_t s=wk_string(im,needle,1),ref;
    if(s==SIZE_MAX) return 0;
    struct wk_refs refs=wk_refs_to(im,wk_va(im,s));
    if(refs.overflow || !refs.count) return kp_unsupported("No unique reference to the panic string");
    int blocks=0;
    for(size_t r=0;r<refs.count;r++) {
        ref=refs.positions[r];
        struct wk_range code=wk_code(im,ref);
        size_t block=ref;
        while(block>code.start+2 && ref-block<0x40) {
            size_t prev=block-2;int kind;
            if(block>=code.start+4 && wk_width(im,block-4)==4) prev=block-4;
            wk_branch(im,prev,&kind);
            uint16_t h=wk_u16(im,prev);
            if(kind || (h&0xff00)==0xbd00 || h==0x4770 || (h==0xe8bd)) break;
            block=prev;
        }
        int edges=0;
        size_t lo=block>code.start+0x100000?block-0x100000:code.start,hi=block+0x100000<code.end?block+0x100000:code.end;
        for(size_t q=lo;q+4<=hi;q+=2) {
            int kind;size_t t=wk_branch(im,q,&kind);
            if(kind!=1 || t!=block) continue;
            static const unsigned char nop[2]={0x00,0xbf},nopw[4]={0xaf,0xf3,0x00,0x80};
            int w=wk_width(im,q)==4;
            if(wk_add(im,name,q,w?nopw:nop,w?4:2)) return -1;
            edges++;
        }
        if(!edges) {
            size_t prev=wk_width(im,block-4)==4?block-4:block-2;int kind;
            size_t t=wk_branch(im,prev,&kind);
            if(kind==1 && t!=SIZE_MAX && t>ref) {
                if((wk_width(im,prev)==2?wk_b(im,name,prev,t):wj_bw(im,name,prev,t))) return -1;
                edges++;
            }
            /* A previous run's NOP of the branch into the block: right after the
             * flag test (`lsls` or `tst`) shortly before it. */
            else for(size_t q=block-0x20;q<block && !edges;q+=2) {
                uint16_t t2=wk_u16(im,q-2);
                if(wk_u16(im,q)==0xbf00 && (((t2&0xf800)==0 && (t2>>6)&31) || (t2&0xffc0)==0x4200)) {
                    if(wk_add(im,name,q,im->b+q,2)) return -1;
                    edges++;
                }
            }
        }
        if(!edges) return kp_unsupported("No validated branch into the panic block");
        blocks++;
    }
    return blocks;
}
/* APFS refuses a read/write update of the root volume when bit 14 of a flag
 * query is set (`bl; lsls rN,rN,#17; bmi <diagnostic>`); the shift becomes
 * `cmp rN,rN` so bmi is never taken. */
static int wj_apfs_remount(struct wk_image *im) {
    const char *label="APFS root-volume read/write remount guard";
    size_t s=wk_string(im,"Updating mount to read/write mode is not allowed",1);
    if(s==SIZE_MAX) {
        if(memmem(im->b,im->len,"Updating mount to read/write mode is not allowed",48))
            return kp_unsupported("Ambiguous APFS read/write remount diagnostic");
        kp_absent("APFS read/write remount diagnostic is absent");return 0;
    }
    struct wk_refs refs=wk_refs_to(im,wk_va(im,s));
    if(refs.overflow || refs.count!=1) return kp_unsupported("No unique APFS remount diagnostic reference");
    size_t ref=refs.positions[0],block=ref,site=SIZE_MAX;
    struct wk_range code=wk_code(im,ref);
    while(block>code.start+4 && ref-block<0x20) {
        size_t prev=wk_width(im,block-4)==4?block-4:block-2;int kind;
        wk_branch(im,prev,&kind);
        uint16_t h=wk_u16(im,prev);
        if(kind==2 || (h&0xff00)==0xbd00 || h==0x4770) break;
        block=prev;
    }
    size_t lo=block>code.start+0x1000?block-0x1000:code.start,hi=block+0x1000<code.end?block+0x1000:code.end;
    for(size_t q=lo;q+4<=hi;q+=2) {
        int kind,call;size_t to=wk_branch(im,q,&kind);
        if(kind!=1 || to!=block) continue;
        uint16_t b=wk_u16(im,q),t=wk_u16(im,q-2);
        unsigned cond=wk_width(im,q)==2?(b>>8)&15:(b>>6)&15,r=t&7;
        wk_branch(im,q-6,&call);
        if(cond!=4 || call!=3 || r!=((t>>3)&7) || (t!=(0x0440|r<<3|r) && t!=(0x4280|r<<3|r))) continue;
        if(site!=SIZE_MAX) return kp_unsupported("Ambiguous APFS remount flag test");
        site=q-2;
    }
    if(site==SIZE_MAX) return kp_unsupported("APFS remount flag test was not found");
    uint16_t self=0x4280|(wk_u16(im,site)&7)<<3|(wk_u16(im,site)&7);
    unsigned char bytes[2]={(unsigned char)self,(unsigned char)(self>>8)};
    return wk_add(im,label,site,bytes,2);
}
/* Low-register `mov rD,rM` (16-bit), or 16 if w is not one. */
static unsigned wj_mov_lo(uint16_t w,unsigned *m) {
    if((w&0xff00)!=0x4600) return 16;
    *m=(w>>3)&15;
    return (w&7)|((w>>4)&8);
}
/* `mov r0,rV` or Thumb-1 `adds r0,rV,#0`; returns V or 16. */
static unsigned wj_r0_from(uint16_t h) {
    unsigned m;
    if(wj_mov_lo(h,&m)==0) return m;
    if((h&0xffc7)==0x1c00) return (h>>3)&7;
    return 16;
}
/* iPhone OS 2 to iOS 4 dounmount, reached from the unmount syscall:
 * `vnode_getwithref(vp); vnode_rele(vp); vnode_lock_spin(vp)` as three calls on the
 * same vnode, then the `mnt_crossref` test (`cmp rX,#0`). Returns the vnode_rele call. */
static size_t wj_dounmount_legacy(const struct wk_image *im) {
    static size_t level[256],next[256],ins[4096];
    size_t nl=0,nn,found=SIZE_MAX;int thumb=0;
    size_t f=wj_syscall(im,159,&thumb);
    if(f==SIZE_MAX || !thumb) return SIZE_MAX;
    level[nl++]=f;
    for(unsigned depth=0;depth<3 && nl;depth++,nl=nn) {
        nn=0;
        for(size_t i=0;i<nl;i++) {
            size_t n=wj_fn_insns(im,level[i],ins,4096);
            for(size_t j=0;j+4<n;j++) {
                int kind;size_t to=wk_branch(im,ins[j],&kind);
                if(kind==3 && to!=SIZE_MAX && nn<256) next[nn++]=to;
                if(j<3) continue;
                /* `r0=vp; bl vnode_rele; r0=vp; bl vnode_lock_spin`, then `cmp rX,#0`. */
                unsigned v=wj_r0_from(wk_u16(im,ins[j]));
                if(v==16 || v==0 || wj_r0_from(wk_u16(im,ins[j+2]))!=v) continue;
                wk_branch(im,ins[j+1],&kind);
                if(kind!=3 && wk_u16(im,ins[j+1])!=0xf3af) continue;
                wk_branch(im,ins[j+3],&kind);
                if(kind!=3) continue;
                /* After `r0=vp; bl vnode_getwithref`, or `r0=vp; bl vnode_getparent; pvp=r0`. */
                unsigned m;int before=0;
                wk_branch(im,ins[j-1],&kind);
                if(kind==3 && wj_r0_from(wk_u16(im,ins[j-2]))==v) before=1;
                uint16_t h=wk_u16(im,ins[j-1]);
                int saved=(wj_mov_lo(h,&m)!=16 && m==0) || ((h&0xffc0)==0x1c00 && !((h>>3)&7));
                wk_branch(im,ins[j-2],&kind);
                if(saved && kind==3 && wj_r0_from(wk_u16(im,ins[j-3]))==v) before=1;
                if(!before) continue;
                int crossref=0;
                for(size_t k=j+4;k<n && k<j+9 && !crossref;k++) crossref=(wk_u16(im,ins[k])&0xf8ff)==0x2800;
                if(!crossref) continue;
                if(found!=SIZE_MAX && found!=ins[j+1]) return SIZE_MAX;
                found=ins[j+1];
            }
        }
        memcpy(level,next,nn*sizeof(*next));
    }
    return found;
}
/* dounmount: `pvp = vnode_getparent(vp); vnode_rele_internal(vp,0,0,0)` releases
 * the covered vnode's reference: `mov r0,rV; bl; mov rP,r0`, then `movs r1|r2|r3,#0`
 * and `mov r0,rV` in any order, then `bl`, which becomes `nop.w`. */
static int wj_dounmount_vnode_rele(struct wk_image *im) {
    if(im->xnu<1228) { kp_absent("iPhone OS 1 predates this dounmount path");return 0; }
    static const unsigned char nopw[4]={0xaf,0xf3,0x00,0x80};
    size_t site=SIZE_MAX;
    struct wk_range code=im->modules[0].text;
    for(size_t call=code.start+0x20;call+4<=code.end;call+=2) {
        int kind;wk_branch(im,call,&kind);
        int nopped=wk_u16(im,call)==0xf3af && wk_u16(im,call+2)==0x8000;
        if(kind!=3 && !nopped) continue;
        unsigned seen=0,v=16,m,d;size_t q=call;
        /* Before iOS 7: `vnode_rele(vp)` (`mov r0,rV; bl`), then
         * `mount_dropcrossref(mp, vp, 0)` (`mov r0,rM; mov r1,rV; movs r2,#0; bl`). */
        if(wj_mov_lo(wk_u16(im,call-2),&m)==0 && wj_mov_lo(wk_u16(im,call+4),&d)==0) {
            unsigned d2;
            if(wj_mov_lo(wk_u16(im,call+6),&d2)==1 && d2==m && wk_u16(im,call+8)==0x2200) wk_branch(im,call+10,&kind);
            /* iOS 4: `vnode_lock_spin(vp)` then the `ldr.w rX,[mp,#mnt_crossref]; cmp rX,#0` test. */
            else if(d==m && (wk_u16(im,call+10)&0xfff0)==0xf8d0 && (wk_u16(im,call+14)&0xf8ff)==0x2800) wk_branch(im,call+6,&kind);
            else kind=0;
            if(kind==3) { seen=0xe;v=m;q=call-2; }
        }
        int plain=seen==0xe;
        while(!plain && q>call-16) {
            uint16_t h=wk_u16(im,q-2);
            if(h==0x2100 || h==0x2200 || h==0x2300) seen|=1u<<(h>>8&3);
            else if((h&0xf8ff)==0x2000 && h>=0x2400) {} /* zeroing a callee-saved register */
            else if((d=wj_mov_lo(h,&m))==0) v=m;
            else break;
            q-=2;
        }
        if(seen!=0xe || v==16) continue;
        /* `mov r0,rV; bl vnode_getparent; mov rP,r0` just before. */
        if(wj_mov_lo(wk_u16(im,q-2),&m)==16 || m!=0) continue;
        wk_branch(im,q-6,&kind);
        if(kind!=3 || wj_mov_lo(wk_u16(im,q-8),&m)!=0 || m!=v) continue;
        if(site!=SIZE_MAX) return kp_unsupported("Ambiguous dounmount covered-vnode release");
        site=call;
    }
    if(site==SIZE_MAX && im->xnu<1878) site=wj_dounmount_legacy(im);
    if(site==SIZE_MAX) return kp_unsupported("No validated dounmount covered-vnode release");
    return wk_add(im,"dounmount covered-vnode vnode_rele",site,nopw,4);
}

static int patch_arm32_jailbreak(struct wk_image *im,enum kp_id id) {
    switch(id) {
    case KP_TFP0:return wj_tfp0(im);
    case KP_TASK_CONVERSION:return wj_task_conversion(im);
    case KP_CONVERT_PORT_TO_MAP:return wj_convert_port_to_map(im);
    case KP_ROOTFS_REMOUNT:return wj_rootfs_remount(im);
    case KP_SANDBOX:return wj_sandbox(im);
    case KP_LWVM_RW:return wj_lwvm_rw(im);
    case KP_NOSUID:return wj_nosuid(im);
    case KP_CSOPS:return wj_csops(im);
    case KP_VM_FAULT_CS:return wj_vm_fault_cs(im);
    case KP_SETUID:return wj_setuid(im);
    case KP_DOUNMOUNT_VNODE_RELE:return wj_dounmount_vnode_rele(im);
    case KP_APFS_SEALED_LIVEFS: {
        /* watchOS 7-8 have only the broken-seal panic; the live-fs one came with iOS 15. */
        if(!memmem(im->b,im->len,"\"root volume seal is broken",27)) { kp_absent("This kernel has no sealed system volume");return 0; }
        int n=wj_panic_guard(im,"\"root volume seal is broken","APFS root seal broken panic");
        if(n<0) return -1;
        return n?0:kp_unsupported("No validated APFS broken-seal panic");
    }
    case KP_PERSONA:kp_absent("ARM32 kernels predate the root persona check");return 0;
    case KP_PROTOBOX:
        if(memmem(im->b,im->len,"(apply-protobox)",16)) return kp_unsupported("ARM32 protobox has no finder");
        kp_absent("This kernel has no Sandbox protobox");return 0;
    case KP_VM_MAP_ENTER:return wj_vm_map_wx(im,KP_VM_MAP_ENTER);
    case KP_APFS_ROOT_SNAPSHOT:return jb_apfs_root_snapshot(im->b,im->len,im->xnu,wj_va64,im);
    case KP_TFP_ANYONE:return wj_policy_pair(im,jb_task_hooks,sizeof(jb_task_hooks)/sizeof(*jb_task_hooks),"MAC task-port check hook");
    case KP_GET_TASK_ALLOW:return wj_policy_pair(im,jb_debug_hooks,sizeof(jb_debug_hooks)/sizeof(*jb_debug_hooks),"MAC debug check hook");
    case KP_PLATFORM_BINARY:return wj_platform_binary(im);
    default:return kp_unsupported("This jailbreak patch has no ARM32 finder");
    }
}
