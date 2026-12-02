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

static int patch_arm32_jailbreak(struct wk_image *im,enum kp_id id) {
    switch(id) {
    case KP_TFP0:return wj_tfp0(im);
    default:return kp_unsupported("This jailbreak patch has no ARM32 finder");
    }
}
