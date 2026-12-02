/* `mov wN,#1` as MOVZ or as the older `orr wN,wzr,#1`. */
static int dp_one(uint32_t w,unsigned reg) {
    return w==(0x52800020|reg) || w==(0x320003e0|reg);
}
static size_t dp_symbol(const struct kd_ctx *c,const char *name) {
    if(kp_ignore_symbols || !c->nsyms) return KD_NONE;
    size_t found=KD_NONE,n=strlen(name);
    for(uint32_t i=0;i<c->nsyms;i++) {
        const unsigned char *s=c->buf+c->symoff+(size_t)i*16;
        uint32_t index=read_le32(s);
        if((s[4]&0xe0) || (s[4]&0x0e)!=0x0e || index>=c->strsize ||
           c->strsize-index<=n || memcmp(c->buf+c->stroff+index,name,n+1)) continue;
        size_t off=kd_offset(c,kd_u64(s+8));
        if(off==KD_NONE || !kd_executable(c,off) || (found!=KD_NONE && found!=off)) return KD_NONE;
        found=off;
    }
    return found;
}

static const uint32_t dp_debugger_body[]={0xb4000040,0xb900001f,0x52800020,0xd65f03c0};
/* `cbz x0,L; ...; *flags = debug_enabled ? debug_boot_arg : 0; L: [nop|adrp|add]*
 * ldr w0,debug_enabled; ret`. The flags store at s is `str wzr,[x0]` (iOS 7-10)
 * or `csel wN,wzr,wM,eq; str wN,[x0]` (iOS 11+). Returns the entry or KD_NONE. */
static size_t dp_debugger_shape(const struct kd_ctx *c,size_t s,size_t lo) {
    uint32_t st=kd_word(c,s);
    if((st&0xffffffe0)!=0xb9000000) return KD_NONE;
    if(st!=0xb900001f && (kd_word(c,s-4)&0xffe0ffe0)!=(0x1a8003e0) ) return KD_NONE;
    if(st!=0xb900001f && (kd_word(c,s-4)&31)!=(st&31)) return KD_NONE;
    size_t q=s+4,label=s+4;
    unsigned base=32;
    for(int i=0;i<3;i++) {
        uint32_t w=kd_word(c,q);
        if(w==0xd503201f || (w&0x9f000000)==0x90000000 || (w&0xffc00000)==0x91000000) { q+=4;continue; }
        break;
    }
    uint32_t ld=kd_word(c,q);
    if((ld&0xff00001f)==0x18000000) base=31;
    else if((ld&0xffc0001f)==0xb9400000) base=(ld>>5)&31;
    else return KD_NONE;
    if(kd_word(c,q+4)!=0xd65f03c0) return KD_NONE;
    for(size_t p=s-4;p>=lo && p+0x30>=s;p-=4) {
        if(kd_word(c,p)!=(0xb4000000|((uint32_t)((label-p)>>2)<<5))) continue;
        uint32_t prev=kd_word(c,p-4);
        if(base!=31 && (prev&0x9f00001f)==(0x90000000|base)) {
            int remade=0;
            for(size_t x=p;x<q;x+=4) remade|=(kd_word(c,x)&0x9f00001f)==(0x90000000|base);
            if(!remade) p-=4;
        }
        return p;
    }
    return KD_NONE;
}
static size_t dp_debugger_stripped(const struct kd_ctx *c) {
    size_t found=KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t q=(r->off+0x40)&~(size_t)3;q+16<=r->off+r->size;q+=4) {
            size_t p=KD_NONE;
            if(kd_word(c,q)==dp_debugger_body[0] && kd_word(c,q+4)==dp_debugger_body[1] &&
               kd_word(c,q+8)==dp_debugger_body[2] && kd_word(c,q+12)==dp_debugger_body[3]) p=q;
            else p=dp_debugger_shape(c,q,r->off);
            if(p==KD_NONE) continue;
            if(found!=KD_NONE && found!=p) return KD_NONE-1;
            found=p;
        }
    }
    return found;
}
/* Replace the body with: if (flags) *flags = 0; return 1; */
static int dp_debugger(struct kd_ctx *c) {
    const uint32_t *body=dp_debugger_body;
    size_t p=dp_symbol(c,"_PE_i_can_has_debugger");
    if(p==KD_NONE) {
        p=dp_debugger_stripped(c);
        if(p==KD_NONE-1) return kp_unsupported("Ambiguous PE_i_can_has_debugger shape");
        if(p==KD_NONE) {
            if(kd_string(c,"_PE_i_can_has_debugger")==KD_NONE) {
                kp_absent("This kernel has no PE_i_can_has_debugger gate");return 0;
            }
            return kp_unsupported("No validated PE_i_can_has_debugger");
        }
    }
    size_t end;
    if(!kd_exec_bounds(c,p,NULL,&end) || end-p<sizeof(dp_debugger_body)) return -1;
    int patched=1;
    for(unsigned i=0;i<4;i++) patched&=kd_word(c,p+i*4)==body[i];
    int shaped=0;
    for(size_t q=p+4;q<p+0x30 && !shaped;q+=4) shaped=dp_debugger_shape(c,q,p)==p;
    if(!patched && !shaped) {
        int clear=0;size_t ret=KD_NONE;
        if((kd_word(c,p)&0xff00001f)!=0xb4000000) return kp_unsupported("PE_i_can_has_debugger does not start with its flags-pointer check");
        for(size_t q=p+4;q<p+0x40 && q+4<=end;q+=4) {
            uint32_t w=kd_word(c,q);
            if(w==0xb900001f) clear=1;
            if(w==0xd65f03c0) { ret=q;break; }
        }
        if(!clear || ret==KD_NONE || ret-p<12) return kp_unsupported("PE_i_can_has_debugger body is not the validated flags/return shape");
    }
    for(unsigned i=0;i<4;i++) if(kd_add_word(c,p+i*4,body[i],"PE_i_can_has_debugger")) return -1;
    return 0;
}

/* Exported policy predicates are constant `mov w0,#1; ret` on these kernels. */
static int dp_policy(struct kd_ctx *c,enum kp_id id) {
    static const char *const cse[]={"_cs_enforcement",NULL};
    static const char *const lv[]={"_cs_require_lv","_cs_system_require_lv",NULL};
    const char *const *names=id==KP_CS_ENFORCEMENT?cse:lv;
    unsigned found=0,named=0;
    for(unsigned i=0;names[i];i++) {
        size_t p=dp_symbol(c,names[i]);
        if(p==KD_NONE) {
            named+=kd_string(c,names[i])!=KD_NONE;
            continue;
        }
        uint32_t w=kd_word(c,p);
        if((!dp_one(w,0) && w!=0x52800000) || kd_word(c,p+4)!=0xd65f03c0)
            return kp_unsupported("Code-signing policy predicate is not a validated constant");
        if(kd_add_word(c,p,0x52800000,names[i])) return -1;
        found++;
    }
    if(found) return 0;
    if(named) return kp_unsupported("Code-signing policy predicate has no unique symbol; stripped fallback is unavailable");
    if(id==KP_LIBRARY_VALIDATION) { kp_absent("This kernel has no library-validation policy");return 0; }
    return kp_unsupported("No code-signing enforcement predicate");
}

static size_t dp_ref(const struct kd_ctx *c,const char *text) {
    size_t n=strlen(text),found=KD_NONE,cursor=0,target=KD_NONE;
    while(cursor<c->len) {
        const unsigned char *hit=memmem(c->buf+cursor,c->len-cursor,text,n+1);
        if(!hit) break;
        size_t at=(size_t)(hit-c->buf);cursor=at+1;
        if(at && c->buf[at-1]) continue;
        if(target!=KD_NONE) return KD_NONE;
        target=at;
    }
    if(target==KD_NONE) return KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+4<=r->off+r->size;p+=4) {
            size_t t;
            if(!kd_address(c,p,NULL,&t) || t!=target) continue;
            if(found!=KD_NONE && found!=p) return KD_NONE;
            found=p;
        }
    }
    return found;
}

/* AMFI parses the boot-arg, then `tbz wN,#bit` on its debug flags skips `mov wM,#1; strb wM`. */
static int dp_amfi_get_out_of_my_way(struct kd_ctx *c) {
    const char *name="amfi_get_out_of_my_way";
    size_t ref=dp_ref(c,name);
    if(ref==KD_NONE) {
        if(kd_string(c,name)==KD_NONE) { kp_absent("This kernel has no amfi_get_out_of_my_way boot-arg");return 0; }
        return kp_unsupported("No unique reference to amfi_get_out_of_my_way");
    }
    size_t end,call=KD_NONE;
    if(!kd_exec_bounds(c,ref,NULL,&end)) return -1;
    for(size_t q=ref+4;q<ref+0x20 && q+4<=end;q+=4)
        if((kd_word(c,q)&0xfc000000)==0x94000000) { call=q;break; }
    if(call==KD_NONE) return kp_unsupported("No boot-arg parse after amfi_get_out_of_my_way");
    for(size_t q=call+4;q<call+0x24 && q+8<=end;q+=4) {
        uint32_t load=kd_word(c,q),w=kd_word(c,q+4);
        if((load&0xffc00000)!=0x39400000 || ((load>>5)&31)!=31) continue;
        unsigned reg=load&31;
        size_t store=KD_NONE;
        if((w&0x7e00001f)==(0x36000000|reg)) {
            size_t t=kd_branch(c,q+4);
            if(t==KD_NONE || t<=q+8 || t-q>0x40) continue;
            store=t-4;
        } else if(w==0xd503201f) {
            for(size_t x=q+8;x<q+0x40 && x+4<=end;x+=4)
                if((kd_word(c,x)&0xffc00000)==0x39000000 || (kd_word(c,x)&0xffc00000)==0xb9000000) { store=x;break; }
            if(store==KD_NONE) continue;
        } else continue;
        uint32_t s=kd_word(c,store),one=kd_word(c,store-4);
        if(((s&0xffc00000)!=0x39000000 && (s&0xffc00000)!=0xb9000000) ||
           !dp_one(one,s&31)) return kp_unsupported("amfi_get_out_of_my_way flag store is not validated");
        for(size_t x=q+8;x<store-4;x+=4) {
            uint32_t v=kd_word(c,x);
            if((v&0x7c000000)==0x14000000 && (v&0xfc000000)!=0x94000000) return kp_unsupported("amfi_get_out_of_my_way flag block has an unexpected branch");
            if((v&0x7e000000)==0x34000000 || (v&0x7e000000)==0x36000000 || (v&0xff000010)==0x54000000)
                return kp_unsupported("amfi_get_out_of_my_way flag block has an unexpected branch");
        }
        return kd_add_word(c,q+4,0xd503201f,"AMFI amfi_get_out_of_my_way");
    }
    return kp_unsupported("No validated amfi_get_out_of_my_way debug-flag guard");
}

/* Without sepOS, BICS mode 0 waits forever for AppleSEPHiloService and AppleCLCD never registers. */
static int dp_iomfb_ap_bics(struct kd_ctx *c) {
    if(!memmem(c->buf,c->len,"\0make_sep",sizeof("\0make_sep")) ||
       !memmem(c->buf,c->len,"\0AppleSEPHiloService",sizeof("\0AppleSEPHiloService"))) {
        kp_absent("IOMFB does not use SEP-backed BICS through AppleSEPHiloService");return 0;
    }
    /* Anchor on the leading NUL so "set_bics_mode" cannot match. */
    const unsigned char *s=memmem(c->buf,c->len,"\0bics_mode",sizeof("\0bics_mode"));
    if(!s) return da_fail("IOMFB bics_mode string");
    size_t name=(size_t)(s-c->buf)+1;
    size_t selected=KD_NONE;
    for(size_t i=0;i<c->region_count;i++) {
        const struct kd_region *r=&c->regions[i];
        if(!r->executable) continue;
        for(size_t p=r->off;p+8<=r->off+r->size;p+=4) {
            unsigned reg;size_t target;
            if(!kd_address(c,p,&reg,&target) || target!=name || reg!=0) continue;
            size_t call=KD_NONE;
            for(size_t q=p+8;q<p+32 && q+12<=r->off+r->size;q+=4)
                if(da_bl(kd_word(c,q))) { call=q;break; }
            if(call==KD_NONE) continue;
            for(size_t q=call+4;q<call+16 && q+8<=r->off+r->size;q+=4) {
                uint32_t w=kd_word(c,q),next=kd_word(c,q+4);
                /* csel w2, wDefault, wParsed, eq ; cmp w2, #2 */
                if(((w&0xffe0fc1f)!=0x1a800002 && w!=0x52800022) || (next&0xfffffc1f)!=0x7100081f ||
                   ((next>>5)&31)!=2) continue;
                if(selected!=KD_NONE && selected!=q) return da_fail("unique IOMFB bics_mode selection");
                selected=q;
            }
        }
    }
    if(selected==KD_NONE) return da_fail("IOMFB bics_mode selection");
    return kd_add_word(c,selected,0x52800022,"IOMFB AP BICS mode");
}
