/* AppleImage3NORAccess img3 checks, which fail pwned NOR images with 0xe00002e2 (iPhone OS 3-6). */
#define NI_MAX 32
struct ni_lit { size_t p; uint32_t v; };
struct ni_ctx {
    const struct wk_image *im; struct wk_range code;
    size_t *pos; size_t npos;
    struct ni_lit lits[512]; size_t nlits;
};
static size_t ni_index(const struct ni_ctx *c,size_t p) {
    size_t lo=0,hi=c->npos;
    while(lo<hi) { size_t m=(lo+hi)/2; if(c->pos[m]<p) lo=m+1; else hi=m; }
    return lo<c->npos && c->pos[lo]==p ? lo : SIZE_MAX;
}
static int ni_open(struct ni_ctx *c,const struct wk_image *im,struct wk_range code) {
    c->im=im; c->code=code; c->npos=0; c->nlits=0;
    c->pos=malloc(((code.end-code.start)/2+1)*sizeof(size_t));
    if(!c->pos) return -1;
    size_t movw_at[16]={0}; uint32_t movw_v[16]={0}; unsigned movw_ok=0;
    for(size_t p=code.start;p+4<=code.end;p+=wk_width(im,p)) {
        c->pos[c->npos++]=p;
        uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2); unsigned rd; uint32_t v; int high;
        size_t q=SIZE_MAX;
        if((a&0xf800)==0x4800) q=wk_off(im,((wk_va(im,p)+4)&~3u)+(a&255)*4);
        else if(a==0xf8df) q=wk_off(im,((wk_va(im,p)+4)&~3u)+(b&0xfff));
        else if(wk_mov(a,b,&rd,&v,&high)) {
            if(!high) { movw_at[rd]=p; movw_v[rd]=v; movw_ok|=1u<<rd; }
            else if((movw_ok&(1u<<rd)) && p-movw_at[rd]<32 && c->nlits<512)
                c->lits[c->nlits++]=(struct ni_lit){movw_at[rd],movw_v[rd]|v<<16};
            continue;
        }
        if(q!=SIZE_MAX && wk_in(code,q,4) && c->nlits<512) c->lits[c->nlits++]=(struct ni_lit){p,read_le32(im->b+q)};
    }
    return 0;
}
static size_t ni_refs(const struct ni_ctx *c,uint32_t v,size_t *out,size_t max) {
    size_t n=0;
    for(size_t i=0;i<c->nlits;i++) if(c->lits[i].v==v) { if(n<max) out[n]=c->lits[i].p; n++; }
    return n;
}
static int ni_is_ref(const struct ni_ctx *c,size_t p,uint32_t v) {
    for(size_t i=0;i<c->nlits;i++) if(c->lits[i].p==p && c->lits[i].v==v) return 1;
    return 0;
}
/* bl (4) or blx register (2) */
static size_t ni_call(const struct ni_ctx *c,size_t p) {
    uint16_t a=wk_u16(c->im,p);
    if((a&0xff87)==0x4780) return 2;
    int kind; (void)wk_branch(c->im,p,&kind);
    return kind==3 ? 4 : 0;
}
static size_t ni_calls_after(const struct ni_ctx *c,size_t p,size_t limit,size_t *out,size_t want) {
    size_t i=ni_index(c,p),n=0;
    if(i==SIZE_MAX) return 0;
    for(i++;i<c->npos && c->pos[i]-p<=limit && n<want;i++) if(ni_call(c,c->pos[i])) out[n++]=c->pos[i];
    return n;
}
static int ni_label_e2(const struct ni_ctx *c,size_t t) {
    size_t i=ni_index(c,t);
    return i!=SIZE_MAX && (ni_is_ref(c,c->pos[i],0xe00002e2) || (i+1<c->npos && ni_is_ref(c,c->pos[i+1],0xe00002e2)));
}
/* cbnz r0 | bne | bne.w | beq +0; b  within the four instructions after a call */
static int ni_fails_nonzero(const struct ni_ctx *c,size_t call) {
    size_t i=ni_index(c,call);
    for(size_t k=1;k<=4 && i+k<c->npos;k++) {
        size_t x=c->pos[i+k]; uint16_t y=wk_u16(c->im,x);
        if((y&0xfd07)==0xb900 || (y&0xff00)==0xd100) return 1;
        if((y&0xfbc0)==0xf040 && (wk_u16(c->im,x+2)&0xd000)==0x8000) return 1;
        if(y==0xd000 && i+k+1<c->npos && (wk_u16(c->im,c->pos[i+k+1])&0xf800)==0xe000) return 1;
    }
    return 0;
}
static int ni_result(const struct ni_ctx *c,const char *name,size_t call,int value) {
    static const unsigned char zero[4]={0x00,0x20,0x00,0x20},one[4]={0x01,0x20,0x01,0x20};
    return wk_add(c->im,name,call,value?one:zero,ni_call(c,call));
}
static int ni_module(const struct wk_image *im,struct wk_range *code) {
    struct wk_module m;
    if(nor_class_module(im,&m,"AppleImage3NORAccessUserClient")) return -1;
    *code=m.text; return 0;
}
/* LLB SHSH re-encryption: the call whose zero result branches to the 0xe00002e2 exit */
static int ni_llb_shsh(const struct ni_ctx *cp) {
    const struct ni_ctx c=*cp; const struct wk_image *im=c.im; int rc;
    size_t site=SIZE_MAX,count=0;
    for(size_t i=0;i+2<c.npos;i++) {
        size_t p=c.pos[i]; if(!ni_call(&c,p)) continue;
        size_t a=c.pos[i+1],t=SIZE_MAX; uint16_t x=wk_u16(im,a);
        if((x&0xfd07)==0xb100) t=wk_off(im,wk_va(im,a)+4+(((x>>3)&31)*2+((x>>9)&1)*64));
        else if(x==0x2800) {
            int kind; size_t to=wk_branch(im,c.pos[i+2],&kind); uint16_t y=wk_u16(im,c.pos[i+2]);
            if(kind==1 && ((y&0xff00)==0xd000 || ((y&0xfbc0)==0xf000 && (wk_u16(im,c.pos[i+2]+2)&0xd000)==0x8000))) t=to;
        }
        if(t!=SIZE_MAX && ni_label_e2(&c,t)) { site=p; count++; }
    }
    if(count>1) rc=kp_unsupported("AppleImage3NORAccess LLB SHSH step is ambiguous");
    else if(count==1) rc=ni_result(&c,"AppleImage3NORAccess LLB SHSH re-encryption",site,1);
    else rc=im->xnu>=2107 ? 0 : kp_unsupported("AppleImage3NORAccess LLB SHSH step not found");
    return rc;
}
static int wk_nor_image_validation(const struct wk_image *im) {
    struct wk_range code; struct ni_ctx c; int rc=-1;
    if(ni_module(im,&code)) { kp_absent("This kernel has no AppleImage3NORAccess");return 0; }
    if(ni_open(&c,im,code)) return -1;
    size_t r[NI_MAX],call[3];
    static const struct { uint32_t tag; const char *name; } tags[]={
        {0x50524f44,"AppleImage3NORAccess PROD constraint"},{0x45434944,"AppleImage3NORAccess ECID constraint"}};
    for(size_t t=0;t<2;t++) {
        if(ni_refs(&c,tags[t].tag,r,NI_MAX)!=1 || ni_calls_after(&c,r[0],0x30,call,1)!=1) {
            rc=kp_unsupported("AppleImage3NORAccess constraint-tag check not found");goto done;
        }
        if(ni_result(&c,tags[t].name,call[0],0)) goto done;
    }
    /* flash methods: SHSH lookup, then verify(img, 2) and the constraint check, each failing when nonzero */
    size_t n=ni_refs(&c,0x53485348,r,NI_MAX),methods=0;
    for(size_t i=0;i<n && i<NI_MAX;i++) {
        if(ni_calls_after(&c,r[i],0x48,call,3)!=3 || !ni_fails_nonzero(&c,call[1]) || !ni_fails_nonzero(&c,call[2])) continue;
        if(ni_result(&c,"AppleImage3NORAccess image signature",call[1],0) ||
           ni_result(&c,"AppleImage3NORAccess image constraints",call[2],0)) goto done;
        methods++;
    }
    if(!methods) { rc=kp_unsupported("AppleImage3NORAccess flash-method validation not found");goto done; }
    /* CERT RSA failure: ARMv6 digest compare `movs r4,#0xff` before free(); ARMv7 `mov.w r0,#-1` after verify */
    size_t rsa=SIZE_MAX,count=0;
    if(im->subtype==6) {
        for(size_t p=code.start;p+14<=code.end;p+=2) {
            const unsigned char *b=im->b+p;
            if(memcmp(b,"\xff\x24\x30\x1c\x51\x46",6) || b[7]!=0x4b || memcmp(b+8,"\x98\x47",2) || b[11]!=0xb0 ||
               memcmp(b+12,"\x20\x1c",2)) continue;
            rsa=p; count++;
        }
    } else {
        for(size_t i=1;i<c.npos;i++) {
            size_t p=c.pos[i],prev=c.pos[i-1]; uint16_t x=wk_u16(im,p);
            if((x&0xfd07)!=0xb100 || !ni_call(&c,prev) || prev+ni_call(&c,prev)!=p) continue;
            size_t t=wk_off(im,wk_va(im,p)+4+(((x>>3)&31)*2+((x>>9)&1)*64));
            if(t!=SIZE_MAX && wk_in(code,t,4) && !memcmp(im->b+t,"\x4f\xf0\xff\x30",4)) { if(t!=rsa) count++; rsa=t; }
        }
    }
    if(count>1) { rc=kp_unsupported("AppleImage3NORAccess CERT RSA failure is ambiguous");goto done; }
    if(count==1) {
        static const unsigned char r4[2]={0x00,0x24},r0[4]={0x00,0x20,0x00,0x20};
        if(wk_add(im,"AppleImage3NORAccess CERT RSA result",rsa,im->subtype==6?r4:r0,im->subtype==6?2:4)) goto done;
    } else if(im->xnu<1878) { rc=kp_unsupported("AppleImage3NORAccess CERT RSA failure not found");goto done; }
    rc=ni_llb_shsh(&c);
done:
    free(c.pos);
    return rc;
}
