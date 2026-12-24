/* ARM64 AppleImage4, AppleKeyStore and SEP driver patch discovery. */

static int ds_restore(uint32_t w) {
    return (w&0x7fc00000u)==0x29400000u || (w&0x7fc00000u)==0x28c00000u ||
           (w&0xffc00c00u)==0xf8400400u || (w&0xffc00000u)==0xf9400000u ||
           (w&0xff8003ffu)==0x910003ffu || (w&0xff8003ffu)==0xd10003bfu ||
           w==0x910003bfu || w==0xd50323ffu;
}
static int ds_returns(const struct kd_ctx *c,size_t p,size_t end) {
    for(size_t q=p;q+4<=end && q<p+64;q+=4) {
        uint32_t w=kd_word(c,q);
        if(da_ret(w)) return 1;
        if(!ds_restore(w)) return 0;
    }
    return 0;
}
/* Without function metadata an entry is found by its prologue, which ds_stub
 * overwrites. Recognise the stub by the rest of the prologue behind it. */
static size_t ds_entry(const struct kd_ctx *c,size_t ref) {
    size_t fn=kd_function(c,ref);
    if(fn==KD_NONE) return fn;
    for(size_t p=ref&~(size_t)3;p>=fn+12;p-=4) {
        uint32_t w=kd_word(c,p);
        if(((w&0xffc003e0u)==0xa90003e0u || (w&0xffc003ffu)==0x910003fdu) &&
           kd_word(c,p-4)==0xd65f03c0u && kd_word(c,p-8)==0xd2800000u) return p-8;
    }
    return fn;
}
/* Functions that reference a diagnostic containing `needle`. */
static size_t ds_functions(const struct kd_ctx *c,const char *needle,size_t *out,size_t capacity) {
    size_t strings[8],count=0,ns=da_strings(c,needle,strings,8);
    if(ns==KD_NONE) return KD_NONE;
    for(size_t s=0;s<ns;s++) {
        size_t refs[32],nr=da_refs(c,strings[s],refs,32);
        if(nr==KD_NONE) return KD_NONE;
        for(size_t r=0;r<nr;r++) {
            size_t fn=ds_entry(c,refs[r]);
            if(fn==KD_NONE || da_unique(out,&count,capacity,fn)<0) return KD_NONE;
        }
    }
    return count;
}
/* The function still runs and logs; only the status it hands back becomes 0. */
static int ds_status(struct kd_ctx *c,size_t fn,const char *label) {
    size_t end;unsigned found=0;
    if(!kd_exec_bounds(c,fn,NULL,&end)) return da_fail(label);
    for(size_t p=fn;p+8<=end && p<fn+0x4000 && kd_function(c,p)==fn;p+=4) {
        uint32_t w=kd_word(c,p);
        int moved=(w&0x7fe0ffffu)==0x2a0003e0u && ((w>>16)&31)>=19 && ((w>>16)&31)<=28;
        if((!moved && w!=0xd2800000u) || !ds_returns(c,p+4,end)) continue;
        if(kd_add_word(c,p,0xd2800000u,label)<0) return -1;
        found++;
    }
    return found?0:da_fail(label);
}
/* Return 0 at once. PACIBSP stays: it is also the BTI landing pad. */
static int ds_stub(struct kd_ctx *c,size_t fn,const char *label) {
    int pac=kd_word(c,fn)==0xd503237fu;
    if(!pac && kd_word(c,fn)!=0xd2800000u && (kd_word(c,fn)&0xff8003ffu)!=0xd10003ffu &&
       (kd_word(c,fn)&0xffc003e0u)!=0xa98003e0u) return da_fail(label);
    if(pac) fn+=4;
    return kd_add_word(c,fn,0xd2800000u,label)<0 ||
           kd_add_word(c,fn+4,pac?0xd65f0fffu:0xd65f03c0u,label)<0?-1:0;
}
static int ds_each(struct kd_ctx *c,const char *needle,const char *label,
                   int (*edit)(struct kd_ctx *,size_t,const char *),size_t *total) {
    size_t fns[16],n=ds_functions(c,needle,fns,16);
    if(n==KD_NONE) return da_fail(label);
    for(size_t i=0;i<n;i++) if(edit(c,fns[i],label)) return -1;
    *total+=n;
    return 0;
}

/* iOS 18 replaced the per-client diagnostics with two evaluation wrappers. */
static int ds_trust(struct kd_ctx *c,const char *label,size_t *n) {
    return ds_each(c,"Img4DecodePerformTrustEvaluationWithCallbacks: %d",label,ds_status,n) ||
           ds_each(c,"Img4DecodePerformManifestTrustEvaluationWithCallbacks: %d",label,ds_status,n)?-1:0;
}
static int ds_img4_firmware(struct kd_ctx *c) {
    const char *label="AppleImage4 firmware result";
    size_t n=0;
    if(c->xnu<7195) { kp_absent("AppleImage4 does not load firmware on this kernel; use -f");return 0; }
    if(ds_each(c,"firmware authenticated",label,ds_status,&n) || (!n && ds_trust(c,label,&n))) return -1;
    return n?0:kp_unsupported("No AppleImage4 firmware diagnostic");
}
/* The callback `(tag, value, type, context)` checks every manifest and object
 * property; only it switches on the type in W2. */
static int ds_cryptex(struct kd_ctx *c) {
    const char *label="AppleImage4 property callback";
    size_t fns[8],n=0,found=KD_NONE;
    if(c->xnu<8019) { kp_absent("This kernel predates cryptexes");return 0; }
    size_t nf=ds_functions(c,"Img4DecodeGetPropertyData: [%d %s]",fns,8);
    if(nf==KD_NONE) return da_fail(label);
    if(!nf) {
        if(ds_trust(c,label,&n)) return -1;
        return n?0:kp_unsupported("No AppleImage4 property diagnostic");
    }
    for(size_t i=0;i<nf;i++) for(size_t p=fns[i];p<fns[i]+0x80;p+=4)
        if(kd_word(c,p)==0x7100045fu) { /* cmp w2,#1 */
            if(found!=KD_NONE && found!=fns[i]) return da_fail(label);
            found=fns[i];
        }
    return found==KD_NONE?da_fail(label):ds_stub(c,found,label);
}
static int ds_aks_errors(struct kd_ctx *c) {
    const char *label="AppleKeyStore operation result";
    size_t n=0;
    if(c->xnu<4570) { kp_absent("This patch targets AppleKeyStore of iOS 11 and later");return 0; }
    if(ds_each(c," operation %s(sel: %d ret: %x",label,ds_status,&n) ||
       (!n && ds_each(c," operation %s(pid: %d sel: %d",label,ds_status,&n))) return -1;
    return n?0:kp_unsupported("No AppleKeyStore operation diagnostic");
}
/* `bl store; bl to_ioreturn; cbnz w0,fail` precedes the "Loaded identity" log;
 * iOS 27 has `mov xN,x0` before the branch and returns xN. */
static int ds_keybag_identity(struct kd_ctx *c) {
    const char *label="AppleKeyStore identity load failure";
    if(c->xnu<8792) { kp_absent("This kernel does not load keybag identities");return 0; }
    size_t strings[2],refs[2];
    if(da_strings(c," Loaded identity %s as session",strings,2)!=1 ||
       da_refs(c,strings[0],refs,2)!=1) return da_fail(label);
    size_t fn=kd_function(c,refs[0]);
    for(size_t p=refs[0];p>=fn+8 && refs[0]-p<0x100;p-=4) {
        uint32_t w=kd_word(c,p);
        if(!da_bl(kd_word(c,p-4)) || !da_bl(kd_word(c,p-8))) continue;
        if(w==0xd503201fu || (w&0xff00001fu)==0x35000000u) return kd_add_word(c,p,0xd503201fu,label);
        if((w&0xfffffff0u)!=0xaa0003f0u && (w&0xfffffff0u)!=0xd2800010u) continue;
        if((kd_word(c,p+4)&0xff00001fu)==0x35000000u) return kd_add_word(c,p,0xd2800000u|(w&31),label);
    }
    return da_fail(label);
}
static int ds_biometric_sep(struct kd_ctx *c) {
    const char *label="Biometric SEP channel start";
    size_t n=0;
    if(ds_each(c,"_sepTransactResponse",label,ds_stub,&n)) return -1;
    if(!n) { kp_absent("This kernel has no known biometric SEP channel");return 0; }
    return 0;
}
static int ds_sep_failures(struct kd_ctx *c) {
    static const char *const needles[]={"sks timeout strike %d","SEP Panicked! dumping log","SEP/OS failed to ",
        "SEP Panic: ","AppleBiometricSensor: RECOVERY: Reason","_sensorErrorCounter:%u --> reset"};
    const char *label="SEP failure handler";
    size_t n=0;
    if(c->xnu<4570 || c->xnu>=7195) { kp_absent("This patch targets the SEP drivers of iOS 11-13");return 0; }
    for(size_t i=0;i<sizeof(needles)/sizeof(*needles);i++)
        if(ds_each(c,needles[i],label,ds_stub,&n)) return -1;
    if(!n) { kp_absent("This kernel has no known SEP failure handler");return 0; }
    return ds_aks_errors(c);
}
static int kd_sep(struct kd_ctx *c,enum kp_id id) {
    switch(id) {
    case KP_IMG4_FIRMWARE:return ds_img4_firmware(c);
    case KP_CRYPTEX:return ds_cryptex(c);
    case KP_AKS_ERRORS:return ds_aks_errors(c);
    case KP_KEYBAG_IDENTITY:return ds_keybag_identity(c);
    case KP_BIOMETRIC_SEP:return ds_biometric_sep(c);
    default:return ds_sep_failures(c);
    }
}
