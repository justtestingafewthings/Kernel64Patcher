struct ka_scope { size_t code, code_end, text, text_size; };

static uint64_t ka_u64(const unsigned char *p) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)p[i] << (i * 8);
    return value;
}

static size_t ka_pointer_offset(const struct kd_ctx *ctx, uint64_t pointer) {
    if ((pointer & UINT64_C(0xffff00000000)) == UINT64_C(0xfff000000000))
        pointer |= UINT64_C(0xffff000000000000);
    return kd_offset(ctx, pointer);
}

/* Flattened prelinked kernels leave kmod_info.address zero and retain parallel
 * __kmod_info/__kmod_start arrays identifying each embedded executable. */
static size_t ka_indexed_header(const struct kd_ctx *ctx, size_t name) {
    size_t infos = KD_NONE, starts = KD_NONE, info_size = 0, start_size = 0, p = 32;
    for (uint32_t i = 0; i < kd_word(ctx, 16); ++i) {
        if (p > ctx->len || ctx->len - p < 8) return KD_NONE;
        uint32_t command = kd_word(ctx, p), length = kd_word(ctx, p + 4);
        if (length < 8 || length > ctx->len - p) return KD_NONE;
        if (command == 0x19 && length >= 72) {
            uint32_t count = kd_word(ctx, p + 64);
            if (count > (length - 72) / 80) return KD_NONE;
            for (uint32_t j = 0; j < count; ++j) {
                size_t section = p + 72 + j * 80;
                size_t offset = kd_word(ctx, section + 48);
                uint64_t size = ka_u64(ctx->buf + section + 40);
                if (offset > ctx->len || size > ctx->len - offset || (size & 7)) continue;
                if (!memcmp(ctx->buf + section, "__kmod_info\0", 12)) {
                    infos = offset; info_size = (size_t)size;
                } else if (!memcmp(ctx->buf + section, "__kmod_start\0", 13)) {
                    starts = offset; start_size = (size_t)size;
                }
            }
        }
        p += length;
    }
    if (infos == KD_NONE || starts == KD_NONE || !info_size || info_size > start_size)
        return KD_NONE;
    size_t selected = KD_NONE;
    for (size_t i = 0; i < info_size; i += 8) {
        size_t info = ka_pointer_offset(ctx, ka_u64(ctx->buf + infos + i));
        if (info == KD_NONE || info > name || name - info != 16) continue;
        size_t header = ka_pointer_offset(ctx, ka_u64(ctx->buf + starts + i));
        if (selected != KD_NONE && selected != header) return KD_NONE;
        selected = header;
    }
    return selected;
}

/* Accept packed and naturally aligned kmod_info layouts. */
static int ka_scope(const struct kd_ctx *ctx, struct ka_scope *scope) {
    const char name[] = "com.apple.driver.AppleMobileFileIntegrity";
    size_t selected = KD_NONE, cursor = 0;
    while (cursor < ctx->len) {
        const unsigned char *hit = memmem(ctx->buf + cursor, ctx->len - cursor, name, sizeof(name));
        if (!hit) break;
        size_t at = (size_t)(hit - ctx->buf);
        cursor = at + 1;
        if (at < 16 || ctx->len - at < 184 || read_le32(ctx->buf + at - 8) != 1) continue;
        for (unsigned alignment = 0; alignment < 2; ++alignment) {
            size_t header = ka_pointer_offset(ctx, ka_u64(ctx->buf + at + 140 + alignment * 4));
            if (header == KD_NONE) header = ka_indexed_header(ctx, at);
            if (header == KD_NONE || header > ctx->len || ctx->len - header < 32 ||
                kd_word(ctx, header) != 0xfeedfacf || kd_word(ctx, header + 4) != 0x0100000c ||
                kd_word(ctx, header + 12) != 11) continue;
            uint32_t count = kd_word(ctx, header + 16), size = kd_word(ctx, header + 20);
            if (!count || count > 128 || count > size / 8 || size > ctx->len - header - 32) continue;
            size_t p = header + 32, end = p + size;
            struct ka_scope found = {KD_NONE, KD_NONE, KD_NONE, 0};
            uint32_t parsed = 0;
            for (; parsed < count; ++parsed) {
                if (end - p < 8) break;
                uint32_t command = kd_word(ctx, p), length = kd_word(ctx, p + 4);
                if (length < 8 || length > end - p) break;
                if (command == 0x19 && length >= 72) {
                    uint64_t va = ka_u64(ctx->buf + p + 24), extent = ka_u64(ctx->buf + p + 48);
                    size_t offset = ka_pointer_offset(ctx, va);
                    if (extent && offset != KD_NONE && extent <= ctx->len - offset) {
                        if (!memcmp(ctx->buf + p + 8, "__TEXT_EXEC\0", 12) &&
                            kd_executable(ctx, offset) && kd_executable(ctx, offset + (size_t)extent - 4)) {
                            found.code = offset; found.code_end = offset + (size_t)extent;
                        } else if (!memcmp(ctx->buf + p + 8, "__TEXT\0", 7)) {
                            found.text = offset; found.text_size = (size_t)extent;
                            if ((kd_word(ctx, p + 60) & 4) && kd_executable(ctx, offset)) {
                                found.code = offset; found.code_end = offset + (size_t)extent;
                            }
                            /* Older prelinked containers mark __PRELINK_TEXT
                             * non-executable. Use the child instruction section. */
                            uint32_t sections=kd_word(ctx,p+64);
                            if(sections>(length-72)/80) break;
                            for(uint32_t k=0;k<sections;k++) {
                                size_t s=p+72+(size_t)k*80;
                                if(memcmp(ctx->buf+s,"__text\0",7) ||
                                   !(kd_word(ctx,s+64)&0x80000400u)) continue;
                                uint64_t a=ka_u64(ctx->buf+s+32),n=ka_u64(ctx->buf+s+40);
                                size_t at=ka_pointer_offset(ctx,a);
                                if(n>=4 && at!=KD_NONE && n<=ctx->len-at &&
                                   kd_executable(ctx,at) && kd_executable(ctx,at+(size_t)n-4)) {
                                    found.code=at;found.code_end=at+(size_t)n;
                                }
                            }
                        }
                    }
                }
                p += length;
            }
            if (parsed != count || p != end || found.code == KD_NONE) continue;
            if (found.text == KD_NONE) {
                /* Linker-flattened kexts have one tagged __TEXT_EXEC containing
                 * their code and constants, with no independent __TEXT. */
                found.text = found.code; found.text_size = found.code_end - found.code;
            }
            if (selected != KD_NONE && selected != header) return -1;
            selected = header; *scope = found;
        }
    }
    return selected == KD_NONE ? -1 : 0;
}

static int ka_scope_string(const struct kd_ctx *ctx, const struct ka_scope *scope, const char *s) {
    return memmem(ctx->buf + scope->text, scope->text_size, s, strlen(s)) != NULL;
}

static int ka_import_slot(const struct kd_ctx *ctx, size_t p, unsigned *reg, size_t *slot) {
    uint32_t page = kd_word(ctx, p), load = kd_word(ctx, p + 4);
    if ((page & 0x9f000000) != 0x90000000 || (load & 0xffc00000) != 0xf9400000 ||
        ((load >> 5) & 31) != (page & 31)) return 0;
    uint32_t bits = ((page >> 5) & 0x7ffff) << 2 | ((page >> 29) & 3);
    int64_t pages = (int64_t)(bits & 0x1fffff) - ((bits & 0x100000) ? 0x200000 : 0);
    uint64_t address = (kd_va(ctx, p) & ~UINT64_C(0xfff)) + pages * 4096 +
                       ((load >> 10) & 0xfff) * 8;
    *slot = kd_offset(ctx, address); *reg = load & 31;
    return *slot != KD_NONE && *slot <= ctx->len && ctx->len - *slot >= 8;
}

static int ka_fail(const char *message) {
    fprintf(stderr, "AMFI: %s\n", message);
    return -1;
}

static int ka_match(const struct kd_ctx *ctx, size_t p,
                    const uint32_t *words, const uint32_t *masks, size_t count) {
    if (p > ctx->len || count > (ctx->len - p) / 4) return 0;
    for (size_t i = 0; i < count; ++i)
        if (!kd_executable(ctx, p + i * 4) ||
            (kd_word(ctx, p + i * 4) & masks[i]) != words[i]) return 0;
    return 1;
}

static int ka_unique(size_t *selected, size_t p) {
    if (*selected != KD_NONE && *selected != p) return -1;
    *selected = p;
    return 0;
}

static size_t ka_follow_to(const struct kd_ctx *ctx, size_t p,
                           int (*stop)(const struct kd_ctx *, size_t)) {
    for (unsigned n = 0; n < 8 && p != KD_NONE; ++n) {
        if (!kd_executable(ctx, p)) return KD_NONE;
        if (stop && stop(ctx, p)) return p;
        size_t next;
        unsigned reg; size_t slot;
        if (kd_word(ctx, p) == 0xd503245f) next = p + 4; /* preserve BTI C landing pad */
        else if ((kd_word(ctx, p) & 0xfc000000) == 0x14000000) next = kd_branch(ctx, p);
        else if (ka_import_slot(ctx, p, &reg, &slot) &&
                 kd_word(ctx, p + 8) == (0xd61f0000 | (reg << 5)))
            next = ka_pointer_offset(ctx, ka_u64(ctx->buf + slot));
        else if ((kd_word(ctx, p) & 0x9f00001f) == 0x90000011 &&
                 (kd_word(ctx, p + 4) & 0xffc003ff) == 0x91000231 &&
                 kd_word(ctx, p + 8) == 0xf9400230 &&
                 kd_word(ctx, p + 12) == 0xd71f0a11) {
            /* ADRP/ADD X17; LDR X16,[X17]; BRAA X16,X17. */
            unsigned address_reg;
            if (!kd_address(ctx, p, &address_reg, &slot) || address_reg != 17 ||
                slot > ctx->len || ctx->len - slot < 8) return KD_NONE;
            uint64_t pointer = ka_u64(ctx->buf + slot);
            next = ka_pointer_offset(ctx, pointer);
            if (next == KD_NONE && (kd_word(ctx, 8) & 0xffffff) == 2 &&
                (pointer >> 62) == 2 && kd_va(ctx, 0) != UINT64_MAX) {
                /* Authenticated kernel-cache chained rebases carry a
                 * 32-bit target offset from the collection's mapped base. */
                uint64_t base = kd_va(ctx, 0);
                if ((uint32_t)pointer > UINT64_MAX - base) return KD_NONE;
                next = kd_offset(ctx, base + (uint32_t)pointer);
            }
        }
        else return p;
        if (next == p) return KD_NONE;
        p = next;
    }
    return KD_NONE;
}

static size_t ka_follow(const struct kd_ctx *ctx, size_t p) {
    return ka_follow_to(ctx,p,NULL);
}

/* The optional X2/X3 result carries trust flags, not just the query boolean. */
static int ka_trust_stub(const struct kd_ctx *ctx,size_t start,size_t end,unsigned argument) {
    if(end<start || end-start<16) return 0;
    for(size_t p=start;p+16<=end;p+=4)
        if(kd_word(ctx,p)==0xd2800020 &&
           kd_word(ctx,p+4)==(0xb4000040|argument) &&
           kd_word(ctx,p+8)==(0xf9000000|(argument<<5)) &&
           kd_word(ctx,p+12)==0xd65f03c0) return 1;
    return 0;
}
static size_t ka_ret0_stub(const struct kd_ctx *ctx,size_t start,size_t end) {
    if(end<start || end-start<8) return KD_NONE;
    for(size_t p=start;p+8<=end;p+=4)
        if(kd_word(ctx,p)==0x52800000 && kd_word(ctx,p+4)==0xd65f03c0) return p;
    return KD_NONE;
}
static int ka_prior_trust_stub(const struct kd_ctx *ctx,size_t anchor) {
    size_t start=anchor>512?anchor-512:0;
    return ka_trust_stub(ctx,start,anchor,2) || ka_trust_stub(ctx,start,anchor,3);
}
/* iOS 10 AMFI returns a Boolean after searching 20-byte trust-cache hashes. */
static int ka_boolean_trust_caller(const struct kd_ctx *ctx,
                                   const struct ka_scope *scope,size_t fn) {
    const char message[]="Binary in trust cache, but has no platform entitlement.";
    size_t call=KD_NONE;
    for(size_t q=scope->code;q+96<=scope->code_end;q+=4) {
        if((kd_word(ctx,q)&0xfc000000)!=0x94000000 || kd_branch(ctx,q)!=fn ||
           (kd_word(ctx,q+4)&0x7f00001f)!=0x34000000) continue;
        for(size_t a=q+8;a<q+96;a+=4) {
            size_t string;
            if(kd_address(ctx,a,NULL,&string) &&
               string>=scope->text && string-scope->text<scope->text_size &&
               ctx->len-string>=sizeof(message) &&
               !memcmp(ctx->buf+string,message,sizeof(message)-1)) {
                if(ka_unique(&call,q)) return 0;
            }
        }
    }
    return call!=KD_NONE;
}
static size_t ka_boolean_trust_query(const struct kd_ctx *ctx,
                                      const struct ka_scope *scope,int *already) {
    size_t selected=KD_NONE;
    for(size_t p=scope->code;p+92<=scope->code_end;p+=4) {
        if(kd_word(ctx,p)==0x52800020 && kd_word(ctx,p+4)==0xd65f03c0 &&
           ka_boolean_trust_caller(ctx,scope,p)) {
            if(ka_unique(&selected,p)) return KD_NONE;
            *already=1;
            continue;
        }
        int original=kd_word(ctx,p)==0x52800282 && /* mov w2, #20 */
           kd_word(ctx,p+4)==0xaa1303e0 && /* mov x0, x19 */
           kd_word(ctx,p+8)==0xaa1403e1 && /* mov x1, x20 */
           (kd_word(ctx,p+12)&0xfc000000)==0x94000000 &&
           (kd_word(ctx,p+16)&0x7f00001f)==0x34000000 &&
           kd_branch(ctx,p+16)==p+56 && /* found entry */
           kd_word(ctx,p+48)==0x52800013 && /* no match: mov w19, #0 */
           kd_word(ctx,p+56)==0x320003f3 && /* match: orr w19, wzr, #1 */
           kd_word(ctx,p+68)==0xaa1303e0 && /* return Boolean in x0 */
           kd_word(ctx,p+88)==0xd65f03c0;
        /* A10 iOS 10 and A11 iOS 11 compute the hash address before
         * setting up memcmp. Follow both loops and the Boolean result. */
        int indexed=kd_word(ctx,p)==0x91007101 && /* add x1, x8, #28 */
           kd_word(ctx,p+4)==0x52800282 && kd_word(ctx,p+8)==0xaa1303e0 &&
           (kd_word(ctx,p+12)&0xfc000000)==0x94000000 &&
           kd_executable(ctx,kd_branch(ctx,p+12)) &&
           (kd_word(ctx,p+16)&0xff00001f)==0x34000000 && kd_branch(ctx,p+16)==p+52 &&
           kd_word(ctx,p+20)==0x110006f7 && /* next hash */
           kd_word(ctx,p+24)==0xb9401aa8 && kd_word(ctx,p+28)==0x6b0802ff &&
           (kd_word(ctx,p+32)&0xff00001f)==0x54000003 &&
           ((p>=8 && kd_branch(ctx,p+32)==p-8 && kd_word(ctx,p-8)==0x2a1703e8 &&
             kd_word(ctx,p-4)==0x9b165508) ||
            (p>=4 && kd_branch(ctx,p+32)==p-4 && kd_word(ctx,p-4)==0x9bb656e8)) &&
           kd_word(ctx,p+36)==0xf94002b5 && /* next trust-cache module */
           (kd_word(ctx,p+40)&0xff00001f)==0xb5000015 &&
           kd_branch(ctx,p+40)<p && p-kd_branch(ctx,p+40)<=32 &&
           kd_word(ctx,kd_branch(ctx,p+40))==0xb9401aa8 &&
           kd_word(ctx,p+44)==0x52800013 && kd_branch(ctx,p+48)==p+56 &&
           (kd_word(ctx,p+48)&0xfc000000)==0x14000000 &&
           kd_word(ctx,p+52)==0x320003f3 &&
           (kd_word(ctx,p+56)&0xffc003ff)==0xf9400280 &&
           (kd_word(ctx,p+60)&0xfc000000)==0x94000000 &&
           kd_executable(ctx,kd_branch(ctx,p+60)) &&
           kd_word(ctx,p+64)==0xaa1303e0 && kd_word(ctx,p+84)==0xd65f03c0;
        if(!original && !indexed) continue;
        if(*already) {
            if(p>=selected && p-selected<=256) continue;
            return KD_NONE;
        }
        size_t fn=kd_function(ctx,p);
        if(fn==KD_NONE || fn>=p || p-fn>256 || kd_function(ctx,fn)!=fn) continue;
        if(!ka_boolean_trust_caller(ctx,scope,fn)) return KD_NONE;
        if(ka_unique(&selected,fn)) return KD_NONE;
    }
    return selected;
}

static int ka_one(uint32_t w) {
    return (w&0xffffffe0)==0x52800020 || (w&0xffffffe0)==0x320003e0;
}
/* iOS 7-9: `bl static; tbnz w0,#0|cbnz w0,trusted; mov x0,xN; bl loaded`. */
static size_t ka_loaded_trust_query(const struct kd_ctx *ctx,
                                    const struct ka_scope *scope,int *already) {
    size_t selected=KD_NONE;
    for(size_t p=scope->code+4;p+36<=scope->code_end;p+=4) {
        if(kd_word(ctx,p)!=0xd2800282 || (kd_word(ctx,p-4)&0xfffffc1f)!=0x91007001 ||
           (kd_word(ctx,p+4)&0xffe0ffff)!=0xaa0003e0 ||
           (kd_word(ctx,p+8)&0xfc000000)!=0x94000000) continue;
        int one=0;size_t loop=KD_NONE;
        uint32_t next=kd_word(ctx,p+12);
        if((next&0xff00001f)==0x34000000) {
            size_t found=kd_branch(ctx,p+12);
            one=found>p && found-p<=0x40 && ka_one(kd_word(ctx,found));
        }
        for(size_t q=p+12;q<p+36;q+=4) {
            uint32_t w=kd_word(ctx,q);
            if(q<p+28 && ka_one(w)) one=1;
            if((w&0x7f000000)==0x35000000 || (w&0xff000010)==0x54000000) {
                size_t t=kd_branch(ctx,q);
                if(t<p) { loop=t;break; }
            }
        }
        if(!one || loop==KD_NONE || p-loop>0x40) continue;
        size_t fn=KD_NONE;int patched=0;
        for(size_t q=p-4;q+0x80>p && q>=scope->code;q-=4) {
            uint32_t w=kd_word(ctx,q);
            if(w==0xd65f03c0 && q>=scope->code+4 && kd_word(ctx,q-4)==0x52800020) {
                fn=q-4;patched=1;break;
            }
            if(w==0xd65f03c0) break;
            if((w&0xffc003e0)!=0xa98003e0) continue;
            fn=q;
            while(fn>=scope->code+4 && ((kd_word(ctx,fn-4)&0xffc003e0)==0xa98003e0 ||
                                        kd_word(ctx,fn-4)==0x910003fd)) fn-=4;
            if(fn>=scope->code+8 && kd_word(ctx,fn-4)==0xd65f03c0 &&
               kd_word(ctx,fn-8)==0x52800020) { fn-=8;patched=1; }
            break;
        }
        if(fn==KD_NONE) continue;
        int calls=0;
        for(size_t q=scope->code+20;q+4<=scope->code_end;q+=4) {
            if((kd_word(ctx,q)&0xfc000000)!=0x94000000 || kd_branch(ctx,q)!=fn) continue;
            for(size_t g=q-16;g<q;g+=4) {
                uint32_t w=kd_word(ctx,g);
                if(((w&0x7ff80000)==0x37000000 || (w&0xff00001f)==0x35000000) &&
                   (kd_word(ctx,g-4)&0xfc000000)==0x94000000) { calls++;break; }
            }
        }
        if(!calls) continue;
        if(ka_unique(&selected,fn)) return KD_NONE;
        *already=patched;
    }
    return selected;
}

/* Early iOS 16 calls a frameless PPL selector stub instead of a function
 * prologue. Tie that entry to the packed trust flags and failure diagnostic,
 * and require its neighboring selectors to share the same dispatcher. */
static int ka_ppl_trust_entry(const struct kd_ctx *ctx,const struct ka_scope *scope,
                              size_t flags,size_t entry) {
    static const char diagnostic[]="%s: token is untrusted: hash does not match\n";
    if(flags>scope->code_end || scope->code_end-flags<48 || entry<8 ||
       !kd_executable(ctx,entry-8) || !kd_executable(ctx,entry+12) ||
       kd_word(ctx,flags+4)!=0x6a20011f || /* bics wzr,w8,w0 */
       (kd_word(ctx,flags+8)&0xff00001f)!=0x54000001 ||
       kd_branch(ctx,flags+8)!=flags+28) return 0;
    unsigned argument;
    size_t text;
    if(!kd_address(ctx,flags+40,&argument,&text) || argument!=0 ||
       text<scope->text || text-scope->text>=scope->text_size ||
       scope->text_size-(text-scope->text)<sizeof(diagnostic) ||
       ctx->len-text<sizeof(diagnostic) || memcmp(ctx->buf+text,diagnostic,sizeof(diagnostic))) return 0;
    if((kd_word(ctx,entry-8)&0xffe0001f)!=0xd280000f ||
       (kd_word(ctx,entry+8)&0xffe0001f)!=0xd280000f ||
       (kd_word(ctx,entry-4)&0xfc000000)!=0x14000000 ||
       (kd_word(ctx,entry+12)&0xfc000000)!=0x14000000) return 0;
    size_t dispatcher=kd_branch(ctx,entry-4);
    if(!kd_executable(ctx,dispatcher) || dispatcher!=kd_branch(ctx,entry+12) ||
       (dispatcher>=scope->code && dispatcher<scope->code_end)) return 0;
    return ((kd_word(ctx,entry)&0xffe0001f)==0xd280000f &&
            (kd_word(ctx,entry+4)&0xfc000000)==0x14000000 && kd_branch(ctx,entry+4)==dispatcher) ||
           (kd_word(ctx,entry)==0xd2802020 && kd_word(ctx,entry+4)==0xd65f03c0);
}

static int ka_trust(struct kd_ctx *ctx, const struct ka_scope *scope, int *modern, int emit) {
    size_t selected = KD_NONE, old = KD_NONE;
    unsigned selected_argument = 0;
    int old_ambiguous = 0, patched = 0;
    const uint32_t words[] = {0x910003e0, 0xaa0003e1, 0x94000000,
                              0x7100001f, 0x1a9f17e0};
    const uint32_t masks[] = {0xffffffff, 0xffe0ffff, 0xfc000000,
                              0xfffffc1f, 0xffffffff};
    for (size_t n = 0; n < ctx->region_count; ++n) {
        const struct kd_region *r = &ctx->regions[n];
        if (!r->executable) continue;
        size_t start = r->off > scope->code ? r->off : scope->code;
        size_t end = r->off + r->size < scope->code_end ? r->off + r->size : scope->code_end;
        for (size_t p = start; p < end && end - p >= 20; p += 4) {
            if (ka_match(ctx, p, words, masks, 5)) {
                unsigned output = (kd_word(ctx, p + 4) >> 16) & 31;
                unsigned error = (kd_word(ctx, p + 12) >> 5) & 31;
                size_t fn = kd_function(ctx, p);
                if(fn==KD_NONE && output>=19 && output<=28 && error>=19 && error<=28 &&
                   output!=error && ka_prior_trust_stub(ctx,p)) {
                    patched=1;
                    continue;
                }
                if (output < 19 || output > 28 || error < 19 || error > 28 ||
                    output == error || fn == KD_NONE || p < fn || p - fn > 512 ||
                    kd_branch(ctx, p + 8) == KD_NONE || p < 8 ||
                    kd_word(ctx, p - 4) != (0xf900001f | (output << 5)) ||
                    (kd_word(ctx, p - 8) & 0xff00001f) != (0xb4000000 | output) ||
                    kd_branch(ctx, p - 8) != p) continue;
                unsigned output_argument = 0;
                int saved_error = 0;
                for (size_t q = fn; q + 4 <= p; q += 4) {
                    for (unsigned argument = 2; argument <= 3; ++argument) {
                        if (kd_word(ctx, q) != (0xaa0003e0 | (argument << 16) | output))
                            continue;
                        if (output_argument && output_argument != argument)
                            return ka_fail("ambiguous trust-cache output argument");
                        output_argument = argument;
                    }
                    saved_error |= kd_word(ctx, q) == (0xaa0003e0 | error);
                }
                if (!output_argument || !saved_error) continue;
                /* A patched entry has no prologue. Require the stub and ABI
                 * body so a preceding function cannot supply a false match. */
                if(ka_trust_stub(ctx,fn,p,output_argument)) {
                    patched=1;
                    continue;
                }
                if (selected != KD_NONE && selected_argument != output_argument)
                    return ka_fail("ambiguous trust-cache output ABI");
                if (ka_unique(&selected, fn)) return ka_fail("ambiguous trust-cache query");
                selected_argument = output_argument;
            }
            /* Older query ABI returns a packed boolean/flags value. */
            if (kd_word(ctx, p) == 0x52802028 && p >= r->off + 4) {
                size_t call = p - 4;
                uint32_t preceding = kd_word(ctx, call);
                if ((preceding & 0xffff03f0) == 0xaa0003f0 && call >= r->off + 4)
                    call -= 4;
                if ((kd_word(ctx, call) & 0xfc000000) != 0x94000000) continue;
                size_t fn = ka_follow(ctx, kd_branch(ctx, call));
                if (fn == KD_NONE || (kd_function(ctx, fn) != fn &&
                    !ka_ppl_trust_entry(ctx,scope,p,fn))) continue;
                if (ka_unique(&old, fn)) old_ambiguous = 1;
            }
        }
    }
    if(patched) {
        if(selected!=KD_NONE) return ka_fail("patched and unpatched trust-query candidates disagree");
        *modern=1;
        if(emit) {
            kp.results[kp.active].status=KP_ALREADY;
            kp.results[kp.active].reason="Validated AMFI trust-query replacement already present";
        }
        return 0;
    }
    if (selected != KD_NONE) {
        /* ARM64e can pass the flags pointer in X3 instead of X2. */
        const uint32_t patch[] = {0xd2800020, 0xb4000040 | selected_argument,
                                 0xf9000000 | (selected_argument << 5), 0xd65f03c0};
        *modern = 1;
        return emit?kd_add(ctx, selected, patch, sizeof(patch), "AMFI trust query and output flags"):0;
    }
    if (old_ambiguous) return ka_fail("ambiguous legacy trust-cache query");
    if (old != KD_NONE) {
        const uint32_t patch[] = {0xd2802020, 0xd65f03c0};
        *modern = 0;
        return emit?kd_add(ctx, old, patch, sizeof(patch), "AMFI legacy trust-query flags"):0;
    }
    int boolean_already=0,loaded_already=0;
    size_t boolean=ka_boolean_trust_query(ctx,scope,&boolean_already);
    size_t loaded=ka_loaded_trust_query(ctx,scope,&loaded_already);
    if(boolean!=KD_NONE || (loaded!=KD_NONE && loaded_already)) {
        if(boolean_already || boolean==KD_NONE) {
            *modern=0;
            if(emit) {
                kp.results[kp.active].status=KP_ALREADY;
                kp.results[kp.active].reason=loaded!=KD_NONE && loaded_already ?
                    "Validated AMFI loaded trust-cache query already patched" :
                    "Validated AMFI Boolean trust-cache query already patched";
            }
            return 0;
        }
        const uint32_t patch[]={0x52800020,0xd65f03c0};
        *modern=0;
        return emit?kd_add(ctx,boolean,patch,sizeof(patch),"AMFI Boolean trust-cache query"):0;
    }
    if(loaded!=KD_NONE) {
        const uint32_t patch[]={0x52800020,0xd65f03c0};
        *modern=0;
        return emit?kd_add(ctx,loaded,patch,sizeof(patch),"AMFI loaded trust-cache query"):0;
    }
    return ka_fail("unable to validate trust-cache query ABI");
}

static int ka_sha1(struct kd_ctx *ctx, const struct ka_scope *scope, int modern) {
    size_t selected = KD_NONE;
    for (size_t n = 0; n < ctx->region_count; ++n) {
        const struct kd_region *r = &ctx->regions[n];
        if (!r->executable) continue;
        size_t start = r->off > scope->code ? r->off : scope->code;
        size_t end = r->off + r->size < scope->code_end ? r->off + r->size : scope->code_end;
        for (size_t p = start; p < end && end - p >= 16; p += 4) {
            if ((kd_word(ctx, p) & 0xfff8001f) != 0x36d00002) continue;
            size_t stop = p + 64 < r->off + r->size ? p + 64 : r->off + r->size;
            for (size_t q = p + 4; q + 8 <= stop; q += 4) {
                uint32_t comparison=kd_word(ctx,q);
                if ((comparison != 0x7100081f && comparison != 0x6b00001f) ||
                    (kd_word(ctx, q + 4) & 0xff00001f) != 0x54000001 || q < p + 8 ||
                    (kd_word(ctx, q - 4) & 0xfc000000) != 0x94000000 ||
                    (kd_word(ctx, q - 8) & 0xffe0ffff) != 0xaa0003e0 ||
                    kd_branch(ctx, q - 4) == KD_NONE ||
                    kd_function(ctx, p) != kd_function(ctx, q)) continue;
                if (ka_unique(&selected, q)) return ka_fail("ambiguous code-directory hash-type check");
            }
        }
    }
    if (selected == KD_NONE) {
        /* ARM64e uses a dedicated SHA1 diagnostic. Both policy edges must
         * reach the same successor before bypassing the restriction. */
        size_t guard = KD_NONE, successor = KD_NONE;
        for (size_t p = scope->code; p + 36 <= scope->code_end; p += 4) {
            /* A previous run turned the TBZ into `b` to the same successor. */
            uint32_t g = kd_word(ctx, p);
            if (((g & 0xfff8001f) != 0x36d00002 && g != 0x14000009) ||
                (kd_word(ctx, p + 4) & 0xffe0ffff) != 0xaa0003e0 ||
                (kd_word(ctx, p + 8) & 0xfc000000) != 0x94000000 ||
                kd_word(ctx, p + 12) != 0x7100041f ||
                (kd_word(ctx, p + 16) & 0xff00001f) != 0x54000001 ||
                (kd_word(ctx, p + 32) & 0xfc000000) != 0x14000000) continue;
            size_t target = kd_branch(ctx, p), text;
            unsigned argument;
            if (target == KD_NONE || target != p + 36 ||
                kd_branch(ctx, p + 16) != target ||
                kd_branch(ctx, p + 8) == KD_NONE ||
                kd_function(ctx, p) != kd_function(ctx, target) ||
                !kd_address(ctx, p + 24, &argument, &text) || argument != 3 ||
                text < scope->text || text - scope->text >= scope->text_size ||
                ctx->len - text < sizeof("%s: Hash type is SHA1") ||
                memcmp(ctx->buf + text, "%s: Hash type is SHA1", sizeof("%s: Hash type is SHA1"))) continue;
            if (ka_unique(&guard, p)) return ka_fail("ambiguous ARM64e SHA1-policy guard");
            successor = target;
        }
        if (guard != KD_NONE) {
            int64_t distance = (int64_t)kd_va(ctx, successor) - (int64_t)kd_va(ctx, guard);
            if ((distance & 3) || distance < -0x8000000 || distance >= 0x8000000)
                return ka_fail("ARM64e SHA1-policy successor is out of range");
            return kd_add_word(ctx, guard, 0x14000000 | ((uint32_t)(distance / 4) & 0x3ffffff),
                               "AMFI ARM64e code-directory SHA1 acceptance");
        }
        if (modern) return ka_fail("missing hash-type check in modern AMFI query implementation");
        kp_absent("Validated legacy trust-query ABI has no modern SHA-1 policy guard");
        return 0;
    }
    return kd_add_word(ctx, selected, 0x6b00001f, "AMFI code-directory SHA1 acceptance");
}

static int ka_constraints(struct kd_ctx *ctx, const struct ka_scope *scope) {
    static const uint32_t words[] = {0x52806088, 0x14000000, 0x52802088,
                                     0x14000000, 0x52804088};
    static const uint32_t masks[] = {0xffffffff, 0xfc000000, 0xffffffff,
                                     0xfc000000, 0xffffffff};
    size_t selected = KD_NONE;
    int patched = 0;
    int present = ka_scope_string(ctx, scope, "LaunchConstraints.cpp") ||
                  ka_scope_string(ctx, scope, "AMFI: Launch Constraint Violation");
    for (size_t n = 0; n < ctx->region_count; ++n) {
        const struct kd_region *r = &ctx->regions[n];
        if (!r->executable) continue;
        size_t start = r->off > scope->code ? r->off : scope->code;
        size_t end = r->off + r->size < scope->code_end ? r->off + r->size : scope->code_end;
        for (size_t p = start; p < end && end - p >= 20; p += 4) {
            if (!ka_match(ctx, p, words, masks, 5)) continue;
            size_t fn = kd_function(ctx, p), a = kd_branch(ctx, p + 4), b = kd_branch(ctx, p + 12);
            if(fn!=KD_NONE && ka_ret0_stub(ctx,fn,p)!=KD_NONE) {
                patched=1;
                continue;
            }
            if (fn == KD_NONE || a == KD_NONE || b == KD_NONE ||
                kd_function(ctx, a) != fn || kd_function(ctx, b) != fn) continue;
            if (ka_unique(&selected, fn)) return ka_fail("ambiguous launch-constraint evaluator");
        }
    }
    /* Newer evaluators use helpers. Identify them by the violation reporter
     * and argument ABI when the adjacent MOV/B table is absent. */
    if (selected == KD_NONE && present) {
        const char marker[] = "AMFI: Launch Constraint Violation";
        const unsigned char *text = memmem(ctx->buf + scope->text, scope->text_size,
                                          marker, sizeof(marker) - 1);
        size_t logger = KD_NONE, evaluator = KD_NONE;
        if (text) {
            size_t string = (size_t)(text - ctx->buf), cursor = scope->code;
            while ((cursor = kd_xref(ctx, cursor, scope->code_end, string)) != KD_NONE) {
                size_t fn = kd_function(ctx, cursor);
                if (fn == KD_NONE || ka_unique(&logger, fn))
                    return ka_fail("ambiguous launch-constraint violation reporter");
                cursor += 4;
            }
        }
        unsigned calls = 0;
        size_t single_call = KD_NONE;
        if (logger != KD_NONE) {
            for (size_t p = scope->code; p + 4 <= scope->code_end; p += 4) {
                if ((kd_word(ctx, p) & 0xfc000000) != 0x94000000 ||
                    ka_follow(ctx, kd_branch(ctx, p)) != logger) continue;
                size_t fn = kd_function(ctx, p);
                if (fn == KD_NONE || fn == logger || fn < scope->code || fn >= scope->code_end)
                    return ka_fail("invalid launch-constraint evaluator entry");
                if(ka_ret0_stub(ctx,fn,fn+512<scope->code_end?fn+512:scope->code_end)!=KD_NONE) {
                    patched=1;
                    continue;
                }
                unsigned arguments = 0;
                for (size_t q = fn; q + 4 <= scope->code_end && q - fn < 128; q += 4) {
                    uint32_t op = kd_word(ctx, q);
                    unsigned to = op & 31, from = (op >> 16) & 31;
                    if ((op & 0xffe0ffe0) == 0xaa0003e0 && to >= 19 && to <= 28 &&
                        from <= 7) arguments |= 1u << from;
                }
                /* The original callback consumes eight arguments; the newer
                 * policy-object evaluator consumes its object and four args. */
                if ((arguments != 0xff && arguments != 0x1f) || ka_unique(&evaluator, fn))
                    return ka_fail("unrecognized launch-constraint evaluator ABI");
                ++calls;
                single_call = p;
            }
        }
        if (calls == 1 && evaluator != KD_NONE) {
            unsigned independent = 0;
            for (size_t p = evaluator; p + 4 <= scope->code_end; p += 4) {
                if (kd_function(ctx, p) != evaluator) break;
                uint32_t op = kd_word(ctx, p);
                if ((op & 0x7e000000) != 0x34000000 &&
                    (op & 0x7e000000) != 0x36000000 &&
                    (op & 0xff000010) != 0x54000000) continue;
                size_t target = kd_branch(ctx, p);
                if (target == KD_NONE || target > single_call || single_call - target > 32) continue;
                int linear = 1;
                for (size_t q = target; q < single_call; q += 4)
                    if (kd_branch(ctx, q) != KD_NONE || kd_word(ctx, q) == 0xd65f03c0 ||
                        kd_word(ctx, q) == 0xd65f0fff) { linear = 0; break; }
                if (linear) ++independent;
            }
            if (independent >= 2) calls = independent;
        }
        if(patched && evaluator == KD_NONE) {
            kp.results[kp.active].status=KP_ALREADY;
            kp.results[kp.active].reason="Validated AMFI launch-constraint replacement already present";
            return 0;
        }
        if (calls < 2 || evaluator == KD_NONE)
            return ka_fail("missing independent launch-constraint rejection paths");
        selected = evaluator;
    }
    if (selected == KD_NONE) {
        if(patched) {
            kp.results[kp.active].status=KP_ALREADY;
            kp.results[kp.active].reason="Validated AMFI launch-constraint replacement already present";
            return 0;
        }
        if (present) return ka_fail("launch-constraint feature exists but evaluator was not validated");
        kp_absent("Launch-constraint interface and evaluator absent in the mapped AMFI module");
        return 0;
    }
    const uint32_t patch[] = {0x52800000, 0xd65f03c0};
    return kd_add(ctx, selected, patch, sizeof(patch), "AMFI launch constraints");
}

static int ka_prefix(const struct kd_ctx *ctx, size_t p, const char *text) {
    size_t length = strlen(text);
    return p < ctx->len && length < ctx->len - p && !memcmp(ctx->buf + p, text, length);
}

static int ka_developer_body(const struct kd_ctx *ctx, size_t p, int enabled, uint32_t first,
                               size_t *slot, unsigned *field) {
    if (!kd_executable(ctx, p) || p > ctx->len || ctx->len - p < 20) return 0;
    /* One ABI passes the state directly to a common setter. */
    if (first == (enabled ? 0x52800020 : 0x52800000) &&
        (kd_word(ctx, p + 4) & 0xfc000000) == 0x14000000) {
        *slot = kd_branch(ctx, p + 4); *field = 0;
        return *slot != KD_NONE && kd_executable(ctx, *slot);
    }
    /* Newer setters share a MAC policy request layout and differ only in
     * the boolean payload at SP. */
    static const uint32_t request[] = {
        0xd503237f, 0xd10203ff, 0xa9077bfd, 0x9101c3fd,
        0x6f00e400, 0xf90033ff, 0xad0203e0, 0xad0103e0,
        0x3d8007e0, 0x528003e8, 0xb90013e8, 0x52800028,
        0x39005be8, 0xb9001fe8
    };
    int request_match = ctx->len - p >= 80;
    for (size_t i = 0; request_match && i < sizeof(request) / sizeof(request[0]); ++i)
        request_match = kd_executable(ctx, p + i * 4) &&
                        ((i ? kd_word(ctx, p + i * 4) : first) & (i == 9 ? 0xffe0001f : 0xffffffff)) ==
                        (request[i] & (i == 9 ? 0xffe0001f : 0xffffffff));
    if (request_match && kd_word(ctx, p + 56) == (enabled ? 0xf90003e8 : 0xf90003ff) &&
        kd_word(ctx, p + 60) == 0x910043e0 &&
        (kd_word(ctx, p + 64) & 0xfc000000) == 0x94000000 &&
        kd_word(ctx, p + 68) == 0xa9477bfd && kd_word(ctx, p + 72) == 0x910203ff &&
        kd_word(ctx, p + 76) == 0xd65f0fff) {
        *slot = kd_branch(ctx, p + 64);
        *field = (kd_word(ctx, p + 36) >> 5) & 0xffff; /* the request number varies by version */
        return *slot != KD_NONE && kd_executable(ctx, *slot);
    }
    uint32_t page = first, load = kd_word(ctx, p + 4);
    int direct = (load & 0xffc00000) == 0x91000000; /* adrp/add; stlrb */
    if ((page & 0x9f000000) != 0x90000000 ||
        (!direct && (load & 0xffc00000) != 0xf9400000) ||
        ((load >> 5) & 31) != (page & 31)) return 0;
    uint32_t bits = ((page >> 5) & 0x7ffff) << 2 | ((page >> 29) & 3);
    int64_t pages = (int64_t)(bits & 0x1fffff) - ((bits & 0x100000) ? 0x200000 : 0);
    uint64_t address = (kd_va(ctx, p) & ~UINT64_C(0xfff)) + pages * 4096 +
                       ((load >> 10) & 0xfff) * (direct ? 1 : 8);
    *slot = kd_offset(ctx, address);
    if (*slot == KD_NONE || kd_executable(ctx, *slot)) return 0;
    size_t store = p + 8;
    unsigned value = 31;
    if (enabled) {
        uint32_t move = kd_word(ctx, store);
        if ((move & 0xffffffe0) != 0x52800020 || (move & 31) == 31) return 0;
        value = move & 31;
        store += 4;
    }
    uint32_t op = kd_word(ctx, store);
    if (direct) {
        /* Older ARM64 kernels store the shared Boolean with release ordering. */
        if (op != (0x089ffc00u | ((load & 31) << 5) | value) ||
            kd_word(ctx, store + 4) != 0xd65f03c0) return 0;
        *field = 0;
        return 1;
    }
    if ((op & 0xffc00000) != 0x39000000 || ((op >> 5) & 31) != (load & 31) ||
        (op & 31) != value || kd_word(ctx, store + 4) != 0xd65f03c0) return 0;
    *field = (op >> 10) & 0xfff;
    return 1;
}

static int ka_developer_setter(const struct kd_ctx *ctx, size_t p, int enabled,
                               size_t *slot, unsigned *field) {
    uint32_t first=kd_word(ctx,p);
    if(ka_developer_body(ctx,p,enabled,first,slot,field)) return 1;
    if(enabled || (first&0xfc000000u)!=0x14000000u || !kd_executable(ctx,p)) return 0;
    size_t target=kd_branch(ctx,p), shared;
    unsigned offset;
    if(target==KD_NONE || target==p ||
       !ka_developer_body(ctx,target,1,kd_word(ctx,target),&shared,&offset)) return 0;
    /* Reconstruct only the overwritten entry word. The retained disable body
     * must still address the enable setter's flag or shared operation. */
    uint32_t original=kd_word(ctx,target);
    if(original==0x52800020u) original=0x52800000u;
    else if((original&0x9f000000u)==0x90000000u) {
        uint32_t load=kd_word(ctx,p+4);
        int direct=(load&0xffc00000u)==0x91000000u;
        if(!direct && (load&0xffc00000u)!=0xf9400000u) return 0;
        uint64_t address=kd_va(ctx,shared), pc=kd_va(ctx,p);
        uint64_t displacement=((load>>10)&4095u)*(direct?1u:8u);
        if(address==UINT64_MAX || pc==UINT64_MAX || address<displacement) return 0;
        address-=displacement;
        if(address&4095u) return 0;
        int64_t pages=(int64_t)(address>>12)-(int64_t)(pc>>12);
        if(pages<-(INT64_C(1)<<20) || pages>=(INT64_C(1)<<20)) return 0;
        uint32_t bits=(uint32_t)pages&0x1fffffu;
        original=0x90000000u|((bits&3u)<<29)|((bits>>2)<<5)|((load>>5)&31u);
    } else if(original!=0xd503237fu) return 0;
    if(!ka_developer_body(ctx,p,0,original,slot,field)) return 0;
    return *slot==shared && *field==offset;
}

static int ka_developer_disable(const struct kd_ctx *ctx, size_t p) {
    size_t slot;
    unsigned field;
    return ka_developer_setter(ctx,p,0,&slot,&field);
}

static size_t ka_developer_entry(const struct kd_ctx *ctx, size_t p, int enabled) {
    size_t slot;
    unsigned field;
    /* Stop at the disable entry before following its patched redirect. */
    size_t fn = ka_follow_to(ctx,p,enabled?NULL:ka_developer_disable);
    if (fn == KD_NONE) return KD_NONE;
    if (ka_developer_setter(ctx, fn, enabled, &slot, &field)) return fn;
    /* Some builds wrap the enable operation in initialization work. Accept
     * only a first, unconditional call after a verified save-only prologue. */
    if (kd_function(ctx, fn) != fn) return KD_NONE;
    for (size_t q = fn; q + 4 <= ctx->len && q - fn <= 32; q += 4) {
        if (!kd_executable(ctx, q)) return KD_NONE;
        uint32_t op = kd_word(ctx, q);
        if ((op & 0xfc000000) == 0x94000000) {
            size_t target = ka_follow_to(ctx,kd_branch(ctx,q),enabled?NULL:ka_developer_disable);
            return target != KD_NONE && ka_developer_setter(ctx, target, enabled, &slot, &field)
                ? target : KD_NONE;
        }
        if ((op & 0xffc003ff) == 0xd10003ff || (op & 0xffc003ff) == 0x910003fd ||
            (op & 0xffc003e0) == 0xa90003e0 || (op & 0xffc003e0) == 0xa98003e0 ||
            op == 0xd503237f || op == 0xd503233f || op == 0xd503201f) continue;
        return KD_NONE;
    }
    return KD_NONE;
}

static int ka_developer(struct kd_ctx *ctx, const struct ka_scope *scope) {
    size_t enable = KD_NONE, disable = KD_NONE;
    size_t forced = KD_NONE;
    int present = ka_scope_string(ctx, scope, "developer mode");
    for (size_t n = 0; n < ctx->region_count; ++n) {
        const struct kd_region *r = &ctx->regions[n];
        if (!r->executable) continue;
        size_t start = r->off > scope->code ? r->off : scope->code;
        size_t end = r->off + r->size < scope->code_end ? r->off + r->size : scope->code_end;
        for (size_t p = start; p < end && end - p >= 16; p += 4) {
            unsigned reg;
            size_t string;
            if (!kd_address(ctx, p, &reg, &string) || reg != 0 ||
                (kd_word(ctx, p) & 0x9f000000) != 0x90000000 ||
                (kd_word(ctx, p + 8) & 0xfc000000) != 0x94000000 ||
                (kd_word(ctx, p + 12) & 0xfc000000) != 0x94000000) continue;
            int enabling = ka_prefix(ctx, string, "AMFI: Enabling developer mode since ");
            int disabling = ka_prefix(ctx, string, "AMFI: Disable developer mode since ");
            int forcing = ka_prefix(ctx, string, "AMFI: developer mode is force enabled on this platform");
            if (!enabling && !disabling && !forcing) continue;
            present = 1;
            size_t fn = ka_developer_entry(ctx, kd_branch(ctx, p + 12), enabling || forcing);
            size_t slot; unsigned field;
            if (fn == KD_NONE || !ka_developer_setter(ctx, fn, enabling || forcing, &slot, &field))
                return ka_fail("developer-mode setter could not be validated");
            if (ka_unique(forcing ? &forced : enabling ? &enable : &disable, fn))
                return ka_fail("ambiguous developer-mode setter");
        }
    }
    if (enable == KD_NONE || disable == KD_NONE) {
        if (forced != KD_NONE && disable == KD_NONE) {
            /* tvOS force-enables at boot but its AMFI interface table keeps an
             * unlogged disable entry beside the setter that clears the same flag. */
            size_t fs; unsigned ff;
            if (!ka_developer_setter(ctx, forced, 1, &fs, &ff))
                return ka_fail("developer-mode force setter could not be validated");
            for (size_t q = forced > 0x40 ? forced - 0x40 : 0; q <= forced + 0x40; q += 4) {
                size_t s; unsigned f;
                uint32_t prev = kd_word(ctx, q - 4);
                if (q == forced || !kd_executable(ctx, q) || (prev != 0xd65f03c0 && prev != 0xd65f0fff) ||
                    !ka_developer_setter(ctx, q, 0, &s, &f) || s != fs || f != ff) continue;
                if (ka_unique(&disable, q)) return ka_fail("ambiguous developer-mode disable entry");
            }
            if (disable != KD_NONE) { enable = forced; goto setters; }
            kp.results[kp.active].status=KP_ALREADY;
            kp.results[kp.active].reason="Validated platform path already forces Developer Mode";
            return 0;
        }
        if (present) return ka_fail("developer-mode feature exists without both validated setters");
        kp_absent("Developer Mode interface and setters absent in the mapped AMFI module");
        return 0;
    }
setters:;
    size_t a, b; unsigned x, y;
    if (!ka_developer_setter(ctx, enable, 1, &a, &x) ||
        !ka_developer_setter(ctx, disable, 0, &b, &y) || a != b || x != y || enable == disable)
        return ka_fail("developer-mode setters do not modify the same flag");
    int64_t distance = (int64_t)kd_va(ctx, enable) - (int64_t)kd_va(ctx, disable);
    if ((distance & 3) || distance < -0x8000000 || distance >= 0x8000000)
        return ka_fail("developer-mode setter branch is out of range");
    return kd_add_word(ctx, disable, 0x14000000 | ((uint32_t)(distance / 4) & 0x3ffffff),
                       "AMFI developer-mode preservation");
}

/* AMFI's execve hook kills binaries that have no code signature (iOS 7+). */
static int ka_unsigned(struct kd_ctx *ctx,const struct ka_scope *scope) {
    static const char label[]="AMFI unsigned binary check",message[]="\0no code signature";
    const unsigned char *s=memmem(ctx->buf+scope->text,scope->text_size,message,sizeof(message));
    if(!s) s=memmem(ctx->buf,ctx->len,message,sizeof(message)); /* merged string sections */
    if(!s) return kp_unsupported("AMFI's unsigned binary message is missing");
    size_t string=(size_t)(s-ctx->buf)+1,ref=kd_xref(ctx,scope->code,scope->code_end,string);
    if(ref==KD_NONE || kd_xref(ctx,ref+4,scope->code_end,string)!=KD_NONE)
        return kp_unsupported("No unique reference to AMFI's unsigned binary message");
    uint32_t w;
    if(ctx->xnu<2782) { /* adrp; add; cbnz w0,<kill>; b <allow> */
        w=kd_word(ctx,ref+8);
        if(((w&0xff00001f)==0x35000000 || w==0xd503201f) && (kd_word(ctx,ref+12)&0xfc000000)==0x14000000)
            return kd_add_word(ctx,ref+8,0xd503201f,label);
    } else if(ctx->xnu<3247) { /* cbz w0,<allow>; mov wN,#0; adr */
        w=kd_word(ctx,ref-8);
        if((w&0xff00001f)==0x34000000) w=0x14000000|((uint32_t)kd_signed((w>>5)&0x7ffff,19)&0x3ffffff);
        if((w&0xfc000000)==0x14000000 && (kd_word(ctx,ref-4)&0xffffffe0)==0x52800000)
            return kd_add_word(ctx,ref-8,w,label);
    } else { /* mov wN,#0 is the hook's result */
        w=kd_word(ctx,ref-4);
        if((w&0xffffffc0)==0x52800000) return kd_add_word(ctx,ref-4,(w&31)|0x52800020,label);
        /* iOS 11+ returns the missing blob in x0: return 1 instead of storing the message. */
        for(size_t p=ref+4;p<=ref+8;p+=4) {
            w=kd_word(ctx,p);
            if((w&0xfffffc1f)==(0xf9000000|(kd_word(ctx,ref)&31)) || w==0x52800020)
                return kd_add_word(ctx,p,0x52800020,label);
        }
    }
    return kp_unsupported("AMFI's unsigned binary check has an unknown shape");
}
/* The start of the string that contains `text`, or KD_NONE. */
static size_t ka_string_start(const struct kd_ctx *ctx,const char *text) {
    size_t s=kd_string(ctx,text);
    while(s!=KD_NONE && s && ctx->buf[s-1]) s--;
    return s;
}
/* The only conditional branch into the block that holds `ref`, or KD_NONE.
 * *entries counts them. */
static size_t ka_block_entry(const struct kd_ctx *ctx,size_t ref,unsigned *entries) {
    size_t fn=kd_function(ctx,ref),block=ref,from=KD_NONE,end;
    *entries=0;
    if(fn==KD_NONE || !kd_exec_bounds(ctx,ref,NULL,&end)) return KD_NONE;
    while(block>fn && ref-block<32 && (kd_branch(ctx,block-4)==KD_NONE ||
          (kd_word(ctx,block-4)&0xfc000000)==0x94000000)) block-=4;
    for(size_t p=fn;p+4<=end && p<ref+0x2000;p+=4) {
        size_t to=kd_branch(ctx,p);
        if((kd_word(ctx,p)&0x7c000000)==0x14000000 || to==KD_NONE || to<block || to>ref) continue;
        from=p;(*entries)++;
    }
    return *entries==1?from:KD_NONE;
}
/* Turn the conditional branch at p into an unconditional one. */
static int ka_always(struct kd_ctx *ctx,size_t p,const char *label) {
    int64_t d=((int64_t)kd_branch(ctx,p)-(int64_t)p)/4;
    return kd_add_word(ctx,p,0x14000000|((uint32_t)d&0x3ffffff),label);
}
static int ka_conditional(uint32_t w) {
    return (w&0xff000010)==0x54000000 || (w&0x7e000000)==0x34000000 || (w&0x7e000000)==0x36000000;
}
/* iOS 12+: the hook first kills code without a blob when cs_debug_fail_on_unsigned_code is set. */
static int ka_unsigned_exec(struct kd_ctx *ctx) {
    static const char label[]="AMFI completely unsigned code check";
    size_t s=ka_string_start(ctx,"Attempt to execute completely unsigned code"),ref;
    if(s==KD_NONE) return 0;
    ref=kd_xref(ctx,0,ctx->len,s);
    if(ref==KD_NONE || kd_xref(ctx,ref+4,ctx->len,s)!=KD_NONE)
        return kp_unsupported("No unique reference to AMFI's completely unsigned code message");
    for(size_t p=ref-4;p>=ref-48;p-=4) {
        uint32_t w=kd_word(ctx,p);
        size_t to=kd_branch(ctx,p);
        if(to==KD_NONE || (w&0xfc000000)==0x94000000) continue;
        if(to>ref && ((w&0xff000000)==0x34000000 || (w&0xfc000000)==0x14000000)) {
            /* A `b` is another block's exit unless it follows the `cbnz x0` blob test. */
            if((w&0xfc000000)==0x14000000 && (kd_word(ctx,p-4)&0x7f000000)!=0x35000000 && kd_word(ctx,p-4)!=0xb9400108) break;
            return ka_always(ctx,p,label);
        }
        break;
    }
    unsigned entries;size_t from=ka_block_entry(ctx,ref,&entries);
    if(from!=KD_NONE) return kd_add_word(ctx,from,0xd503201f,label);
    if(!entries) { kp_absent("No branch enters AMFI's completely unsigned code kill");return 0; }
    return kp_unsupported("Several branches enter AMFI's completely unsigned code kill");
}
/* iOS 18+: `bl <mode on>; cbz w0,<allow>; cbz xN,<unsigned: mov w0,#3; b allow>` decides
 * for both the execve and the library hooks, which then dereference the missing blob. */
static int ka_restricted_execution(struct kd_ctx *ctx) {
    if(kd_string(ctx,"not allowed for Restricted Execution Mode state")==KD_NONE) return 0;
    size_t hit=KD_NONE;
    for(size_t n=0;n<ctx->region_count;n++) {
        const struct kd_region *r=&ctx->regions[n];
        if(!r->executable) continue;
        for(size_t p=(r->off+3)&~(size_t)3;p+16<=r->off+r->size;p+=4) {
            uint32_t call=kd_word(ctx,p);
            if((kd_word(ctx,p+4)&0xff00001f)!=0x34000000 || (kd_word(ctx,p+8)&0xff000000)!=0xb4000000 ||
               ((call&0xfc000000)!=0x94000000 && call!=0x52800000)) continue;
            size_t allow=kd_branch(ctx,p+4),none=kd_branch(ctx,p+8);
            if(allow==KD_NONE || none==KD_NONE || kd_word(ctx,none)!=0x52800060 || kd_branch(ctx,none+4)!=allow ||
               kd_word(ctx,none-8)!=0x52800040 || kd_branch(ctx,none-4)!=allow) continue;
            if(hit!=KD_NONE) return kp_unsupported("Several Restricted Execution Mode policies");
            hit=p;
        }
    }
    if(hit==KD_NONE) return kp_unsupported("No Restricted Execution Mode policy");
    return kd_add_word(ctx,hit,0x52800000,"AMFI Restricted Execution Mode check");
}
/* Sandbox's execve hook kills non-platform binaries outside a container on a normal boot. */
static int ka_sandbox_container_kill(struct kd_ctx *ctx) {
    static const char label[]="Sandbox execve container kill";
    size_t s=ka_string_start(ctx,"&& !i_can_has_debugger");
    if(s==KD_NONE) return 0;
    size_t ref=kd_xref(ctx,0,ctx->len,s);
    if(ref==KD_NONE || kd_xref(ctx,ref+4,ctx->len,s)!=KD_NONE)
        return kp_unsupported("No unique Sandbox container kill message reference");
    unsigned entries;size_t from=ka_block_entry(ctx,ref,&entries),skip=kd_branch(ctx,ref-4);
    if(from!=KD_NONE) return kd_add_word(ctx,from,0xd503201f,label);
    if(entries) return kp_unsupported("Several branches enter the Sandbox container kill");
    if(skip!=KD_NONE && skip>ref && skip-ref<0x40 &&
       (ka_conditional(kd_word(ctx,ref-4)) || (kd_word(ctx,ref-8)&0xff00001f)==0x7100001f))
        return ka_always(ctx,ref-4,label);
    kp_absent("No branch enters the Sandbox container kill");return 0;
}

static int kd_amfi_patch(struct kd_ctx *ctx, enum kp_id id) {
    int modern = 0;
    struct ka_scope scope={0,0,0,0};
    if (ka_scope(ctx, &scope)) return ka_fail("cannot validate the AMFI kext mapping");
    switch(id) {
    case KP_AMFI_TRUST: return ka_trust(ctx,&scope,&modern,1) || ka_unsigned(ctx,&scope) ||
                             ka_unsigned_exec(ctx) || ka_restricted_execution(ctx) ||
                             ka_sandbox_container_kill(ctx) ? -1 : 0;
    case KP_AMFI_SHA1:
        /* Inspect the query ABI without requesting or recording its edit. */
        if(ka_trust(ctx,&scope,&modern,0)) return -1;
        return ka_sha1(ctx,&scope,modern);
    case KP_LAUNCH_CONSTRAINTS:
        return ka_constraints(ctx,&scope);
    case KP_DEVELOPER_MODE:
        return ka_developer(ctx,&scope);
    default: return -1;
    }
}
