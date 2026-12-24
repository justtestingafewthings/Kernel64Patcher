/* iOS 5 support for late PPN NAND: single CE, PTAB major 1 with pool partitions. */

/* iOS 6 (10B329) PTAB major-1 entry layout; iOS 5 never reads these. */
#define PP_FLAG_SLICE 0x2u
#define PP_FLAG_POOL 0x8u
#define PP_ENTRY_WIDTH 0x4
#define PP_ENTRY_FLAGS 0xc
#define PP_MAX_MAJOR 1
#define PP_MAJOR_STUB_SIZE 16
#define PP_HELPER_SIZE 82

struct pp_image { uint8_t *data; size_t size; };
static char pp_err[256];
#define PP_REFUSE(...) do { snprintf(pp_err,sizeof(pp_err),__VA_ARGS__); return -1; } while(0)
#define PP_NEED(cond,...) do { if(!(cond)) PP_REFUSE(__VA_ARGS__); } while(0)

struct pp_record { const char *name; size_t off, size; int data; };
static struct pp_record pp_records[32];
static size_t pp_nrecords;
static int pp_record(const char *name,size_t off,size_t size,int data) {
    PP_NEED(pp_nrecords<sizeof(pp_records)/sizeof(*pp_records),"internal error: too many changes");
    pp_records[pp_nrecords++]=(struct pp_record){name,off,size,data};
    return 0;
}

static uint16_t pp_rd16(const uint8_t *p) { return (uint16_t)(p[0]|p[1]<<8); }
static void pp_wr16(uint8_t *p,uint16_t v) { p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8); }
static uint16_t pp_hw(const struct pp_image *im,size_t off) { return pp_rd16(im->data+off); }
static int pp_hex(int c) {
    if(c>='0' && c<='9') return c-'0';
    if(c>='a' && c<='f') return c-'a'+10;
    if(c>='A' && c<='F') return c-'A'+10;
    return -1;
}

/* Per halfword: "hhhh", "hhhh/mmmm" (masked) or '.' (any nibble). */
#define PP_MAX_HALVES 48
struct pp_pattern { size_t length; uint16_t value[PP_MAX_HALVES], mask[PP_MAX_HALVES]; };

static int pp_parse(const char *text,struct pp_pattern *p) {
    p->length=0;
    while(*text) {
        uint32_t value=0,mask=0;
        if(*text==' ') { text++;continue; }
        if(p->length==PP_MAX_HALVES) return -1;
        for(int i=0;i<4;i++,text++) {
            int digit=*text=='.'?0:pp_hex(*text);
            if(digit<0) return -1;
            value=value<<4|(uint32_t)digit;
            mask=mask<<4|(*text=='.'?0u:0xfu);
        }
        if(*text=='/') {
            text++;mask=0;
            for(int i=0;i<4;i++,text++) {
                int digit=pp_hex(*text);
                if(digit<0) return -1;
                mask=mask<<4|(uint32_t)digit;
            }
        }
        if(*text && *text!=' ') return -1;
        p->value[p->length]=(uint16_t)(value&mask);
        p->mask[p->length++]=(uint16_t)mask;
    }
    return p->length?0:-1;
}
static int pp_compile(const char *text,struct pp_pattern *p) {
    PP_NEED(pp_parse(text,p)==0,"internal error: malformed pattern \"%s\"",text);
    return 0;
}
static size_t pp_pattern_length(const char *text) {
    struct pp_pattern p;
    return pp_parse(text,&p)?0:2*p.length;
}
static int pp_pattern_at(const struct pp_image *im,size_t off,const struct pp_pattern *p) {
    if(off>im->size || 2*p->length>im->size-off) return 0;
    for(size_t i=0;i<p->length;i++)
        if((pp_hw(im,off+2*i)&p->mask[i])!=p->value[i]) return 0;
    return 1;
}
static size_t pp_find_pattern(const struct pp_image *im,size_t start,size_t end,
                              const struct pp_pattern *p,size_t *hits,size_t max) {
    size_t count=0;
    if(end>im->size) end=im->size;
    for(size_t off=start+(start&1);off<end && end-off>=2*p->length;off+=2) {
        if(!pp_pattern_at(im,off,p)) continue;
        if(count<max) hits[count]=off;
        count++;
    }
    return count;
}
static int pp_find_once(const struct pp_image *im,size_t start,size_t end,const char *what,
                        const char *text,size_t *at) {
    struct pp_pattern p;
    if(pp_compile(text,&p)) return -1;
    size_t count=pp_find_pattern(im,start,end,&p,at,1);
    PP_NEED(count==1,"%s found %zu times, expected once",what,count);
    return 0;
}
static int pp_expect_at(const struct pp_image *im,size_t off,const char *what,const char *text) {
    struct pp_pattern p;
    if(pp_compile(text,&p)) return -1;
    PP_NEED(pp_pattern_at(im,off,&p),"%s not found where expected",what);
    return 0;
}

struct pp_mem { unsigned rt, rn, imm; };
struct pp_add_lsl { unsigned rd, rn, rm, shift; };
static struct pp_mem pp_decode_ldr_w(const struct pp_image *im,size_t off) {
    unsigned second=pp_hw(im,off+2);
    return (struct pp_mem){second>>12,pp_hw(im,off)&0xfu,second&0xfffu};
}
static struct pp_mem pp_decode_ldr(const struct pp_image *im,size_t off) {
    unsigned h=pp_hw(im,off);
    return (struct pp_mem){h&7,h>>3&7,(h>>6&0x1f)*4};
}
static struct pp_add_lsl pp_decode_add_lsl(const struct pp_image *im,size_t off) {
    unsigned second=pp_hw(im,off+2);
    return (struct pp_add_lsl){second>>8&0xf,pp_hw(im,off)&0xfu,second&0xf,
                               (second>>12&7)<<2|(second>>6&3)};
}
static unsigned pp_decode_imm12(const struct pp_image *im,size_t off) {
    unsigned first=pp_hw(im,off),second=pp_hw(im,off+2);
    return (first>>10&1)<<11|(second>>12&7)<<8|(second&0xff);
}
static uint32_t pp_decode_modified_imm(const struct pp_image *im,size_t off) {
    static const uint32_t repeat[4]={1,0x00010001,0x01000100,0x01010101};
    uint32_t imm12=pp_decode_imm12(im,off);
    uint32_t byte=imm12&0xff,unrotated=0x80|(imm12&0x7f),rot=imm12>>7;
    if(imm12>>10==0) return byte*repeat[imm12>>8&3];
    return unrotated>>rot|unrotated<<(32-rot);
}
static unsigned pp_rdn_hi(unsigned h) { return (h&7)|(h>>4&8); }
static unsigned pp_rm_hi(unsigned h) { return h>>3&0xf; }
static size_t pp_bcond_target(const struct pp_image *im,size_t off) {
    uint32_t imm=pp_hw(im,off)&0xff;
    return off+4+2*imm-(imm&0x80?0x200u:0u);
}
static size_t pp_cbz_target(const struct pp_image *im,size_t off) {
    uint32_t h=pp_hw(im,off);
    return off+4+((h>>9&1)<<6|(h>>3&0x1f)<<1);
}
static int pp_thumb_branch(uint8_t out[4],uint32_t from,uint32_t to,int link) {
    int32_t delta=(int32_t)(to-(from+4));
    if(delta&1 || delta<-(1<<24) || delta>=(1<<24)) return -1;
    uint32_t value=(uint32_t)delta;
    uint32_t s=value>>24&1,i1=value>>23&1,i2=value>>22&1;
    uint32_t j1=(i1^1)^s,j2=(i2^1)^s;
    pp_wr16(out,(uint16_t)(0xf000|s<<10|(value>>12&0x3ff)));
    pp_wr16(out+2,(uint16_t)((link?0xd000:0x9000)|j1<<13|j2<<11|(value>>1&0x7ff)));
    return 0;
}

#define PP_CODE_MAX 128
struct pp_code { const char *name; uint32_t at; size_t length; uint8_t bytes[PP_CODE_MAX]; int data; };
enum { PP_EQ=0, PP_NE=1, PP_CS=2 };
#define PP_LR 14
#define PP_R(n) (1u<<(n))

static struct pp_code *pp_edit(struct pp_code *edits,size_t *n,const char *name,uint32_t at) {
    struct pp_code *c=&edits[(*n)++];
    c->name=name;c->at=at;c->length=0;c->data=0;
    return c;
}
static int pp_apply_edits(const struct pp_image *im,const struct pp_code *edits,size_t n,uint32_t base) {
    for(size_t i=0;i<n;i++) {
        const struct pp_code *e=&edits[i];
        PP_NEED(e->length<=PP_CODE_MAX,"cannot encode the %s change",e->name);
        PP_NEED((uint32_t)(e->at-base)<=im->size && e->length<=im->size-(uint32_t)(e->at-base),
                "internal error: the %s change lies outside the image",e->name);
        for(size_t j=0;j<i;j++)
            PP_NEED(e->at+e->length<=edits[j].at || edits[j].at+edits[j].length<=e->at,
                    "%s change overlaps %s change",e->name,edits[j].name);
    }
    for(size_t i=0;i<n;i++) {
        size_t off=(uint32_t)(edits[i].at-base);
        memcpy(im->data+off,edits[i].bytes,edits[i].length);
        if(pp_record(edits[i].name,off,edits[i].length,edits[i].data)) return -1;
    }
    return 0;
}
static uint32_t pp_here(const struct pp_code *c) { return c->at+(uint32_t)c->length; }
static void pp_op16(struct pp_code *c,uint32_t h) {
    if(c->length+2<=PP_CODE_MAX) pp_wr16(c->bytes+c->length,(uint16_t)h);
    c->length+=2;
}
static void pp_op32(struct pp_code *c,uint32_t first,uint32_t second) { pp_op16(c,first);pp_op16(c,second); }
static void pp_word(struct pp_code *c,uint32_t value) { c->data=1;pp_op32(c,value&0xffff,value>>16); }
static void pp_branch(struct pp_code *c,uint32_t to,int link) {
    uint8_t insn[4]={0};
    if(pp_thumb_branch(insn,pp_here(c),to,link)) c->length=PP_CODE_MAX+1;
    pp_op32(c,pp_rd16(insn),pp_rd16(insn+2));
}
static void pp_bl(struct pp_code *c,uint32_t to) { pp_branch(c,to,1); }
static void pp_b_w(struct pp_code *c,uint32_t to) { pp_branch(c,to,0); }
static void pp_bcond(struct pp_code *c,unsigned cond,uint32_t to) {
    pp_op16(c,0xd000|cond<<8|((to-pp_here(c)-4)>>1&0xff));
}
static void pp_cb(struct pp_code *c,uint32_t op,unsigned rn,uint32_t to) {
    uint32_t delta=to-pp_here(c)-4;
    pp_op16(c,op|(delta>>6&1)<<9|(delta>>1&0x1f)<<3|rn);
}
static void pp_cbz(struct pp_code *c,unsigned rn,uint32_t to) { pp_cb(c,0xb100,rn,to); }
static void pp_cbnz(struct pp_code *c,unsigned rn,uint32_t to) { pp_cb(c,0xb900,rn,to); }
static void pp_ldr_w(struct pp_code *c,unsigned rt,unsigned rn,unsigned imm) { pp_op32(c,0xf8d0|rn,rt<<12|imm); }
static void pp_ldr(struct pp_code *c,unsigned rt,unsigned rn,unsigned imm) { pp_op16(c,0x6800|imm/4<<6|rn<<3|rt); }
static void pp_mov(struct pp_code *c,unsigned rd,unsigned rm) { pp_op16(c,0x4600|(rd>>3)<<7|rm<<3|(rd&7)); }
static void pp_movs(struct pp_code *c,unsigned rd,unsigned imm) { pp_op16(c,0x2000|rd<<8|imm); }
static void pp_cmp(struct pp_code *c,unsigned rn,unsigned imm) { pp_op16(c,0x2800|rn<<8|imm); }
static void pp_tst_w(struct pp_code *c,unsigned rn,unsigned imm) { pp_op32(c,0xf010|rn,0x0f00|imm); }
static void pp_add_w_lsl(struct pp_code *c,unsigned rd,unsigned rn,unsigned rm,unsigned shift) {
    pp_op32(c,0xeb00|rn,(shift>>2)<<12|rd<<8|(shift&3)<<6|rm);
}
static void pp_push(struct pp_code *c,unsigned low_regs) { pp_op16(c,0xb500|low_regs); }
static void pp_pop(struct pp_code *c,unsigned low_regs) { pp_op16(c,0xbd00|low_regs); }
static void pp_pop_w_lr(struct pp_code *c,unsigned regs) { pp_op32(c,0xe8bd,0x4000|regs); }
static void pp_bx(struct pp_code *c,unsigned rm) { pp_op16(c,0x4700|rm<<3); }
static void pp_nop(struct pp_code *c) { pp_op16(c,0xbf00); }

struct pp_kernel {
    uint32_t text_va, text_vmsize;
    uint32_t prelink_va, prelink_mapped;
    size_t prelink_file;
    size_t xml, xml_end;
};
struct pp_kext { size_t file; uint32_t load, size; size_t cmds_end, text, text_end; };
struct pp_segment { uint32_t vmaddr, vmsize, fileoff, filesize, nsects; size_t command; };

static int pp_all_zero(const uint8_t *p,size_t n) {
    for(size_t i=0;i<n;i++) if(p[i]) return 0;
    return 1;
}
static uint32_t pp_kext_va(const struct pp_kext *k,size_t offset) { return (uint32_t)(offset-k->file)+k->load; }

static size_t pp_find_string(const struct pp_image *im,size_t from,size_t end,const char *s) {
    size_t length=strlen(s);
    for(size_t at=from;at<end && end-at>=length;at++) {
        const uint8_t *p=memchr(im->data+at,s[0],end-at-length+1);
        if(!p) break;
        at=(size_t)(p-im->data);
        if(!memcmp(p,s,length)) return at;
    }
    return SIZE_MAX;
}
static size_t pp_count_string(const struct pp_image *im,size_t from,size_t end,const char *s,size_t *first) {
    size_t count=0;
    for(size_t at=pp_find_string(im,from,end,s);at!=SIZE_MAX;at=pp_find_string(im,at+1,end,s)) {
        if(!count && first) *first=at;
        count++;
    }
    return count;
}

/* The one LC_SEGMENT `name` of the Mach-O at [base,limit). */
static int pp_find_segment(const struct pp_image *im,size_t base,size_t limit,const char *name,
                           struct pp_segment *seg,size_t *cmds_end) {
    const uint8_t *image=im->data;
    char padded[16]={0};
    size_t found=0;
    memcpy(padded,name,strlen(name));
    PP_NEED(base<=limit && limit-base>=28 && read_le32(image+base)==0xfeedface,
            "no 32-bit Mach-O header at %#zx",base);
    uint32_t ncmds=read_le32(image+base+16),sizeofcmds=read_le32(image+base+20);
    PP_NEED(sizeofcmds<=limit-base-28,"Mach-O load commands at %#zx overrun",base);
    size_t at=base+28,end=at+sizeofcmds;
    for(uint32_t i=0;i<ncmds;i++) {
        PP_NEED(end-at>=8,"Mach-O load commands at %#zx are truncated",base);
        uint32_t cmd=read_le32(image+at),cmdsize=read_le32(image+at+4);
        PP_NEED(cmdsize>=8 && cmdsize<=end-at,"bad load command size at %#zx",at);
        if(cmd==1 && cmdsize>=56 && !memcmp(image+at+8,padded,16)) {
            seg->vmaddr=read_le32(image+at+24);
            seg->vmsize=read_le32(image+at+28);
            seg->fileoff=read_le32(image+at+32);
            seg->filesize=read_le32(image+at+36);
            seg->nsects=read_le32(image+at+48);
            seg->command=at;
            PP_NEED(seg->nsects<=(cmdsize-56)/68,"%s segment has a bad section count",name);
            PP_NEED((uint64_t)seg->fileoff+seg->filesize<=limit-base,"%s segment overruns the file",name);
            found++;
        }
        at+=cmdsize;
    }
    PP_NEED(found==1,"expected one %s segment, found %zu",name,found);
    if(cmds_end) *cmds_end=28+(size_t)sizeofcmds;
    return 0;
}

/* Minimal prelink plist walker: elements are back to back. */
static int pp_at_string(const struct pp_image *im,const struct pp_kernel *kc,size_t at,const char *s) {
    size_t length=strlen(s);
    return at<=kc->xml_end && kc->xml_end-at>=length && !memcmp(im->data+at,s,length);
}
static int pp_is_name_char(uint8_t c) {
    return (c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='_';
}
static int pp_element_end(const struct pp_image *im,const struct pp_kernel *kc,size_t at,size_t *end) {
    const uint8_t *x=im->data;
    size_t name=at+1,p=name;
    PP_NEED(at<kc->xml_end && x[at]=='<',"plist: no element at %#zx",at);
    while(p<kc->xml_end && pp_is_name_char(x[p])) p++;
    size_t name_length=p-name;
    PP_NEED(name_length && p<kc->xml_end && (x[p]=='>' || x[p]==' ' || x[p]=='/'),
            "plist: bad tag at %#zx",at);
    const uint8_t *gt=memchr(x+p,'>',kc->xml_end-p);
    PP_NEED(gt,"plist: unterminated tag at %#zx",at);
    size_t open_end=(size_t)(gt-x)+1;
    if(x[open_end-2]=='/') { *end=open_end;return 0; }
    int dict=name_length==4 && !memcmp(x+name,"dict",4);
    int array=name_length==5 && !memcmp(x+name,"array",5);
    if(dict || array) {
        const char *open=dict?"<dict>":"<array>",*close=dict?"</dict>":"</array>";
        size_t depth=0;
        PP_NEED(pp_at_string(im,kc,at,open),"plist: container with attributes at %#zx",at);
        for(p=at;p<kc->xml_end;p++) {
            if(x[p]!='<') continue;
            if(pp_at_string(im,kc,p,open)) depth++;
            else if(pp_at_string(im,kc,p,close) && --depth==0) { *end=p+strlen(close);return 0; }
        }
        PP_REFUSE("plist: unterminated container at %#zx",at);
    }
    for(p=open_end;p<kc->xml_end;p++) {
        if(x[p]=='<' && kc->xml_end-p>=name_length+3 && x[p+1]=='/' &&
           !memcmp(x+p+2,x+name,name_length) && x[p+2+name_length]=='>') {
            *end=p+name_length+3;
            return 0;
        }
    }
    PP_REFUSE("plist: unterminated element at %#zx",at);
}
static int pp_element_text(const struct pp_image *im,size_t at,size_t end,size_t *text,size_t *text_end) {
    const uint8_t *x=im->data;
    const uint8_t *gt=memchr(x+at,'>',end-at);
    PP_NEED(gt && gt[-1]!='/',"plist: expected text in the element at %#zx",at);
    *text=(size_t)(gt-x)+1;
    const uint8_t *lt=memchr(x+*text,'<',end-*text);
    PP_NEED(lt && (size_t)(lt-x)+1<end && lt[1]=='/',"plist: expected text in the element at %#zx",at);
    *text_end=(size_t)(lt-x);
    return 0;
}
static int pp_text_is(const struct pp_image *im,size_t text,size_t text_end,const char *s) {
    return text_end-text==strlen(s) && !memcmp(im->data+text,s,text_end-text);
}
static size_t pp_number_length(const struct pp_image *im,size_t at,size_t end) {
    size_t n=0;
    while(at+n<end && im->data[at+n]>='0' && im->data[at+n]<='9') n++;
    return n;
}
static void pp_join(char *out,const char *a,const uint8_t *digits,size_t n,const char *b) {
    size_t length=strlen(a);
    memcpy(out,a,length);
    memcpy(out+length,digits,n);
    memcpy(out+length+n,b,strlen(b)+1);
}

struct pp_entry { size_t key, name, name_end, value, value_end; };
/* 1 and advance, 0 at </dict>, -1 on anything else. */
static int pp_dict_next(const struct pp_image *im,const struct pp_kernel *kc,size_t *pos,struct pp_entry *e) {
    const uint8_t *x=im->data;
    while(*pos<kc->xml_end && (x[*pos]==' ' || x[*pos]=='\t' || x[*pos]=='\n' || x[*pos]=='\r'))
        (*pos)++;
    if(pp_at_string(im,kc,*pos,"</dict>")) return 0;
    PP_NEED(pp_at_string(im,kc,*pos,"<key>"),"plist: expected <key> at %#zx",*pos);
    e->key=*pos;
    e->name=*pos+5;
    const uint8_t *lt=memchr(x+e->name,'<',kc->xml_end-e->name);
    PP_NEED(lt,"plist: unterminated key at %#zx",*pos);
    e->name_end=(size_t)(lt-x);
    PP_NEED(pp_at_string(im,kc,e->name_end,"</key>"),"plist: unterminated key at %#zx",*pos);
    e->value=e->name_end+6;
    if(pp_element_end(im,kc,e->value,&e->value_end)) return -1;
    *pos=e->value_end;
    return 1;
}
static int pp_dict_get(const struct pp_image *im,const struct pp_kernel *kc,size_t dict,const char *key,
                       struct pp_entry *out) {
    size_t pos=dict+6,count=0;
    struct pp_entry e;
    int more;
    PP_NEED(pp_at_string(im,kc,dict,"<dict>"),"plist: expected <dict> at %#zx",dict);
    while((more=pp_dict_next(im,kc,&pos,&e))==1) {
        if(!pp_text_is(im,e.name,e.name_end,key)) continue;
        *out=e;
        count++;
    }
    if(more<0) return -1;
    PP_NEED(count==1,"plist: key %s appears %zu times in its dict",key,count);
    return 0;
}
static int pp_enclosing_dict(const struct pp_image *im,const struct pp_kernel *kc,size_t inside,size_t *dict) {
    size_t depth=0,p=inside,end;
    while(p-->kc->xml) {
        if(im->data[p]!='<') continue;
        if(pp_at_string(im,kc,p,"</dict>")) depth++;
        else if(pp_at_string(im,kc,p,"<dict>") && depth--==0) {
            if(pp_element_end(im,kc,p,&end)) return -1;
            PP_NEED(end>inside,"plist: dict at %#zx ends early",p);
            *dict=p;
            return 0;
        }
    }
    PP_REFUSE("plist: no dict encloses %#zx",inside);
}
static size_t pp_bundle_count(const struct pp_image *im,const struct pp_kernel *kc,const char *id,size_t *hit) {
    static const char prefix[]="<key>CFBundleIdentifier</key><string>";
    size_t count=0,length=strlen(id);
    for(size_t at=pp_find_string(im,kc->xml,kc->xml_end,prefix);at!=SIZE_MAX;
        at=pp_find_string(im,at,kc->xml_end,prefix)) {
        at+=sizeof(prefix)-1;
        if(kc->xml_end-at>=length+9 && !memcmp(im->data+at,id,length) &&
           !memcmp(im->data+at+length,"</string>",9)) {
            *hit=at;
            count++;
        }
    }
    return count;
}
static int pp_bundle_dict(const struct pp_image *im,const struct pp_kernel *kc,const char *id,size_t *dict) {
    size_t hit=0,count=pp_bundle_count(im,kc,id,&hit);
    PP_NEED(count==1,"%s appears %zu times in the prelink info",id,count);
    return pp_enclosing_dict(im,kc,hit,dict);
}
static int pp_dict_u32(const struct pp_image *im,const struct pp_kernel *kc,size_t dict,const char *key,uint32_t *value) {
    struct pp_entry e;
    size_t text,end;
    if(pp_dict_get(im,kc,dict,key,&e) || pp_element_text(im,e.value,e.value_end,&text,&end)) return -1;
    PP_NEED(end-text>2 && end-text<=10 && pp_at_string(im,kc,text,"0x"),"plist: %s is not a 32-bit hex number",key);
    for(*value=0,text+=2;text<end;text++) {
        int d=pp_hex(im->data[text]);
        PP_NEED(d>=0,"plist: %s is not a 32-bit hex number",key);
        *value=*value<<4|(unsigned)d;
    }
    return 0;
}
static int pp_locate_kext(const struct pp_image *im,const struct pp_kernel *kc,const char *id,
                          const char *what,struct pp_kext *k) {
    size_t dict,sections=0;
    struct pp_segment text;
    uint32_t addr=0,size=0,offset=0;
    if(pp_bundle_dict(im,kc,id,&dict) ||
       pp_dict_u32(im,kc,dict,"_PrelinkExecutableLoadAddr",&k->load) ||
       pp_dict_u32(im,kc,dict,"_PrelinkExecutableSize",&k->size))
        return -1;
    PP_NEED(k->load>=kc->prelink_va && (uint64_t)k->load-kc->prelink_va+k->size<=kc->prelink_mapped,
            "%s lies outside __PRELINK_TEXT",what);
    k->file=kc->prelink_file+(k->load-kc->prelink_va);
    if(pp_find_segment(im,k->file,k->file+k->size,"__TEXT",&text,&k->cmds_end)) return -1;
    PP_NEED(text.vmaddr==k->load && text.fileoff==0,"%s __TEXT is not at its load address",what);
    for(uint32_t i=0;i<text.nsects;i++) {
        const uint8_t *section=im->data+text.command+56+68*(size_t)i;
        if(memcmp(section,"__text\0\0\0\0\0\0\0\0\0\0",16)) continue;
        addr=read_le32(section+32);
        size=read_le32(section+36);
        offset=read_le32(section+40);
        sections++;
    }
    PP_NEED(sections==1,"%s has %zu __text sections",what,sections);
    PP_NEED(addr>=k->load && addr-k->load==offset && (uint64_t)offset+size<=k->size,
            "%s __text is not mapped one to one",what);
    k->text=k->file+offset;
    k->text_end=k->text+size;
    return 0;
}
/* LDR Rt,=value (16-bit literal load) whose word lies inside the kext. */
static int pp_literal(const struct pp_image *im,const struct pp_kext *k,size_t at,const char *what,
                      unsigned *rt,uint32_t *value) {
    uint16_t v=pp_hw(im,at);
    PP_NEED((v&0xf800)==0x4800,"%s: no literal load",what);
    uint32_t va=((pp_kext_va(k,at)+4)&~3u)+(v&0xffu)*4;
    PP_NEED(k->size>=4 && va>=k->load && va-k->load<=k->size-4,"%s: literal outside the kext",what);
    if(rt) *rt=v>>8&7u;
    *value=read_le32(im->data+k->file+(va-k->load));
    return 0;
}

/* "disk" (score 3) loses to IOFlashPartitionScheme (4); use an IOMatchCategory. */
static int pp_ftl_match_category(const struct pp_image *im,const struct pp_kernel *kc,const char *id,
                                 const char *ftl_class,const char *record) {
    static const char head[]="<key>IOMatchCategory</key><string>",tail[]="</string>";
    size_t ftl,pos,personality=0,count=0,text,text_end;
    struct pp_entry personalities,e,value;
    int more;
    if(pp_bundle_dict(im,kc,id,&ftl) ||
       pp_dict_get(im,kc,ftl,"IOKitPersonalities",&personalities))
        return -1;
    PP_NEED(pp_at_string(im,kc,personalities.value,"<dict>"),"%s IOKitPersonalities is not a dict",ftl_class);
    pos=personalities.value+6;
    while((more=pp_dict_next(im,kc,&pos,&e))==1) {
        if(!pp_at_string(im,kc,e.value,"<dict>")) continue;
        if(pp_dict_get(im,kc,e.value,"IOProviderClass",&value) ||
           pp_element_text(im,value.value,value.value_end,&text,&text_end))
            return -1;
        if(pp_text_is(im,text,text_end,"IOFlashStorageDevice")) {
            personality=e.value;
            count++;
        }
    }
    if(more<0) return -1;
    PP_NEED(count==1,"%zu %s personalities on IOFlashStorageDevice",count,ftl_class);
    if(pp_dict_get(im,kc,personality,"IOClass",&value) ||
       pp_element_text(im,value.value,value.value_end,&text,&text_end))
        return -1;
    PP_NEED(pp_text_is(im,text,text_end,ftl_class),"%s personality has another IOClass",ftl_class);
    size_t personality_end;
    if(pp_element_end(im,kc,personality,&personality_end)) return -1;
    PP_NEED(!pp_count_string(im,personality,personality_end,"<key>IOMatchCategory</key>",NULL),
            "%s personality already has IOMatchCategory (already patched?)",ftl_class);
    struct pp_entry match;
    if(pp_dict_get(im,kc,personality,"IONameMatch",&match)) return -1;

    /* "disk" by IDREF with one target, inline, or by an unreferenced ID. */
    size_t v=match.value,end=match.value_end,n;
    char needle[40];
    if(pp_at_string(im,kc,v,"<string IDREF=\"")) {
        size_t target;
        n=pp_number_length(im,v+15,end);
        PP_NEED(n && n<=16 && end==v+15+n+3 && pp_at_string(im,kc,v+15+n,"\"/>"),
                "IONameMatch reference is malformed");
        pp_join(needle,"<string ID=\"",im->data+v+15,n,"\">");
        PP_NEED(pp_count_string(im,kc->xml,kc->xml_end,needle,&target)==1,
                "IONameMatch reference does not have one target");
        PP_NEED(pp_at_string(im,kc,target+strlen(needle),"disk</string>"),"IONameMatch is not \"disk\"");
    } else {
        PP_NEED(pp_at_string(im,kc,v,"<string") && !pp_element_text(im,v,end,&text,&text_end) &&
                pp_text_is(im,text,text_end,"disk"),"IONameMatch is not \"disk\"");
        if(!pp_at_string(im,kc,v,"<string>")) {
            PP_NEED(pp_at_string(im,kc,v,"<string ID=\""),"IONameMatch string has other attributes");
            n=pp_number_length(im,v+12,end);
            PP_NEED(n && n<=16 && text==v+12+n+2 && pp_at_string(im,kc,v+12+n,"\">"),
                    "IONameMatch string has other attributes");
            pp_join(needle,"IDREF=\"",im->data+v+12,n,"\"");
            PP_NEED(!pp_count_string(im,kc->xml,kc->xml_end,needle,NULL),"IONameMatch value is referenced elsewhere");
        }
    }
    size_t length=match.value_end-match.key,fixed=sizeof(head)-1+sizeof(tail)-1;
    PP_NEED(match.value==match.key+strlen("<key>IONameMatch</key>") && length>fixed,
            "IONameMatch entry is %zu bytes, too short for a same-length category",length);
    uint8_t *out=im->data+match.key;
    memcpy(out,head,sizeof(head)-1);
    memset(out+sizeof(head)-1,'A',length-fixed);
    memcpy(out+length-(sizeof(tail)-1),tail,sizeof(tail)-1);
    return pp_record(record,match.key,length,1);
}

/* Patch every PPN FTL present; at least one must be. */
static int pp_ppn_ftl_match_categories(const struct pp_image *im,const struct pp_kernel *kc) {
    static const struct { const char *id, *ftl_class, *record; } ftls[]={
        {"com.apple.driver.AppleSwissPPNFTL","AppleSwissPPNFTL","AppleSwissPPNFTL IOMatchCategory"},
        {"com.apple.driver.ApplePPNFTL","ApplePPNFTL","ApplePPNFTL IOMatchCategory"},
    };
    size_t present=0,hit;
    char quoted[64];
    for(size_t i=0;i<sizeof(ftls)/sizeof(*ftls);i++) {
        size_t count=pp_bundle_count(im,kc,ftls[i].id,&hit);
        if(!count) {
            snprintf(quoted,sizeof(quoted),">%s<",ftls[i].id);
            PP_NEED(!pp_count_string(im,kc->xml,kc->xml_end,quoted,NULL),
                    "%s is in the prelink info, but not as a kext's CFBundleIdentifier",ftls[i].id);
            continue;
        }
        if(pp_ftl_match_category(im,kc,ftls[i].id,ftls[i].ftl_class,ftls[i].record)) return -1;
        present++;
    }
    PP_NEED(present,"no PPN FTL (AppleSwissPPNFTL or ApplePPNFTL) in the prelink info");
    return 0;
}

/* `hook` is the site's offset in the match. */
enum { PP_MAJOR_CHECK, PP_BANK_GETTER, PP_MAP_INDEX, PP_MAP_INDEX_FUNC, PP_MAP_COUNT, PP_MAP_CE,
       PP_GET_ENTRY, PP_MAP_OFFSETS, PP_SUBST_TABLE, PP_MAP_BLOCK, PP_PATTERNS };
static const struct { const char *what, *text; size_t hook; } pp_patterns[PP_PATTERNS]={
    [PP_MAJOR_CHECK]={"PTAB major check",
        "7a4c f811 0f08 ea40 2404 78c8 7889 ea41 2000 ea44 4200 2401 b102/fd07 2400",24},
    /* Includes the previous function's tail; an identical getter exists elsewhere. */
    [PP_BANK_GETTER]={"partition bank count getter","fb00 2001 bd80 6800/f83f 4770",6},
    [PP_MAP_INDEX]={"map index multiplier",
        "eb08 0086 f8d8 1000/f000 f8d0 0000/f000 4428 fb01 0004 b002 f85d 8b04 bdf0",4},
    [PP_MAP_INDEX_FUNC]={"map index function",
        "b5f0 af03 f84d 8d04 b082 4680 68b8 461c 4615 460e b100/fd07",0},
    [PP_MAP_COUNT]={"map count per partition",
        "4a00/ff00 4628 4621 682e/f83f 4790 7a41 f810 2f08 ea42 2101 "
        "78c2 7880 ea40 2002 ea41 4000 4370 bdf0",6},
    [PP_MAP_CE]={"mapNandCE bank bound",
        "b5f0 af03 f84d 8d04 b082 f8d0 c000/f000 4614 460d 4594 d900/ff00",10},
    [PP_GET_ENTRY]={"PTAB getEntry",
        "b580 466f 2900/ff00 d800/ff00 f8d0 0000/f000 b100/fd07 eb00 0001/8fff f100/fbff 0000/8f00 bd80",0},
    [PP_MAP_OFFSETS]={"map offsets init",
        "b5f0 af03 e92d 0500 4604 4800/ff00 4900/ff00 f06f 057f 4a00/ff00 4790 "
        "4e00/ff00 2000 4680 f8c4 0000/f000 eb04 0a05 4641 f108 0801 "
        "f8ca 0000/f000 4620 47b0 f8ca 0000/f000 f8d4 1000/f000 3504 4408 "
        "f8c4 0000/f000 d100/ff00 2000 4900/ff00 4788",0},
    [PP_SUBST_TABLE]={"substitution table setup",
        "b5b0 4604 af02 f8d4 0000/f000 4900/ff00 00c5 4628 4788 "
        "f8c4 0000/f000 2800 d000/ff00 4629 4a00/ff00 4790",0},
    [PP_MAP_BLOCK]={"mapNandBlock",
        "b5f0 af03 f84d 8d04 b082 461c 4b00/ff00 4615 460e 4680 4798 7a41 f810 2f08",0},
};
#define PP_DEVICE_THUNK "6d82 6f01 4610 4a01 4710 bf00"
#define PP_MAX_THUNKS 16
#define PP_PUSH_FRAME "b5f0 af03"

struct pp_ioflash {
    uint32_t site[PP_PATTERNS];
    uint32_t cave;
    unsigned major_reg, result_reg;
    uint32_t major_ok;
    unsigned banks;
    unsigned ptab, max_index, entry_shift, entry_base;
    unsigned mi_scheme, mi_part, mi_keep, mi_width;
    unsigned mc_entry, mc_scheme, mc_part, mc_width;
    unsigned ce_width;
};
static int pp_in_kernel_text(const struct pp_kernel *kc,uint32_t va) {
    return va>=kc->text_va && va-kc->text_va<kc->text_vmsize;
}

static int pp_ioflash_analyse(const struct pp_image *im,const struct pp_kernel *kc,const struct pp_kext *k,
                              struct pp_ioflash *s) {
    const uint8_t *image=im->data;
    size_t hit[PP_PATTERNS],thunks[PP_MAX_THUNKS],count;
    uint32_t value;

    /* A stale LC_UUID copy follows the load commands. */
    size_t cave=k->file+((k->cmds_end+0xff)&~(size_t)0xff);
    PP_NEED(cave<=k->text && k->text-cave>=PP_MAJOR_STUB_SIZE+PP_HELPER_SIZE,
            "no room for the code before IOFlashStorage __text");
    PP_NEED(pp_all_zero(image+cave,PP_MAJOR_STUB_SIZE+PP_HELPER_SIZE),
            "IOFlashStorage code cave is not empty (already patched?)");
    PP_NEED(pp_all_zero(image+cave,k->text-cave),"IOFlashStorage header padding is not all zero");
    s->cave=pp_kext_va(k,cave);

    for(int i=0;i<PP_PATTERNS;i++) {
        if(pp_find_once(im,k->text,k->text_end,pp_patterns[i].what,pp_patterns[i].text,&hit[i])) return -1;
        hit[i]+=pp_patterns[i].hook;
        s->site[i]=pp_kext_va(k,hit[i]);
    }

    size_t g=hit[PP_GET_ENTRY];
    struct pp_mem ptab=pp_decode_ldr_w(im,g+8);
    unsigned base=pp_decode_imm12(im,g+18);
    s->max_index=pp_hw(im,g+4)&0xffu;
    s->ptab=ptab.imm;
    PP_NEED(ptab.rt==0 && ptab.rn==0,"getEntry: PTAB load is not R0,[R0]");
    s->entry_shift=pp_decode_add_lsl(im,g+14).shift;
    PP_NEED(base>>10 || !(base>>8&3),"getEntry: unexpected entry base immediate");
    s->entry_base=pp_decode_modified_imm(im,g+18);
    PP_NEED(s->max_index<0xff && s->entry_base+PP_ENTRY_FLAGS<0x1000,
            "getEntry: index bound or entry base out of range");

    size_t m=hit[PP_MAJOR_CHECK];
    s->major_reg=pp_hw(im,m)&7u;
    s->major_ok=pp_kext_va(k,pp_cbz_target(im,m));
    s->result_reg=pp_hw(im,m+2)>>8&7u;
    PP_NEED((pp_hw(im,m+2)&0xf8ff)==0x2000 && pp_hw(im,m-2)==(0x2001|s->result_reg<<8),
            "major check: expected MOVS Rd,#1; CBZ; MOVS Rd,#0");
    PP_NEED(s->major_ok==s->site[PP_MAJOR_CHECK]+16 && m+18<=k->text_end &&
            pp_hw(im,m+16)==(0x4600|s->result_reg<<3),"major check: CBZ target is not the shared exit");

    /* Exactly one partition-device thunk tail-calls the bank getter. */
    struct pp_mem getter=pp_decode_ldr(im,hit[PP_BANK_GETTER]);
    struct pp_pattern thunk;
    s->banks=getter.imm;
    PP_NEED(getter.rt==0 && getter.rn==0,"bank getter is not LDR R0,[R0,#imm]");
    if(pp_compile(PP_DEVICE_THUNK,&thunk)) return -1;
    count=pp_find_pattern(im,k->text,k->text_end,&thunk,thunks,PP_MAX_THUNKS);
    PP_NEED(count<=PP_MAX_THUNKS,"too many partition-device thunks");
    size_t users=0;
    for(size_t i=0;i<count;i++)
        users+=thunks[i]+16<=k->text_end && read_le32(image+thunks[i]+12)==(s->site[PP_BANK_GETTER]|1);
    PP_NEED(users==1,"%zu partition-device thunks call the bank getter",users);

    size_t mi=hit[PP_MAP_INDEX];
    struct pp_add_lsl slot=pp_decode_add_lsl(im,mi-4);
    struct pp_mem width=pp_decode_ldr_w(im,mi);
    s->mi_scheme=slot.rn;
    s->mi_keep=slot.rd;
    s->mi_part=slot.rm;
    s->mi_width=width.rt;
    PP_NEED(width.rn==s->mi_scheme && width.imm==s->banks,"map index: LDR.W base or offset disagree");
    PP_NEED(s->mi_keep<8 && s->mi_keep!=s->mi_width,"map index: kept register unusable");
    PP_NEED(pp_cbz_target(im,hit[PP_MAP_INDEX_FUNC]+20)+4==mi,"map index: function CBZ does not reach the site");

    size_t mc=hit[PP_MAP_COUNT];
    if(pp_literal(im,k,mc-6,"map count",&s->mc_entry,&value)) return -1;
    PP_NEED(value==(s->site[PP_GET_ENTRY]|1),"map count: literal is not getEntry");
    unsigned arg0=pp_hw(im,mc-4),arg1=pp_hw(im,mc-2);
    s->mc_scheme=pp_rm_hi(arg0);
    s->mc_part=pp_rm_hi(arg1);
    PP_NEED(pp_rdn_hi(arg0)==0 && pp_rdn_hi(arg1)==1,"map count: arguments are not R0/R1");
    struct pp_mem load=pp_decode_ldr(im,mc);
    s->mc_width=load.rt;
    PP_NEED(load.rn==s->mc_scheme && load.imm==s->banks,"map count: LDR base or offset disagree");
    PP_NEED(pp_hw(im,mc+2)==0x4780+(s->mc_entry<<3) && pp_hw(im,mc+26)==0x4340+(s->mc_width<<3),
            "map count: BLX or MULS registers disagree");

    size_t ce=hit[PP_MAP_CE];
    struct pp_mem bound=pp_decode_ldr_w(im,ce);
    s->ce_width=bound.rt;
    PP_NEED(bound.imm==s->banks && bound.rn==0,"mapNandCE: LDR.W base or offset disagree");
    PP_NEED(pp_rm_hi(pp_hw(im,ce+6))==1,"mapNandCE: partition is not in R1");
    unsigned compare=pp_hw(im,ce+8);
    PP_NEED((compare&0xff00)==0x4500 && pp_rdn_hi(compare)==s->ce_width,"mapNandCE: CMP does not use the width");
    PP_NEED(ce+0xc2<=k->text_end,"mapNandCE: function runs past __text");
    size_t ptab_uses=0;
    for(size_t o=ce;o<ce+0xc0;o+=2)
        ptab_uses+=(pp_hw(im,o)&0xfff0)==0xf8d0 && (pp_hw(im,o+2)&0xfff)==s->ptab;
    PP_NEED(ptab_uses==1,"mapNandCE: PTAB offset not confirmed");

    size_t oob=pp_bcond_target(im,ce+10);
    uint32_t log_b;
    PP_NEED((pp_hw(im,ce+10)&0xff00)==0xd900 && oob>=k->text && oob+14<=k->text_end,
            "mapNandCE: out-of-range block not found at the BLS target");
    if(pp_expect_at(im,oob,"mapNandCE out-of-range block","4621 f04f 34ff 4800/ff00 462a 4b00/ff00 4798") ||
       pp_literal(im,k,oob+10,"mapNandCE log",NULL,&log_b))
        return -1;

    size_t mo=hit[PP_MAP_OFFSETS];
    uint32_t log_a,debug_flag;
    if(pp_literal(im,k,mo+18,"map offsets log",NULL,&log_a) ||
       pp_literal(im,k,mo+22,"map offsets callee",NULL,&value) ||
       pp_literal(im,k,mo+pp_pattern_length(pp_patterns[PP_MAP_OFFSETS].text)-4,"map offsets debug flag",NULL,
                  &debug_flag))
        return -1;
    uint32_t callee=value&~1u;
    PP_NEED((value&1) && callee>=k->load && callee-k->load<=k->size-4 &&
            callee<s->site[PP_MAP_COUNT] && s->site[PP_MAP_COUNT]<callee+0x80,
            "map offsets: callee is not the function holding the map count site");
    if(pp_expect_at(im,k->file+(callee-k->load),"map offsets callee prologue",PP_PUSH_FRAME)) return -1;
    PP_NEED(pp_hw(im,mo+28)==0xf8c4,"map offsets: expected STR.W R0,[R4,#total]");
    unsigned total=pp_decode_ldr_w(im,mo+28).imm;

    size_t st=hit[PP_SUBST_TABLE];
    uint32_t alloc_fn,clear_fn;
    PP_NEED(pp_decode_ldr_w(im,st+6).imm==total,"substitution table: total offset disagrees with map offsets");
    PP_NEED(pp_hw(im,st+18)==0xf8c4,"substitution table: expected STR.W R0,[R4,#table]");
    if(pp_literal(im,k,st+10,"substitution table IOMalloc",NULL,&alloc_fn) ||
       pp_literal(im,k,st+28,"substitution table bzero",NULL,&clear_fn))
        return -1;

    if(pp_literal(im,k,hit[PP_MAP_BLOCK]+12,"mapNandBlock",NULL,&value)) return -1;
    PP_NEED(value==(s->site[PP_GET_ENTRY]|1),"mapNandBlock: literal is not getEntry");

    PP_NEED(pp_in_kernel_text(kc,alloc_fn&~1u) && pp_in_kernel_text(kc,clear_fn&~1u) &&
            pp_in_kernel_text(kc,log_a&~1u) && pp_in_kernel_text(kc,log_b&~1u) &&
            pp_in_kernel_text(kc,debug_flag&~1u),"IOFlashStorage callees are not in the kernel __TEXT");
    return 0;
}

/* Reached by B.W in place of CBZ Rmajor,ok; MOVS Rresult,#0. */
static void pp_emit_major_stub(struct pp_code *c,const struct pp_ioflash *s) {
    uint32_t bad=pp_here(c)+8,error=s->site[PP_MAJOR_CHECK]+4;
    pp_cmp(c,s->major_reg,PP_MAX_MAJOR+1);
    pp_bcond(c,PP_CS,bad);
    pp_b_w(c,s->major_ok);
    pp_movs(c,s->result_reg,0);
    pp_b_w(c,error);
    pp_nop(c);
}

struct pp_helper { uint32_t pool_width, map_index_width, map_count_width, map_ce_width; };
static void pp_emit_helper(struct pp_code *c,const struct pp_ioflash *s,struct pp_helper *h) {
    /* pool_width(R0=scheme, R1=partition): a pool entry's own width, else the bank count. */
    uint32_t global=pp_here(c)+0x24;
    h->pool_width=pp_here(c);
    pp_ldr_w(c,2,0,s->ptab);
    pp_cbz(c,2,global);
    pp_cmp(c,1,s->max_index+1);
    pp_bcond(c,PP_CS,global);
    pp_add_w_lsl(c,2,2,1,s->entry_shift);
    pp_ldr_w(c,3,2,s->entry_base+PP_ENTRY_FLAGS);
    pp_tst_w(c,3,PP_FLAG_SLICE);
    pp_bcond(c,PP_NE,global);
    pp_tst_w(c,3,PP_FLAG_POOL);
    pp_bcond(c,PP_EQ,global);
    pp_ldr_w(c,0,2,s->entry_base+PP_ENTRY_WIDTH);
    pp_bx(c,PP_LR);
    pp_ldr(c,0,0,s->banks);
    pp_bx(c,PP_LR);

    h->map_index_width=pp_here(c);
    pp_push(c,PP_R(s->mi_keep));
    pp_mov(c,0,s->mi_scheme);
    pp_mov(c,1,s->mi_part);
    pp_bl(c,h->pool_width);
    pp_mov(c,s->mi_width,0);
    pp_pop(c,PP_R(s->mi_keep));

    /* Replaces LDR Rwidth; BLX Rentry: restores R0/R1 and tail-calls getEntry. */
    h->map_count_width=pp_here(c);
    pp_push(c,PP_R(s->mc_entry));
    pp_bl(c,h->pool_width);
    pp_mov(c,s->mc_width,0);
    pp_mov(c,0,s->mc_scheme);
    pp_mov(c,1,s->mc_part);
    pp_pop_w_lr(c,PP_R(s->mc_entry));
    pp_bx(c,s->mc_entry);

    h->map_ce_width=pp_here(c);
    pp_push(c,PP_R(0)|PP_R(1)|PP_R(2)|PP_R(3));
    pp_bl(c,h->pool_width);
    pp_mov(c,s->ce_width,0);
    pp_pop(c,PP_R(0)|PP_R(1)|PP_R(2)|PP_R(3));
}

static int pp_patch_ioflash(const struct pp_image *im,const struct pp_kernel *kc) {
    struct pp_kext k;
    struct pp_ioflash s;
    struct pp_helper h;
    struct pp_code edits[6],*c;
    size_t n=0;
    if(pp_locate_kext(im,kc,"com.apple.iokit.IOFlashStorage","IOFlashStorage",&k) ||
       pp_ioflash_analyse(im,kc,&k,&s))
        return -1;
    c=pp_edit(edits,&n,"IOFlashStorage PTAB pool helper",s.cave);
    pp_emit_major_stub(c,&s);
    pp_emit_helper(c,&s,&h);
    PP_NEED(c->length==PP_MAJOR_STUB_SIZE+PP_HELPER_SIZE,"internal error: helper size");
    pp_b_w(pp_edit(edits,&n,"IOFlashStorage PTAB major check",s.site[PP_MAJOR_CHECK]),s.cave);
    pp_b_w(pp_edit(edits,&n,"IOFlashStorage bank getter",s.site[PP_BANK_GETTER]),h.pool_width);
    pp_bl(pp_edit(edits,&n,"IOFlashStorage map index width",s.site[PP_MAP_INDEX]),h.map_index_width);
    pp_bl(pp_edit(edits,&n,"IOFlashStorage map count width",s.site[PP_MAP_COUNT]),h.map_count_width);
    pp_bl(pp_edit(edits,&n,"IOFlashStorage mapNandCE width",s.site[PP_MAP_CE]),h.map_ce_width);
    return pp_apply_edits(im,edits,n,k.load-(uint32_t)k.file);
}

/* Bound byte differs: 0x2d8 in 49.9, 0x2dc in 49.11. */
#define PP_LOOP19 "2013 19a9 f8cb 0000 4628 9a02 3634 f8cb a010 f10a 0a01 f8cb 4018 47c0 f5b6 7f00/ff00 d1e5"
#define PP_LOOP19_BOUND 30
#define PP_RESET_PROLOGUE "b5f0 af03 e92d 0d00 b083 460c 4605"
#define PP_RESET_EPILOGUE "e8bd 0d00 bdf0"
#define PP_ID_BUFFER_LOAD "f8d5"

static int pp_patch_iopfmi(const struct pp_image *im,const struct pp_kernel *kc) {
    const uint8_t *image=im->data;
    struct pp_kext k;
    struct pp_pattern prologue,epilogue;
    struct pp_code edits[4],*c;
    size_t loop,start=0,tail,found=0,n=0;
    if(pp_locate_kext(im,kc,"com.apple.driver.AppleIOPFMI","AppleIOPFMI",&k)) return -1;
    if(pp_find_once(im,k.text,k.text_end,"AppleIOPFMI command-19 loop",PP_LOOP19,&loop)) return -1;
    uint8_t bound=image[loop+PP_LOOP19_BOUND];
    PP_NEED(bound==0x36 || bound==0x37,"AppleIOPFMI command-19 loop has an unexpected bound");

    if(pp_compile(PP_RESET_PROLOGUE,&prologue) || pp_compile(PP_RESET_EPILOGUE,&epilogue)) return -1;
    size_t from=loop-k.text>0x400?loop-0x400:k.text;
    for(size_t at=from+(from&1);at+2*prologue.length<=loop;at+=2)
        if(pp_pattern_at(im,at,&prologue)) { start=at;found=1; }
    PP_NEED(found,"AppleIOPFMI reset-all prologue not found");
    size_t after=loop+pp_pattern_length(PP_LOOP19),limit=k.text_end-after>0x80?after+0x80:k.text_end;
    PP_NEED(pp_find_pattern(im,after,limit,&epilogue,&tail,1)>=1,"AppleIOPFMI reset-all epilogue not found");
    size_t end=tail+2*epilogue.length,pool=(end+3)&~(size_t)3;
    PP_NEED(pool<=k.text_end && k.text_end-pool>=13*4,"AppleIOPFMI literal pool runs past __text");
    if(pp_expect_at(im,start+0x12,"AppleIOPFMI ID-buffer load",PP_ID_BUFFER_LOAD)) return -1;

    /* Every literal load of `send` must use the pool words at +4, +0x14 and +0x28. */
    size_t send_slot=0,send_load=0,wide=0;
    for(size_t at=start;at<end;at+=2) {
        uint16_t first=pp_hw(im,at);
        if(first==0xf8df && (pp_hw(im,at+2)>>12)==8) {
            send_slot=((at+4)&~(size_t)3)+(pp_hw(im,at+2)&0xfffu);
            send_load=at;
            wide++;
        }
        if((first&0xe000)==0xe000 && (first&0x1800)) at+=2;
    }
    PP_NEED(wide==1 && send_load<loop && send_slot<=k.text_end-4,
            "expected one LDR.W R8 before the command-19 loop");
    uint32_t send=read_le32(image+send_slot),base=k.load-(uint32_t)k.file;
    size_t send_file=(send&~1u)-base;
    PP_NEED((send&1) && send_file>=k.text && send_file<start,
            "the command-19 loop does not call the send routine (already patched?)");
    if(pp_expect_at(im,send_file,"AppleIOPFMI send routine",PP_PUSH_FRAME)) return -1;

    const size_t slots[3]={pool+4,pool+0x14,pool+0x28};
    unsigned seen=0;
    for(size_t at=start;at<end;at+=2) {
        uint16_t first=pp_hw(im,at);
        size_t slot=SIZE_MAX;
        if((first&0xf800)==0x4800) slot=((at+4)&~(size_t)3)+(first&0xffu)*4;
        else if(first==0xf8df) slot=((at+4)&~(size_t)3)+(pp_hw(im,at+2)&0xfffu);
        if((first&0xe000)==0xe000 && (first&0x1800)) at+=2;
        if(slot==SIZE_MAX) continue;
        PP_NEED(slot<=k.text_end-4,"AppleIOPFMI literal outside __text");
        if(read_le32(image+slot)!=send) continue;
        unsigned which=slot==slots[0]?1:slot==slots[1]?2:slot==slots[2]?4:0;
        PP_NEED(which,"send pointers are not where the two known driver versions keep them");
        seen|=which;
    }
    PP_NEED(seen==7 && send_slot==slots[2],"the reset-all routine does not use the three send pointers");
    const uint8_t *w=image+pool;
    PP_NEED(read_le32(w)==read_le32(w+16) && read_le32(w)==read_le32(w+36) && read_le32(w+8)==read_le32(w+48),
            "AppleIOPFMI literal pool layout differs");

    size_t used=k.text;
    while(used>k.file+k.cmds_end && !image[used-1]) used--;
    size_t cave=k.file+((used-k.file+0xff)&~(size_t)0xff);
    PP_NEED(cave<=k.text && k.text-cave>=0x100 && pp_all_zero(image+cave,0x100),
            "no empty space in the AppleIOPFMI header");

    /* send(R0, R1=bus with its valid-CE mask at +4, R2=command context). */
    c=pp_edit(edits,&n,"AppleIOPFMI empty-bus skip",pp_kext_va(&k,cave));
    uint32_t skip_last=pp_here(c),do_send=skip_last+16;
    /* R11 is read afterwards; a skipped last bus falls back to bus 0's status. */
    pp_ldr(c,3,1,4);
    pp_cbnz(c,3,do_send);
    pp_ldr_w(c,11,2,0x54);
    pp_bx(c,PP_LR);
    uint32_t skip=pp_here(c);
    pp_ldr(c,3,1,4);
    pp_cbnz(c,3,do_send);
    pp_bx(c,PP_LR);
    pp_b_w(c,send&~1u);

    pp_word(pp_edit(edits,&n,"AppleIOPFMI command 2 send pointer",pp_kext_va(&k,slots[0])),skip|1);
    pp_word(pp_edit(edits,&n,"AppleIOPFMI command 20 send pointer",pp_kext_va(&k,slots[1])),skip|1);
    pp_word(pp_edit(edits,&n,"AppleIOPFMI command 19 send pointer",pp_kext_va(&k,slots[2])),skip_last|1);
    return pp_apply_edits(im,edits,n,base);
}

static int pp_patch_kernel(const struct pp_image *im) {
    struct pp_kernel context,*kc=&context;
    struct pp_segment text,prelink,info;
    if(pp_find_segment(im,0,im->size,"__TEXT",&text,NULL) ||
       pp_find_segment(im,0,im->size,"__PRELINK_TEXT",&prelink,NULL) ||
       pp_find_segment(im,0,im->size,"__PRELINK_INFO",&info,NULL))
        return -1;
    kc->text_va=text.vmaddr;
    kc->text_vmsize=text.vmsize;
    kc->prelink_va=prelink.vmaddr;
    kc->prelink_file=prelink.fileoff;
    kc->prelink_mapped=prelink.vmsize<prelink.filesize?prelink.vmsize:prelink.filesize;
    PP_NEED(pp_count_string(im,text.fileoff,text.fileoff+(size_t)text.filesize,"Darwin Kernel Version 11.",NULL),
            "not an iOS 5 kernel (no Darwin 11 version string)");
    kc->xml=info.fileoff;
    const uint8_t *nul=memchr(im->data+info.fileoff,0,info.filesize);
    kc->xml_end=nul?(size_t)(nul-im->data):info.fileoff+(size_t)info.filesize;
    return pp_patch_ioflash(im,kc) || pp_ppn_ftl_match_categories(im,kc) || pp_patch_iopfmi(im,kc)?-1:0;
}

static int wk_ppn_pools(struct wk_image *wim) {
    if(wim->xnu!=1878) { kp_absent("This patch targets iOS 5 kernels");return 0; }
    uint8_t *copy=malloc(wim->len);
    if(!copy) return kp_unsupported("Out of memory");
    memcpy(copy,wim->b,wim->len);
    struct pp_image im={copy,wim->len};
    pp_nrecords=0;pp_err[0]=0;
    if(pp_patch_kernel(&im)) {
        free(copy);
        return kp_unsupported(pp_err[0]?pp_err:"Unexpected kernelcache");
    }
    for(size_t i=0;i<pp_nrecords;i++) {
        const struct pp_record *r=&pp_records[i];
        for(size_t done=0;done<r->size;) {
            size_t n=r->size-done>32?32:r->size-done;
            if(kp_add(r->off+done,wk_va(wim,r->off+done),copy+r->off+done,n,r->name,r->data)) {
                free(copy);return -1;
            }
            done+=n;
        }
    }
    free(copy);
    return 0;
}
