#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static uint32_t read_le32(const unsigned char *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint32_t read_be32(const unsigned char *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8 | p[3];
}

#include "nvram.h"

/* Discover ARM32 kernel policy and kext paths from Mach-O metadata and code. */
#define WK_MAX_MAPS 32
#define WK_MAX_MODULES 256
struct wk_range { size_t start, end; };
struct wk_map { uint32_t va, size; size_t off; };
struct wk_module { struct wk_range text, strings; size_t header; };
struct wk_image {
    unsigned char *b; size_t len;
    struct wk_map maps[WK_MAX_MAPS]; size_t nmaps;
    struct wk_module modules[WK_MAX_MODULES]; size_t nmodules;
    struct wk_range prelink;
    uint32_t symoff, nsyms, stroff, strsize;
    unsigned xnu, subtype;
};
static uint16_t wk_u16(const struct wk_image *im, size_t off) {
    return (uint16_t)(im->b[off] | (unsigned)im->b[off+1] << 8);
}
static size_t wk_off(const struct wk_image *im, uint32_t va) {
    for (size_t i=0;i<im->nmaps;i++)
        if (va>=im->maps[i].va && (uint64_t)va-im->maps[i].va<im->maps[i].size)
            return im->maps[i].off+(va-im->maps[i].va);
    return SIZE_MAX;
}
static uint32_t wk_va(const struct wk_image *im, size_t off) {
    for (size_t i=0;i<im->nmaps;i++)
        if (off>=im->maps[i].off && off-im->maps[i].off<im->maps[i].size)
            return im->maps[i].va+(uint32_t)(off-im->maps[i].off);
    return 0;
}
static int wk_in(struct wk_range r,size_t off,size_t size) {
    return off>=r.start && off<r.end && size<=r.end-off;
}
static size_t wk_width(const struct wk_image *im,size_t off) {
    return (wk_u16(im,off)&0xf800)>=0xe800 ? 4 : 2;
}
static int32_t wk_signed(uint32_t n,unsigned bits) {
    return (int32_t)(n | ((n & (UINT32_C(1)<<(bits-1))) ? ~((UINT32_C(1)<<bits)-1) : 0));
}
/* kind: 1 conditional, 2 unconditional, 3 call. */
static size_t wk_branch(const struct wk_image *im,size_t p,int *kind) {
    *kind=0;
    if (p>im->len || im->len-p<2) return SIZE_MAX;
    uint16_t a=wk_u16(im,p); uint32_t pc=wk_va(im,p)+4; int32_t d=0;
    if ((a&0xf800)==0xe000) { *kind=2; d=wk_signed((a&0x7ff)<<1,12); }
    else if ((a&0xf000)==0xd000 && (a&0xf00)<0xe00) {
        *kind=1; d=wk_signed((a&255)<<1,9);
    } else if ((a&0xf500)==0xb100) {
        *kind=1; d=(int32_t)(((a>>3)&31)*2+((a>>9)&1)*64);
    } else if ((a&0xf800)==0xf000 && im->len-p>=4) {
        uint16_t b=wk_u16(im,p+2); unsigned s=(a>>10)&1,j1=(b>>13)&1,j2=(b>>11)&1;
        if ((b&0xd000)==0xd000 || (b&0xd000)==0x9000) {
            *kind=(b&0xd000)==0xd000 ? 3 : 2;
            d=wk_signed(s<<24|(!(j1^s))<<23|(!(j2^s))<<22|(a&1023)<<12|(b&2047)<<1,25);
        } else if ((b&0xd000)==0x8000 && ((a>>6)&15)<14) {
            *kind=1; d=wk_signed(s<<20|j2<<19|j1<<18|(a&63)<<12|(b&2047)<<1,21);
        }
    }
    return *kind ? wk_off(im,pc+(uint32_t)d) : SIZE_MAX;
}
static int wk_header(struct wk_image *im,size_t off,int top) {
    if (off>im->len || im->len-off<28 || read_le32(im->b+off)!=0xfeedface ||
        read_le32(im->b+off+4)!=12) return 0;
    unsigned subtype=read_le32(im->b+off+8)&0xffffff;
    if(top && subtype!=6 && subtype!=9 && subtype!=11 && subtype!=12) return 0;
    uint32_t n=read_le32(im->b+off+16),z=read_le32(im->b+off+20);
    if (!n || n>128 || z>im->len-off-28 || n>z/8) return 0;
    size_t p=off+28,end=p+z;
    struct wk_module module={{0,0},{0,0},off};
    for (uint32_t i=0;i<n;i++) {
        if (end-p<8) return 0;
        uint32_t cmd=read_le32(im->b+p),size=read_le32(im->b+p+4);
        if (size<8 || size>end-p) return 0;
        if (cmd==1) {
            if (size<56) return 0;
            uint32_t va=read_le32(im->b+p+24),fo=read_le32(im->b+p+32),fs=read_le32(im->b+p+36);
            uint32_t ns=read_le32(im->b+p+48);
            if (ns>(size-56)/68) return 0;
            if (top && fs) {
                if (fo>im->len || fs>im->len-fo || im->nmaps==WK_MAX_MAPS || (uint64_t)va+fs>UINT64_C(0x100000000)) return 0;
                im->maps[im->nmaps++]=(struct wk_map){va,fs,fo};
            }
        } else if (top && cmd==2) {
            if (size<24) return 0;
            im->symoff=read_le32(im->b+p+8); im->nsyms=read_le32(im->b+p+12);
            im->stroff=read_le32(im->b+p+16); im->strsize=read_le32(im->b+p+20);
            if (im->symoff>im->len || im->nsyms>(im->len-im->symoff)/12 ||
                im->stroff>im->len || im->strsize>im->len-im->stroff) return 0;
        }
        p+=size;
    }
    if (p!=end) return 0;
    p=off+28;
    for (uint32_t i=0;i<n;i++) {
        uint32_t cmd=read_le32(im->b+p),size=read_le32(im->b+p+4);
        if (cmd==1) for (uint32_t j=0;j<read_le32(im->b+p+48);j++) {
            size_t q=p+56+j*68; uint32_t va=read_le32(im->b+q+32),length=read_le32(im->b+q+36);
            size_t at=wk_off(im,va);
            if (!length || at==SIZE_MAX || length>im->len-at) continue;
            size_t last=wk_off(im,va+length-1);
            /* Overlapping VM maps can make a section's backing range ambiguous. */
            if((uint64_t)va+length>UINT64_C(0x100000000) || last!=at+length-1) continue;
            if (!memcmp(im->b+q,"__text\0",7) && !memcmp(im->b+q+16,"__TEXT\0",7)) module.text=(struct wk_range){at,at+length};
            if (top && !memcmp(im->b+q,"__text\0",7) && !memcmp(im->b+q+16,"__PRELINK",9))
                im->prelink=(struct wk_range){at,at+length};
            if (!memcmp(im->b+q,"__cstring\0",10) && !memcmp(im->b+q+16,"__TEXT\0",7)) module.strings=(struct wk_range){at,at+length};
        }
        p+=size;
    }
    if (module.text.end && im->nmodules<WK_MAX_MODULES) im->modules[im->nmodules++]=module;
    return 1;
}
static int wk_open(struct wk_image *im,unsigned char *b,size_t len) {
    if(!im || !b) return -1;
    memset(im,0,sizeof(*im)); im->b=b; im->len=len;
    if (len<28 || read_le32(b+12)!=2 || !wk_header(im,0,1) || !im->nmodules) return -1;
    im->subtype=read_le32(b+8)&0xffffff;
    const unsigned char *v=memmem(b,len,"root:xnu-",9);size_t prefix=9;
    if(!v) { v=memmem(b,len,"root:xnu_development-",21);prefix=21; }
    if(v) for(size_t p=(size_t)(v-b)+prefix;p<len && b[p]>='0' && b[p]<='9';p++) {
        if(im->xnu>(UINT32_MAX-9)/10) return -1;
        im->xnu=im->xnu*10+b[p]-'0';
    }
    if(!im->xnu) return -1;
    for (size_t p=28;p+28<=len;p+=4)
        if (read_le32(b+p)==0xfeedface && (read_le32(b+p+12)==11 || read_le32(b+p+12)==1))
            (void)wk_header(im,p,0);
    return 0;
}
static size_t wk_symbol(const struct wk_image *im,const char *name) {
    if(kp_ignore_symbols) return SIZE_MAX;
    size_t found=SIZE_MAX;
    for (uint32_t i=0;i<im->nsyms;i++) {
        const unsigned char *s=im->b+im->symoff+(size_t)i*12;
        uint32_t idx=read_le32(s); unsigned type=s[4];
        if ((type&0xe0) || (type&0xe)!=0xe || idx>=im->strsize) continue;
        const char *n=(const char *)im->b+im->stroff+idx;
        size_t left=im->strsize-idx;
        if (!memchr(n,0,left) || strlen(name)>=left || strcmp(n,name)) continue;
        size_t p=wk_off(im,read_le32(s+8)&~1u);
        if (p==SIZE_MAX) return SIZE_MAX;
        if (found!=SIZE_MAX && found!=p) return SIZE_MAX;
        found=p;
    }
    return found;
}
static int wk_mov(uint16_t a,uint16_t b,unsigned *rd,uint32_t *imm,int *high) {
    unsigned k=a&0xfbf0;
    if (k!=0xf240 && k!=0xf2c0) return 0;
    *rd=(b>>8)&15; *high=k==0xf2c0;
    *imm=(a&15)<<12|(a&0x400)<<1|(b&0x7000)>>4|(b&255);
    return 1;
}
static size_t wk_resolve(const struct wk_image *im,size_t p) {
    if (p==SIZE_MAX || p>im->len || im->len-p<16) return p;
    unsigned r1,r2; uint32_t lo,hi; int h1,h2;
    if (wk_mov(wk_u16(im,p),wk_u16(im,p+2),&r1,&lo,&h1) && !h1 &&
        wk_mov(wk_u16(im,p+4),wk_u16(im,p+6),&r2,&hi,&h2) && h2 && r1==12 && r2==12 &&
        wk_u16(im,p+8)==0x44fc && wk_u16(im,p+10)==0xf8dc &&
        wk_u16(im,p+12)==0xc000 && wk_u16(im,p+14)==0x4760) {
        size_t slot=wk_off(im,(lo|hi<<16)+wk_va(im,p+8)+4);
        if (slot!=SIZE_MAX && im->len-slot>=4) return wk_off(im,read_le32(im->b+slot)&~1u);
    }
    return p;
}
static struct wk_range wk_code(const struct wk_image *im,size_t p) {
    for (size_t i=0;i<im->nmodules;i++) if (wk_in(im->modules[i].text,p,2)) return im->modules[i].text;
    return (struct wk_range){0,0};
}
static int wk_called(const struct wk_image *im,struct wk_range code,size_t target) {
    for (size_t p=code.start;p+4<=code.end;p+=wk_width(im,p)) {
        int kind; size_t to=wk_branch(im,p,&kind);
        if (kind==3 && to==target) return 1;
    }
    return 0;
}
static size_t wk_function(const struct wk_image *im,size_t ref) {
    if(ref>im->len || im->len-ref<4) return SIZE_MAX;
    struct wk_range code=wk_code(im,ref);
    if (!code.end) return SIZE_MAX;
    size_t min=ref-code.start>4096 ? ref-4096 : code.start;
    for (size_t p=ref;;p-=2) {
        uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
        if ((a&0xff00)==0xb500 && (b==0x466f || (b&0xff80)==0xaf00)) return p;
        if ((a==0x2000 || a==0x2001) && b==0x4770 && wk_called(im,code,p)) return p;
        if (p<min+2) break;
    }
    return SIZE_MAX;
}
/* ARMv6 has no Thumb-2: nop (bf00) and nop.w (f3af 8000) are undefined there, so use mov r8,r8. */
static const unsigned char *wk_armv6_nops(const struct wk_image *im,const unsigned char *bytes,size_t n,unsigned char *out) {
    if(im->subtype!=6) return bytes;
    uint16_t h0=(uint16_t)(bytes[0]|bytes[1]<<8),h1=n==4?(uint16_t)(bytes[2]|bytes[3]<<8):0;
    int wide=(h0&0xf800)>=0xe800;
    if(n==2 && h0==0xbf00) h0=0x46c0;
    else if(n==4 && h0==0xf3af && h1==0x8000) h0=h1=0x46c0;
    else if(n==4 && h1==0xbf00 && (h0==0xbf00 || !wide)) { if(h0==0xbf00) h0=0x46c0; h1=0x46c0; }
    else return bytes;
    out[0]=(unsigned char)h0; out[1]=(unsigned char)(h0>>8);
    out[2]=(unsigned char)h1; out[3]=(unsigned char)(h1>>8);
    return out;
}
static int wk_add(const struct wk_image *im,const char *name,size_t p,const unsigned char *bytes,size_t n) {
    if (p==SIZE_MAX || p>im->len || n>im->len-p || !n || n>4 || (p&1)) return -1;
    int executable=0;
    for(size_t i=0;i<im->nmodules;i++) if(wk_in(im->modules[i].text,p,n)) executable=1;
    if(!executable) return -1;
    unsigned char v6[4];
    return kp_add(p,wk_va(im,p),wk_armv6_nops(im,bytes,n,v6),n,name,0);
}
static int wk_data_u32(const struct wk_image *im,const char *name,size_t p,uint32_t value) {
    if(p==SIZE_MAX || p>im->len || im->len-p<4 || wk_va(im,p)==0) return -1;
    for(size_t i=0;i<im->nmodules;i++) if(wk_in(im->modules[i].text,p,4)) return -1;
    uint32_t old=read_le32(im->b+p);
    if(old!=0 && old!=value) return -1;
    unsigned char bytes[4]={(unsigned char)value,(unsigned char)(value>>8),
                            (unsigned char)(value>>16),(unsigned char)(value>>24)};
    return kp_add(p,wk_va(im,p),bytes,4,name,1);
}
static int wk_b(const struct wk_image *im,const char *name,size_t from,size_t to) {
    int64_t d=(int64_t)wk_va(im,to)-(int64_t)wk_va(im,from)-4;
    if ((d&1) || d < -2048 || d>2046) return -1;
    uint16_t h=(uint16_t)(0xe000|((uint32_t)(d/2)&0x7ff));
    unsigned char b[2]={(unsigned char)h,(unsigned char)(h>>8)};
    return wk_add(im,name,from,b,2);
}
struct wk_refs { size_t positions[16]; size_t count; int overflow; };
static void wk_reference(struct wk_refs *out,size_t p) {
    for (size_t i=0;i<out->count;i++) if (out->positions[i]==p) return;
    if (out->count==16) { out->overflow=1; return; }
    out->positions[out->count++]=p;
}
/* Constant propagation for literal loads, MOVW/MOVT and PC-relative ADD/ADR. */
static struct wk_refs wk_refs_to(const struct wk_image *im,uint32_t target) {
    struct wk_refs out={{0},0,0};
    for (size_t m=0;m<im->nmodules;m++) {
        uint32_t value[16]={0}; size_t age[16]={0}; unsigned valid=0;
        struct wk_range code=im->modules[m].text;
        for (size_t p=code.start;p+4<=code.end;p+=wk_width(im,p)) {
            uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2); unsigned rd=0; uint32_t v=0; int set=0,high=0;
            if ((a&0xff00)==0xb500) valid=0;
            if ((a&0xf800)==0x4800) {
                rd=(a>>8)&7; size_t q=wk_off(im,((wk_va(im,p)+4)&~3u)+(a&255)*4);
                if (q!=SIZE_MAX && im->len-q>=4) { v=read_le32(im->b+q); set=1; }
            } else if (a==0xf8df || a==0xf85f) {
                rd=b>>12; uint32_t pc=(wk_va(im,p)+4)&~3u;
                size_t q=wk_off(im,a==0xf8df ? pc+(b&0xfff) : pc-(b&0xfff));
                if (q!=SIZE_MAX && im->len-q>=4) { v=read_le32(im->b+q); set=1; }
            } else if (wk_mov(a,b,&rd,&v,&high)) {
                if (high) { if ((valid&(1u<<rd)) && p-age[rd]<64) v=(value[rd]&65535)|(v<<16); else continue; }
                set=1;
            } else if ((a&0xff78)==0x4478) {
                rd=(a&7)|((a>>4)&8);
                if ((valid&(1u<<rd)) && p-age[rd]<64) { v=value[rd]+wk_va(im,p)+4; set=1; }
            } else if ((a&0xf800)==0xa000) { rd=(a>>8)&7; v=((wk_va(im,p)+4)&~3u)+(a&255)*4; set=1; }
            if (set) { value[rd]=v; age[rd]=p; valid|=1u<<rd; if (v==target) wk_reference(&out,p); }
            int kind; (void)wk_branch(im,p,&kind); if (kind==3) valid&=~15u;
        }
    }
    return out;
}
static size_t wk_string(const struct wk_image *im,const char *needle,int containing) {
    size_t n=strlen(needle),found=SIZE_MAX;
    for (size_t p=0;p+n<=im->len;p++) if (!memcmp(im->b+p,needle,n)) {
        if (!containing && (p+n==im->len || im->b[p+n])) continue;
        size_t start=p;
        if (containing) while (start && p-start<512 && im->b[start-1]) start--;
        if (found!=SIZE_MAX && found!=start) return SIZE_MAX;
        found=start;
    }
    return found;
}
/* DEVELOPMENT kernels also parse some AMFI boot-arg names in XNU itself. */
static size_t wk_amfi_string(const struct wk_image *im,const char *name) {
    size_t s=wk_string(im,name,0),n=strlen(name)+1,found=SIZE_MAX;
    if(s!=SIZE_MAX) return s;
    for(size_t p=0;p+n<=im->len;p++) if(!memcmp(im->b+p,name,n) && !wk_in(im->modules[0].strings,p,n)) {
        if(found!=SIZE_MAX) return SIZE_MAX;
        found=p;
    }
    return found;
}
static int wk_unique(struct wk_refs r,size_t *p) {
    if (r.overflow || r.count!=1) return -1;
    *p=r.positions[0]; return 0;
}
/* AMFI's boot-arg parses `if (PE_parse_boot_argn(name, &v, 4) && v)
 * { printf(...); flag = 1; }` keep their own flags. The branches that skip
 * `mov rX,#1; str rX,[...]` become NOPs, as if the boot-arg were set. */
static void wk_arm_references(struct wk_refs *out,const struct wk_image *im,uint32_t target);
static int wk_arm_beq(const struct wk_image *im,size_t p,size_t *target);
static int wk_arm_bne(const struct wk_image *im,size_t p,size_t *target);
static int wk_arm_nop(uint32_t w);
/* Release kernels parse AMFI's boot-args only `if (PE_i_can_has_debugger(0))`,
 * which is false on a normal boot, so the branch over the parse goes too. */
static int wk_amfi_debugger_gate(struct wk_image *im,const char *label,size_t ref,size_t store) {
    static const unsigned char nop[4]={0x00,0xbf,0x00,0xbf};
    size_t debugger=wk_symbol(im,"_PE_i_can_has_debugger"),start=wk_function(im,ref),gate=SIZE_MAX;
    size_t literal[8]; for(size_t i=0;i<8;i++) literal[i]=SIZE_MAX;
    if(start==SIZE_MAX) return kp_unsupported("Cannot find the function that parses the AMFI boot-args");
    for(size_t p=start;p<ref;p+=wk_width(im,p)) {
        uint16_t h=wk_u16(im,p);
        if((h&0xf800)==0x4800) {
            size_t q=wk_off(im,((wk_va(im,p)+4)&~3u)+(h&255)*4);
            literal[(h>>8)&7]=q!=SIZE_MAX && im->len-q>=4 ? wk_off(im,read_le32(im->b+q)&~1u) : SIZE_MAX;
        }
        int kind;size_t callee=SIZE_MAX,to=wk_branch(im,p,&kind);
        if(kind==3) callee=wk_resolve(im,to);
        else if((h&0xffc7)==0x4780) callee=literal[(h>>3)&7];
        else continue;
        if(callee==SIZE_MAX || (debugger!=SIZE_MAX && callee!=debugger)) continue;
        size_t q=p+wk_width(im,p);
        if(wk_u16(im,q)==0x2800) q+=2;
        else if((wk_u16(im,q)&0xfd07)!=0xb100) continue;
        size_t t=wk_branch(im,q,&kind);
        if(wk_u16(im,q)==0xbf00 || (kind==1 && t!=SIZE_MAX && t>=store)) gate=q;
    }
    if(gate==SIZE_MAX) return 0;
    return wk_add(im,label,gate,nop,wk_width(im,gate));
}
static int wk_amfi_bootarg(struct wk_image *im,const char *name,const char *label,struct wk_range module) {
    size_t s=wk_amfi_string(im,name),ref;
    if(s==SIZE_MAX) return kp_unsupported("The AMFI boot-arg string is missing or ambiguous");
    if(wk_unique(wk_refs_to(im,wk_va(im,s)),&ref)) {
        /* ARMv6 kernels build AMFI in ARM mode: `mov rX,#1; str|strb rX,[..]` after
         * the parse, and each `beq|bne` to just after the store becomes a NOP. */
        struct wk_refs arm={{0},0,0};
        wk_arm_references(&arm,im,wk_va(im,s));
        if(wk_unique(arm,&ref)) return kp_unsupported("No unique reference to the AMFI boot-arg");
        static const unsigned char arm_nop[4]={0x00,0x00,0xa0,0xe1};
        size_t end=SIZE_MAX;
        for(size_t x=ref+8;x<ref+0x60 && x+4<=im->len;x+=4)
            if((read_le32(im->b+x-4)&UINT32_C(0x0c100000))==UINT32_C(0x04000000) &&
               (read_le32(im->b+x-8)&UINT32_C(0x0fff0fff))==UINT32_C(0x03a00001) &&
               ((read_le32(im->b+x-4)>>12)&15)==((read_le32(im->b+x-8)>>12)&15)) { end=x;break; }
        if(end==SIZE_MAX) return kp_unsupported("No ARM AMFI boot-arg flag store");
        size_t hits=0,nops=0;
        for(size_t q=ref+4;q+8<end;q+=4) {
            size_t t;
            if((wk_arm_beq(im,q,&t) || wk_arm_bne(im,q,&t)) && t==end) {
                if(wk_add(im,label,q,arm_nop,4)) return -1;
                hits++;
            } else if(wk_arm_nop(read_le32(im->b+q))) nops++;
        }
        if(!hits && nops) {
            for(size_t q=ref+4;q+8<end;q+=4)
                if(wk_arm_nop(read_le32(im->b+q)) && wk_add(im,label,q,im->b+q,4)) return -1;
            return 0;
        }
        return hits?0:kp_unsupported("No ARM branch skips the AMFI boot-arg flag store");
    }
    struct wk_range code=wk_code(im,ref);
    if(module.end && !wk_in(module,ref,2)) return kp_unsupported("The AMFI boot-arg is parsed by another kext");
    size_t store=SIZE_MAX;
    /* `movs rX,#1` then, within three instructions, `str|strb{.w} rX,[rN,#imm]`. */
    for(size_t q=ref;q<ref+0x30 && q+4<=code.end && store==SIZE_MAX;q+=wk_width(im,q)) {
        uint16_t h=wk_u16(im,q);
        if((h&0xf8ff)!=0x2001) continue;
        for(size_t x=q+2,i=0;i<3 && store==SIZE_MAX;i++,x+=wk_width(im,x)) {
            uint16_t n=wk_u16(im,x);
            if(((n&0xf800)==0x6000 || (n&0xf800)==0x7000) && (n&7)==((h>>8)&7)) store=x+2;
            else if(((n&0xfff0)==0xf8c0 || (n&0xfff0)==0xf880) && (wk_u16(im,x+2)>>12)==((h>>8)&7)) store=x+4;
        }
    }
    if(store==SIZE_MAX) return kp_unsupported("No flag store after the AMFI boot-arg parse");
    if(wk_amfi_debugger_gate(im,label,ref,store)) return -1;
    const unsigned char nop[2]={0x00,0xbf};
    size_t skips=0,done=0;
    for(size_t q=ref;q<store;q+=wk_width(im,q)) {
        int kind;size_t t=wk_branch(im,q,&kind);
        if(wk_u16(im,q)==0xbf00 && (wk_u16(im,q-2)&0xf800)!=0xe000) done++;
        if(kind!=1 || t==SIZE_MAX || t<store || wk_width(im,q)!=2) continue;
        if(wk_add(im,label,q,nop,2)) return -1;
        skips++;
    }
    if(!skips && done) {
        for(size_t q=ref;q<store;q+=wk_width(im,q))
            if(wk_u16(im,q)==0xbf00 && wk_add(im,label,q,nop,2)) return -1;
        return 0;
    }
    return skips?0:kp_unsupported("No branch skips the AMFI boot-arg flag store");
}
static int wk_cs_enforcement_bootarg(struct wk_image *im) {
    if(im->xnu<1228) { kp_absent("iPhone OS 1 has no code-signing enforcement");return 0; }
    if(wk_amfi_string(im,"cs_enforcement_disable")==SIZE_MAX) return kp_unsupported("No symbols and no cs_enforcement_disable boot-arg");
    return wk_amfi_bootarg(im,"cs_enforcement_disable","AMFI cs_enforcement_disable boot-arg",(struct wk_range){0,0});
}
/* `movs rd,#imm` or `mov(s).w rd,#imm`: the width, or 0. */
static size_t wk_movi(const struct wk_image *im,size_t p,unsigned *rd,unsigned *imm) {
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);
    if((a&0xf800)==0x2000) { *rd=(a>>8)&7;*imm=a&255;return 2; }
    if((a&0xffef)==0xf04f && !(b&0xf000)) { *rd=(b>>8)&15;*imm=b&255;return 4; }
    return 0;
}
static int wk_movi_zero(const struct wk_image *im,const char *name,size_t p) {
    unsigned rd,imm;size_t n=wk_movi(im,p,&rd,&imm);
    uint16_t a=n==2?(uint16_t)(0x2000|rd<<8):wk_u16(im,p),b=(uint16_t)(rd<<8);
    unsigned char bytes[4]={(unsigned char)a,(unsigned char)(a>>8),(unsigned char)b,(unsigned char)(b>>8)};
    return n?wk_add(im,name,p,bytes,n):-1;
}
static int wk_ldr_sp(const struct wk_image *im,size_t p,unsigned rt) {
    uint16_t a=wk_u16(im,p);
    return ((a&0xf800)==0x9800 && ((a>>8)&7)==rt) || (a==0xf8dd && (wk_u16(im,p+2)>>12)==rt);
}
static int wk_cmp0(const struct wk_image *im,size_t p,unsigned *rn) {
    uint16_t a=wk_u16(im,p);
    if((a&0xf8ff)==0x2800) { *rn=(a>>8)&7;return 1; }
    if((a&0xfff0)==0xf1b0 && wk_u16(im,p+2)==0x0f00) { *rn=a&15;return 1; }
    return 0;
}
/* `tst.w rN,#2` or `lsls rN,rN,#30`: the needs_dynlinker test that follows the check. */
static int wk_dyld_test(const struct wk_image *im,size_t p) {
    uint16_t a=wk_u16(im,p);
    return ((a&0xfff0)==0xf010 && wk_u16(im,p+2)==0x0f02) ||
           ((a&0xffc0)==0x0780 && ((a>>3)&7)==(a&7));
}
#define WK_LOADER_WINDOW 0x1000
/* No-signature LOAD_FAILURE: 1 `it eq; mov rR,#4`, 2 `cmp; beq`, 3 `clz; lsr #5; lsls #2`. */
static int wk_loader_none(const struct wk_image *im,const size_t *at,size_t n,size_t i,size_t *edit) {
    size_t p=at[i],lo=i>6?i-6:0;unsigned g,r,imm;int loaded=0,kind;
    if(wk_cmp0(im,p,&g)) {
        for(size_t j=lo;j<i;j++) loaded|=wk_ldr_sp(im,at[j],g);
        if(!loaded || i+1>=n) return 0;
        for(size_t j=i+1;j<i+4 && j+1<n;j++) {
            if(wk_u16(im,at[j])!=0xbf08) continue;
            if(!wk_movi(im,at[j+1],&r,&imm) || (imm!=4 && imm)) return 0;
            for(size_t k=j+2;k<j+9 && k<n;k++) if(wk_dyld_test(im,at[k])) { *edit=at[j+1];return 1; }
            return 0;
        }
        size_t q=at[i+1],to=wk_branch(im,q,&kind);
        uint16_t h=wk_u16(im,q);
        int beq=kind==1 && to>q && ((h&0xff00)==0xd000 || (wk_width(im,q)==4 && (h&0xfbc0)==0xf000));
        int nop=h==0xbf00 || (h==0xf3af && wk_u16(im,q+2)==0x8000);
        int four=0,test=0;
        for(size_t j=lo;j<i;j++) four|=wk_movi(im,at[j],&r,&imm) && imm==4 && r!=g;
        for(size_t j=i+2;j<i+8 && j<n;j++) test|=wk_dyld_test(im,at[j]);
        if((!beq && !nop) || !four || !test) return 0;
        *edit=q;return 2;
    }
    uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2);unsigned d;
    if((a&0xfff0)==0xfab0 && (b&0xf0f0)==0xf080 && (b&15)==(a&15)) {
        d=(b>>8)&15;
        for(size_t j=lo;j<i;j++) loaded|=wk_ldr_sp(im,at[j],a&15);
        if(!loaded) return 0;
    } else if(wk_movi(im,p,&d,&imm)!=4 || imm) return 0;
    int shift=0,test=0;
    for(size_t j=i>3?i-3:0;j<i+9 && j<n;j++) test|=wk_dyld_test(im,at[j]);
    for(size_t j=i+1;j<i+9 && j<n && test;j++) {
        uint16_t c=wk_u16(im,at[j]),e=wk_u16(im,at[j]+2);
        shift|=((c&0xffc0)==0x0940 && (c&7)==d && ((c>>3)&7)==d) ||
               (c==0xea4f && (e&0x70f0)==0x1050 && ((e>>8)&15)==d && (e&15)==d);
        if(shift && (c&0xffc0)==0x0080 && ((c>>3)&7)==d) { *edit=p;return 3; }
    }
    return 0;
}
/* Decodes the instructions around p into at[]; gives the index of p. */
static size_t wk_window(const struct wk_image *im,size_t p,size_t *at,size_t *n) {
    size_t self=SIZE_MAX;*n=0;
    for(size_t q=p-WK_LOADER_WINDOW;q<p+WK_LOADER_WINDOW;q+=wk_width(im,q)) {
        if(q==p) self=*n;
        at[(*n)++]=q;
    }
    return self;
}
/* The branch-entered block that clears CS_VALID: gives its only `mov rR,#4`. */
static size_t wk_page_block(const struct wk_image *im,const size_t *at,size_t bic) {
    size_t start=bic,mov=SIZE_MAX;int kind;unsigned r,imm,movs=0;
    for(;;) {
        if(start==0 || bic-start>8) return SIZE_MAX;
        (void)wk_branch(im,at[start-1],&kind);
        if(kind==2) break;
        start--;
    }
    int entered=0;
    for(size_t j=0;j<start;j++)
        entered|=wk_branch(im,at[j],&kind)==at[start] && kind==1;
    for(size_t j=start;j<bic+6;j++) {
        (void)wk_branch(im,at[j],&kind);
        if(kind==2) break;
        if(wk_movi(im,at[j],&r,&imm) && (imm==4 || !imm)) { mov=at[j];movs++; }
    }
    return entered && movs==1?mov:SIZE_MAX;
}
/* iOS 8.4+ inline cs_enforcement() as 1 into parse_machfile, see dp_loader_cs. */
static int wk_loader_cs(struct wk_image *im) {
    static size_t at[WK_LOADER_WINDOW];
    struct wk_range text=im->modules[0].text;
    size_t page=SIZE_MAX,none=SIZE_MAX;int kind=0;
    for(size_t p=text.start+WK_LOADER_WINDOW;p+WK_LOADER_WINDOW<=text.end;p+=2) {
        uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2),s=wk_u16(im,p+4);
        unsigned rn=a&15;size_t n,mov,edit,hit=SIZE_MAX;int k=0;
        if((a&0xfff0)!=0xf020 || b!=(0x0001|rn<<8) ||
           !(((s&0xf800)==0x6000 && (s&7)==rn) || ((s&0xfff0)==0xf8c0 && (wk_u16(im,p+6)>>12)==rn))) continue;
        size_t bic=wk_window(im,p,at,&n);
        if(bic==SIZE_MAX || (mov=wk_page_block(im,at,bic))==SIZE_MAX) continue;
        for(size_t i=0;i<n;i++) {
            int got=wk_loader_none(im,at,n,i,&edit);
            if(!got) continue;
            if(hit!=SIZE_MAX) return kp_unsupported("Ambiguous Mach-O loader signature requirement");
            hit=edit;k=got;
        }
        if(hit==SIZE_MAX) continue;
        if(page!=SIZE_MAX) return kp_unsupported("Several Mach-O loader code-signature checks");
        page=mov;none=hit;kind=k;
    }
    if(page==SIZE_MAX) return kp_unsupported("No Mach-O loader code-signature checks");
    static const char label[]="Mach-O loader signature requirement";
    static const unsigned char nop16[2]={0x00,0xbf},nop32[4]={0xaf,0xf3,0x00,0x80};
    const unsigned char zero[4]={0x4f,0xf0,0x00,(unsigned char)((wk_u16(im,none+2)>>8)&15)};
    size_t w=wk_width(im,none);
    if(kind==1?wk_movi_zero(im,label,none):wk_add(im,label,none,kind==3?zero:w==2?nop16:nop32,kind==3?4:w))
        return -1;
    return wk_movi_zero(im,"Mach-O loader initial page check",page);
}
static int wk_policy(struct wk_image *im,enum kp_id id) {
    static const char *const names[]={"_cs_enforcement","_cs_process_enforcement","_cs_process_global_enforcement","_cs_system_enforcement","_cs_require_lv","_cs_system_require_lv"};
    const unsigned char no[4]={0,0x20,0x70,0x47};
    unsigned found=0;
    if(id==KP_CS_ENFORCEMENT) {
        size_t global=wk_symbol(im,"_cs_enforcement_disable");
        if(global!=SIZE_MAX && !wk_data_u32(im,"_cs_enforcement_disable",global,1)) return 0;
    }
    size_t start=id==KP_CS_ENFORCEMENT?0:4,end=id==KP_CS_ENFORCEMENT?4:6;
    for(size_t i=start;i<end;i++) {
        size_t p=wk_symbol(im,names[i]);
        if(p==SIZE_MAX) continue;
        int thumb=0;
        for(uint32_t j=0;j<im->nsyms;j++) {
            const unsigned char *sym=im->b+im->symoff+(size_t)j*12;
            uint32_t value=read_le32(sym+8);
            if(wk_off(im,value&~1u)==p && ((value&1u) || (sym[6]&8u))) thumb=1;
        }
        if(!thumb) return kp_unsupported("Policy entry is not a validated Thumb function");
        if(!wk_in(im->modules[0].text,p,4) || wk_add(im,names[i],p,no,4)) return -1;
        found++;
    }
    if(!found && id==KP_CS_ENFORCEMENT) return wk_cs_enforcement_bootarg(im);
    if(id==KP_CS_ENFORCEMENT && im->xnu>=2784) return wk_loader_cs(im);
    if(!found && im->xnu<2782) { kp_absent("Library validation arrived with iOS 8");return 0; }
    if(!found) return kp_unsupported("No validated code-signing policy entry; stripped fallback is unavailable");
    return 0;
}
/* XNU 933 uses ARM-mode FairPlayIOKit validation before AMFI. */
static void wk_arm_references(struct wk_refs *out,const struct wk_image *im,uint32_t target) {
    for(size_t m=0;m<im->nmodules;m++) {
        struct wk_range code=im->modules[m].text;
        for(size_t p=code.start;p+4<=code.end;p+=4) {
            uint32_t w=read_le32(im->b+p);
            /* ARM LDR Rt,[pc,+/-#imm], word, pre-indexed, no write-back. */
            if((w&UINT32_C(0x0e000000))!=UINT32_C(0x04000000) ||
               !(w&UINT32_C(0x01000000)) || (w&UINT32_C(0x00200000)) ||
               !(w&UINT32_C(0x00100000)) || ((w>>16)&15)!=15) continue;
            uint32_t base=wk_va(im,p)+8,imm=w&0xfff;
            uint32_t value=(w&UINT32_C(0x00800000)) ? base+imm : base-imm;
            size_t literal=wk_off(im,value);
            if(literal!=SIZE_MAX && im->len-literal>=4 && read_le32(im->b+literal)==target)
                wk_reference(out,p);
        }
    }
}
static int wk_arm_bne(const struct wk_image *im,size_t p,size_t *target) {
    if(p>im->len || im->len-p<4) return 0;
    uint32_t w=read_le32(im->b+p);
    if((w&UINT32_C(0xff000000))!=UINT32_C(0x1a000000)) return 0;
    int32_t delta=wk_signed((w&UINT32_C(0x00ffffff))<<2,26);
    *target=wk_off(im,wk_va(im,p)+8+(uint32_t)delta);
    return *target!=SIZE_MAX;
}
static int wk_arm_beq(const struct wk_image *im,size_t p,size_t *target) {
    if(p>im->len || im->len-p<4) return 0;
    uint32_t w=read_le32(im->b+p);
    if((w&UINT32_C(0xff000000))!=UINT32_C(0x0a000000)) return 0;
    int32_t delta=wk_signed((w&UINT32_C(0x00ffffff))<<2,26);
    *target=wk_off(im,wk_va(im,p)+8+(uint32_t)delta);
    return *target!=SIZE_MAX;
}
static int wk_arm_cmp_imm(uint32_t w,unsigned rn,unsigned imm) {
    return (w&UINT32_C(0x0ff0ffff))==(UINT32_C(0x03500000)|imm) &&
           ((w>>16)&15)==rn;
}
static int wk_arm_nop(uint32_t w) {
    /* Accept Pwnage's zero word and the MOV r0,r0 used by earlier builds. */
    return w==0 || w==UINT32_C(0xe1a00000);
}
static int wk_fairplay_sequence(const struct wk_image *im,struct wk_range code,size_t p,
                                size_t *first,size_t *second) {
    if(!wk_in(code,p,40)) return 0;
    uint32_t a=read_le32(im->b+p),b=read_le32(im->b+p+4),c=read_le32(im->b+p+8);
    uint32_t d=read_le32(im->b+p+12),e=read_le32(im->b+p+16),f=read_le32(im->b+p+20);
    uint32_t g=read_le32(im->b+p+24),h=read_le32(im->b+p+28),i=read_le32(im->b+p+32);
    uint32_t j=read_le32(im->b+p+36); unsigned state=(c>>12)&15,work=(d>>12)&15;
    size_t branch_target;
    if(!wk_arm_cmp_imm(a,state,0) ||
       (!wk_arm_nop(b) && !wk_arm_bne(im,p+4,&branch_target)) ||
       (c&UINT32_C(0x0ff00fff))!=UINT32_C(0x05d00007) || ((c>>16)&15)!=10 ||
       (d&UINT32_C(0x0ff00fff))!=UINT32_C(0x02400003) || ((d>>16)&15)!=state ||
       (e&UINT32_C(0x0ff00ff0))!=UINT32_C(0x06e00070) || ((e>>12)&15)!=work || (e&15)!=work ||
       !wk_arm_cmp_imm(f,work,1) || (g&UINT32_C(0xff000000))!=UINT32_C(0x8a000000) ||
       (h&UINT32_C(0x0ff00fff))!=UINT32_C(0x01d003be) || ((h>>16)&15)!=10 ||
       !wk_arm_cmp_imm(i,(h>>12)&15,3) ||
       (!wk_arm_nop(j) && !wk_arm_bne(im,p+36,&branch_target))) return 0;
    if(!wk_arm_nop(b) || !wk_arm_nop(j)) {
        size_t one,two;
        if(!wk_arm_bne(im,p+4,&one) || !wk_arm_bne(im,p+36,&two) || one!=two ||
           !wk_in(code,one,4) || (read_le32(im->b+one)&UINT32_C(0x0ff00fff))!=UINT32_C(0x03a00000)) return 0;
    }
    *first=p+4;*second=p+36;return 1;
}
/* The 1.0 FairPlay callback needs only its error result changed to true. */
static int wk_fairplay_early_sequence(const struct wk_image *im,struct wk_range code,size_t p,size_t *edit) {
    if(!wk_in(code,p,44)) return 0;
    uint32_t call=read_le32(im->b+p+8),cmp=read_le32(im->b+p+12);
    uint32_t add=read_le32(im->b+p+16),load=read_le32(im->b+p+20),store=read_le32(im->b+p+24);
    uint32_t result=read_le32(im->b+p+32),next_cmp=read_le32(im->b+p+36);
    size_t success,back;
    if(call!=UINT32_C(0xe12fff33) || !wk_arm_cmp_imm(cmp,4,0) || add!=UINT32_C(0x02844001) ||
       load!=UINT32_C(0x059a000c) || store!=UINT32_C(0x05860000) ||
       !wk_arm_beq(im,p+28,&success) || success!=p+36 ||
       (result!=UINT32_C(0xe3a04000) && result!=UINT32_C(0xe3a04001)) ||
       !wk_arm_cmp_imm(next_cmp,5,0) || !wk_arm_bne(im,p+40,&back) || back>=p) return 0;
    *edit=p+32;return 1;
}
static int wk_fairplay(struct wk_image *im) {
    const char anchor[]="fairplay returned 0x%08x\n";
    size_t text=wk_string(im,anchor,0);
    if(text==SIZE_MAX) {
        /* From iPhone OS 2 FairPlay is a text crypter that only decrypts; code
         * signing owns executable validation. */
        if(im->xnu>=1504 || memmem(im->b,im->len,"AppleFairplayTextCrypter",24)) {
            kp_absent("This kernel's FairPlay has no executable-validation rejection path");return 0;
        }
        if(memmem(im->b,im->len,"FairPlayIOKit",13))
            return kp_unsupported("FairPlay is present but its validated rejection path was not found");
        kp_absent("This kernel has no FairPlay executable-validation component");return 0;
    }
    struct wk_refs refs={{0},0,0};wk_arm_references(&refs,im,wk_va(im,text));
    size_t one=SIZE_MAX,two=SIZE_MAX,early=SIZE_MAX;
    if(refs.overflow || !refs.count) return kp_unsupported("Cannot resolve the FairPlay diagnostic reference");
    for(size_t n=0;n<refs.count;n++) {
        struct wk_range code=wk_code(im,refs.positions[n]);
        if(!code.end) return -1;
        size_t end=refs.positions[n]+256;
        if(end<refs.positions[n] || end>code.end) end=code.end;
        for(size_t p=refs.positions[n];p+40<=end;p+=4) {
            size_t a,b;
            if(!wk_fairplay_sequence(im,code,p,&a,&b)) continue;
            if(one!=SIZE_MAX && (one!=a || two!=b)) return -1;
            one=a;two=b;
        }
        size_t candidate;
        if(wk_fairplay_early_sequence(im,code,refs.positions[n],&candidate)) {
            if(early!=SIZE_MAX && early!=candidate) return -1;
            early=candidate;
        }
    }
    if(one==SIZE_MAX && early==SIZE_MAX)
        return kp_unsupported("No validated FairPlay executable-validation rejection path");
    const unsigned char nop[4]={0,0,0,0};
    if(one!=SIZE_MAX)
        return wk_add(im,"FairPlay validation rejection #1",one,nop,4) ||
               wk_add(im,"FairPlay validation rejection #2",two,nop,4);
    const unsigned char yes[4]={1,0x40,0xa0,0xe3};
    return wk_add(im,"FairPlay validation result",early,yes,4);
}
/* iPhone OS 2.0 has two identical AMFI hash helpers; 3.1.3 has one.
 * Match the complete tail before changing its false result. */
static int wk_amfi_vnode_validation(struct wk_image *im) {
    static const unsigned char before[]={
        0x0e,0x00,0x00,0x8a,0x48,0x30,0x9f,0xe5,0x01,0x30,0xd3,0xe7,0x14,0x00,0x53,0xe3,
        0x40,0x30,0x9f,0x05,0x01,0x41,0x93,0x07,0x00,0x30,0xd4,0x05,0x03,0x00,0x5c,0x01,
        0x06,0x00,0x00,0x1a,0x01,0x00,0x80,0xe2,0x01,0x10,0x84,0xe2,0x13,0x20,0xa0,0xe3,
        0x24,0x30,0x9f,0xe5,0x33,0xff,0x2f,0xe1,0x00,0x00,0x50,0xe3,0x00,0x00,0x00,0x0a,
        0x00,0x40,0xa0,0xe3,0x04,0x00,0xa0,0xe1,0x90,0x80,0xbd,0xe8
    };
    unsigned char after[sizeof(before)];memcpy(after,before,sizeof(after));after[64]=1;
    size_t original[3],patched[3];unsigned originals=0,patches=0,expected;
    if(im->xnu==1228) expected=2;
    else if(im->xnu==1357) expected=1;
    else {
        kp_absent("This XNU revision has no validated legacy AMFI vnode-validation signature");return 0;
    }
    if(!im->prelink.end || !memmem(im->b,im->len,"amfi_allow_any_signature",25))
        return kp_unsupported("AMFI vnode-validation component is absent or unmapped");
    for(size_t p=im->prelink.start;p+sizeof(before)<=im->prelink.end;p++) {
        if(!memcmp(im->b+p,before,sizeof(before))) {
            if(originals==3) return kp_unsupported("AMFI vnode-validation signature is ambiguous");
            original[originals++]=p;
        }
        if(!memcmp(im->b+p,after,sizeof(after))) {
            if(patches==3) return kp_unsupported("AMFI vnode-validation signature is ambiguous");
            patched[patches++]=p;
        }
    }
    if(!originals && !patches) {
        /* Other ARM builds differ only in literal-pool distances. */
        static const unsigned char tail[]={
            0x33,0xff,0x2f,0xe1,0x00,0x00,0x50,0xe3,0x00,0x00,0x00,0x0a,
            0x00,0x40,0xa0,0xe3,0x04,0x00,0xa0,0xe1,0x90,0x80,0xbd,0xe8
        };
        static const unsigned char yes[4]={1,0x40,0xa0,0xe3};
        static const char *const names[]={"AMFI vnode validation #1","AMFI vnode validation #2"};
        size_t sites[2];unsigned count=0;
        for(size_t p=im->prelink.start+0x28;p+8+sizeof tail<=im->prelink.end;p+=4) {
            const unsigned char *b=im->b+p;
            if(memcmp(b,"\x13\x20\xa0\xe3",4) || (read_le32(b+4)&0xfffff000)!=0xe59f3000 ||
               memcmp(b+8,tail,12) || (b[20]!=0 && b[20]!=1) || memcmp(b+21,tail+13,11)) continue;
            int length=0;
            for(size_t q=p-0x28;q<p;q+=4) length|=read_le32(im->b+q)==0xe3530014;
            if(!length) continue;
            if(count==expected) return kp_unsupported("AMFI vnode-validation signature is ambiguous");
            sites[count++]=p+20;
        }
        if(count==expected) {
            for(unsigned i=0;i<count;i++) if(kp_add(sites[i],wk_va(im,sites[i]),yes,4,names[i],0)) return -1;
            return 0;
        }
        if(count) return kp_unsupported("AMFI vnode-validation signatures are missing or partially patched");
    }
    if(!originals && !patches && im->xnu==1357) {
        /* Other iPhone OS 3 builds: Thumb-2 `movs r2,#19; ldr r3,=memcmp; blx r3;
         * cbz r0,found; movs r4,#0; mov r0,r4` after the 20-byte length check. */
        size_t site=SIZE_MAX;
        for(size_t p=im->prelink.start+0x20;p+12<=im->prelink.end;p+=2) {
            const unsigned char *b=im->b+p;
            if(memcmp(b,"\x13\x22",2) || b[3]!=0x4b || memcmp(b+4,"\x98\x47\x00\xb1",4) ||
               (b[8]!=0 && b[8]!=1) || memcmp(b+9,"\x24\x20\x46",3)) continue;
            int length=0;
            for(size_t q=p-0x20;q<p;q+=2) if(im->b[q]==0x14 && (im->b[q+1]&0xf8)==0x28) length=1;
            if(!length) continue;
            if(site!=SIZE_MAX) return kp_unsupported("AMFI vnode-validation signature is ambiguous");
            site=p+8;
        }
        if(site==SIZE_MAX) return kp_unsupported("AMFI vnode-validation signatures are missing or partially patched");
        static const unsigned char found[2]={1,0x24};
        return kp_add(site,wk_va(im,site),found,2,"AMFI vnode validation #1",0);
    }
    if(!((originals==expected && !patches) || (patches==expected && !originals)))
        return kp_unsupported("AMFI vnode-validation signatures are missing or partially patched");
    const size_t *sites=originals?original:patched;
    const unsigned char yes[]={1,0x40,0xa0,0xe3};
    static const char *const names[]={"AMFI vnode validation #1","AMFI vnode validation #2"};
    for(unsigned i=0;i<expected;i++)
        if(kp_add(sites[i]+64,wk_va(im,sites[i]+64),yes,sizeof(yes),names[i],0)) return -1;
    return 0;
}
/* Match the 2.0 and 3.1.3 code-signature tails before changing rejection to success. */
static int wk_legacy_cs_validation(struct wk_image *im) {
    static const unsigned char before[]={
        0x00,0x00,0x50,0xe3,0x00,0x50,0xa0,0x01,0x00,0x00,0x00,0x0a,0xff,0x50,0xa0,0xe3,
        0x04,0x00,0xa0,0xe1,0x0a,0x10,0xa0,0xe1,0x24,0x30,0x9f,0xe5,0x33,0xff,0x2f,0xe1,
        0x05,0x00,0xa0,0xe1,0x18,0xd0,0x47,0xe2,0x00,0x0d,0xbd,0xe8,0xf0,0x80,0xbd,0xe8
    };
    static const unsigned char ios3_before[]={
        0x53,0x40,0x1c,0x43,0xa8,0x42,0xf7,0xd9,0x00,0x2c,0x00,0xd0,0xff,0x24,0x30,0x1c,
        0x51,0x46,0x09,0x4b,0x98,0x47,0x12,0xb0,0x20,0x1c,0x1c,0xbc,0x90,0x46,0x9a,0x46,
        0xa3,0x46,0xf0,0xbd
    };
    unsigned char after[sizeof(before)],ios3_after[sizeof(ios3_before)];
    memcpy(after,before,sizeof(after));after[12]=0;
    memcpy(ios3_after,ios3_before,sizeof(ios3_after));ios3_after[12]=0;
    size_t old=SIZE_MAX,done=SIZE_MAX;unsigned old_count=0,done_count=0;
    if(im->xnu!=1228 && im->xnu!=1357) {
        kp_absent("This XNU revision has no validated legacy code-signature result signature");return 0;
    }
    if(!im->prelink.end) return kp_unsupported("Legacy code-signature text is unmapped");
    const unsigned char *original=im->xnu==1228?before:ios3_before;
    const unsigned char *patched=im->xnu==1228?after:ios3_after;
    size_t length=im->xnu==1228?sizeof(before):sizeof(ios3_before);
    for(size_t p=im->prelink.start;p+length<=im->prelink.end;p++) {
        if(!memcmp(im->b+p,original,length)) { old=p;old_count++; }
        if(!memcmp(im->b+p,patched,length)) { done=p;done_count++; }
    }
    if((old_count==1 && done_count) || (done_count==1 && old_count) || old_count>1 || done_count>1)
        return kp_unsupported("Legacy code-signature result signature is ambiguous or partially patched");
    if(old_count!=1 && done_count!=1 && im->xnu==1357) {
        /* Other iPhone OS 3 builds: the Thumb-2 failure label `movs r4,#0xff`
         * before `mov r0,r6; mov r1,sl; ldr r3,=free; blx r3; mov r0,r4`,
         * after the PKCS#1 0xff padding scan. AMFI and AppleImage3NORAccess
         * each carry a copy. */
        size_t sites[2],count=0;
        for(size_t p=im->prelink.start+0xa0;p+12<=im->prelink.end;p+=2) {
            const unsigned char *b=im->b+p;
            if((b[0]!=0xff && b[0]!=0) || b[1]!=0x24 || memcmp(b+2,"\x30\x46\x51\x46",4) || b[7]!=0x4b ||
               memcmp(b+8,"\x98\x47\x20\x46",4)) continue;
            int scan=0;
            for(size_t q=p-0xa0;q<p;q+=2) if(im->b[q]==0xff && (im->b[q+1]&0xf8)==0x28) scan=1;
            if(!scan) continue;
            if(count==2) return kp_unsupported("Legacy code-signature result is ambiguous");
            sites[count++]=p;
        }
        if(!count) return kp_unsupported("No validated legacy code-signature result signature");
        static const unsigned char zero[2]={0,0x24};
        for(size_t i=0;i<count;i++)
            if(kp_add(sites[i],wk_va(im,sites[i]),zero,2,"Legacy code-signature result",0)) return -1;
        return 0;
    }
    if(old_count!=1 && done_count!=1) return kp_unsupported("No validated legacy code-signature result signature");
    size_t p=old_count?old:done;
    const unsigned char success_arm[]={0,0x50,0xa0,0xe3};
    const unsigned char success_thumb[]={0,0x24};
    const unsigned char *success=im->xnu==1228?success_arm:success_thumb;
    size_t success_length=im->xnu==1228?sizeof(success_arm):sizeof(success_thumb);
    return kp_add(p+12,wk_va(im,p+12),success,success_length,"Legacy code-signature result",0);
}
/* iOS 9 allows an unsigned binary only without _cs_enforcement and with
 * PE_i_can_has_debugger, so drop both branches to the kill. */
static int wk_amfi_unsigned_ios9(struct wk_image *im,size_t ref) {
    static const unsigned char nop[4]={0x00,0xbf,0x00,0xbf};
    unsigned hits=0;
    for(size_t p=ref-0x40;p<ref;p+=2) {
        int kind;size_t after=p+wk_width(im,p),to;
        (void)wk_branch(im,p,&kind);
        if(kind!=3) continue;
        size_t q=after;if(wk_u16(im,q)==0x2800) q+=2;
        to=wk_branch(im,q,&kind);
        if(wk_u16(im,q)!=0xbf00 && (kind!=1 || to==SIZE_MAX || to>ref || ref-to>4)) continue;
        if(wk_add(im,"AMFI unsigned binary check",q,nop,wk_width(im,q))) return -1;
        hits++;
    }
    return hits==2?0:kp_unsupported("AMFI's unsigned binary check has an unknown shape");
}
/* AMFI's execve hook kills binaries that have no code signature at all. iOS 5.1-6
 * skip that only for amfi_get_out_of_my_way, and iOS 10 never does; iOS 7-8 ask
 * _cs_enforcement, which --cs-enforcement makes return 0. */
static int wk_amfi_unsigned(struct wk_image *im,struct wk_range code) {
    static const char label[]="AMFI unsigned binary check";
    if(im->xnu>=2423 && im->xnu<3247) return 0;
    size_t s=wk_amfi_string(im,"no code signature");
    if(s==SIZE_MAX) return 0;
    struct wk_refs refs=wk_refs_to(im,wk_va(im,s));
    if(refs.overflow) return kp_unsupported("Too many references to AMFI's unsigned binary message");
    size_t found=SIZE_MAX;unsigned rd=0,n=0;
    /* Literal pools can decode as references, so only the check itself counts. */
    for(size_t i=0;i<refs.count;i++) {
        size_t ref=refs.positions[i];
        if(!wk_in(code,ref,2)) continue;
        if(im->xnu>=3247 && im->xnu<3789) return wk_amfi_unsigned_ios9(im,ref);
        for(size_t p=im->xnu>=3789?ref:ref-0x18;p<ref+0x10 && p+6<=code.end;p+=2) {
            uint16_t h=wk_u16(im,p),b=wk_u16(im,p+2);unsigned r,w=2;
            if(im->xnu>=3789) {
                if((h&0xfffe)!=0x2000 || (b&0xff00)!=0xbd00) continue;
                r=0;
            } else {
                if((h&0xf800)==0x7800) r=h&7;
                else if((h&0xf8ff)==0x2001) r=(h>>8)&7;
                else if((h&0xfff0)==0xf890 && (b>>12)<8) { r=b>>12;w=4; }
                else continue;
                if(w==2 && b==0xbf00) w=4;
                size_t c=p+w;
                if((wk_u16(im,c)&0xff78)==0x4478) c+=2; /* add rN,pc */
                if(wk_u16(im,c)!=(0x2800|r<<8)) continue;
            }
            if(found!=SIZE_MAX && found!=p) return kp_unsupported("AMFI's unsigned binary check is ambiguous");
            found=p;rd=r;n=w;
        }
    }
    if(found==SIZE_MAX) return kp_unsupported("AMFI's unsigned binary check has an unknown shape");
    const unsigned char set[4]={1,(unsigned char)(0x20|rd),0x00,0xbf};
    return wk_add(im,label,found,set,n);
}
/* AMFI logs every signature it is made to accept; drop that call. */
static int wk_amfi_quiet(struct wk_image *im,struct wk_range code) {
    static const unsigned char nop[4]={0x00,0xbf,0x00,0xbf};
    size_t s=wk_amfi_string(im,"AMFI: Invalid signature but permitting execution\n");
    if(s==SIZE_MAX) return 0;
    struct wk_refs refs=wk_refs_to(im,wk_va(im,s));
    for(size_t i=0;i<refs.count;i++) {
        size_t ref=refs.positions[i];
        if(!wk_in(code,ref,2)) continue;
        for(size_t p=ref+2;p<ref+0x10 && p+4<=code.end;p+=wk_width(im,p)) {
            int kind;(void)wk_branch(im,p,&kind);
            if(kind!=3 && (wk_u16(im,p)&0xff87)!=0x4780) continue;
            if(wk_add(im,"AMFI invalid signature message",p,nop,wk_width(im,p))) return -1;
            break;
        }
    }
    return 0;
}
static int wj_sandbox_container_kill(struct wk_image *im);
static int wk_amfi(struct wk_image *im) {
    const unsigned char yes[4]={1,0x20,0x70,0x47};
    struct wk_range code={0,0};
    const char bundle[]="com.apple.driver.AppleMobileFileIntegrity";
    for(size_t at=12;at+sizeof(bundle)+140<im->len;at+=4) {
        if(memcmp(im->b+at,bundle,sizeof(bundle)) || read_le32(im->b+at-8)!=1) continue;
        size_t header=wk_off(im,read_le32(im->b+at+136));
        /* Legacy kmod_info can occupy a separate region. Recover its header
         * by file offset and require a module parsed from that header. */
        if(header==SIZE_MAX) {
            size_t floor=at>UINT32_C(0x40000)?at-UINT32_C(0x40000):0;
            for(size_t q=at&~(size_t)3;q>=floor;q-=4) {
                if(read_le32(im->b+q)==0xfeedface) { header=q;break; }
                if(q<floor+4) break;
            }
        }
        for(size_t m=1;m<im->nmodules;m++) if(im->modules[m].header==header) {
            if(code.end && code.start!=im->modules[m].text.start)
                return kp_unsupported("AMFI module identification is ambiguous");
            code=im->modules[m].text;
        }
    }
    for (size_t i=1;i<im->nmodules;i++) {
        struct wk_range s=im->modules[i].strings;
        if (!s.end) continue;
        if (memmem(im->b+s.start,s.end-s.start,"entitlements too small",22) ||
            memmem(im->b+s.start,s.end-s.start,"Internal Error: No cdhash found.",31)) {
            if (code.end && code.start!=im->modules[i].text.start)
                return kp_unsupported("AMFI module identification is ambiguous");
            code=im->modules[i].text;
        }
    }
    if (!code.end) {
        if(!memmem(im->b,im->len,"AppleMobileFileIntegrity",25)) {
            kp_absent("This kernel has no AppleMobileFileIntegrity component");
            return 0;
        }
        return kp_unsupported("Cannot identify the ARM AMFI text section");
    }
    if(wk_amfi_unsigned(im,code) || wk_amfi_quiet(im,code) || wj_sandbox_container_kill(im)) return -1;
    size_t pmap=wk_symbol(im,"_pmap_lookup_in_static_trust_cache"),memcmp_fn=wk_symbol(im,"_memcmp"),selected=SIZE_MAX;
    for (size_t p=code.start;p+8<=code.end;p+=wk_width(im,p)) {
        int kind; size_t to=wk_branch(im,p,&kind);
        if (kind!=3) continue;
        size_t resolved=wk_resolve(im,to),function=SIZE_MAX;
        if (pmap!=SIZE_MAX && resolved==pmap && wk_u16(im,p+4)==0xf000 && wk_u16(im,p+6)==1) {
            function=wk_function(im,p);
            if (function==SIZE_MAX || p-function>32) continue;
        } else if (memcmp_fn!=SIZE_MAX && resolved==memcmp_fn && p>=code.start+6 &&
                   (wk_u16(im,p-2)==0x2213 || wk_u16(im,p-4)==0x2213 || wk_u16(im,p-6)==0x2213)) {
            function=wk_function(im,p);
            if (function==SIZE_MAX || p-function>192) continue;
            unsigned nineteen=0,back=0;
            for (size_t q=function;q<p+48 && q+4<=code.end;q+=wk_width(im,q)) {
                uint16_t h=wk_u16(im,q); if ((h&0xf8ff)==0x2013) nineteen++;
                int k; size_t t=wk_branch(im,q,&k); if (k==1 && t>=function && t<q) back++;
            }
            if (nineteen<2 || !back) continue;
        }
        if (function!=SIZE_MAX) {
            if (selected!=SIZE_MAX && selected!=function)
                return kp_unsupported("AMFI static CDHash lookup is ambiguous");
            selected=function;
        }
    }
    /* No static trust cache to force: let AMFI accept any signature, as the
     * amfi_allow_any_signature boot-arg would. */
    if (selected==SIZE_MAX && memmem(im->b,im->len,"amfi_allow_any_signature",24))
        return wk_amfi_bootarg(im,"amfi_allow_any_signature","AMFI amfi_allow_any_signature boot-arg",code);
    if (selected==SIZE_MAX)
        return kp_unsupported("Cannot resolve the ARM AMFI static CDHash lookup");
    return wk_add(im,"AMFI static trust-cache lookup",selected,yes,4);
}
static int wk_straight(const struct wk_image *im,size_t start,size_t end) {
    if (start>end || end-start>256) return 0;
    size_t panic=wk_symbol(im,"_panic");
    for (size_t p=start;p<end;p+=wk_width(im,p)) {
        int k; size_t to=wk_branch(im,p,&k);
        if (k==1 || k==2 || (k==3 && panic!=SIZE_MAX && wk_resolve(im,to)==panic) ||
            wk_u16(im,p)==0x4770 || (wk_u16(im,p)&0xff00)==0xbd00) return 0;
    }
    return 1;
}
static int wk_firmware(struct wk_image *im) {
    size_t key=wk_string(im,"skipFWValidation",0);
    if (key==SIZE_MAX) {
        if (memmem(im->b,im->len,"skipFWValidation",16)) return -1;
        kp_absent("AppleFirmwareUpdate validation bypass"); return 0;
    }
    size_t keyref,logref=SIZE_MAX,log=wk_string(im,"Boot-arg present, skipping firmware validation",1);
    if (wk_unique(wk_refs_to(im,wk_va(im,key)),&keyref)) return -1;
    size_t function=wk_function(im,keyref),call=SIZE_MAX;
    if (function==SIZE_MAX) return -1;
    for (size_t p=keyref;p<keyref+32 && p+4<=im->len;p+=wk_width(im,p)) { int k; (void)wk_branch(im,p,&k); if (k==3) { call=p; break; } }
    if (call==SIZE_MAX) return -1;
    if (log==SIZE_MAX) {
        /* Development builds omit the skip message, but retain the mode/boot-arg
         * guards followed by the two success-state byte stores. */
        size_t destination=SIZE_MAX,last=SIZE_MAX; unsigned guards=0;
        for (size_t p=call+4;p<call+16;p+=wk_width(im,p)) {
            int k; size_t to=wk_branch(im,p,&k);
            if (k==1) {
                if (destination!=SIZE_MAX && destination!=to) return -1;
                destination=to; last=p+wk_width(im,p); guards++;
            }
        }
        if (guards!=2 || last==SIZE_MAX || destination<=last || destination-last>64) return -1;
        unsigned stores=0,zero=0,one=0; int object=-1;
        for (size_t p=last;p<destination;p+=wk_width(im,p)) {
            uint16_t a=wk_u16(im,p); if ((a&0xf8ff)==0x2000) zero++; if ((a&0xf8ff)==0x2001) one++;
            if ((a&0xfff0)==0xf880) { if (object>=0 && object!=(a&15)) return -1; object=a&15; stores++; }
        }
        if (stores!=2 || !zero || !one) return -1;
        return wk_b(im,"AppleFirmwareUpdate native validation bypass",call+4,last);
    }
    if (wk_unique(wk_refs_to(im,wk_va(im,log)),&logref) || wk_function(im,logref)!=function ||
        call+4>=logref || logref-call>256) return -1;
    size_t target=SIZE_MAX;
    for (size_t p=call+4;p<logref;p+=wk_width(im,p)) {
        int k; size_t to=wk_branch(im,p,&k);
        if (k==1 && to>p && to<=logref && wk_straight(im,to,logref)) {
            if (target!=SIZE_MAX && target!=to) return -1;
            target=to;
        }
    }
    if (target==SIZE_MAX) for (size_t p=call+4;p<logref;p+=wk_width(im,p)) {
        int k; size_t to=wk_branch(im,p,&k);
        if (k==1 && to>logref && wk_straight(im,p+wk_width(im,p),logref)) target=p+wk_width(im,p);
    }
    if (target==SIZE_MAX) return -1;
    return wk_b(im,"AppleFirmwareUpdate native validation bypass",call+4,target);
}
/* Find the branch entering an inline or outlined panic block. */
static int wk_failure(struct wk_image *im,const char *anchor,const char *name,int flag) {
    size_t string=wk_string(im,anchor,1),ref;
    if (string==SIZE_MAX) {
        if (memmem(im->b,im->len,anchor,strlen(anchor))) return -1;
        kp_absent(flag==4 ? "SPU firmware-validation failure guard" : "rootvp authentication panic"); return 0;
    }
    if (wk_unique(wk_refs_to(im,wk_va(im,string)),&ref)) return -1;
    struct wk_range code=wk_code(im,ref);
    size_t guard=SIZE_MAX,helper=wk_function(im,ref),block=SIZE_MAX;
    /* Direct branches to a straight-line panic block, including wide BNE. */
    for (size_t p=code.start;p+4<=code.end;p+=wk_width(im,p)) {
        int k; size_t to=wk_branch(im,p,&k);
        if (k==1 && to<=ref && ref-to<=64 && wk_straight(im,to,ref)) {
            if (guard!=SIZE_MAX && guard!=p) return -1;
            guard=p; block=to;
        }
    }
    if (guard==SIZE_MAX && flag==4) {
        for (size_t p=ref-code.start>128 ? ref-128 : code.start;p<ref;p+=2) {
            int k; size_t to=wk_branch(im,p,&k);
            uint16_t h=wk_u16(im,p);
            if ((k==1 || k==2) && to>ref && to-ref<=64 &&
                wk_straight(im,p+wk_width(im,p),ref) &&
                ((h&0xfd00)==0xb100 || (h&0xf800)==0xe000)) {
                if (guard!=SIZE_MAX && guard!=p) return -1;
                guard=p; block=to;
            }
        }
    }
    if (guard==SIZE_MAX && flag==4 && helper!=SIZE_MAX) {
        /* Early SPU handles validation statuses in a switch before logging.
         * Its zero-status edge enters the normal bundle-processing path. */
        for (size_t p=helper;p<ref && p<helper+64;p+=wk_width(im,p)) {
            int k; size_t to=wk_branch(im,p,&k); uint16_t h=wk_u16(im,p);
            if (to>ref && to-ref<=32 &&
                (((h&0xfd07)==0xb101 && !(h&0x800)) ||
                 ((h&0xf800)==0xe000 && wk_u16(im,p+2)==0x2901))) {
                if (guard!=SIZE_MAX && guard!=p) return -1;
                guard=p; block=to;
            }
        }
    }
    if (guard==SIZE_MAX && helper!=SIZE_MAX) {
        /* Later SPU builds outline the fatal logging code into a cold helper. */
        for (size_t m=0;m<im->nmodules;m++) {
            struct wk_range r=im->modules[m].text;
            for (size_t p=r.start;p+4<=r.end;p+=wk_width(im,p)) {
                int k; size_t to=wk_branch(im,p,&k);
                if (k!=3 || to!=helper) continue;
                size_t from=wk_function(im,p);
                if (from==SIZE_MAX || p-from>2048) continue;
                for (size_t q=from;q<p;q+=wk_width(im,q)) {
                    if (flag==4 && q>=from+2 && q<from+48 && wk_u16(im,q)==0xbf00 &&
                        (wk_u16(im,q-2)&0xfd07)==0xb100 && wk_u16(im,q+2)==0x4618) {
                        int next; (void)wk_branch(im,q+4,&next);
                        if (next==3) {
                            if (guard!=SIZE_MAX && guard!=q) return -1;
                            guard=q; block=p;
                        }
                    }
                    int branch; size_t dest=wk_branch(im,q,&branch);
                    if (branch==1 && dest<=p && p-dest<=16 && wk_straight(im,dest,p)) {
                        if (guard!=SIZE_MAX && guard!=q) return -1;
                        guard=q; block=dest;
                    }
                }
            }
        }
    }
    if (guard==SIZE_MAX && flag==8 && helper!=SIZE_MAX) {
        /* Recognize our removed wide guard between the authentication callback's
         * zero comparison and the next call, within this panic's owner. */
        for (size_t p=helper+4;p+8<ref;p+=2) {
            int k; (void)wk_branch(im,p+4,&k);
            if (wk_u16(im,p)==0xbf00 && wk_u16(im,p+2)==0xbf00 &&
                wk_u16(im,p-2)==0x2800 && (wk_u16(im,p-4)&0xff87)==0x4780 && k==3) {
                if (guard!=SIZE_MAX && guard!=p) return -1;
                guard=p; block=ref;
            }
        }
    }
    const unsigned char nop[4]={0,0xbf,0,0xbf};
    if (guard==SIZE_MAX) { fprintf(stderr,"Cannot resolve the ARM %s.\n",name); return -1; }
    if (flag==4 && block>guard && guard<ref && ref-guard<128) {
        /* Inline SPU: the zero-result branch skips the panic. Force that path. */
        uint16_t h=wk_u16(im,guard);
        if (((h&0xfd00)==0xb100 && !(h&0x800)) || (h&0xf800)==0xe000) {
            int k; size_t skip=wk_branch(im,guard,&k);
            return wk_b(im,name,guard,skip);
        }
    }
    return wk_add(im,name,guard,nop,wk_width(im,guard));
}
#include "nand.c"
#include "ppn_pools.c"
#include "nor_read.c"
#include "nor_image.c"
/* serial_getc: if(!uart_initted || !gPESF->rr0()) return -1; return gPESF->rd0(); */
static int wk_serial_getc_zero(const struct wk_image *im) {
    static const struct { uint32_t w,mask; } body[]={
        {0xe92d4090,~0u},{0xe28d7004,~0u},{0xe59f3000,0xfffff000},{0xe5933000,~0u},{0xe3530000,~0u},
        {0x1a000001,~0u},{0xe3e00000,~0u},{0xe8bd8090,~0u},{0xe59f4000,0xfffff000},{0xe5943000,~0u},
        {0xe5933010,~0u},{0xe12fff33,~0u},{0xe3500000,~0u},{0x0afffff7,~0u},{0xe5943000,~0u},{0xe5933014,~0u}};
    const size_t n=sizeof(body)/sizeof(*body);
    struct wk_range text=im->modules[0].text;
    size_t found=SIZE_MAX;
    for(size_t p=text.start;p+n*4<=text.end;p+=4) {
        size_t i=0;
        while(i<n && (read_le32(im->b+p+i*4)&body[i].mask)==body[i].w) i++;
        if(i<n) continue;
        if(found!=SIZE_MAX) return kp_unsupported("More than one serial_getc candidate");
        found=p;
    }
    if(found==SIZE_MAX) return kp_unsupported("Cannot find serial_getc");
    static const unsigned char mov_r0_0[]={0x00,0x00,0xa0,0xe3};
    return wk_add(im,"serial_getc returns 0",found+24,mov_r0_0,4);
}
#include "arm32_jb.c"

/* APFS rejects a root mount unless current_proc() is kernproc:
 * `cmp rA,rB; beq allowed`, then the diagnostic and EPERM. rA is compared
 * with itself instead. */
static int wk_apfs_mount_auth(struct wk_image *im) {
    const char *label="APFS kernel-task mount authorization";
    size_t s=wk_string(im,"%s:%d: not allowed to mount as root",1);
    if(s==SIZE_MAX) { kp_absent("APFS kernel-task mount authorization diagnostic is absent");return 0; }
    struct wk_refs refs=wk_refs_to(im,wk_va(im,s));
    if(refs.overflow || refs.count!=1) return kp_unsupported("No unique APFS mount-authorization diagnostic reference");
    size_t ref=refs.positions[0],site=SIZE_MAX;
    for(size_t p=ref-20;p<ref;p+=2) {
        int kind;size_t to=wk_branch(im,p,&kind);
        uint16_t b=wk_u16(im,p),cmp=wk_u16(im,p-2);
        unsigned cond=wk_width(im,p)==2?(b>>8)&15:(b>>6)&15;
        if(kind!=1 || cond!=0 || to==SIZE_MAX || to<=ref || (cmp&0xffc0)!=0x4280) continue;
        if(site!=SIZE_MAX) return kp_unsupported("Ambiguous APFS mount-authorization check");
        site=p-2;
    }
    int eperm=0;
    for(size_t p=ref+2;p<ref+12 && !eperm;p+=wk_width(im,p)) {
        int kind;wk_branch(im,p,&kind);
        if(kind==3) eperm=(wk_u16(im,p+4)&0xf8ff)==0x2001;
    }
    if(site==SIZE_MAX || !eperm) return kp_unsupported("APFS mount-authorization comparison was not found");
    uint16_t cmp=wk_u16(im,site),self=(cmp&0xffc7)|(cmp&7)<<3;
    unsigned char bytes[2]={(unsigned char)self,(unsigned char)(self>>8)};
    return wk_add(im,label,site,bytes,2);
}
/* watchOS 8: after the table lookup, `rD = (proc == kernproc)` is built with
 * clz/lsrs #5, and a set KernelOnly bit (`lsls #29; bmi`) returns rD. */
static int wk_nvram_modern(struct wk_image *im,const struct nv_table *t) {
    struct wk_refs refs=wk_refs_to(im,wk_va(im,t->start));
    if(refs.overflow || !refs.count) return kp_unsupported("No reference to the NVRAM variable table");
    size_t selected=SIZE_MAX;
    for(size_t r=0;r<refs.count;r++) {
        struct wk_range code=wk_code(im,refs.positions[r]);
        size_t end=refs.positions[r]+0x2000<code.end?refs.positions[r]+0x2000:code.end;
        for(size_t p=refs.positions[r];p+12<=end;p+=2) {
            uint16_t a=wk_u16(im,p),b=wk_u16(im,p+2),s=wk_u16(im,p+4);
            unsigned zero=(b>>8)&15,d=(s&0xf8ff)==0x2001?(s>>8)&7:s&7;
            if((a&0xfff0)!=0xfab0 || (b&0xf0f0)!=0xf080 || zero>7) continue;
            if(s!=(0x0940|zero<<3|d) && s!=(0x2001|d<<8)) continue;
            for(size_t q=p+6;q<p+20;q+=wk_width(im,q)) {
                uint16_t x=wk_u16(im,q),y=wk_u16(im,q+2);
                if((x&0xffc0)!=0x0740 && !(x==0xea5f && (y&0x70f0)==0x7040)) continue;
                size_t m=q+wk_width(im,q);int kind;
                if(wk_u16(im,m)>>12!=0xd && wk_width(im,m)==2) m+=2; /* an interleaved store */
                size_t to=wk_branch(im,m,&kind);
                uint16_t c=wk_u16(im,m);
                unsigned cond=wk_width(im,m)==2?(c>>8)&15:(c>>6)&15;
                if(kind!=1 || cond!=4 || to==SIZE_MAX) break;
                uint16_t ret=wk_u16(im,to);
                if(ret!=(0x4600|d<<3) && ret!=(uint16_t)(d<<3)) break;
                if(selected!=SIZE_MAX && selected!=p+4) return kp_unsupported("Ambiguous NVRAM KernelOnly gate");
                selected=p+4;break;
            }
        }
    }
    if(selected==SIZE_MAX) return kp_unsupported("NVRAM KernelOnly result and return path were not found");
    uint16_t lsrs=wk_u16(im,selected),one=(lsrs&0xf8ff)==0x2001?lsrs:0x2001|(lsrs&7)<<8;
    unsigned char bytes[2]={(unsigned char)one,(unsigned char)(one>>8)};
    return wk_add(im,"Allow NVRAM KernelOnly access",selected,bytes,2);
}
static int wk_nvram(struct wk_image *im) {
    struct nv_image *nv=calloc(1,sizeof(*nv));
    if(!nv) return -1;
    nv->buf=im->b;nv->len=im->len;nv->pointer_size=4;
    /* wk_open already validated the top-level segment extents. */
    size_t p=28;
    for(uint32_t i=0;i<read_le32(im->b+16);i++) {
        uint32_t cmd=read_le32(im->b+p),size=read_le32(im->b+p+4);
        if(cmd==1 && read_le32(im->b+p+36)) {
            if(nv->map_count==1024) { free(nv);return -1; }
            nv->maps[nv->map_count++]=(struct nv_map){read_le32(im->b+p+32),
                read_le32(im->b+p+36),read_le32(im->b+p+24),!memcmp(im->b+p+8,"__DATA",6)};
        }
        p+=size;
    }
    struct nv_table table;
    int rc=nv_find(nv,0,&table);
    if(!rc) rc=nv_legacy(nv,&table);
    else if(!nv_find(nv,1,&table)) rc=wk_nvram_modern(im,&table);
    else fprintf(stderr,"Cannot validate a unique NVRAM variable table.\n");
    free(nv);return rc;
}

/* Replace the body with: if (flags) *flags = 0; return 1; */
static int wk_debugger(struct wk_image *im) {
    static const unsigned char thumb[]={0x00,0x28,0x01,0xd0,0x00,0x23,0x03,0x60,0x01,0x20,0x70,0x47};
    static const unsigned char arm[]={0x00,0x00,0x50,0xe3,0x00,0x30,0xa0,0x13,0x00,0x30,0x80,0x15,
                                      0x01,0x00,0xa0,0xe3,0x1e,0xff,0x2f,0xe1};
    size_t p=wk_symbol(im,"_PE_i_can_has_debugger");
    if(p==SIZE_MAX) {
        if(!memmem(im->b,im->len,"i_can_has_debugger",18)) {
            kp_absent("This kernel has no PE_i_can_has_debugger gate");return 0;
        }
        return kp_unsupported("PE_i_can_has_debugger has no unique symbol; stripped fallback is unavailable");
    }
    int is_thumb=0;
    size_t next=SIZE_MAX;
    for(uint32_t j=0;j<im->nsyms;j++) {
        const unsigned char *sym=im->b+im->symoff+(size_t)j*12;
        if(sym[4]&0xe0) continue;
        uint32_t value=read_le32(sym+8);
        size_t at=wk_off(im,value&~1u);
        if(at==p && ((value&1u) || (sym[6]&8u))) is_thumb=1;
        if(at!=SIZE_MAX && at>p && at<next) next=at;
    }
    const unsigned char *body=is_thumb?thumb:arm;
    size_t n=is_thumb?sizeof(thumb):sizeof(arm);
    if(next==SIZE_MAX || next-p<n) return kp_unsupported("PE_i_can_has_debugger is too small for its replacement");
    for(size_t i=0;i<n;i+=4)
        if(wk_add(im,"PE_i_can_has_debugger",p+i,body+i,4)) return -1;
    return 0;
}
/* AMFI start parses the boot-arg, then `beq` skips `movs rX,#1; str[b] rX,[flag]`. */
static int wk_amfi_get_out_of_my_way(struct wk_image *im) {
    const char *name="amfi_get_out_of_my_way";
    size_t s=wk_string(im,name,0),ref;
    if(s==SIZE_MAX) {
        if(!memmem(im->b,im->len,name,strlen(name))) { kp_absent("This kernel has no amfi_get_out_of_my_way boot-arg");return 0; }
        return kp_unsupported("amfi_get_out_of_my_way string is ambiguous");
    }
    if(wk_unique(wk_refs_to(im,wk_va(im,s)),&ref)) {
        /* ARMv6 kernels build AMFI in ARM mode with literal-pool references. */
        struct wk_refs arm={{0},0,0};
        wk_arm_references(&arm,im,wk_va(im,s));
        if(wk_unique(arm,&ref)) return kp_unsupported("No unique reference to amfi_get_out_of_my_way");
        static const unsigned char arm_nop[4]={0x00,0x00,0xa0,0xe1};
        size_t end=SIZE_MAX;
        for(size_t x=ref+8;x<ref+0x60 && x+4<=im->len;x+=4)
            if((read_le32(im->b+x-4)&UINT32_C(0x0c100000))==UINT32_C(0x04000000) &&
               (read_le32(im->b+x-8)&UINT32_C(0x0fff0fff))==UINT32_C(0x03a00001)) { end=x;break; }
        if(end==SIZE_MAX) return kp_unsupported("No ARM amfi_get_out_of_my_way flag store");
        size_t hits=0,nops=0;
        for(size_t q=ref+4;q+8<end;q+=4) {
            size_t t;
            if(wk_arm_beq(im,q,&t) || wk_arm_bne(im,q,&t)) {
                if(t!=end) continue;
                if(wk_add(im,"AMFI amfi_get_out_of_my_way",q,arm_nop,4)) return -1;
                hits++;
            } else if(wk_arm_nop(read_le32(im->b+q))) nops++;
        }
        if(!hits && nops) {
            /* Already patched: report the NOPs as unchanged edits. */
            for(size_t q=ref+4;q+8<end;q+=4)
                if(wk_arm_nop(read_le32(im->b+q)) &&
                   wk_add(im,"AMFI amfi_get_out_of_my_way",q,im->b+q,4)) return -1;
            return 0;
        }
        if(!hits) return kp_unsupported("No ARM branch skips the amfi_get_out_of_my_way flag store");
        return 0;
    }
    struct wk_range code=wk_code(im,ref);
    const unsigned char nop[2]={0x00,0xbf};
    size_t found=SIZE_MAX,found_end=SIZE_MAX;
    for(size_t q=ref;q<ref+0x40 && q+4<=code.end;q+=wk_width(im,q)) {
        /* Later boot-args follow the same pattern; the first flag store is ours. */
        if(found_end!=SIZE_MAX && q>=found_end) break;
        uint16_t h=wk_u16(im,q);
        if((h&0xff00)!=0xd000 && h!=0xbf00) continue;
        size_t t=SIZE_MAX;
        if(h==0xbf00) {
            /* Already patched: the NOP follows the debug-flag TST.W. */
            if(q<ref+4 || (wk_u16(im,q-4)&0xfbf0)!=0xf010 || (wk_u16(im,q-2)&0x0f00)!=0x0f00) continue;
            for(size_t x=q+2;x<q+0x30 && x+4<=code.end;x+=wk_width(im,x)) {
                uint16_t v=wk_u16(im,x),w=wk_u16(im,x-4);
                if(x>q+2 && ((wk_u16(im,x-2)&0xf000)==0x6000 || (wk_u16(im,x-2)&0xf800)==0x7000 ||
                             (w&0xfff0)==0xf880 || (w&0xfff0)==0xf8c0)) { t=x;break; }
                (void)v;
            }
        } else {
            int kind; t=wk_branch(im,q,&kind);
            if(kind!=1 || t==SIZE_MAX || t<=q || t-q>0x30) continue;
        }
        if(t==SIZE_MAX || t-q<6) continue;
        size_t e=t;
        /* XNU 1357 ends the store block with `b t` over a literal-pool halfword. */
        for(size_t x=q+2;x+2<=t;x+=wk_width(im,x)) {
            uint16_t v=wk_u16(im,x);
            if((v&0xf800)!=0xe000) continue;
            int32_t d=(int32_t)((v&0x7ff)<<21)>>20;
            if((int64_t)x+4+d==(int64_t)t && t-x<=4) e=x;
            break;
        }
        uint16_t s2=wk_u16(im,e-2),s4=wk_u16(im,e-4);
        int store=(s2&0xf800)==0x6000 || (s2&0xf800)==0x7000 ||
                  (s4&0xfff0)==0xf880 || (s4&0xfff0)==0xf8c0;
        int one=0;
        for(size_t x=q+2;x<t;x+=wk_width(im,x)) if((wk_u16(im,x)&0xf8ff)==0x2001) one=1;
        if(!store || !one) continue;
        if(found!=SIZE_MAX && found!=q) return kp_unsupported("amfi_get_out_of_my_way guard is ambiguous");
        found=q;found_end=t;
    }
    if(found==SIZE_MAX) return kp_unsupported("No validated amfi_get_out_of_my_way guard after its boot-arg parse");
    return wk_add(im,"AMFI amfi_get_out_of_my_way",found,nop,2);
}
static int patch_arm32_kernel(unsigned char *buf,size_t len,uint64_t selection) {
    struct wk_image im;
    if(wk_open(&im,buf,len)) { fprintf(stderr,"Invalid or unsupported ARM Mach-O kernel metadata.\n");return -1; }
    int failed=0;
    for(unsigned id=0;id<KP_COUNT;id++) if(selection&KP_BIT(id)) {
        kp_begin((enum kp_id)id);
        int rc=0;
        switch(id) {
        case KP_AMFI_TRUST:rc=wk_amfi(&im);break;
        case KP_CS_ENFORCEMENT:case KP_LIBRARY_VALIDATION:rc=wk_policy(&im,(enum kp_id)id);break;
        case KP_AMFI_SHA1:
            /* Every ARM64 kernel with the policy logs this when it rejects a hash type. */
            if(im.xnu<8019 || !memmem(im.b,im.len,"Hash type is not SHA256",23))
                kp_absent("This kernel's AMFI has no SHA-1 code-directory policy");
            else rc=kp_unsupported("ARM SHA-1 policy finder unavailable");
            break;
        case KP_LAUNCH_CONSTRAINTS:case KP_DEVELOPER_MODE:
            if(im.xnu<8792) kp_absent("This XNU generation predates this AMFI feature");
            else rc=kp_unsupported("ARM AMFI feature finder unavailable");
            break;
        case KP_FIRMWARE:rc=wk_firmware(&im);break;
        case KP_SPU:rc=wk_failure(&im,"firmware validation failed","SPU firmware-validation failure guard",4);break;
        case KP_ROOTVP:rc=wk_failure(&im,"rootvp not authenticated after mounting","rootvp authentication panic guard",8);break;
        case KP_ROOT_HASH:case KP_LOCAL_SIGNING:case KP_UNENCRYPTED:
            /* ARMv7k watchOS lacks these iOS filesystem/signing guards. */
            if(im.subtype==12) kp_absent("This watchOS kernel has no targeted filesystem/signing guard");
            else if(im.xnu<8019) kp_absent("This XNU generation predates the targeted filesystem/signing guard");
            else rc=kp_unsupported("No validated ARM finder for this guard");
            break;
        case KP_APFS_MOUNT_AUTH:rc=wk_apfs_mount_auth(&im);break;
        case KP_APFS_REMOUNT:rc=wj_apfs_remount(&im);break;
        case KP_STORAGE_KEYS:kp_absent("Legacy UID AES storage access targets ARM64 kernels");break;
        case KP_FAIRPLAY_VALIDATION:rc=wk_fairplay(&im);break;
        case KP_VM_MAP_PROTECTION:rc=wj_vm_map_wx(&im,KP_VM_MAP_PROTECTION);break;
        case KP_AMFI_VNODE_VALIDATION:rc=wk_amfi_vnode_validation(&im);break;
        case KP_LEGACY_CS_VALIDATION:rc=wk_legacy_cs_validation(&im);break;
        case KP_NAND_PRESERVE:rc=wk_nand_preserve(&im);break;
        case KP_PPN_POOLS:rc=wk_ppn_pools(&im);break;
        case KP_PPN_REFORMAT:rc=wk_ppn_reformat(&im);break;
        case KP_NOR_READ_BRIDGE:rc=wk_nor_read_bridge(&im);break;
        case KP_NOR_IMAGE_VALIDATION:rc=wk_nor_image_validation(&im);break;
        case KP_SERIAL_GETC_ZERO:rc=wk_serial_getc_zero(&im);break;
        case KP_NVRAM_KERNEL_ONLY:rc=wk_nvram(&im);break;
        case KP_DEBUGGER:rc=wk_debugger(&im);break;
        case KP_AMFI_GET_OUT_OF_MY_WAY:rc=wk_amfi_get_out_of_my_way(&im);break;
        case KP_IOMFB_AP_BICS:kp_absent("ARM32 IOMFB never selects SEP-backed BICS");rc=0;break;
        case KP_IMG4_FIRMWARE:case KP_CRYPTEX:case KP_AKS_ERRORS:case KP_KEYBAG_IDENTITY:case KP_BIOMETRIC_SEP:case KP_SEP_FAILURES:
            kp_absent("This patch targets the SEP and AppleImage4 drivers of ARM64 kernels");break;
        default:rc=id>=KP_TFP0?patch_arm32_jailbreak(&im,(enum kp_id)id):-1;break;
        }
        if(kp_finish(rc)) failed=1;
    }
    return failed?-1:0;
}
