#!/usr/bin/env python3
"""Opt-in bit-exact SIMD integer lanes and permutations; no FP arithmetic."""
import local_fp as local
from local_fp import calls,lift,fp

KINDS={"v_extra_shift","v_extra_neg","v_extra_perm","v_extra_minmax","v_extra_sign"}
PERMS=("zip1","zip2","uzp1","uzp2","trn1","trn2")

def decode(w):
    d,n,m=w&31,(w>>5)&31,(w>>16)&31
    q=bool(w&(1<<30))
    total=128 if q else 64
    bits=8<<((w>>22)&3)
    if bits==64 and not q:return None
    key=w&0xbf20fc00
    if key in (0x0e204400,0x2e204400):
        return ("v_extra_shift",d,n,m,total,bits,key==0x0e204400)
    if w&0xbf3ffc00==0x2e20b800:
        return ("v_extra_neg",d,n,0,total,bits)
    perm={0x0e003800:"zip1",0x0e007800:"zip2",0x0e001800:"uzp1",0x0e005800:"uzp2",
          0x0e002800:"trn1",0x0e006800:"trn2"}.get(w&0xbf20fc00)
    if perm:return ("v_extra_perm",d,n,m,total,bits,perm)
    if key in (0x0e206400,0x0e206c00,0x2e206400,0x2e206c00):
        if bits==64:return None
        return ("v_extra_minmax",d,n,m,total,bits,not bool(w&(1<<29)),bool(w&(1<<11)))
    if w&0xbfbffc00 in (0x0ea0f800,0x2ea0f800):
        return ("v_extra_sign",d,n,0,total,64 if w&(1<<22) else 32,bool(w&(1<<29)))
    return None

CPP=r"""
inline void v_extra_shift(Registers& r,unsigned d,unsigned n,unsigned m,unsigned total,unsigned bits,bool sign) {
    V128 out{};
    const std::uint64_t mask=bitmask(bits),top=std::uint64_t(1)<<(bits-1);
    for(unsigned i=0;i<total/bits;++i) {
        auto a=vlane(r.v[n],bits,i);
        const unsigned low=vlane(r.v[m],bits,i)&255;
        const int s=low<128?static_cast<int>(low):static_cast<int>(low)-256;
        std::uint64_t value=0;
        if(s>=0) { if(static_cast<unsigned>(s)<bits)value=a<<s; }
        else {
            const unsigned k=static_cast<unsigned>(-s);
            const bool negative=sign&&(a&top);
            if(k>=bits)value=negative?mask:0;
            else {
                value=a>>k;
                if(negative)value|=mask^bitmask(bits-k);
            }
        }
        vputlane(out,bits,i,value);
    }
    r.v[d]=out;
}
inline void v_extra_neg(Registers& r,unsigned d,unsigned n,unsigned total,unsigned bits) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i)vputlane(out,bits,i,0ULL-vlane(r.v[n],bits,i));
    r.v[d]=out;
}
inline void v_extra_perm(Registers& r,unsigned d,unsigned n,unsigned m,unsigned total,unsigned bits,unsigned mode) {
    V128 out{};
    const unsigned count=total/bits,half=count/2,odd=mode&1;
    for(unsigned i=0;i<count;++i) {
        unsigned reg,j;
        if(mode<2){reg=i&1?m:n;j=i/2+odd*half;}
        else if(mode<4){reg=i<half?n:m;j=(i%half)*2+odd;}
        else {reg=i&1?m:n;j=(i/2)*2+odd;}
        vputlane(out,bits,i,vlane(r.v[reg],bits,j));
    }
    r.v[d]=out;
}
inline void v_extra_minmax(Registers& r,unsigned d,unsigned n,unsigned m,unsigned total,unsigned bits,bool sign,bool minimum) {
    V128 out{};
    const auto bias=sign?1ULL<<(bits-1):0ULL;
    for(unsigned i=0;i<total/bits;++i) {
        const auto a=vlane(r.v[n],bits,i),b=vlane(r.v[m],bits,i);
        const bool less=(a^bias)<(b^bias);
        vputlane(out,bits,i,(minimum?less:!less)?a:b);
    }
    r.v[d]=out;
}
inline void v_extra_sign(Registers& r,unsigned d,unsigned n,unsigned total,unsigned bits,bool negate) {
    V128 out{};
    const auto mask=1ULL<<(bits-1);
    for(unsigned i=0;i<total/bits;++i) {
        const auto a=vlane(r.v[n],bits,i);
        vputlane(out,bits,i,negate?a^mask:a&~mask);
    }
    r.v[d]=out;
}
"""

def install():
    if getattr(lift,"extra_integer_simd_installed",False):return
    old_decode,old_emit=lift.decode,lift.emit_op
    def combined(w):
        op=old_decode(w)
        return op if op is not None else decode(w)
    def emit(op,index=0):
        kind,d,n,m,total,*extra=op
        b=lambda x:str(bool(x)).lower()
        if kind=="v_extra_shift":return f"v_extra_shift(r,{d},{n},{m},{total},{extra[0]},{b(extra[1])});"
        if kind=="v_extra_neg":return f"v_extra_neg(r,{d},{n},{total},{extra[0]});"
        if kind=="v_extra_perm":return f"v_extra_perm(r,{d},{n},{m},{total},{extra[0]},{PERMS.index(extra[1])});"
        if kind=="v_extra_minmax":return f"v_extra_minmax(r,{d},{n},{m},{total},{extra[0]},{b(extra[1])},{b(extra[2])});"
        if kind=="v_extra_sign":return f"v_extra_sign(r,{d},{n},{total},{extra[0]},{b(extra[1])});"
        return old_emit(op,index)
    lift.decode,lift.emit_op=combined,emit
    fp.CPP+=CPP
    lift.extra_integer_simd_installed=True

# Exact words independently assembled and disassembled with clang/llvm-objdump.
TESTS={
    0x2e224420:("v_extra_shift",0,1,2,64,8,False),
    0x2e624420:("v_extra_shift",0,1,2,64,16,False),
    0x2ea24420:("v_extra_shift",0,1,2,64,32,False),
    0x6ee24420:("v_extra_shift",0,1,2,128,64,False),
    0x4e224420:("v_extra_shift",0,1,2,128,8,True),
    0x4e624420:("v_extra_shift",0,1,2,128,16,True),
    0x4ea24420:("v_extra_shift",0,1,2,128,32,True),
    0x4ee24420:("v_extra_shift",0,1,2,128,64,True),
    0x2e20b820:("v_extra_neg",0,1,0,64,8),
    0x6e60b820:("v_extra_neg",0,1,0,128,16),
    0x2ea0b820:("v_extra_neg",0,1,0,64,32),
    0x6ee0b820:("v_extra_neg",0,1,0,128,64),
    0x0e023820:("v_extra_perm",0,1,2,64,8,"zip1"),
    0x4e427820:("v_extra_perm",0,1,2,128,16,"zip2"),
    0x4e823820:("v_extra_perm",0,1,2,128,32,"zip1"),
    0x4ec27820:("v_extra_perm",0,1,2,128,64,"zip2"),
    0x0e021820:("v_extra_perm",0,1,2,64,8,"uzp1"),
    0x4e825820:("v_extra_perm",0,1,2,128,32,"uzp2"),
    0x4e422820:("v_extra_perm",0,1,2,128,16,"trn1"),
    0x4ec26820:("v_extra_perm",0,1,2,128,64,"trn2"),
    0x0e226420:("v_extra_minmax",0,1,2,64,8,True,False),
    0x4e626c20:("v_extra_minmax",0,1,2,128,16,True,True),
    0x0ea26420:("v_extra_minmax",0,1,2,64,32,True,False),
    0x6ea26420:("v_extra_minmax",0,1,2,128,32,False,False),
    0x2e626c20:("v_extra_minmax",0,1,2,64,16,False,True),
    0x0ea0f820:("v_extra_sign",0,1,0,64,32,False),
    0x4ee0f820:("v_extra_sign",0,1,0,128,64,False),
    0x6ea0f820:("v_extra_sign",0,1,0,128,32,True),
}
def self_test():
    for word,expected in TESTS.items():
        assert decode(word)==expected,(hex(word),decode(word),expected)
        assert lift.decode(word) is None,(hex(word),lift.decode(word))
    for word in (0x2ee24420,0x2ee0b820,0x0ec23820,0x4ee26420,0x0ee0f820):
        assert decode(word) is None,hex(word)
