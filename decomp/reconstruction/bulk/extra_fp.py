#!/usr/bin/env python3
"""Opt-in guarded SIMD extension; existing pipelines retain their decoder."""
import local_fp as local
fp=local.fp
calls=local.calls
KINDS={"fp_extra_cmp","fp_extra_pair","fp_extra_lane"}
MODES=("eq","ge","gt","absge","absgt")

def decode(w):
    d,n,m=w&31,(w>>5)&31,(w>>16)&31
    bits=64 if w&(1<<22) else 32
    q=bool(w&(1<<30)); scalar=bool(w&(1<<28))
    key=w&0xafa0fc00
    mode={0x0e20e400:"eq",0x2e20e400:"ge",0x2ea0e400:"gt",
          0x2e20ec00:"absge",0x2ea0ec00:"absgt"}.get(key)
    if mode is not None:
        if scalar and not q or not scalar and bits==64 and not q:return None
        total=bits if scalar else 128 if q else 64
        return ("fp_extra_cmp",d,n,m,bits,mode,total)
    if w&0xffbffc00==0x7e30d800:
        return ("fp_extra_pair",d,n,0,bits,bits,True)
    if w&0xbfa0fc00==0x2e20d400:
        if bits==64 and not q:return None
        return ("fp_extra_pair",d,n,m,bits,128 if q else 64,False)
    if w&0xffe0fc00==0x5e000400:
        imm=(w>>16)&31
        if imm&7==4:bits=32;index=imm>>3
        elif imm&15==8:bits=64;index=imm>>4
        else:return None
        return ("fp_extra_lane",d,n,0,bits,index)
    return None

CPP=r"""
// Ordinary FP comparison produces integer bit masks, not FP values.
inline void fp_extra_cmp(Registers& r,unsigned d,unsigned n,unsigned m,unsigned bits,unsigned total,unsigned mode) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i) {
        const auto a=vlane(r.v[n],bits,i),b=vlane(r.v[m],bits,i);
        double x=bits==32?static_cast<double>(fp_value<float>(a)):fp_value<double>(a);
        double y=bits==32?static_cast<double>(fp_value<float>(b)):fp_value<double>(b);
        if(mode>=3){x=std::fabs(x);y=std::fabs(y);}
        const bool ok=mode==0?x==y:mode==1||mode==3?x>=y:x>y;
        vputlane(out,bits,i,ok?bitmask(bits):0);
    }
    r.v[d]=out;
}
inline void fp_extra_pair(Registers& r,unsigned d,unsigned n,unsigned m,unsigned bits,unsigned total,bool scalar) {
    V128 out{};
    unsigned count=total/bits;
    for(unsigned i=0;i<count;++i) {
        const unsigned src=scalar||i<count/2?n:m;
        const unsigned j=scalar?0:(i%(count/2))*2;
        const auto a=vlane(r.v[src],bits,j),b=vlane(r.v[src],bits,j+1);
        vputlane(out,bits,i,bits==32?fp_binary_lane<float>(r,a,b,2):fp_binary_lane<double>(r,a,b,2));
    }
    r.v[d]=out;
}
inline void fp_extra_lane(Registers& r,unsigned d,unsigned n,unsigned bits,unsigned index) {
    const auto value=vlane(r.v[n],bits,index);
    r.v[d]=V128{value,0};
}
"""

def install():
    if getattr(fp,"extra_simd_installed",False):return
    old_decode,old_input,old_output,old_emit=fp.decode,fp.check_input,fp.check_output,fp.emit
    def combined(w):
        op=old_decode(w)
        return op if op is not None else decode(w)
    def check_input(op,vread,nzcv,condition):
        kind,d,n,m,bits,*extra=op
        if kind=="fp_extra_lane":return True
        if kind=="fp_extra_cmp":
            total=extra[1];regs=(n,m)
        elif kind=="fp_extra_pair":
            total,scalar=extra
            if scalar:total=bits*2
            regs=(n,) if scalar else (n,m)
        else:return old_input(op,vread,nzcv,condition)
        return all(fp.finite_normal_or_zero(x,bits) for reg in regs for x in fp.lanes(vread(reg),bits,total))
    def check_output(op,vread,fpsr):
        kind,d,n,m,bits,*extra=op
        if kind not in KINDS:return old_output(op,vread,fpsr)
        if fpsr&~16:return False
        if kind in ("fp_extra_cmp","fp_extra_lane"):return True
        return all(fp.finite_normal_or_zero(x,bits) for x in fp.lanes(vread(d),bits,extra[0]))
    def emit(op):
        kind,d,n,m,bits,*extra=op
        if kind=="fp_extra_cmp":return f"fp_extra_cmp(r,{d},{n},{m},{bits},{extra[1]},{MODES.index(extra[0])});"
        if kind=="fp_extra_pair":return f"fp_extra_pair(r,{d},{n},{m},{bits},{extra[0]},{str(extra[1]).lower()});"
        if kind=="fp_extra_lane":return f"fp_extra_lane(r,{d},{n},{bits},{extra[0]});"
        return old_emit(op)
    fp.decode,fp.check_input,fp.check_output,fp.emit=combined,check_input,check_output,emit
    fp.CPP+=CPP
    fp.extra_simd_installed=True

# These exact words were independently assembled with clang for AArch64.
TESTS={
    0x2ea2e420:("fp_extra_cmp",0,1,2,32,"gt",64),
    0x6ea2e420:("fp_extra_cmp",0,1,2,32,"gt",128),
    0x6ee2e420:("fp_extra_cmp",0,1,2,64,"gt",128),
    0x7ea2e420:("fp_extra_cmp",0,1,2,32,"gt",32),
    0x7ee2e420:("fp_extra_cmp",0,1,2,64,"gt",64),
    0x2e22e420:("fp_extra_cmp",0,1,2,32,"ge",64),
    0x0e22e420:("fp_extra_cmp",0,1,2,32,"eq",64),
    0x2ea2ec20:("fp_extra_cmp",0,1,2,32,"absgt",64),
    0x2e22ec20:("fp_extra_cmp",0,1,2,32,"absge",64),
    0x7e30d820:("fp_extra_pair",0,1,0,32,32,True),
    0x7e70d820:("fp_extra_pair",0,1,0,64,64,True),
    0x2e22d420:("fp_extra_pair",0,1,2,32,64,False),
    0x6e22d420:("fp_extra_pair",0,1,2,32,128,False),
    0x6e62d420:("fp_extra_pair",0,1,2,64,128,False),
    0x5e0c0400:("fp_extra_lane",0,0,0,32,1),
    0x5e180420:("fp_extra_lane",0,1,0,64,1),
}
def self_test():
    for word,expected in TESTS.items():assert decode(word)==expected,(hex(word),decode(word),expected)
    for word in (0x2ee2e420,0x3ea2e420,0x2e62d420,0x5e000400,0x5e010400):
        assert decode(word) is None,hex(word)
