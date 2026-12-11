"""Opt-in signed immediate loads and bounded single-thread release stores.

Decode exact encodings only; no acquire/release synchronization equivalence
is claimed. All original words remain in the generated closure manifest.
"""
from local_fp import lift
def decode(w):
    d,n=w&31,(w>>5)&31
    base=32 if n==31 else n
    if w&0x3ffffc00==0x089ffc00:
        return ("store_release",d,base,0,8<<((w>>30)&3))
    sizes={0x38800000:(8,64),0x38c00000:(8,32),
           0x78800000:(16,64),0x78c00000:(16,32),0xb8800000:(32,64)}
    pair=sizes.get(w&0xffe00000);mode=(w>>10)&3
    if pair is None or d==31 or mode==2:return None
    bits,width=pair;off=lift.sign_value((w>>12)&511,9)
    if mode==0:return ("loads",d,base,off,width,bits)
    if n==d:return None # constrained-unpredictable base/destination overlap
    return ("signed_writeback",d,base,off,width,bits,mode==3)

def install():
    old_decode,old_emit=lift.decode,lift.emit_op
    def combined(w):
        result=old_decode(w)
        return decode(w) if result is None else result
    def emit(op,index=0):
        k,d,n,off,width,*extra=op
        if k=="store_release":
            return f"m.write({lift.expr_reg(n)},{width//8},{lift.expr_reg(d)});"
        if k=="signed_writeback":
            bits,pre=extra
            return ("{ const auto base="+lift.expr_reg(n)+"; const auto next=base+"+str(off)+"ULL; "
                    +"const auto a="+("next" if pre else "base")+"; "
                    +f"const auto v=sext(m.load(a,{bits//8}),{bits}) & bitmask({width}); "
                    +f"r.x[{d}]=v; r.x[{n}]=next; }}")
        return old_emit(op,index)
    lift.decode,lift.emit_op=combined,emit
    return old_decode,old_emit

# Independently assembled and disassembled using clang/llvm-objdump.
TESTS={
    0x089ffd09:("store_release",9,8,0,8),
    0x489ffc43:("store_release",3,2,0,16),
    0x889ffca4:("store_release",4,5,0,32),
    0xc89ffd09:("store_release",9,8,0,64),
    0xc89fffff:("store_release",31,32,0,64),
    0x38df8021:("loads",1,1,-8,32,8),
    0x389f8021:("loads",1,1,-8,64,8),
    0x78df0061:("loads",1,3,-16,32,16),
    0x78810061:("loads",1,3,16,64,16),
    0xb89fc100:("loads",0,8,-4,64,32),
    0x78c10d0a:("signed_writeback",10,8,16,32,16,True),
    0x789f050a:("signed_writeback",10,8,-16,64,16,False),
    0x38c10fe5:("signed_writeback",5,32,16,32,8,True),
    0xb8808422:("signed_writeback",2,1,8,64,32,False),
}
def self_test():
    for w,op in TESTS.items():
        assert decode(w)==op,(hex(w),decode(w),op)
        assert lift.decode(w) is None,(hex(w),lift.decode(w))
    assert decode(0x78c10d08) is None
    assert decode(0x38df8821) is None
