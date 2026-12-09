#!/usr/bin/env python3
"""Bit-exact AArch64 SIMD state, memory and integer-lane operations.

Scalar floating-point bit moves, sign operations and immediate construction
are supported in the default FP environment. Floating arithmetic, conversion,
NaN processing and nondefault FP modes are deliberately not modeled here.
All 32 vector registers have 128-bit state; narrow writes clear high bits
except explicitly lane-preserving instructions.
"""
MASK=(1<<64)-1
VMASK=(1<<128)-1
LOGIC=("and","bic","or","orn","xor","bsl","bit","bif")

def signed(x,bits):
    return (x^ (1<<(bits-1)))-(1<<(bits-1))

def repeat(value,width,total):
    return sum(value<<i for i in range(0,total,width))

def fp_imm(imm,width):
    exp,frac=(8,23) if width==32 else (11,52)
    e=((1-((imm>>6)&1))<<(exp-1))|((((1<<(exp-3))-1) if imm&64 else 0)<<2)|((imm>>4)&3)
    return ((imm>>7)<<(width-1))|(e<<frac)|((imm&15)<<(frac-4))

MEM_IMM={}
MEM_UNS={}
MEM_REG={}
for size in (8,16,32,64,128):
    # Q uses the byte size field with opc=2/3.
    base=(0x3c800000 if size==128 else 0x3c000000|((size.bit_length()-4)<<30))
    for load in (False,True):
        key=base|(int(load)<<22)
        MEM_IMM[key|0x01000000]=(size,load)
        MEM_UNS[key]=(size,load)
        MEM_REG[key|0x00200800]=(size,load)
PAIR={}
for size,base in ((32,0x2d000000),(64,0x6d000000),(128,0xad000000)):
    for offset,mode in ((0,0),(-0x800000,1),(0x800000,3),(-0x1000000,0)):
        for load in (False,True):
            PAIR[(base+offset)|(int(load)<<22)]=(size,load,mode)

def lane(imm5):
    if not imm5:return None
    scale=(imm5&-imm5).bit_length()-1
    if scale>3:return None
    return 8<<scale,imm5>>(scale+1)

def decode(word):
    rd,rn,rm=word&31,(word>>5)&31,(word>>16)&31
    base=32 if rn==31 else rn
    q=bool(word&(1<<30))
    total=128 if q else 64
    key=word&0xffc00000
    if key in MEM_IMM:
        size,load=MEM_IMM[key]
        return ("v_mem",rd,base,((word>>10)&4095)*(size//8),size,load,0,-1,0,0)
    key=word&0xffe00000
    mode=(word>>10)&3
    if key in MEM_UNS and mode in (0,1,3):
        size,load=MEM_UNS[key]
        return ("v_mem",rd,base,signed((word>>12)&511,9),size,load,mode,-1,0,0)
    key=word&0xffe00c00
    if key in MEM_REG:
        size,load=MEM_REG[key]
        option=(word>>13)&7
        if option in (2,3,6,7):
            shift=(size//8).bit_length()-1 if word&(1<<12) else 0
            return ("v_mem",rd,base,rm,size,load,2,-1,option,shift)
    key=word&0xffc00000
    if key in PAIR:
        size,load,mode=PAIR[key]
        rt2=(word>>10)&31
        if not load or rd!=rt2:
            return ("v_mem",rd,base,signed((word>>15)&127,7)*(size//8),size,load,mode,rt2,0,0)
    key=word&0xfffffc00
    gm={0x1e270000:(32,True,False),0x1e260000:(32,False,False),
        0x9e670000:(64,True,False),0x9e660000:(64,False,False),
        0x9eaf0000:(64,True,True),0x9eae0000:(64,False,True)}
    if key in gm:
        size,to_vec,high=gm[key]
        if to_vec:
            return ("v_gp",rd,rn,1 if high else 0,size,high)
        return ("v_extract",rd,rn,1 if high else 0,size,size,False)
    scalar={0x1e204000:(32,"copy"),0x1e604000:(64,"copy"),
            0x1e20c000:(32,"abs"),0x1e60c000:(64,"abs"),
            0x1e214000:(32,"neg"),0x1e614000:(64,"neg")}
    if key in scalar:
        size,op=scalar[key]
        return ("v_scalar",rd,rn,0,size,op)
    key=word&0xffe01fe0
    if key in (0x1e201000,0x1e601000):
        size=64 if word&(1<<22) else 32
        return ("v_const",rd,0,fp_imm((word>>13)&255,size),size,"set")
    if word&0x9ff80c00==0x0f000400:
        imm=((word>>16)&7)*32+((word>>5)&31)
        cmode=(word>>12)&15
        op=bool(word&(1<<29))
        action="set"
        if cmode<8:
            value=repeat(imm<<((cmode//2)*8),32,64)
            if cmode&1:action="bic" if op else "or"
            elif op:value^=MASK
        elif cmode<12:
            value=repeat(imm<<(((cmode-8)//2)*8),16,64)
            if cmode&1:action="bic" if op else "or"
            elif op:value^=MASK
        elif cmode<14:
            shift=8 if cmode==12 else 16
            value=repeat((imm<<shift)|((1<<shift)-1),32,64)
            if op:value^=MASK
        elif cmode==14:
            value=(sum(255<<(8*i) for i in range(8) if imm&(1<<i))
                   if op else repeat(imm,8,64))
        else:
            if op and not q:return None
            size=64 if op else 32
            value=repeat(fp_imm(imm,size),size,64)
        return ("v_const",rd,0,value,total,action)
    key=word&0xbfe0fc00
    logic={0x0e201c00:"and",0x0e601c00:"bic",0x0ea01c00:"or",0x0ee01c00:"orn",
           0x2e201c00:"xor",0x2e601c00:"bsl",0x2ea01c00:"bit",0x2ee01c00:"bif"}
    if key in logic:return ("v_logic",rd,rn,rm,total,logic[key])
    if word&0xbffffc00==0x2e205800:
        return ("v_not",rd,rn,0,total)
    key=word&0xbf20fc00
    if key in (0x0e208400,0x2e208400):
        size=8<<((word>>22)&3)
        if size!=64 or q:
            return ("v_lane",rd,rn,rm,total,size,key==0x2e208400)
    # Three-same integer MUL/MLA/MLS. Size=11 is reserved, even with Q.
    key=word&0xbf20fc00
    multiply={0x0e209c00:"mul",0x0e209400:"mla",0x2e209400:"mls"}
    if key in multiply:
        size=8<<((word>>22)&3)
        if size!=64:return ("v_multiply",rd,rn,rm,total,size,multiply[key])
        return None
    # Three-different widening arithmetic: add/sub long and add/sub wide.
    # Q selects the high 64-bit half of narrow operands; U selects unsigned.
    # Reserved size=11 has no 128-bit integer lane form.
    key=word&0x9f20fc00
    if key in (0x0e200000,0x0e201000,0x0e202000,0x0e203000):
        size=8<<((word>>22)&3)
        if size==64:return None
        return ("v_wide_arithmetic",rd,rn,rm,128,size,not bool(word&(1<<29)),q,bool(key&0x2000),bool(key&0x1000))
    # SSHLL/USHLL and their upper-half variants: immh:immb encodes
    # source width plus shift. The entire result is 128 bits.
    if word&0x9f80fc00==0x0f00a400:
        immediate=(word>>16)&127
        if not 8<=immediate<64:return None
        size=1<<(immediate.bit_length()-1)
        return ("v_widen",rd,rn,immediate-size,128,size,not bool(word&(1<<29)),q)
    # XTN/XTN2 discard the upper half of each source lane. XTN2 preserves
    # the original destination's lower 64 bits, including rd==rn.
    if word&0xbf3ffc00==0x0e212800:
        size=8<<((word>>22)&3)
        if size!=64:return ("v_narrow",rd,rn,0,total,size,q)
        return None
    key=word&0xbfe0fc00
    l=lane((word>>16)&31)
    if l:
        size,index=l
        if key==0x0e000c00 and index==0 and (size!=64 or q):
            return ("v_dup_gp",rd,rn,0,total,size)
        if key==0x0e000400 and (size!=64 or q):
            return ("v_dup_lane",rd,rn,index,total,size)
        if key==0x0e003c00 and ((q and size==64) or (not q and size<=32)):
            return ("v_extract",rd,rn,index,size,64 if q else 32,False)
        if key==0x0e002c00 and size< (64 if q else 32):
            return ("v_extract",rd,rn,index,size,64 if q else 32,True)
        if word&0xffe0fc00==0x4e001c00:
            return ("v_gp",rd,rn,index,size,True)
        if word&0xffe08400==0x6e000400:
            imm4=(word>>11)&15
            if imm4%(size//8)==0:
                return ("v_insert",rd,rn,index,size,imm4//(size//8))
    return None

def seed_vectors(seed):
    return [((seed*0xd6e8feb86659fd93+i*0x0102030405060708+0x13579bdf2468ace0)&MASK)
            |(((seed*0xa0761d6478bd642f+i*0x1122334455667788+0x8877665544332211)&MASK)<<64)
            for i in range(32)]

def digest_vectors(v):
    h=14695981039346656037
    for value in v:
        for x in (value&MASK,value>>64):
            h=((h^x)*1099511628211)&MASK
    return h

def execute(op,r,v,load,store,extended):
    kind,rd,rn,imm,width,*extra=op
    def gp(i):return 0 if i==31 else r[i]
    def getlane(value,bits,index):return (value>>(bits*index))&((1<<bits)-1)
    def insert(old,val,bits,index):
        mask=((1<<bits)-1)<<(bits*index)
        return (old&~mask)|((val<<(bits*index))&mask)
    mask=(1<<width)-1
    if kind=="v_mem":
        read,mode,rt2,option,shift=extra
        offset=extended(gp(imm),option,shift) if mode==2 else imm
        base=gp(rn)
        address=(base+(0 if mode==1 else offset))&MASK
        regs=[rd] if rt2<0 else [rd,rt2]
        for j,t in enumerate(regs):
            a=(address+j*(width//8))&MASK
            if read:v[t]=load(a,width)
            else:store(a,width,v[t])
        if mode in (1,3):r[rn]=(base+offset)&MASK
        return
    if kind=="v_extract":
        dest,s=extra
        val=getlane(v[rn],width,imm)
        if s:val=signed(val,width)
        if rd!=31:r[rd]=val&((1<<dest)-1)
        return
    if kind=="v_gp":
        v[rd]=insert(v[rd],gp(rn),width,imm) if extra[0] else gp(rn)&mask
        return
    if kind=="v_insert":
        v[rd]=insert(v[rd],getlane(v[rn],width,extra[0]),width,imm)
        return
    if kind=="v_scalar":
        value=v[rn]&mask
        if extra[0]=="abs":value&=~(1<<(width-1))
        elif extra[0]=="neg":value^=1<<(width-1)
    elif kind=="v_const":
        value=imm|(imm<<64 if width==128 else 0)
        if extra[0]=="or":value=v[rd]|value
        elif extra[0]=="bic":value=v[rd]&~value
    elif kind=="v_logic":
        a,b,d=v[rn],v[imm],v[rd]
        name=extra[0]
        value={"and":a&b,"bic":a&~b,"or":a|b,"orn":a|~b,"xor":a^b,
               "bsl":(d&a)|(~d&b),"bit":(d&~b)|(a&b),"bif":(d&b)|(a&~b)}[name]
    elif kind=="v_not":value=~v[rn]
    elif kind=="v_lane":
        bits,sub=extra
        lm=(1<<bits)-1
        value=sum(((getlane(v[rn],bits,i)+(-1 if sub else 1)*getlane(v[imm],bits,i))&lm)<<(i*bits)
                  for i in range(width//bits))
    elif kind=="v_multiply":
        bits,mode=extra
        lm=(1<<bits)-1
        value=0
        for i in range(width//bits):
            product=getlane(v[rn],bits,i)*getlane(v[imm],bits,i)
            if mode=="mla":product=getlane(v[rd],bits,i)+product
            elif mode=="mls":product=getlane(v[rd],bits,i)-product
            value|=(product&lm)<<(i*bits)
    elif kind=="v_wide_arithmetic":
        bits,sign,high,sub,wide=extra
        value=0
        for i in range(64//bits):
            j=i+(64//bits if high else 0)
            a=getlane(v[rn],2*bits,i) if wide else getlane(v[rn],bits,j)
            b=getlane(v[imm],bits,j)
            if sign:
                if not wide:a=signed(a,bits)
                b=signed(b,bits)
            value|=((a-b if sub else a+b)&((1<<(2*bits))-1))<<(2*bits*i)
    elif kind=="v_widen":
        bits,sign,high=extra
        value=0
        for i in range(64//bits):
            x=getlane(v[rn],bits,i+(64//bits if high else 0))
            if sign:x=signed(x,bits)
            value|=((x<<imm)&((1<<(2*bits))-1))<<(2*bits*i)
    elif kind=="v_narrow":
        bits,high=extra
        low=sum((getlane(v[rn],2*bits,i)&((1<<bits)-1))<<(bits*i)
                for i in range(64//bits))
        value=(v[rd]&MASK)|(low<<64) if high else low
    elif kind in ("v_dup_gp","v_dup_lane"):
        bits=extra[0]
        val=(gp(rn)&((1<<bits)-1)) if kind=="v_dup_gp" else getlane(v[rn],bits,imm)
        value=repeat(val,bits,width)
    else:raise AssertionError(op)
    v[rd]=value&mask

def emit(op):
    kind,rd,rn,imm,width,*extra=op
    b=lambda x:str(bool(x)).lower()
    if kind=="v_mem":
        read,mode,rt2,option,shift=extra
        return f"vmem(r,m,{rd},{rn},{imm}ULL,{width},{b(read)},{mode},{rt2},{option},{shift});"
    if kind=="v_extract":
        return f"vextract(r,{rd},{rn},{imm},{width},{extra[0]},{b(extra[1])});"
    if kind=="v_gp":
        return f"vfromgp(r,{rd},{rn},{imm},{width},{b(extra[0])});"
    if kind=="v_insert":
        return f"vputlane(r.v[{rd}],{width},{imm},vlane(r.v[{rn}],{width},{extra[0]}));"
    if kind=="v_scalar":
        return f"vscalar(r,{rd},{rn},{width},{('copy','abs','neg').index(extra[0])});"
    if kind=="v_const":
        return f"vconstant(r,{rd},{imm}ULL,{width},{('set','or','bic').index(extra[0])});"
    if kind=="v_logic":
        return f"vlogic(r,{rd},{rn},{imm},{width},{LOGIC.index(extra[0])});"
    if kind=="v_not":
        return f"r.v[{rd}]=vtruncate(V128{{~r.v[{rn}][0],~r.v[{rn}][1]}},{width});"
    if kind=="v_lane":
        return f"vlane_arithmetic(r,{rd},{rn},{imm},{width},{extra[0]},{b(extra[1])});"
    if kind=="v_multiply":
        return f"vlane_multiply(r,{rd},{rn},{imm},{width},{extra[0]},{('mul','mla','mls').index(extra[1])});"
    if kind=="v_wide_arithmetic":
        return f"vwide_arithmetic(r,{rd},{rn},{imm},{extra[0]},{b(extra[1])},{b(extra[2])},{b(extra[3])},{b(extra[4])});"
    if kind=="v_widen":
        return f"vwiden(r,{rd},{rn},{imm},{extra[0]},{b(extra[1])},{b(extra[2])});"
    if kind=="v_narrow":
        return f"vnarrow(r,{rd},{rn},{extra[0]},{b(extra[1])});"
    if kind=="v_dup_gp":
        return f"r.v[{rd}]=vreplicate(vgp(r,{rn}),{extra[0]},{width});"
    if kind=="v_dup_lane":
        return f"r.v[{rd}]=vreplicate(vlane(r.v[{rn}],{extra[0]},{imm}),{extra[0]},{width});"
    raise AssertionError(op)

CPP=r"""
inline std::uint64_t vgp(const Registers& r,unsigned reg) { return reg==31?0:r.x[reg]; }
inline V128 vtruncate(V128 v,unsigned width) {
    if(width<128) { v[0]&=bitmask(width);v[1]=0; }
    return v;
}
inline std::uint64_t vlane(const V128& v,unsigned bits,unsigned index) {
    const auto offset=bits*index;
    return (v[offset/64]>>(offset%64))&bitmask(bits);
}
inline void vputlane(V128& v,unsigned bits,unsigned index,std::uint64_t value) {
    const auto offset=bits*index,shift=offset%64;
    const auto mask=bitmask(bits)<<shift;
    auto& half=v[offset/64];
    half=(half&~mask)|((value<<shift)&mask);
}
inline V128 vreplicate(std::uint64_t value,unsigned bits,unsigned width) {
    V128 v{};
    for(unsigned i=0;i<width/bits;++i)vputlane(v,bits,i,value);
    return v;
}
inline void vextract(Registers& r,unsigned rd,unsigned rn,unsigned index,unsigned bits,unsigned dest,bool sign) {
    auto x=vlane(r.v[rn],bits,index);
    if(sign)x=sext(x,bits);
    if(rd!=31)r.x[rd]=x&bitmask(dest);
}
inline void vfromgp(Registers& r,unsigned rd,unsigned rn,unsigned index,unsigned bits,bool preserve) {
    const auto x=vgp(r,rn);
    if(!preserve)r.v[rd]={};
    vputlane(r.v[rd],bits,index,x);
}
inline void vscalar(Registers& r,unsigned rd,unsigned rn,unsigned bits,unsigned mode) {
    auto x=r.v[rn][0]&bitmask(bits);
    const auto sign=1ULL<<(bits-1);
    if(mode==1)x&=~sign;
    else if(mode==2)x^=sign;
    r.v[rd]={x,0};
}
inline void vconstant(Registers& r,unsigned rd,std::uint64_t imm,unsigned width,unsigned mode) {
    V128 value{imm,width==128?imm:0};
    for(unsigned i=0;i<2;++i) {
        if(mode==1)value[i]|=r.v[rd][i];
        else if(mode==2)value[i]=r.v[rd][i]&~value[i];
    }
    r.v[rd]=vtruncate(value,width);
}
inline void vlogic(Registers& r,unsigned rd,unsigned rn,unsigned rm,unsigned width,unsigned mode) {
    V128 out{};
    for(unsigned i=0;i<2;++i) {
        const auto a=r.v[rn][i],b=r.v[rm][i],d=r.v[rd][i];
        switch(mode) {
        case 0:out[i]=a&b;break;
        case 1:out[i]=a&~b;break;
        case 2:out[i]=a|b;break;
        case 3:out[i]=a|~b;break;
        case 4:out[i]=a^b;break;
        case 5:out[i]=(d&a)|(~d&b);break;
        case 6:out[i]=(d&~b)|(a&b);break;
        case 7:out[i]=(d&b)|(a&~b);break;
        }
    }
    r.v[rd]=vtruncate(out,width);
}
inline void vlane_arithmetic(Registers& r,unsigned rd,unsigned rn,unsigned rm,unsigned width,unsigned bits,bool sub) {
    V128 out{};
    for(unsigned i=0;i<width/bits;++i) {
        const auto a=vlane(r.v[rn],bits,i),b=vlane(r.v[rm],bits,i);
        vputlane(out,bits,i,sub?a-b:a+b);
    }
    r.v[rd]=out;
}
inline void vlane_multiply(Registers& r,unsigned rd,unsigned rn,unsigned rm,unsigned width,unsigned bits,unsigned mode) {
    V128 out{};
    for(unsigned i=0;i<width/bits;++i) {
        const auto product=vlane(r.v[rn],bits,i)*vlane(r.v[rm],bits,i);
        const auto old=vlane(r.v[rd],bits,i);
        vputlane(out,bits,i,mode==1?old+product:mode==2?old-product:product);
    }
    r.v[rd]=out;
}
inline void vwide_arithmetic(Registers& r,unsigned rd,unsigned rn,unsigned rm,unsigned bits,bool sign,bool high,bool sub,bool wide) {
    V128 out{};
    for(unsigned i=0;i<64/bits;++i) {
        const auto j=i+(high?64/bits:0);
        auto a=wide?vlane(r.v[rn],2*bits,i):vlane(r.v[rn],bits,j);
        auto b=vlane(r.v[rm],bits,j);
        if(sign) {
            if(!wide)a=sext(a,bits);
            b=sext(b,bits);
        }
        vputlane(out,2*bits,i,sub?a-b:a+b);
    }
    r.v[rd]=out;
}
inline void vwiden(Registers& r,unsigned rd,unsigned rn,unsigned shift,unsigned bits,bool sign,bool high) {
    V128 out{};
    for(unsigned i=0;i<64/bits;++i) {
        const auto x=vlane(r.v[rn],bits,i+(high?64/bits:0));
        vputlane(out,2*bits,i,(sign?sext(x,bits):x)<<shift);
    }
    r.v[rd]=out;
}
inline void vnarrow(Registers& r,unsigned rd,unsigned rn,unsigned bits,bool high) {
    V128 out{high?r.v[rd][0]:0,0};
    for(unsigned i=0;i<64/bits;++i)
        vputlane(out,bits,i+(high?64/bits:0),vlane(r.v[rn],2*bits,i));
    r.v[rd]=out;
}
inline V128 vload(Memory& m,std::uint64_t address,unsigned bits) {
    return {m.load(address,bits==128?8:bits/8),bits==128?m.load(address+8,8):0};
}
inline void vstore(Memory& m,std::uint64_t address,unsigned bits,const V128& v) {
    m.write(address,bits==128?8:bits/8,v[0]);
    if(bits==128)m.write(address+8,8,v[1]);
}
inline void vmem(Registers& r,Memory& m,unsigned rd,unsigned rn,std::uint64_t imm,
                 unsigned bits,bool load,unsigned mode,int rt2,unsigned option,unsigned shift) {
    const auto base=vgp(r,rn);
    const auto offset=mode==2?extended(vgp(r,static_cast<unsigned>(imm)),option,shift):imm;
    const auto address=base+(mode==1?0:offset);
    if(load) {
        r.v[rd]=vload(m,address,bits);
        if(rt2>=0)r.v[static_cast<unsigned>(rt2)]=vload(m,address+bits/8,bits);
    } else {
        vstore(m,address,bits,r.v[rd]);
        if(rt2>=0)vstore(m,address+bits/8,bits,r.v[static_cast<unsigned>(rt2)]);
    }
    if(mode==1||mode==3)r.x[rn]=base+offset;
}
inline void seed_vectors(Registers& r,std::uint64_t seed) {
    for(unsigned i=0;i<r.v.size();++i)
        r.v[i]={seed*0xd6e8feb86659fd93ULL+i*0x0102030405060708ULL+0x13579bdf2468ace0ULL,
                seed*0xa0761d6478bd642fULL+i*0x1122334455667788ULL+0x8877665544332211ULL};
}
inline std::uint64_t digest_vectors(const Registers& r) {
    std::uint64_t h=14695981039346656037ULL;
    for(const auto& v:r.v)for(const auto word:v)h=(h^word)*1099511628211ULL;
    return h;
}
"""

def self_test():
    # Words obtained with clang -target aarch64-linux-gnu and independently
    # inspected with llvm-objdump; these are synthetic instruction fixtures.
    assert decode(0x3d401c20)==("v_mem",0,1,7,8,True,0,-1,0,0)
    assert decode(0x3dc008c5)==("v_mem",5,6,32,128,True,0,-1,0,0)
    assert decode(0x3c8107ea)==("v_mem",10,32,16,128,False,1,-1,0,0)
    assert decode(0xbc6d798b)==("v_mem",11,12,13,32,True,2,-1,3,2)
    assert decode(0x6dbf0fe2)==("v_mem",2,32,-16,64,False,3,3,0,0)
    assert decode(0xacc117e4)==("v_mem",4,32,32,128,True,1,5,0,0)
    assert decode(0x1e270020)==("v_gp",0,1,0,32,False)
    assert decode(0x9eaf0128)==("v_gp",8,9,1,64,True)
    assert decode(0x9eae016a)==("v_extract",10,11,1,64,64,False)
    assert decode(0x1e2e1000)==("v_const",0,0,0x3f800000,32,"set")
    assert decode(0x1e701001)==("v_const",1,0,0xc000000000000000,64,"set")
    assert decode(0x4f00e402)==("v_const",2,0,0,128,"set")
    assert decode(0x6f05e545)==("v_const",5,0,0xff00ff00ff00ff00,128,"set")
    assert decode(0x4ea81ce6)==("v_logic",6,7,8,128,"or")
    assert decode(0x6e205ad5)==("v_not",21,22,0,128)
    assert decode(0x6ee58483)==("v_lane",3,4,5,128,64,True)
    assert decode(0x4e040dac)==("v_dup_gp",12,13,0,128,32)
    assert decode(0x0e143e30)==("v_extract",16,17,2,32,32,False)
    assert decode(0x4e181ef6)==("v_gp",22,23,1,64,True)
    assert decode(0x6e142672)==("v_insert",18,19,2,32,1)
    # Independently assembled and disassembled instruction encodings.
    assert decode(0x0ea09c20)==("v_multiply",0,1,0,64,32,"mul")
    assert decode(0x4e229c20)==("v_multiply",0,1,2,128,8,"mul")
    assert decode(0x0e659c83)==("v_multiply",3,4,5,64,16,"mul")
    assert decode(0x4ea894e6)==("v_multiply",6,7,8,128,32,"mla")
    assert decode(0x6e6b9549)==("v_multiply",9,10,11,128,16,"mls")
    assert decode(0x4ee09c20) is None
    assert decode(0x0f10a400)==("v_widen",0,0,0,128,16,True,False)
    assert decode(0x4f3fa441)==("v_widen",1,2,31,128,32,True,True)
    assert decode(0x2f0fa483)==("v_widen",3,4,7,128,8,False,False)
    assert decode(0x6f1fa4c5)==("v_widen",5,6,15,128,16,False,True)
    assert decode(0x0f40a400) is None
    assert decode(0x0e612820)==("v_narrow",0,1,0,64,16,False)
    assert decode(0x4ea12820)==("v_narrow",0,1,0,128,32,True)
    assert decode(0x4ee12820) is None
    # Independently assembled/disassembled in this batch.
    assert decode(0x2e601020)==("v_wide_arithmetic",0,1,0,128,16,False,False,False,True)
    assert decode(0x6e641062)==("v_wide_arithmetic",2,3,4,128,16,False,True,False,True)
    assert decode(0x0e2710c5)==("v_wide_arithmetic",5,6,7,128,8,True,False,False,True)
    assert decode(0x4eaa1128)==("v_wide_arithmetic",8,9,10,128,32,True,True,False,True)
    assert decode(0x2ead318b)==("v_wide_arithmetic",11,12,13,128,32,False,False,True,True)
    assert decode(0x4e3031ee)==("v_wide_arithmetic",14,15,16,128,8,True,True,True,True)
    assert decode(0x2e220020)==("v_wide_arithmetic",0,1,2,128,8,False,False,False,False)
    assert decode(0x4e650083)==("v_wide_arithmetic",3,4,5,128,16,True,True,False,False)
    assert decode(0x2ea820e6)==("v_wide_arithmetic",6,7,8,128,32,False,False,True,False)
    assert decode(0x4e2b2149)==("v_wide_arithmetic",9,10,11,128,8,True,True,True,False)
    assert decode(0x2ee01020) is None
    def no_memory(*args):raise AssertionError("unexpected memory access")
    v=[0]*32
    r=[0]*33
    v[0]=(0xffffffff<<32)|0x80000000|(MASK<<64)
    v[1]=(2<<32)|3
    execute(decode(0x0ea09c20),r,v,no_memory,no_memory,no_memory)
    assert v[0]==0xfffffffe80000000
    v[0]=0xffff80007fff0001|(MASK<<64)
    execute(decode(0x0f10a400),r,v,no_memory,no_memory,no_memory)
    assert v[0]==0xffffffffffff800000007fff00000001
    v[0]=0x123456789abcdef0|(0xfedcba9876543210<<64)
    execute(decode(0x4ea12800),r,v,no_memory,no_memory,no_memory)
    assert v[0]&MASK==0x123456789abcdef0 and v[0]>>64==0x765432109abcdef0
    # Alias rd==rm. Narrow input lanes are read from the old value.
    v[0]=0xffff000180007fff|(MASK<<64)
    v[1]=repeat(0xffffffff,32,128)
    execute(decode(0x2e601020),r,v,no_memory,no_memory,no_memory)
    assert v[0]&MASK==0x00007fff00007ffe and v[0]>>64==0x0000fffe00000000
    assert decode(0x1e222820) is None # FADD deliberately excluded
