#!/usr/bin/env python3
"""Guarded finite IEEE binary32/binary64 AArch64 floating operations.

Default FPCR, zero or normal finite operands/results, and only cumulative
inexact status (FPSR.IXC) are admitted. No NaN, infinity, subnormal,
invalid, divide-by-zero, overflow, or underflow arithmetic is claimed.
Native execution checks the domain before and after each FP instruction.
The generated C++ enforces the same contract and checks exact FPSR.IXC.
"""
BIN=("mul","div","add","sub","max","min","maxnm","minnm","nmul")
ROUND=("zero","minus","plus","nearest","away")

def decode(w):
    rd,rn,rm=w&31,(w>>5)&31,(w>>16)&31
    width=64 if w&(1<<22) else 32
    key=w&0xffa0fc00
    keys={0x1e200800:"mul",0x1e201800:"div",0x1e202800:"add",
          0x1e203800:"sub",0x1e204800:"max",0x1e205800:"min",
          0x1e206800:"maxnm",0x1e207800:"minnm",0x1e208800:"nmul"}
    if key in keys:return ("fp_bin",rd,rn,rm,width,keys[key],width)
    key=w&0xffbffc00
    if key==0x1e21c000:return ("fp_sqrt",rd,rn,0,width,width)
    if w&0xfffffc00==0x1e22c000:return ("fp_convert",rd,rn,0,64,32)
    if w&0xfffffc00==0x1e624000:return ("fp_convert",rd,rn,0,32,64)
    key=w&0xffa0fc0f
    if key==0x1e202000:return ("fp_cmp",0,rn,rm,width,False)
    if key==0x1e202008 and rm==0:return ("fp_cmp",0,rn,0,width,True)
    if w&0xffa00c00==0x1e200c00:
        cond=(w>>12)&15
        return ("fp_select",rd,rn,rm,width,cond)
    if w&0xffa00c00==0x1e200400:
        cond=(w>>12)&15
        return ("fp_ccmp",0,rn,rm,width,cond,w&15)
    if w&0xff800000==0x1f000000:
        ra=(w>>10)&31
        negate=bool(w&(1<<21))
        subtract=bool(w&(1<<15))
        return ("fp_fma",rd,rn,rm,width,ra,negate!=subtract,negate,width)
    key=w&0x7fbffc00
    if key in (0x1e220000,0x1e230000,0x1e380000,0x1e390000):
        to_int=key in (0x1e380000,0x1e390000)
        unsigned=key in (0x1e230000,0x1e390000)
        return ("fp_to_int" if to_int else "fp_from_int",rd,rn,0,width,64 if w>>31 else 32,unsigned)
    # Explicit FP-to-GPR integer rounding modes. Keep the existing
    # truncation tuple unchanged so previously verified decodings survive.
    mode={0x1e200000:"nearest",0x1e240000:"away",
          0x1e280000:"plus",0x1e300000:"minus"}.get(key&~0x10000)
    if mode is not None:
        return ("fp_to_int_round",rd,rn,0,width,64 if w>>31 else 32,bool(key&0x10000),mode)
    # Scalar floating round-to-integral; FRINTX alone records inexact.
    scalar_round={0x1e244000:("nearest",False),0x1e24c000:("plus",False),
                  0x1e254000:("minus",False),0x1e25c000:("zero",False),
                  0x1e264000:("away",False),0x1e274000:("nearest",True),
                  0x1e27c000:("nearest",False)}
    rounding=scalar_round.get(w&0xffbffc00)
    if rounding is not None:return ("fp_round",rd,rn,0,width,*rounding,width)
    vector_round={0x0e218800:("nearest",False),0x0ea18800:("plus",False),
                  0x0e219800:("minus",False),0x0ea19800:("zero",False),
                  0x2e218800:("away",False),0x2e219800:("nearest",True),
                  0x2ea19800:("nearest",False)}
    rounding=vector_round.get(w&0xbfbffc00)
    if rounding is not None:
        total=128 if w&(1<<30) else 64
        if width==64 and total!=128:return None
        return ("fp_round",rd,rn,0,width,*rounding,total)
    # Scalar/vector conversions between integer lanes and FP lanes.
    # Bit 29 selects unsigned. Scalar form has fixed bit 30; the vector
    # form permits 64/128 bits, but not a single 64-bit lane.
    key=w&0x9fbffc00
    if key in (0x0e21d800,0x1e21d800,0x0ea1b800,0x1ea1b800):
        scalar=bool(w&(1<<28));q=bool(w&(1<<30))
        if scalar and not q or not scalar and width==64 and not q:return None
        total=width if scalar else 128 if q else 64
        return ("fp_lane_to_int" if key&0x00800000 else "fp_lane_from_int",rd,rn,0,width,bool(w&(1<<29)),total)
    mode={0x0e21a800:"nearest",0x0e21c800:"away",
          0x0ea1a800:"plus",0x0e21b800:"minus"}.get(key&~0x10000000)
    if mode is not None:
        scalar=bool(w&(1<<28));q=bool(w&(1<<30))
        if scalar and not q or not scalar and width==64 and not q:return None
        total=width if scalar else 128 if q else 64
        return ("fp_lane_to_int_round",rd,rn,0,width,bool(w&(1<<29)),mode,total)
    # Binary32/binary64 widening and narrowing, including upper halves.
    key=w&0xbffffc00
    if key in (0x0e617800,0x0e616800):
        return ("fp_resize",rd,rn,0,64 if key==0x0e617800 else 32,bool(w&(1<<30)))
    # Indexed FMUL/FMLA/FMLS (ordinary FP32/64 only). H:L encode
    # the S-lane index; D lanes use H only, L=1 is reserved. M is
    # the high register-number bit for these 32/64-bit forms.
    key=w&0xaf80f400
    indexed={0x0f809000:"mul",0x0f801000:"mla",0x0f805000:"mls"}
    if key in indexed:
        scalar=bool(w&(1<<28));q=bool(w&(1<<30))
        if scalar and not q or not scalar and width==64 and not q:return None
        low=(w>>21)&1;high=(w>>11)&1
        if width==64 and low:return None
        lane=high if width==64 else (high<<1)|low
        total=width if scalar else 128 if q else 64
        return ("fp_indexed",rd,rn,rm,width,indexed[key],lane,total)
    # Advanced SIMD three-same floating instructions. The size bit selects
    # FP32/64; U and the other size bit select the operation.
    key=w&0xbfa0fc00
    vk={0x0e20d400:"add",0x0ea0d400:"sub",0x2e20dc00:"mul",
        0x2e20fc00:"div",0x0e20f400:"max",0x0ea0f400:"min",
        0x0e20c400:"maxnm",0x0ea0c400:"minnm"}
    total=128 if w&(1<<30) else 64
    if width==64 and total!=128:return None
    if key in vk:return ("fp_bin",rd,rn,rm,width,vk[key],total)
    if key in (0x0e20cc00,0x0ea0cc00):
        return ("fp_fma",rd,rn,rm,width,rd,key==0x0ea0cc00,False,total)
    if w&0xbfbffc00==0x2ea1f800:return ("fp_sqrt",rd,rn,0,width,total)
    return None

def finite_normal_or_zero(x,width):
    frac=23 if width==32 else 52
    exp=(x>>frac)&(255 if width==32 else 2047)
    return (0<exp<(255 if width==32 else 2047)) or (exp==0 and (x&((1<<frac)-1))==0)

def lanes(value,width,total):
    return [(value>>i)&((1<<width)-1) for i in range(0,total,width)]

def check_input(op,vread,nzcv,condition):
    kind,rd,rn,rm,width,*extra=op
    if kind in ("fp_select","fp_from_int","fp_lane_from_int"):return True
    if kind=="fp_indexed":
        mode,index,total=extra
        mask=(1<<width)-1
        if not finite_normal_or_zero((vread(rm)>>(index*width))&mask,width):return False
        return all(finite_normal_or_zero(x,width) for reg in ([rn] if mode=="mul" else [rn,rd]) for x in lanes(vread(reg),width,total))
    if kind=="fp_resize":
        high=extra[0]
        if width==64:return all(finite_normal_or_zero(x,32) for x in lanes(vread(rn)>>(64 if high else 0),32,64))
        return all(finite_normal_or_zero(x,64) for x in lanes(vread(rn),64,128))
    if kind=="fp_ccmp" and not condition(nzcv,extra[0]):return True
    total=extra[-1] if kind in ("fp_bin","fp_fma","fp_sqrt","fp_lane_to_int","fp_lane_from_int","fp_lane_to_int_round","fp_round") else width
    source_width=extra[0] if kind=="fp_convert" else width
    regs=[rn]
    if kind in ("fp_bin","fp_fma","fp_ccmp") or kind=="fp_cmp" and not extra[0]:regs.append(rm)
    if kind=="fp_fma":regs.append(extra[0])
    if not all(finite_normal_or_zero(x,source_width) for reg in regs for x in lanes(vread(reg),source_width,total if kind!="fp_convert" else source_width)):return False
    return True

def check_output(op,vread,fpsr):
    if fpsr&~16:return False
    kind,rd,rn,rm,width,*extra=op
    if kind in ("fp_cmp","fp_ccmp","fp_select","fp_to_int","fp_lane_to_int","fp_to_int_round","fp_lane_to_int_round"):return True
    if kind=="fp_resize":
        if width==64:return all(finite_normal_or_zero(x,64) for x in lanes(vread(rd),64,128))
        return all(finite_normal_or_zero(x,32) for x in lanes(vread(rd)>>(64 if extra[0] else 0),32,64))
    total=extra[-1] if kind in ("fp_bin","fp_fma","fp_sqrt","fp_lane_from_int","fp_round","fp_indexed") else width
    return all(finite_normal_or_zero(x,width) for x in lanes(vread(rd),width,total))

def vectors(seed):
    # Both binary32 lanes and binary64 halves have ordinary finite values.
    return [sum((0x3f000000+((i*0x12521+j*0x17a31+seed*0x480000)&0x7fffff)
        | (0x80000000 if (i+j+seed)%3==0 else 0))<<(j*32)
        for j in range(4)) for i in range(32)]

def emit(op):
    kind,rd,rn,rm,width,*extra=op
    boolean=lambda x:str(bool(x)).lower()
    if kind=="fp_bin":
        return f"fp_binary(r,{rd},{rn},{rm},{width},{extra[1]},{BIN.index(extra[0])});"
    if kind=="fp_sqrt":return f"fp_square_root(r,{rd},{rn},{width},{extra[0]});"
    if kind=="fp_fma":return f"fp_fused(r,{rd},{rn},{rm},{extra[0]},{width},{extra[3]},{boolean(extra[1])},{boolean(extra[2])});"
    if kind=="fp_cmp":return f"fp_compare(r,{rn},{rm},{width},{boolean(extra[0])});"
    if kind=="fp_ccmp":return f"if(condition(r.nzcv,{extra[0]})) fp_compare(r,{rn},{rm},{width},false); else r.nzcv={extra[1]};"
    if kind=="fp_select":return f"r.v[{rd}]=V128{{(condition(r.nzcv,{extra[0]})?r.v[{rn}][0]:r.v[{rm}][0])&bitmask({width}),0}};"
    if kind=="fp_convert":return f"fp_convert(r,{rd},{rn},{width});"
    if kind in ("fp_lane_to_int","fp_lane_from_int"):return f"{kind}(r,{rd},{rn},{width},{boolean(extra[0])},{extra[1]});"
    if kind=="fp_resize":return f"fp_resize(r,{rd},{rn},{width},{boolean(extra[0])});"
    if kind=="fp_indexed":return f"fp_indexed(r,{rd},{rn},{rm},{width},{extra[1]},{extra[2]},{('mul','mla','mls').index(extra[0])});"
    if kind=="fp_round":return f"fp_round(r,{rd},{rn},{width},{ROUND.index(extra[0])},{boolean(extra[1])},{extra[2]});"
    if kind=="fp_to_int_round":return f"fp_to_int(r,{rd},{rn},{width},{extra[0]},{boolean(extra[1])},{ROUND.index(extra[2])});"
    if kind=="fp_lane_to_int_round":return f"fp_lane_to_int(r,{rd},{rn},{width},{boolean(extra[0])},{extra[2]},{ROUND.index(extra[1])});"
    if kind in ("fp_to_int","fp_from_int"):return f"{kind}(r,{rd},{rn},{width},{extra[0]},{boolean(extra[1])});"
    raise AssertionError(op)

CPP=r"""
// Guarded ordinary IEEE operations. Host status is local to each operation;
// only AArch64 cumulative IXC is modeled, and every other exception rejects.
template<class T> using FPBits=typename std::conditional<sizeof(T)==4,std::uint32_t,std::uint64_t>::type;
template<class T> inline T fp_value(std::uint64_t word) {
    FPBits<T> bits=static_cast<FPBits<T>>(word);
    T x;
    std::memcpy(&x,&bits,sizeof(x));
    if(!(std::isnormal(x)||x==T(0)))throw std::runtime_error("non-normal FP input");
    return x;
}
template<class T> inline std::uint64_t fp_bits(T x) {
    if(!(std::isnormal(x)||x==T(0)))throw std::runtime_error("non-normal FP output");
    FPBits<T> bits{};
    std::memcpy(&bits,&x,sizeof(x));
    return bits;
}
inline void fp_begin() {
    if(std::fegetround()!=FE_TONEAREST||std::feclearexcept(FE_ALL_EXCEPT))
        throw std::runtime_error("unsupported host FP environment");
}
inline void fp_end(Registers& r) {
    const auto flags=std::fetestexcept(FE_ALL_EXCEPT);
    if(flags&~FE_INEXACT)throw std::runtime_error("unsupported FP exception");
    if(flags&FE_INEXACT)r.fpsr|=16;
}
template<class T> inline std::uint64_t fp_binary_lane(Registers& r,std::uint64_t a,std::uint64_t b,unsigned mode) {
    volatile T x=fp_value<T>(a),y=fp_value<T>(b);
    fp_begin();
    volatile T z=T(0);
    switch(mode) {
        case 0:z=x*y;break;
        case 1:z=x/y;break;
        case 2:z=x+y;break;
        case 3:z=x-y;break;
        case 4:case 6:z=x==y?(std::signbit(x)?y:x):(x>y?x:y);break;
        case 5:case 7:z=x==y?(std::signbit(x)?x:y):(x<y?x:y);break;
        case 8:z=-(x*y);break;
        default:throw std::runtime_error("invalid FP binary operation");
    }
    fp_end(r);
    return fp_bits<T>(z);
}
inline void fp_binary(Registers& r,unsigned d,unsigned n,unsigned m,unsigned bits,unsigned total,unsigned mode) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i) {
        const auto a=vlane(r.v[n],bits,i),b=vlane(r.v[m],bits,i);
        vputlane(out,bits,i,bits==32?fp_binary_lane<float>(r,a,b,mode):fp_binary_lane<double>(r,a,b,mode));
    }
    r.v[d]=out;
}
template<class T> inline std::uint64_t fp_sqrt_lane(Registers& r,std::uint64_t a) {
    volatile T x=fp_value<T>(a);
    fp_begin();volatile T z=std::sqrt(x);fp_end(r);
    return fp_bits<T>(z);
}
inline void fp_square_root(Registers& r,unsigned d,unsigned n,unsigned bits,unsigned total) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i) {
        auto a=vlane(r.v[n],bits,i);
        vputlane(out,bits,i,bits==32?fp_sqrt_lane<float>(r,a):fp_sqrt_lane<double>(r,a));
    }
    r.v[d]=out;
}
template<class T> inline std::uint64_t fp_fused_lane(Registers& r,std::uint64_t a,std::uint64_t b,std::uint64_t c,bool neg_prod,bool neg_add) {
    volatile T x=fp_value<T>(a),y=fp_value<T>(b),z=fp_value<T>(c);
    fp_begin();
    volatile T result=std::fma(neg_prod?-x:x,y,neg_add?-z:z);
    fp_end(r);return fp_bits<T>(result);
}
inline void fp_fused(Registers& r,unsigned d,unsigned n,unsigned m,unsigned a,unsigned bits,unsigned total,bool neg_prod,bool neg_add) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i) {
        auto x=vlane(r.v[n],bits,i),y=vlane(r.v[m],bits,i),z=vlane(r.v[a],bits,i);
        vputlane(out,bits,i,bits==32?fp_fused_lane<float>(r,x,y,z,neg_prod,neg_add):fp_fused_lane<double>(r,x,y,z,neg_prod,neg_add));
    }
    r.v[d]=out;
}
inline void fp_indexed(Registers& r,unsigned d,unsigned n,unsigned m,unsigned bits,unsigned index,unsigned total,unsigned mode) {
    V128 out{};
    const auto b=vlane(r.v[m],bits,index);
    for(unsigned i=0;i<total/bits;++i) {
        const auto a=vlane(r.v[n],bits,i),c=vlane(r.v[d],bits,i);
        std::uint64_t value;
        if(mode==0)value=bits==32?fp_binary_lane<float>(r,a,b,0):fp_binary_lane<double>(r,a,b,0);
        else value=bits==32?fp_fused_lane<float>(r,a,b,c,mode==2,false):fp_fused_lane<double>(r,a,b,c,mode==2,false);
        vputlane(out,bits,i,value);
    }
    r.v[d]=out;
}
inline void fp_compare(Registers& r,unsigned n,unsigned m,unsigned bits,bool zero) {
    const double a=bits==32?static_cast<double>(fp_value<float>(r.v[n][0])):fp_value<double>(r.v[n][0]);
    const double b=zero?0.0:bits==32?static_cast<double>(fp_value<float>(r.v[m][0])):fp_value<double>(r.v[m][0]);
    r.nzcv=a<b?8:a==b?6:2;
}
inline void fp_convert(Registers& r,unsigned d,unsigned n,unsigned bits) {
    if(bits==32) {
        volatile double x=fp_value<double>(r.v[n][0]);
        fp_begin();volatile float y=static_cast<float>(x);fp_end(r);
        r.v[d]={fp_bits<float>(y),0};
    } else {
        const auto x=fp_value<float>(r.v[n][0]);
        r.v[d]={fp_bits<double>(static_cast<double>(x)),0};
    }
}
template<class T> inline std::uint64_t fp_int_lane(Registers& r,std::uint64_t word,unsigned bits,bool uns) {
    volatile std::uint64_t u=word&bitmask(bits);
    std::int64_t signed_word=0;
    const auto sx=sext(u,bits);
    std::memcpy(&signed_word,&sx,sizeof(signed_word));
    volatile std::int64_t s=signed_word;
    fp_begin();volatile T result=uns?static_cast<T>(u):static_cast<T>(s);
    fp_end(r);return fp_bits<T>(result);
}
inline void fp_from_int(Registers& r,unsigned d,unsigned n,unsigned fpwidth,unsigned intwidth,bool uns) {
    const auto x=vgp(r,n);
    r.v[d]={fpwidth==32?fp_int_lane<float>(r,x,intwidth,uns):fp_int_lane<double>(r,x,intwidth,uns),0};
}
inline long double fp_round_value(long double x,unsigned mode) {
    if(std::fegetround()!=FE_TONEAREST)throw std::runtime_error("unsupported host FP rounding");
    long double t;
    switch(mode) {
        case 0:t=std::trunc(x);break;
        case 1:t=std::floor(x);break;
        case 2:t=std::ceil(x);break;
        case 3:t=std::nearbyint(x);break;
        case 4:t=std::round(x);break;
        default:throw std::runtime_error("unsupported explicit FP rounding");
    }
    return t==0?std::copysign(0.0L,x):t;
}
template<class T> inline std::uint64_t fp_round_lane(Registers& r,std::uint64_t word,unsigned mode,bool exact) {
    const auto x=static_cast<long double>(fp_value<T>(word));
    const auto rounded=fp_round_value(x,mode);
    if(exact&&rounded!=x)r.fpsr|=16;
    return fp_bits<T>(static_cast<T>(rounded));
}
inline void fp_round(Registers& r,unsigned d,unsigned n,unsigned bits,unsigned mode,bool exact,unsigned total) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i) {
        const auto word=vlane(r.v[n],bits,i);
        vputlane(out,bits,i,bits==32?fp_round_lane<float>(r,word,mode,exact):fp_round_lane<double>(r,word,mode,exact));
    }
    r.v[d]=out;
}
inline std::uint64_t fp_to_int_lane(Registers& r,std::uint64_t word,unsigned fpwidth,unsigned intwidth,bool uns,unsigned mode=0) {
    const long double x=fpwidth==32?static_cast<long double>(fp_value<float>(word)):static_cast<long double>(fp_value<double>(word));
    const long double t=fp_round_value(x,mode),upper=std::ldexp(1.0L,uns?intwidth:intwidth-1);
    if(t>=upper||t<(uns?0.0L:-upper))throw std::runtime_error("FP integer conversion out of range");
    if(t!=x)r.fpsr|=16;
    const auto value=uns?static_cast<std::uint64_t>(t):static_cast<std::uint64_t>(static_cast<std::int64_t>(t));
    return value&bitmask(intwidth);
}
inline void fp_to_int(Registers& r,unsigned d,unsigned n,unsigned fpwidth,unsigned intwidth,bool uns,unsigned mode=0) {
    const auto value=fp_to_int_lane(r,r.v[n][0],fpwidth,intwidth,uns,mode);
    if(d!=31)r.x[d]=value;
}
inline void fp_lane_from_int(Registers& r,unsigned d,unsigned n,unsigned bits,bool uns,unsigned total) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i) {
        const auto word=vlane(r.v[n],bits,i);
        vputlane(out,bits,i,bits==32?fp_int_lane<float>(r,word,bits,uns):fp_int_lane<double>(r,word,bits,uns));
    }
    r.v[d]=out;
}
inline void fp_lane_to_int(Registers& r,unsigned d,unsigned n,unsigned bits,bool uns,unsigned total,unsigned mode=0) {
    V128 out{};
    for(unsigned i=0;i<total/bits;++i)
        vputlane(out,bits,i,fp_to_int_lane(r,vlane(r.v[n],bits,i),bits,bits,uns,mode));
    r.v[d]=out;
}
inline void fp_resize(Registers& r,unsigned d,unsigned n,unsigned bits,bool high) {
    if(bits==64) {
        V128 out{};
        for(unsigned i=0;i<2;++i)
            out[i]=fp_bits<double>(static_cast<double>(fp_value<float>(vlane(r.v[n],32,i+(high?2:0)))));
        r.v[d]=out;
    } else {
        V128 out{high?r.v[d][0]:0,0};
        for(unsigned i=0;i<2;++i) {
            volatile double x=fp_value<double>(r.v[n][i]);
            fp_begin();volatile float y=static_cast<float>(x);fp_end(r);
            vputlane(out,32,i+(high?2:0),fp_bits<float>(y));
        }
        r.v[d]=out;
    }
}
static_assert(std::numeric_limits<float>::is_iec559&&sizeof(float)==4,"IEEE binary32 required");
static_assert(std::numeric_limits<double>::is_iec559&&sizeof(double)==8,"IEEE binary64 required");
"""
def self_test():
    assert decode(0x1e222820)==("fp_bin",0,1,2,32,"add",32)
    assert decode(0x1e653883)==("fp_bin",3,4,5,64,"sub",64)
    assert decode(0x1e212000)==("fp_cmp",0,0,1,32,False)
    assert decode(0x1e602058)==("fp_cmp",0,2,0,64,True)
    assert decode(0x1e210403)==("fp_ccmp",0,0,1,32,0,3)
    assert decode(0x1e220c20)==("fp_select",0,1,2,32,0)
    assert decode(0x1f028c20)==("fp_fma",0,1,2,32,3,True,False,32)
    assert decode(0x1f620c20)==("fp_fma",0,1,2,64,3,True,True,64)
    assert decode(0x1e21c020)==("fp_sqrt",0,1,0,32,32)
    assert decode(0x1e22c020)==("fp_convert",0,1,0,64,32)
    assert decode(0x9e620020)==("fp_from_int",0,1,0,64,64,False)
    assert decode(0x9e790020)==("fp_to_int",0,1,0,64,64,True)
    assert decode(0x4e22d420)==("fp_bin",0,1,2,32,"add",128)
    assert decode(0x4ee2d420)==("fp_bin",0,1,2,64,"sub",128)
    assert decode(0x6e62dc20)==("fp_bin",0,1,2,64,"mul",128)
    assert decode(0x4e22cc20)==("fp_fma",0,1,2,32,0,False,False,128)
    assert decode(0x6ea1f820)==("fp_sqrt",0,1,0,32,128)
    # Assembled/disassembled with clang and llvm-objdump.
    assert decode(0x5e21d820)==("fp_lane_from_int",0,1,0,32,False,32)
    assert decode(0x7e61d8e6)==("fp_lane_from_int",6,7,0,64,True,64)
    assert decode(0x4e61d8a4)==("fp_lane_from_int",4,5,0,64,False,128)
    assert decode(0x0e21d820)==("fp_lane_from_int",0,1,0,32,False,64)
    assert decode(0x5ea1b820)==("fp_lane_to_int",0,1,0,32,False,32)
    assert decode(0x6ee1b96a)==("fp_lane_to_int",10,11,0,64,True,128)
    assert decode(0x0e617820)==("fp_resize",0,1,0,64,False)
    assert decode(0x4e617862)==("fp_resize",2,3,0,64,True)
    assert decode(0x0e6168a4)==("fp_resize",4,5,0,32,False)
    assert decode(0x4e6168e6)==("fp_resize",6,7,0,32,True)
    assert decode(0x0e61d820) is None
    assert decode(0x1e21d820) is None
    assert decode(0x5ea1d820) is None
    # Locally assembled/disassembled AArch64 instruction fixtures.
    assert decode(0x1e300008)==("fp_to_int_round",8,0,0,32,32,False,"minus")
    assert decode(0x9e710062)==("fp_to_int_round",2,3,0,64,64,True,"minus")
    assert decode(0x1e680020)==("fp_to_int_round",0,1,0,64,32,False,"plus")
    assert decode(0x9e290020)==("fp_to_int_round",0,1,0,32,64,True,"plus")
    assert decode(0x1e200062)==("fp_to_int_round",2,3,0,32,32,False,"nearest")
    assert decode(0x9e6100a4)==("fp_to_int_round",4,5,0,64,64,True,"nearest")
    assert decode(0x1e6400e6)==("fp_to_int_round",6,7,0,64,32,False,"away")
    assert decode(0x9e250128)==("fp_to_int_round",8,9,0,32,64,True,"away")
    assert decode(0x1e244020)==("fp_round",0,1,0,32,"nearest",False,32)
    assert decode(0x1e64c020)==("fp_round",0,1,0,64,"plus",False,64)
    assert decode(0x1e254020)==("fp_round",0,1,0,32,"minus",False,32)
    assert decode(0x1e65c020)==("fp_round",0,1,0,64,"zero",False,64)
    assert decode(0x1e264020)==("fp_round",0,1,0,32,"away",False,32)
    assert decode(0x1e674020)==("fp_round",0,1,0,64,"nearest",True,64)
    assert decode(0x1e27c020)==("fp_round",0,1,0,32,"nearest",False,32)
    assert decode(0x0e218820)==("fp_round",0,1,0,32,"nearest",False,64)
    assert decode(0x4ea18862)==("fp_round",2,3,0,32,"plus",False,128)
    assert decode(0x4e6198a4)==("fp_round",4,5,0,64,"minus",False,128)
    assert decode(0x0ea198e6)==("fp_round",6,7,0,32,"zero",False,64)
    assert decode(0x6e218928)==("fp_round",8,9,0,32,"away",False,128)
    assert decode(0x6e61996a)==("fp_round",10,11,0,64,"nearest",True,128)
    assert decode(0x2ea199ac)==("fp_round",12,13,0,32,"nearest",False,64)
    assert decode(0x0e21b820)==("fp_lane_to_int_round",0,1,0,32,False,"minus",64)
    assert decode(0x6e21b862)==("fp_lane_to_int_round",2,3,0,32,True,"minus",128)
    assert decode(0x4ee1a8a4)==("fp_lane_to_int_round",4,5,0,64,False,"plus",128)
    assert decode(0x2ea1a8e6)==("fp_lane_to_int_round",6,7,0,32,True,"plus",64)
    assert decode(0x4e21a928)==("fp_lane_to_int_round",8,9,0,32,False,"nearest",128)
    assert decode(0x6e61a96a)==("fp_lane_to_int_round",10,11,0,64,True,"nearest",128)
    assert decode(0x0e21c9ac)==("fp_lane_to_int_round",12,13,0,32,False,"away",64)
    assert decode(0x6e21c9ee)==("fp_lane_to_int_round",14,15,0,32,True,"away",128)
    assert decode(0x5e21b820)==("fp_lane_to_int_round",0,1,0,32,False,"minus",32)
    assert decode(0x7e61b862)==("fp_lane_to_int_round",2,3,0,64,True,"minus",64)
    assert decode(0x0e619820) is None # Reserved single D vector lane.
    assert decode(0x1e21b820) is None # Reserved scalar without Q.

    # Independently assembled/disassembled indexed FP forms.
    assert decode(0x0f809020)==("fp_indexed",0,1,0,32,"mul",0,64)
    assert decode(0x4fb49862)==("fp_indexed",2,3,20,32,"mul",3,128)
    assert decode(0x4fdf98a4)==("fp_indexed",4,5,31,64,"mul",1,128)
    assert decode(0x5f8898e6)==("fp_indexed",6,7,8,32,"mul",2,32)
    assert decode(0x5fcb9949)==("fp_indexed",9,10,11,64,"mul",1,64)
    assert decode(0x0f801020)==("fp_indexed",0,1,0,32,"mla",0,64)
    assert decode(0x4fb41862)==("fp_indexed",2,3,20,32,"mla",3,128)
    assert decode(0x4fdf18a4)==("fp_indexed",4,5,31,64,"mla",1,128)
    assert decode(0x5f8818e6)==("fp_indexed",6,7,8,32,"mla",2,32)
    assert decode(0x5fcb1949)==("fp_indexed",9,10,11,64,"mla",1,64)
    assert decode(0x0f805020)==("fp_indexed",0,1,0,32,"mls",0,64)
    assert decode(0x4fb45862)==("fp_indexed",2,3,20,32,"mls",3,128)
    assert decode(0x4fdf58a4)==("fp_indexed",4,5,31,64,"mls",1,128)
    assert decode(0x5f8858e6)==("fp_indexed",6,7,8,32,"mls",2,32)
    assert decode(0x5fcb5949)==("fp_indexed",9,10,11,64,"mls",1,64)
    assert decode(0x0fdf98a4) is None
    assert decode(0x4fff98a4) is None
    assert decode(0x1f8898e6) is None
