#!/usr/bin/env python3
"""Independent bounded vector norms and byte-span operations.

All executed instructions belong to the original exact symbol extent. No
callback, imported implementation, simulated native callee or guessed global
value is admitted. The finite, exact-intermediate geometry domain excludes
the unexecuted sqrt fallback. Memory operations are restricted to the
explicitly seeded byte spans, with initialized private-stack reads only.
"""
import argparse,collections,csv,hashlib,json,math,pathlib,re,struct
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
import primitive_models as pm
lift=pm.lift
CATALOG=16494002533
CASES=64
MASK=(1<<64)-1
SP=0x70800
STOP=0x18000
BYTE_TARGETS={
 0x17661c0:("bx::memCopyRef(void*, void const*, unsigned long)",0),
 0x176634c:("bx::memMoveRef(void*, void const*, unsigned long)",1),
 0x17663dc:("bx::memSetRef(void*, unsigned char, unsigned long)",2),
 0x17663f4:("bx::memCmpRef(void const*, void const*, unsigned long)",3),
 0x127baa4:("CRYPTO_memcmp",4),
 0x1772fc4:("bx::strLen(char const*, int)",5),
}
NAMES=("copy","move_overlap","fill","compare","xor_compare","bounded_length")
TYPES={"float":(0,32),"double":(0,64),"char":(1,8),"unsigned char":(1,8),
       "unsigned short":(1,16),"short":(2,16),"unsigned int":(1,32),"int":(2,32)}
def bits(value,width):
    return int.from_bytes(struct.pack("<f" if width==32 else "<d",value),"little")
def geom_spec(name):
    m=re.fullmatch(r"CL_Vec([34])<([^>]+)>::(length|distance)([34]?)\((.*)\) const",name)
    if m is None or m[2] not in TYPES:return None
    count=int(m[1]);lanes=int(m[4]) if m[4] else count
    if lanes>count or (count==4 and not m[4]) or (count==3 and m[4]):return None
    distance=m[3]=="distance"
    if m[5]!=(f"CL_Vec{count}<{m[2]}> const&" if distance else ""):return None
    kind,width=TYPES[m[2]]
    return dict(family="distance" if distance else "length",count=count,lanes=lanes,kind=kind,width=width,unsigned32=m[2]=="unsigned int")
def geom_inputs(s,seed):
    values=(0,1,2,3,4,5,7,8,11,12,15,16,19,23,29,31)
    a=[values[(seed*3+i*5+1)%16] for i in range(4)]
    b=[values[(seed*7+i*3+2)%16] for i in range(4)]
    if s["kind"]!=1:
        a=[-x if (seed+i)&1 else x for i,x in enumerate(a)]
        b=[-x if (seed//2+i)&1 else x for i,x in enumerate(b)]
    if seed==0:a=b=[0]*4
    elif seed==1:a=[3,4,0,31];b=[0]*4
    elif seed==2:a=[1,2,2,29];b=[0]*4
    elif seed==3:a=[1,2,2,4];b=[0]*4
    elif seed==4:a=b=[7,9,11,23]
    if s["unsigned32"]:
        a,b=[max(x,y) for x,y in zip(a,b)],[min(x,y) for x,y in zip(a,b)]
    # Exact small dyadic FP coordinates; integer products/sums also exact.
    delta=[(a[i]-b[i] if s["family"]=="distance" else a[i]) for i in range(s["lanes"])]
    total=sum(x*x for x in delta)
    if s["kind"]==0:
        aa=[bits(x/4,s["width"]) for x in a];bb=[bits(x/4,s["width"]) for x in b]
        result=bits(math.sqrt(total/16),s["width"])
    else:
        mask=(1<<s["width"])-1;aa=[x&mask for x in a];bb=[x&mask for x in b]
        result=math.floor(math.sqrt(total)+0.5)
    return aa,bb,result

def byte_inputs(mode,seed):
    counts=(0,1,2,3,4,7,8,9,15,16,17,23,31,32,33,63)
    n=counts[seed%16]
    data=bytearray((i*73+seed*19+(i>>3)*11)&255 for i in range(512))
    a,b=64,256;value=(seed*37)&255
    if mode==1:
        # Overlapping move domain, in both directions, including identical spans.
        b=128
        shift=0 if n<=1 or seed//16==3 else min(n-1,1+(seed%7))
        a=b+shift if seed//16&1 else b-shift
    if mode in (3,4):
        data[b:b+n]=data[a:a+n]
        if n and seed//16:
            k=(0,n//2,n-1)[(seed//16)-1]
            data[b+k]=(data[a+k]+1+(seed%255))&255
            if mode==4 and n>2:data[b+(k+1)%n]^=0xa5
    if mode==5:
        b=0
        if seed//16==3:a=0xffff
        else:
            for i in range(n):data[a+i]=1+(data[a+i]%255)
            if n and seed//16:
                data[a+(0 if seed//16==1 else n//2)]=0
    before=bytes(data);result=0;read=set();write=set()
    if mode in (0,1):
        data[a:a+n]=before[b:b+n]
        if mode==0 or a!=b:
            read.update(range(b,b+n));write.update(range(a,a+n))
    elif mode==2:
        data[a:a+n]=bytes([value])*n;write.update(range(a,a+n))
    elif mode==3:
        for i in range(n):
            read.update((a+i,b+i))
            result=before[a+i]-before[b+i]
            if result:break
        result&=0xffffffff
    elif mode==4:
        for i in range(n):
            read.update((a+i,b+i));result|=before[a+i]^before[b+i]
    elif mode==5 and a!=0xffff:
        while result<n:
            read.add(a+result)
            if before[a+result]==0:break
            result+=1
    return a,b,n,value,before,bytes(data),result,read,write

def execute(va,raw,seed,args,regions,expected_read,allowed_read,expected_write,allow_stack=False,allow_noop_access=False):
    bias=0x40000000+((seed&1)<<32);root=bias+va
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,blob):
        for p in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,blob)
    put(root,raw)
    for at,blob in regions.items():put(at-16,bytes([0xa5])*16+blob+bytes([0x5a])*16)
    if allow_stack:put(SP-512,bytes([0x69])*512)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=[pm.WORDS[(seed+i)%8] for i in range(30)]+[STOP]
    initial[:len(args)]=args
    for r,v in zip(regs,initial):u.reg_write(r,v)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    reads=set();writes=set();stack_written=set();trace=[];bad=[]
    def access(uc,k,at,size,v,_):
        span=set(range(at,at+size))
        if allow_stack and SP-512<=at<at+size<=SP:
            if k==UC_MEM_WRITE:stack_written.update(span)
            elif not span<=stack_written:bad.append(("uninitialized_stack",at,size));uc.emu_stop()
            return
        allowed=expected_write if k==UC_MEM_WRITE else allowed_read
        if not span<=allowed:bad.append((k,at,size));uc.emu_stop();return
        (writes if k==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        if not root<=at<root+len(raw) or size!=4:
            bad.append(("outside_original_body",at,size));uc.emu_stop();return
        trace.append((at-root)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(root,STOP,count=4096)
    assert not bad and 0<len(trace)<=4096 and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,(bad,trace[-8:])
    assert expected_read<=reads<=allowed_read and writes==expected_write,(reads^expected_read,writes^expected_write)
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==initial[i] for i in range(19,31))
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR);assert fpsr in (0,16)
    for at,blob in regions.items():
        assert bytes(u.mem_read(at-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(at+len(blob),16))==bytes([0x5a])*16
    return u,trace,fpsr,len(reads),len(writes)

def geometry_case(va,raw,s,seed):
    a,b,want=geom_inputs(s,seed);width=s["width"];size=width//8
    bias=((seed//2)&1)<<32;aa=0x200100+bias;bb=0x210100+bias
    regions={aa:b"".join(x.to_bytes(size,"little") for x in a[:s["count"]])}
    args=[aa,bb]
    if s["family"]=="distance":regions[bb]=b"".join(x.to_bytes(size,"little") for x in b[:s["count"]])
    required={at+j for at in regions for j in range(size*s["lanes"])}
    allowed={at+j for at,blob in regions.items() for j in range(len(blob))}
    u,trace,fpsr,nread,nwrite=execute(va,raw,seed,args,regions,required,allowed,set())
    actual=u.reg_read(ac.UC_ARM64_REG_Q0)&((1<<width)-1) if s["kind"]==0 else u.reg_read(ac.UC_ARM64_REG_X0)
    assert actual==want,(hex(va),seed,hex(actual),hex(want))
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==blob
    return [va,seed,s["kind"],width,s["count"],s["lanes"],int(s["family"]=="distance"),*a,*b,actual,fpsr],dict(trace=trace,read_bytes=nread,write_bytes=nwrite)

def byte_case(va,raw,mode,seed):
    a,b,n,value,before,after,want,read,write=byte_inputs(mode,seed)
    base=0x200100+(((seed//2)&1)<<32)
    x0=0 if a==0xffff else base+a
    x1=value if mode==2 else n if mode==5 else base+b
    args=[x0,x1,n]
    required={base+i for i in read};allowed=set(required);written={base+i for i in write}
    # Identical source/destination may return immediately or copy in place.
    # Restrict identical-span seeds to exact no-op access: all such native
    # paths must pass the same strict span check.
    u,trace,fpsr,nread,nwrite=execute(va,raw,seed,args,{base:before},required,allowed,written,True)
    assert fpsr==0
    actual=0 if mode<3 else u.reg_read(ac.UC_ARM64_REG_X0)
    assert actual==want and bytes(u.mem_read(base,len(before)))==after,(hex(va),seed,actual,want)
    return [f"{v:x}" for v in (va,seed,mode,a,b,n,value,actual)]+[before.hex(),after.hex()],dict(trace_steps=len(trace),read_bytes=nread,write_bytes=nwrite)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==18585
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    excluded=set()
    for folder,file,count in ((a.framed,"framed-delegation-evidence.json",2124),(a.ordered,"ordered-delegation-evidence.json",2596)):
        report=json.loads((folder/file).read_text());assert report["elf_sha256"]==lift.SHA and len(report["models"])==count
        roots={r["va"] for r in report["models"]};assert len(roots)==count and not roots&excluded;excluded.update(roots)
    starts=sorted(symbols);a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"intrinsic-fixtures.txt").open("w") as f:
        f.write("gt403-bounded-"+a.mode+"-v1\n")
        for i,va in enumerate(starts):
            n=native.get(va)
            if va in excluded or not n or n["defined_symbol"]!="1" or n["semantic_model"]:continue
            if a.mode=="geometry":
                if n["machine_lift"]:continue
                spec=geom_spec(n["name"])
                if spec is None:continue
            else:
                if va not in BYTE_TARGETS:continue
                name,mode=BYTE_TARGETS[va];assert n["name"]==name
                spec=dict(family=NAMES[mode],mode=mode)
            sizes={s for s,_ in symbols[va]}
            if len(sizes)!=1:continue
            size=next(iter(sizes))
            if not(4<=size<=1024 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
            if i+1<len(starts) and starts[i+1]<va+size:continue
            off=text[4]+va-text[3];raw=data[off:off+size]
            try:
                cases=[geometry_case(va,raw,spec,seed) if a.mode=="geometry" else byte_case(va,raw,spec["mode"],seed) for seed in range(CASES)]
            except Exception as error:
                rejected.append(dict(va=va,name=n["name"],reason=type(error).__name__,diagnostic=str(error)));continue
            for values,_ in cases:
                f.write(" ".join(f"{v:x}" for v in values) if a.mode=="geometry" else " ".join(values));f.write("\n")
            accepted.append(dict(va=va,name=n["name"],size=size,body_sha256=hashlib.sha256(raw).hexdigest(),
                words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)],spec=spec,model="BoundedIntrinsicModel::"+spec["family"],
                native_cases=CASES,previous_machine=bool(n["machine_lift"]),case_evidence=[e for _,e in cases]))
    assert accepted
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,mode=a.mode,models=accepted,rejected=rejected,native_cases=len(accepted)*CASES,
        excluded_artifacts=[16492773403,16494922046],dependency_domain="original root only; no synthetic native callees")
    (a.out/"intrinsic-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(mode=a.mode,models=len(accepted),new_starts=sum(not r["previous_machine"] for r in accepted),
        native_cases=report["native_cases"],rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)
    for r in rejected:print("rejected",hex(r["va"]),r["name"],r["reason"],r["diagnostic"],flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode",choices=("geometry","bytes"),required=True)
    for k in ("elf","catalog","framed","ordered","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
