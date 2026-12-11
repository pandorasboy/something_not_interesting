#!/usr/bin/env python3
"""Original-body matrix and vector normalization contracts.

Only exact defined symbol extents and bounded initialized byte regions.
External calls and undeclared static data reject, even if a mathematical
model could predict the result. Distinct matrix inputs distinguish order.
"""
import argparse,collections,csv,hashlib,itertools,json,math,pathlib,re,struct
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,UC_HOOK_MEM_INVALID
from unicorn import arm64_const as ac
import bounded_intrinsic as bi
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'elf_data'))
from elf_image import Image
pm=bi.pm;lift=bi.lift
CATALOG=16496122380
CASES=32
SP=bi.SP;STOP=bi.STOP
TYPES=bi.TYPES
A=0x200100;B=0x210100;OUT=0x220100
def bits(x,width):return bi.bits(x,width)
def f32(x):return struct.unpack("<f",struct.pack("<f",x))[0]
def spec(name,domain):
    if domain=="matrix":
        m=re.fullmatch(r"CL_Mat([34])<(int|float|double)>::(.*)",name)
        if not m:return None
        n=int(m[1]);t=m[2];method=m[3];kind,width=TYPES[t];arg=f"CL_Mat{n}<{t}> const&"
        rules={"transpose()":"transpose","multiply("+arg+")":"multiply","det() const":"determinant","null()":"zero","identity()":"identity"}
        if method not in rules:return None
        return dict(family=rules[method],n=n,kind=kind,width=width,copy=False)
    m=re.fullmatch(r"CL_Vec([34])<([^>]+)>::normalize([34]?)\((.*)\)",name)
    if not m or m[2] not in TYPES:return None
    n=int(m[1]);lanes=int(m[3]) if m[3] else n
    if (n==4 and not m[3]) or (n==3 and m[3]):return None
    arg=f"CL_Vec{n}<{m[2]}> const&"
    if m[4] not in ("",arg):return None
    kind,width=TYPES[m[2]]
    return dict(family="normalize",n=n,lanes=lanes,kind=kind,width=width,copy=bool(m[4]))
def pack(vals,width):return b"".join(x.to_bytes(width//8,"little") for x in vals)
def encode(vals,kind,width):
    return [bits(x,width) if kind==0 else int(x)&((1<<width)-1) for x in vals]
def determinant(a,n):
    total=0
    for p in itertools.permutations(range(n)):
        sign=(-1)**sum(p[i]>p[j] for i in range(n) for j in range(i+1,n))
        total+=sign*math.prod(a[i*n+p[i]] for i in range(n))
    return total
def matrix_inputs(s,seed):
    n=s["n"];size=n*n;kind=s["kind"];width=s["width"];family=s["family"]
    a=[((i*7+seed*3+(i//n)*2)%13)-6 for i in range(size)]
    b=[((i*3+seed*7+(i//n)*4)%11)-5 for i in range(size)]
    if seed==0:a=[int(i%(n+1)==0) for i in range(size)]
    elif seed==1:b=[int(i%(n+1)==0) for i in range(size)]
    elif seed==2:a=[0]*size
    elif seed==3:b=a[:]
    elif seed==4:a=list(range(size))
    elif seed==5:a=[int(i//n==0) for i in range(size)]
    if family=="transpose":want=[a[(i%n)*n+i//n] for i in range(size)]
    elif family=="multiply":want=[sum(a[k*n+i%n]*b[(i//n)*n+k] for k in range(n)) for i in range(size)]
    elif family=="determinant":want=[determinant(a,n)]
    elif family in ("zero","identity"):want=[int(family=="identity" and i%(n+1)==0) for i in range(size)]
    else:raise AssertionError(s)
    return encode(a,kind,width),encode(b,kind,width),encode(want,kind,width)
def norm_inputs(s,seed):
    n,lanes,kind,width=(s[k] for k in ("n","lanes","kind","width"))
    vals=[((seed*5+i*7)%17)-8 for i in range(n)]
    if kind==1:vals=[abs(x) for x in vals]
    if seed==0:vals[:lanes]=[0]*lanes
    elif seed==1:vals[:lanes]=[3,4]+[0]*(lanes-2)
    elif seed==2:vals[:lanes]=[1,2,2]+[0]*(lanes-3)
    elif seed==3:vals[:lanes]=[1]*lanes
    elif seed==4:vals[:lanes]=[0]*(lanes-1)+[7]
    elif seed==5:vals[:lanes]=[7]+[0]*(lanes-1)
    if kind==0:vals=[x/4 for x in vals]
    total=sum(x*x for x in vals[:lanes])
    if kind==0:div=math.sqrt(total);div=f32(div) if width==32 else div
    else:div=math.floor(math.sqrt(total)+0.5)
    want=vals[:]
    if div:
        for i in range(lanes):
            x=vals[i]/div
            want[i]=(f32(x) if width==32 else x) if kind==0 else int(x)
    return encode(vals,kind,width),encode(want,kind,width),not div

def execute(va,raw,seed,args,regions,expected_read,allowed_read,required_write,allowed_write,extra,allow_stack=True):
    bias=0x40000000+((seed&1)<<32);root=bias+va
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,blob):
        for p in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,blob)
    put(root,raw)
    for at,blob in regions.items():put(at-16,bytes([0xa5])*16+blob+bytes([0x5a])*16)
    if allow_stack:put(SP-512,bytes([0x69])*512)
    for at,blob in extra.items():put(at,blob)
    extra_bytes={at+j:v for at,blob in extra.items() for j,v in enumerate(blob)}
    tls=0x90000+((seed&1)<<32)
    tls_used=any(w&0xffffffe0==0xd53bd040 for w, in struct.iter_unpack('<I',raw))
    guard=(pm.WORDS[(seed+1)%8]&~255).to_bytes(8,'little')
    if tls_used:
        put(tls+0x28,guard)
        u.reg_write(ac.UC_ARM64_REG_TPIDR_EL0,tls)
    tls_bytes=set(range(tls+0x28,tls+0x30)) if tls_used else set()
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=[pm.WORDS[(seed+i)%8] for i in range(30)]+[STOP]
    initial[:len(args)]=args
    for r,v in zip(regs,initial):u.reg_write(r,v)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    reads=set();writes=set();stack_written=set();trace=[];bad=[];immutable_read=set();tls_read=set()
    def access(uc,k,at,size,v,_):
        span=set(range(at,at+size))
        if allow_stack and SP-512<=at<at+size<=SP:
            if k==UC_MEM_WRITE:stack_written.update(span)
            elif not span<=stack_written:bad.append(("uninitialized_stack",at,size));uc.emu_stop()
            return
        if k!=UC_MEM_WRITE and span<=extra_bytes.keys():
            immutable_read.update(span);return
        if k!=UC_MEM_WRITE and tls_used and span<=tls_bytes:
            tls_read.update(span);return
        allowed=allowed_write if k==UC_MEM_WRITE else allowed_read
        if not span<=allowed:bad.append((k,at,size,uc.reg_read(ac.UC_ARM64_REG_PC)));uc.emu_stop();return
        (writes if k==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        if not root<=at<root+len(raw) or size!=4:
            bad.append(("outside_original_body",at,size));uc.emu_stop();return
        trace.append((at-root)//4)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    def invalid(uc,k,at,size,v,_):
        bad.append((k,at,size,uc.reg_read(ac.UC_ARM64_REG_PC)));return False
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    try:u.emu_start(root,STOP,count=4096)
    except Exception as error:
        if not bad:raise
    if bad:raise AccessFailure(bad[0])
    assert 0<len(trace)<=4096 and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,trace[-8:]
    assert expected_read<=reads<=allowed_read and required_write<=writes<=allowed_write,(reads^expected_read,writes^required_write)
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==initial[i] for i in range(19,31))
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR);assert fpsr in (0,16)
    for at,blob in regions.items():
        assert bytes(u.mem_read(at-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(at+len(blob),16))==bytes([0x5a])*16
    assert all(u.mem_read(at,1)[0]==extra_bytes[at] for at in immutable_read)
    assert not tls_read or bytes(u.mem_read(tls+0x28,8))==guard
    return u,trace,fpsr,sorted(reads),sorted(writes),sorted((at-bias,extra_bytes[at]) for at in immutable_read),sorted(at-tls for at in tls_read)


class AccessFailure(Exception):pass

def checked_execute(image,va,raw,seed,args,regions,required_read,allowed_read,required_write,allowed_write):
    bias=0x40000000+((seed&1)<<32);extra={}
    for _ in range(16):
        try:return execute(va,raw,seed,args,regions,required_read,allowed_read,required_write,allowed_write,extra)
        except AccessFailure as error:
            k,at,size,pc=error.args[0]
            # Only original relocation-free immutable data is discovered.
            # Never seed unknown objects, executable code or mutable globals.
            if k not in (16,19) or not 1<=size<=32:raise
            blob=image.immutable(at-bias,size)
            if blob is None or at in extra:raise
            extra[at]=blob
    raise AssertionError("immutable discovery budget")

def native_case(image,va,raw,s,seed):
    n=s["n"];width=s["width"];kind=s["kind"];size=width//8;family=s["family"]
    bias=((seed//2)&1)<<32;aa=A+bias;bb=B+bias;out=OUT+bias
    args=[aa,bb]+[pm.WORDS[(seed+i)%8] for i in range(2,8)]+[out]
    if family=="normalize":
        a,want,zero=norm_inputs(s,seed);b=[]
        input_data=pack(a,width);abi=s.get("result_abi","sret" if s["copy"] else "inplace")
        target=out if abi=="sret" else aa if abi=="inplace" else None
        regions={aa:input_data}
        if abi=="sret":regions[out]=bytes([0x5a])*len(input_data)
        required_read=set(range(aa,aa+s["lanes"]*size))
        allowed_read=set(range(aa,aa+len(input_data)))
        allowed_write=set(range(target,target+len(input_data))) if target is not None else set()
        required_write=set(allowed_write) if abi=="sret" else set()
    else:
        a,b,want=matrix_inputs(s,seed);input_data=pack(a,width)
        regions={aa:input_data};target=aa
        required_read=set(range(aa,aa+len(input_data)));allowed_read=set(required_read)
        allowed_write=set(range(aa,aa+len(input_data)));required_write=set()
        if family=="multiply":
            regions[bb]=pack(b,width);required_read.update(range(bb,bb+len(input_data)));allowed_read=set(required_read)
            required_write=set(allowed_write)
        elif family=="transpose":
            required_read={aa+i*size+j for i in range(n*n) if i%(n+1)!=0 for j in range(size)}
        elif family=="determinant":allowed_write=set()
        elif family in ("zero","identity"):
            regions={out:bytes([0x5a])*len(input_data)};target=out;required_read=allowed_read=set()
            required_write=allowed_write=set(range(out,out+len(input_data)))
    u,trace,fpsr,reads,writes,immutable,tls=checked_execute(image,va,raw,seed,args,regions,required_read,allowed_read,required_write,allowed_write)
    if family=="determinant":
        actual=[u.reg_read(ac.UC_ARM64_REG_Q0)&((1<<width)-1) if kind==0 else u.reg_read(ac.UC_ARM64_REG_X0)]
    elif family=="normalize" and target is None:
        if abi=="hfa":
            assert kind==0
            actual=[u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<width)-1) for i in range(n)]
        elif abi=="packed_gpr":
            assert kind!=0 and n*size<=16
            raw_out=u.reg_read(ac.UC_ARM64_REG_X0).to_bytes(8,"little")+u.reg_read(ac.UC_ARM64_REG_X1).to_bytes(8,"little")
            actual=[int.from_bytes(raw_out[i*size:(i+1)*size],"little") for i in range(n)]
        else:raise AssertionError(abi)
    else:
        length=len(want)*size;raw_out=bytes(u.mem_read(target,length))
        actual=[int.from_bytes(raw_out[i:i+size],"little") for i in range(0,length,size)]
        # Changed bytes must be written, even when native leaves unchanged
        # diagonal/zero lanes untouched. Guard and full storage still checked.
        changed={target+i for i,(x,y) in enumerate(zip(regions[target],raw_out)) if x!=y}
        assert changed<=set(writes)
    assert actual==want,(hex(va),seed,actual,want)
    for at,blob in regions.items():
        if at!=target or family=="determinant":assert bytes(u.mem_read(at,len(blob)))==blob
    if family in ("transpose","multiply") or family=="normalize" and not s["copy"]:
        assert u.reg_read(ac.UC_ARM64_REG_X0)==aa
    assert not any(int.from_bytes(raw[i*4:i*4+4],"little")&0xfc000000==0x94000000 for i in trace)
    return a,b,actual,dict(trace=trace,read_bytes=len(reads),write_bytes=len(writes),fpsr=fpsr,immutable=immutable,tls=tls)
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    image=Image(data);assert not image.textrel
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==20711
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    used=set()
    for folder,file,count in ((a.ordered,"ordered-delegation-evidence.json",2596),(a.geometry,"intrinsic-evidence.json",48),(a.bytes,"intrinsic-evidence.json",4)):
        report=json.loads((folder/file).read_text());assert report["elf_sha256"]==lift.SHA and len(report["models"])==count
        addresses={r["va"] for r in report["models"]};assert len(addresses)==count and not used&addresses;used.update(addresses)
    starts=sorted(symbols);a.out.mkdir();accepted=[];rejected=[]
    families={"transpose":0,"multiply":1,"determinant":2,"zero":3,"identity":4,"normalize":5}
    with (a.out/"transform-fixtures.txt").open("w") as f:
        f.write("gt403-transform-v1\n")
        for i,va in enumerate(starts):
            n=native.get(va)
            if va in used or not n or n["defined_symbol"]!="1" or n["semantic_model"] or n["machine_lift"]:continue
            s=spec(n["name"],a.mode)
            if s is None:continue
            sizes={size for size,_ in symbols[va]}
            if len(sizes)!=1:continue
            size=next(iter(sizes))
            if not(4<=size<=2048 and size%4==va%4==0 and text[3]<=va<va+size<=text[3]+text[5]):continue
            if i+1<len(starts) and starts[i+1]<va+size:continue
            off=text[4]+va-text[3];raw=data[off:off+size]
            candidates=[s]
            if s["family"]=="normalize" and s["copy"]:
                choices=["sret"]
                if s["kind"]==0:choices.append("hfa")
                elif s["n"]*s["width"]<=128:choices.append("packed_gpr")
                candidates=[dict(s,result_abi=abi) for abi in choices]
            failures=[];passed=[]
            for candidate in candidates:
                try:cases=[native_case(image,va,raw,candidate,seed) for seed in range(CASES)]
                except Exception as error:
                    failures.append(dict(spec=candidate,reason=type(error).__name__,diagnostic=str(error)));continue
                passed.append((candidate,cases))
            if len(passed)!=1:
                rejected.append(dict(va=va,name=n["name"],reason="no_unique_contract",diagnostic=str(failures),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]));continue
            s,cases=passed[0]
            for seed,(x,y,result,e) in enumerate(cases):
                vals=[va,seed,families[s["family"]],s["kind"],s["width"],s["n"],s.get("lanes",0),int(s["copy"]),len(x),len(y),len(result),*x,*y,*result,e["fpsr"]]
                f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(va=va,name=n["name"],size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)],spec=s,model="TransformModel::"+s["family"],native_cases=CASES,case_evidence=[e for _,_,_,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,domain=a.mode,models=accepted,rejected=rejected,native_cases=len(accepted)*CASES,excluded_artifacts=[16494922046,16494853273,16495997427])
    (a.out/"transform-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)
    for r in rejected:print("rejected",hex(r["va"]),r["name"],r["reason"],r["diagnostic"],flush=True)
    assert accepted
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode",choices=("matrix","normalize"),required=True)
    for k in ("elf","catalog","ordered","geometry","bytes","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
