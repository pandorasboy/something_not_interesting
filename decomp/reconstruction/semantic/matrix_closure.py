#!/usr/bin/env python3
"""Exact native matrix closure contracts and observed transpose storage.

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
import direct_forwarding as df
pm=bi.pm;lift=bi.lift
CATALOG=16496750360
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
        rules={"transpose()":"transpose","multiply("+arg+")":"multiply","det() const":"determinant","null()":"zero","identity()":"identity",
               "operator*("+arg+") const":"product","multiply("+arg+", "+arg+")":"product"}
        if n==4 and method=="transpose()":rules[method]="transpose_native_last"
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
    if family in ("transpose","transpose_native_last"):
        want=[a[(i%n)*n+i//n] for i in range(size)]
        if family=="transpose_native_last":want[-1]=a[13]
    elif family in ("multiply","product"):want=[sum(a[k*n+i%n]*b[(i//n)*n+k] for k in range(n)) for i in range(size)]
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

def execute(va,raw,seed,args,regions,expected_read,allowed_read,required_write,allowed_write,extra,closure,slots,allow_stack=True,qargs=None,math_boundary=None,heap_boundary=None,rng_boundary=None,file_read=None,deleter_compare=None):
    bias=0x40000000+((seed&1)<<32);root=bias+va
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,blob):
        for p in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,blob)
    put(root,raw)
    code={root+4*i:(va,i) for i in range(len(raw)//4)}
    for start,blob in closure.items():
        at=bias+start
        assert not set(range(at,at+len(blob),4))&code.keys()
        put(at,blob)
        code.update({at+4*i:(start,i) for i in range(len(blob)//4)})
    for at,v in slots.items():put(bias+at,(bias+v).to_bytes(8,'little'))
    slot_bytes={bias+at+j for at in slots for j in range(8)}
    math_events=[]
    if math_boundary is not None:
        endpoints,planned=math_boundary
        for ep in endpoints:
            assert bias+ep not in code
            put(bias+ep,struct.pack("<I",0xd65f03c0))
    for at,blob in regions.items():put(at-16,bytes([0xa5])*16+blob+bytes([0x5a])*16)
    # Only the exact authorized EmitParticle body has a 0x7070-byte
    # frame. Keep the ordinary replay stack budget unchanged.
    stack_size=4096
    if va==0xf1f898 and len(raw)==614364:
        assert hashlib.sha256(raw).hexdigest()=="2159faae86abbee00d9837318f93c56a7aabf5599a248bd6abb4d95738b03a0f"
        stack_size=0x8000
    if allow_stack:put(SP-stack_size,bytes([0x69])*stack_size)
    for at,blob in extra.items():put(at,blob)
    extra_bytes={at+j:v for at,blob in extra.items() for j,v in enumerate(blob)}
    heap_events=[]
    if file_read is not None:assert heap_boundary is not None and math_boundary is None and rng_boundary is None
    if heap_boundary is not None:
        heap_endpoints,heap_plan=heap_boundary
        for ep in heap_endpoints:
            assert bias+ep not in code
            put(bias+ep,struct.pack("<I",0xd65f03c0))
    rng_events=[]
    if rng_boundary is not None:
        assert math_boundary is None and heap_boundary is None
        rng_record,rng_response=rng_boundary
        # Only the original rand call in RandomRangeFloat, either directly
        # or from the exact ParticleV2::UpdateRandomShrinkType body.
        roots={0xa57478:"20f9a0a37cb254d47befc83506cce96cd4d68cce007a28bd54d0d3249b005a6f",
               0xfbc5b0:"1ab124fbbb7ebd6f74e8a26e165e301383806d9e4bd7ce42318894239c40df49",
               0xa57440:"601140c4f353463c162d63a5e898de586a1ffe671a50f1f715f0b3094677ce53"}
        assert va in roots and hashlib.sha256(raw).hexdigest()==roots[va]
        rng_owner_va=0xa57440 if va==0xa57440 else 0xa57478
        rng_site=0xa57458 if va==0xa57440 else 0xa5748c
        rng_owner=raw if va==rng_owner_va else closure[rng_owner_va]
        assert len(rng_owner)==(56 if va==0xa57440 else 64) and hashlib.sha256(rng_owner).hexdigest()==roots[rng_owner_va]
        word,=struct.unpack_from("<I",rng_owner,rng_site-rng_owner_va)
        assert word&0xfc000000==0x94000000 and rng_site+4*lift.sign_value(word&0x3ffffff,26)==0x970260
        assert rng_record["kind"]=="import_plt" and rng_record["symbol"]=="rand" and rng_record["branch_va"]==0x970260
        assert rng_record["target_va"]==0 and rng_record["slot_va"]==0x1ddd500
        assert 0<=rng_response<=0x7fffffff
        rng_ep=slots[rng_record["slot_va"]]
        assert rng_ep==0x22000000+0x970260 and bias+rng_ep not in code
        put(bias+rng_ep,struct.pack("<I",0xd65f03c0))
    compare_events=[]
    if deleter_compare is not None:
        assert math_boundary is None and heap_boundary is None and rng_boundary is None and file_read is None
        rec,tag_at,name_at,tag_bytes,name_bytes=deleter_compare
        assert rec["kind"]=="import_plt" and rec["symbol"]=="strcmp" and rec["branch_va"]==0x936410 and rec["target_va"]==0
        # Both exact families are independently re-derived from the authorized
        # ELF by their drivers. Preserve the existing make_shared boundary.
        words=list(struct.unpack("<"+"I"*(len(raw)//4),raw))
        if len(raw)==92:
            for i in (3,12):words[i]&=0x9f00001f
            for i in (5,13):words[i]&=0xffc003ff
            words[15]&=0xfc000000
            assert hashlib.sha256(struct.pack("<23I",*words)).hexdigest()=="2fe0fad2fa19520b908e07c8c95e1a2ca59ba4858000f859129ea589142d2cd3"
            compare_offset=60
            assert tag_at==bias+25035680 and 0<len(tag_bytes)<=128 and 0<len(name_bytes)<=128
            assert name_bytes[:1]!=b"*" and regions[name_at]==name_bytes
        else:
            assert len(raw)==168
            for i in (7,29,33):words[i]&=0x9f00001f
            for i in (8,30,34):words[i]&=0xffc003ff
            words[35]&=0xfc000000
            assert hashlib.sha256(struct.pack("<42I",*words)).hexdigest()=="ab467ce3699024d1cef93dd30dd75a83131c0004d6dd477e3f6599969d4678d4"
            compare_offset=140
            # Recompute the second tag GOT load from its exact original words.
            aw,lw=struct.unpack_from("<2I",raw,132)
            assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
            imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            slot=((va+132)&~4095)+(imm<<12)+8*((lw>>10)&4095)
            assert tag_at==bias+slots[slot] and 0<len(tag_bytes)<=256 and 0<len(name_bytes)<=256
            assert regions.get(name_at)==name_bytes or regions.get(name_at-1)==b"*"+name_bytes
        word,=struct.unpack_from("<I",raw,compare_offset)
        assert word&0xfc000000==0x94000000 and va+compare_offset+4*lift.sign_value(word&0x3ffffff,26)==0x936410
        assert tag_bytes[-1:]==name_bytes[-1:]==b"\x00" and b"\x00" not in tag_bytes[:-1] and b"\x00" not in name_bytes[:-1]
        assert name_at!=tag_at and extra[tag_at]==tag_bytes
        compare_ep=slots[rec["slot_va"]];assert compare_ep==0x23000000+0x936410 and bias+compare_ep not in code
        put(bias+compare_ep,struct.pack("<I",0xd65f03c0))
    tls=0x90000+((seed&1)<<32)
    tls_used=any(w&0xffffffe0==0xd53bd040 for blob in [raw,*closure.values()] for w, in struct.iter_unpack("<I",blob))
    guard=(pm.WORDS[(seed+1)%8]&~255).to_bytes(8,'little')
    if tls_used:
        put(tls+0x28,guard)
        u.reg_write(ac.UC_ARM64_REG_TPIDR_EL0,tls)
    tls_bytes=set(range(tls+0x28,tls+0x30)) if tls_used else set()
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=[pm.WORDS[(seed+i)%8] for i in range(30)]+[STOP]
    initial[:len(args)]=args
    for r,v in zip(regs,initial):u.reg_write(r,v)
    if qargs is not None:
        qinitial=[(0x123456789abcdef0 ^ (i<<24) ^ seed) | ((0xaabbccddeeff0000+i)<<64) for i in range(32)]
        for i,value in qargs.items():
            assert 0<=i<8 and 0<=value<1<<128
            qinitial[i]=value
        for i,value in enumerate(qinitial):u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),value)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    reads=set();writes=set();stack_written=set();trace=[];bad=[];immutable_read=set();tls_read=set();slot_read=set()
    freed_bytes=set()
    def access(uc,k,at,size,v,_):
        span=set(range(at,at+size))
        if span&freed_bytes:bad.append(('access_after_free',at,size));uc.emu_stop();return
        if allow_stack and SP-stack_size<=at<at+size<=SP:
            if k==UC_MEM_WRITE:stack_written.update(span)
            elif not span<=stack_written:bad.append(("uninitialized_stack",at,size));uc.emu_stop()
            return
        if k!=UC_MEM_WRITE and span<=slot_bytes:
            slot_read.update(span);return
        if k!=UC_MEM_WRITE and span<=extra_bytes.keys():
            immutable_read.update(span);return
        if k!=UC_MEM_WRITE and tls_used and span<=tls_bytes:
            tls_read.update(span);return
        allowed=allowed_write if k==UC_MEM_WRITE else allowed_read
        if not span<=allowed:bad.append((k,at,size,uc.reg_read(ac.UC_ARM64_REG_PC)));uc.emu_stop();return
        (writes if k==UC_MEM_WRITE else reads).update(span)
    def step(uc,at,size,_):
        if deleter_compare is not None and at-bias==compare_ep:
            if not (size==4 and not compare_events and uc.reg_read(ac.UC_ARM64_REG_LR)==bias+va+compare_offset+4
                    and uc.reg_read(ac.UC_ARM64_REG_X16)==bias+rec["slot_va"] and uc.reg_read(ac.UC_ARM64_REG_X17)==at
                    and trace[-4:]==list(range(0x936410,0x936420,4))
                    and uc.reg_read(ac.UC_ARM64_REG_X0)==name_at and uc.reg_read(ac.UC_ARM64_REG_X1)==tag_at):
                bad.append(("deleter_compare_boundary_mismatch",at));uc.emu_stop();return
            # Explicit, bounded synthetic C-string comparison. Do not count
            # host-side reads here as original machine instruction reads.
            a=bytes(uc.mem_read(name_at,len(name_bytes)));b=bytes(uc.mem_read(tag_at,len(tag_bytes)))
            assert a==name_bytes and b==tag_bytes
            result=int(a>b)-int(a<b)
            compare_events.append(dict(owner=va,site=va+compare_offset,plt=0x936410,symbol="strcmp",synthetic_return=compare_ep,
                arguments=[name_at,tag_at],name=list(a),tag=list(b),response=result))
            uc.reg_write(ac.UC_ARM64_REG_X0,result&0xffffffff)
        elif rng_boundary is not None and at-bias==rng_ep:
            if not (size==4 and not rng_events and
                    uc.reg_read(ac.UC_ARM64_REG_LR)==bias+rng_site+4 and
                    uc.reg_read(ac.UC_ARM64_REG_X16)==bias+rng_record["slot_va"] and
                    uc.reg_read(ac.UC_ARM64_REG_X17)==at and
                    trace[-4:]==list(range(0x970260,0x970270,4))):
                bad.append(("rng_boundary_mismatch",at));uc.emu_stop();return
            rng_events.append(dict(owner=rng_owner_va,site=rng_site,plt=0x970260,
                synthetic_return=rng_ep,symbol="rand",response=rng_response))
            # No RNG state or libc execution is claimed.
            uc.reg_write(ac.UC_ARM64_REG_X0,rng_response)
        elif math_boundary is not None and at-bias in endpoints:
            ep=at-bias;record=endpoints[ep]
            # This synthetic RET is a strictly scoped scalar import response,
            # not a recovered implementation of the external library.
            if len(math_events)>=len(planned):
                bad.append(("unexpected_math_import",ep));uc.emu_stop();return
            owner,site,plt,width,arg,response=planned[len(math_events)]
            q=uc.reg_read(ac.UC_ARM64_REG_Q0)
            actual=q&((1<<width)-1)
            if isinstance(arg,tuple):
                # The two-argument boundary is restricted to the exact
                # AngleBetweenPointsInDegrees atan2f call.
                assert va==owner==0xa563f4 and hashlib.sha256(raw).hexdigest()=="55b8904ca2f013872b2289363061eac7b65efaf3103d234d1c426156e6856802"
                assert site==0xa5640c and plt==0x988990 and width==32
                assert record["kind"]=="import_plt" and record["symbol"]=="atan2f" and record["slot_va"]==31365272
                assert len(arg)==2
                actual=(actual,uc.reg_read(ac.UC_ARM64_REG_Q1)&0xffffffff)
            if not (size==4 and plt==record["branch_va"] and
                    uc.reg_read(ac.UC_ARM64_REG_LR)==bias+site+4 and
                    uc.reg_read(ac.UC_ARM64_REG_X16)==bias+record["slot_va"] and
                    uc.reg_read(ac.UC_ARM64_REG_X17)==at and
                    trace[-4:]==list(range(plt,plt+16,4)) and actual==arg):
                bad.append(("math_boundary_mismatch",ep,site,actual,arg));uc.emu_stop();return
            math_events.append(dict(owner=owner,site=site,plt=plt,width=width,argument=actual,
                response=response,synthetic_return=ep,symbol=record["symbol"]))
            uc.reg_write(ac.UC_ARM64_REG_Q0,response)
        elif heap_boundary is not None and at-bias in heap_endpoints:
            ep=at-bias;record=heap_endpoints[ep]
            if len(heap_events)>=len(heap_plan):
                bad.append(("unexpected_heap_import",ep));uc.emu_stop();return
            owner,site,plt,return_site,arg,response=heap_plan[len(heap_events)]
            actual=uc.reg_read(ac.UC_ARM64_REG_X0)
            if not (size==4 and plt==record["branch_va"] and
                    uc.reg_read(ac.UC_ARM64_REG_LR)==bias+return_site and
                    uc.reg_read(ac.UC_ARM64_REG_X16)==bias+record["slot_va"] and
                    uc.reg_read(ac.UC_ARM64_REG_X17)==at and
                    trace[-4:]==list(range(plt,plt+16,4)) and actual==arg):
                bad.append(("heap_boundary_mismatch",ep,site,actual,arg));uc.emu_stop();return
            memory_size=None
            if record["symbol"]=="fread":
                # Only exact File_Default::ReadFile and its seven concrete
                # LoadFromFile wrappers. Model explicit bytes delivered by a
                # synthetic boundary, never call host file I/O or libc.
                assert file_read is not None and owner==0xabba58 and site==0xabba70 and plt==0x96b7d0
                assert record["kind"]=="import_plt" and record["target_va"]==0 and record["slot_va"]==31305656
                hashes={0xabba58:"402990ff72e939c1bae1dde8dbdf512ee33a2018c896cc08643765a655aac192",
                    0xa63d48:"7a33ee2eaa01521bf4db48d63407fb943a3458c8dff34e275a20f6e8040a492d",
                    0xa63d78:"7a33ee2eaa01521bf4db48d63407fb943a3458c8dff34e275a20f6e8040a492d",
                    0xa63da8:"49d9604aee8e5f9b0521711fa19d7fc3118eb5cd3a8fff056d5ec34609b4cf98",
                    0xa63dd8:"7a33ee2eaa01521bf4db48d63407fb943a3458c8dff34e275a20f6e8040a492d",
                    0xa63e08:"b19ff5240d38656c3c889463ce419b556da5942d3dd01c268b2ee4e854db7149",
                    0xa63e38:"e2377cd703b2f90edfecf3f9e49ac3211b7897923ca0c823c3d90aee396e5dc6",
                    0xa63e68:"ab11c865a5afa2325e67ffecb57b27e53301f72a05d1f317a9831ecfb8bb20ed"}
                assert va in hashes and hashlib.sha256(raw).hexdigest()==hashes[va]
                assert hashlib.sha256(raw if va==owner else closure[owner]).hexdigest()==hashes[owner]
                fptr,length,handle,delivered=file_read
                widths={0xa63d48:4,0xa63d78:4,0xa63da8:1,0xa63dd8:4,0xa63e08:8,0xa63e38:12,0xa63e68:16}
                assert args==([fptr,actual,length] if va==owner else [actual,fptr])
                assert return_site==(STOP-bias if va==owner else va+36)
                assert 1<=length<=16 and (va==owner or length==widths[va])
                assert 0<len(regions[fptr]) and handle and handle==int.from_bytes(regions[fptr][8:16],"little")
                assert uc.reg_read(ac.UC_ARM64_REG_X1)==length and uc.reg_read(ac.UC_ARM64_REG_X2)==1 and uc.reg_read(ac.UC_ARM64_REG_X3)==handle
                assert isinstance(delivered,bytes) and len(delivered)<=length and response==int(len(delivered)==length)
                assert actual in regions and actual!=fptr and len(regions[actual])>=length
                memory_size=len(delivered);ws=set(range(actual,actual+memory_size))
                assert ws<=allowed_write and not ws&freed_bytes
                writes.update(ws)
                if delivered:uc.mem_write(actual,delivered)
            elif record["symbol"]=="memset":
                # Exact constructor-only zero-fill contract, not libc replay.
                assert va==0xfbaf70 and hashlib.sha256(raw).hexdigest()=="7a37fda7e50f269b6261d5712072afdd403d2b49af9b1ecaf8eef5dfed639be8"
                assert owner==va and plt==0x94fbd0 and site in (0xfbaffc,0xfbb038) and return_site==site+4
                memory_size=65 if site==0xfbaffc else 128
                assert uc.reg_read(ac.UC_ARM64_REG_X1)==0 and uc.reg_read(ac.UC_ARM64_REG_X2)==memory_size and response==actual
                assert len([p for p,b in regions.items() if p<=actual and actual+memory_size<=p+len(b)])==1
                if site==0xfbb038:assert any(e["symbol"]=="malloc" and e["argument"]==128 and e["response"]==actual for e in heap_events)
                assert set(range(actual,actual+memory_size))<=allowed_write and not set(range(actual,actual+memory_size))&freed_bytes
                writes.update(range(actual,actual+memory_size))
                uc.mem_write(actual,bytes(memory_size))
            elif record["symbol"]=="memcpy":
                # Root-specific disjoint 85-byte copies; no general libc model.
                specs={0xeb2248:(0xeb229c,0x18,"29031a481698768ea47a0c91cb2c7afbfa292ee360f40a1b90f9c1c256f239d5"),
                       0xe04074:(0xe04194,0xb8,"852e6e867f70ab5de59670f70b18fa42fb70de22fde7ed4944d66254573cbec7")}
                assert va in specs and owner==va and plt==0x98b4f0
                call,off,digest=specs[va]
                assert site==call and return_site==site+4 and hashlib.sha256(raw).hexdigest()==digest
                source=uc.reg_read(ac.UC_ARM64_REG_X1);memory_size=85
                assert actual==uc.reg_read(ac.UC_ARM64_REG_X19)+off and source==uc.reg_read(ac.UC_ARM64_REG_X20)+off
                assert uc.reg_read(ac.UC_ARM64_REG_X2)==memory_size and response==actual
                rs=set(range(source,source+memory_size));ws=set(range(actual,actual+memory_size))
                assert not rs&ws and rs<=allowed_read and ws<=allowed_write and not (rs|ws)&freed_bytes
                assert all(len([p for p,b in regions.items() if p<=v and v+memory_size<=p+len(b)])==1 for v in (source,actual))
                reads.update(rs);writes.update(ws)
                uc.mem_write(actual,bytes(uc.mem_read(source,memory_size)))
            if response is not None:
                uc.reg_write(ac.UC_ARM64_REG_X0,response)
            if record["symbol"]=="free":
                assert arg in regions and not set(range(arg,arg+len(regions[arg])))&freed_bytes
                freed_bytes.update(range(arg,arg+len(regions[arg])))
            heap_events.append(dict(owner=owner,site=site,plt=plt,return_site=return_site,
                argument=actual,response=response,synthetic_return=ep,symbol=record["symbol"]))
            if memory_size is not None:heap_events[-1]["memory_size"]=memory_size
            if record["symbol"]=="memcpy":heap_events[-1]["source"]=source
            if record["symbol"]=="fread":heap_events[-1].update(length=length,count=1,handle=handle,delivered=list(delivered))
        elif at not in code or size!=4:
            bad.append((21,at,size,at));uc.emu_stop();return
        trace.append(at-bias)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    def invalid(uc,k,at,size,v,_):
        bad.append((k,at,size,uc.reg_read(ac.UC_ARM64_REG_PC)));return False
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    try:u.emu_start(root,STOP,count=16384)
    except Exception as error:
        if not bad:raise
    if bad:raise AccessFailure(bad[0])
    if math_boundary is not None:assert len(math_events)==len(planned)
    if heap_boundary is not None:assert len(heap_events)==len(heap_plan)
    if rng_boundary is not None:assert len(rng_events)==1
    if deleter_compare is not None:assert len(compare_events)==1
    assert 0<len(trace)<=16384 and u.reg_read(ac.UC_ARM64_REG_PC)==STOP,trace[-8:]
    assert expected_read<=reads<=allowed_read and required_write<=writes<=allowed_write,(reads^expected_read,writes^required_write)
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==initial[i] for i in range(19,31))
    if qargs is not None:
        assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<64)-1))==(qinitial[i]&((1<<64)-1)) for i in range(8,16))
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==0
    fpsr=u.reg_read(ac.UC_ARM64_REG_FPSR);assert fpsr in (0,16)
    for at,blob in regions.items():
        assert bytes(u.mem_read(at-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(at+len(blob),16))==bytes([0x5a])*16
    assert all(u.mem_read(at,1)[0]==extra_bytes[at] for at in immutable_read)
    assert not tls_read or bytes(u.mem_read(tls+0x28,8))==guard
    assert all(bytes(u.mem_read(bias+at,8))==(bias+v).to_bytes(8,"little") for at,v in slots.items())
    result=(u,trace,fpsr,sorted(reads),sorted(writes),sorted((at-bias,extra_bytes[at]) for at in immutable_read),sorted(at-tls for at in tls_read),sorted(at-bias for at in slot_read))
    if math_boundary is not None:return (*result,math_events)
    if heap_boundary is not None:return (*result,heap_events)
    if rng_boundary is not None:return (*result,rng_events)
    if deleter_compare is not None:return (*result,compare_events)
    return result


class AccessFailure(Exception):pass

def checked_execute(image,va,raw,seed,args,regions,required_read,allowed_read,required_write,allowed_write,*,qargs=None,virtual_sites=None,virtual_tail_sites=None,closure_overflow=None,nested_virtual_sites=None,math_calls=None,heap_calls=None):
    bias=0x40000000+((seed&1)<<32);extra={};closure={};slots={};bindings={}
    # Only exact symbol extents and instruction-derived defined JUMP_SLOT
    # stubs may be added. A fresh complete replay follows each discovery.
    text,symbols=IMAGE_SYMBOLS
    endpoints={};math_stubs={};heap_endpoints={};heap_stubs={}
    assert math_calls is None or heap_calls is None
    if math_calls is not None:
        # Only these four roots and exact original scalar math call sites
        # may use the boundary. All ordinary closure replay remains unchanged.
        permitted={
            0xff4e1c:{0xff4e64},0x10130e4:{0xff4e64},
            0xfcf720:{0xfcf75c,0xfcf770,0xfcf788,0xfcf79c},
            0x111c8b4:{0xfcf75c,0xfcf770,0xfcf788,0xfcf79c}}
        assert va in permitted
        specs={0xff4e64:(0xff4e1c,0x95e730,64,"sin"),
            0xfcf75c:(0xfcf720,0x9a2050,32,"cosf"),
            0xfcf770:(0xfcf720,0x969100,32,"sinf"),
            0xfcf788:(0xfcf720,0x969100,32,"sinf"),
            0xfcf79c:(0xfcf720,0x9a2050,32,"cosf")}
        sites=[p[1] for p in math_calls]
        assert sites==sorted(set(sites)) and set(sites)<=permitted[va]
        for owner,site,plt,width,arg,response in math_calls:
            o,p,w,name=specs[site];assert (owner,plt,width)==(o,p,w)
            assert 0<=arg<1<<width and 0<=response<1<<width
            n,=set(n for n,_ in symbols[owner]);assert owner<=site<owner+n
            word,=struct.unpack("<I",image.file_bytes(site,4))
            assert word&0xfc000000==0x94000000 and site+4*lift.sign_value(word&0x3ffffff,26)==plt
            rec=STUBS[plt];assert rec["kind"]=="import_plt" and rec["symbol"]==name and rec["target_va"]==0
            ep=0x20000000+plt;assert image.segment(ep,4) is None
            math_stubs[plt]=(ep,rec)
    if heap_calls is not None:
        assert va==0x11da328 and len(heap_calls) in (1,2)
        assert heap_calls[0][:4]==(0x1778ac4,0x1778adc,0x954260,0x1778ae0)
        assert heap_calls[0][4]==32
        fresh=heap_calls[0][5]
        assert fresh and fresh%16==0 and fresh in regions and len(regions[fresh])==32
        assert hashlib.sha256(image.file_bytes(0x1778ac4,112)).hexdigest()=="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
        if len(heap_calls)==2:
            owner,site,plt,ret,arg,response=heap_calls[1]
            assert (owner,site,plt)==(0x1776dc8,0x1776dc8,0x94dac0) and ret in (0x11da384,0x11da3dc)
            assert response is None and arg and arg%16==0 and arg in regions and len(regions[arg])>=32
            assert fresh!=arg and (fresh+32<=arg or arg+len(regions[arg])<=fresh)
            assert not set(range(arg,arg+len(regions[arg])))&(set(allowed_read)|set(allowed_write))
            assert hashlib.sha256(image.file_bytes(owner,4)).hexdigest()=="3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab"
        for owner,site,plt,ret,arg,response in heap_calls:
            size,=set(n for n,_ in symbols[owner]);assert owner<=site<owner+size
            word,=struct.unpack("<I",image.file_bytes(site,4))
            assert word&0x7c000000==0x14000000 and site+4*lift.sign_value(word&0x3ffffff,26)==plt
            assert bool(word&0x80000000)==(owner==0x1778ac4)
            rec=STUBS[plt]
            assert rec["kind"]=="import_plt" and rec["target_va"]==0 and rec["symbol"]==("malloc" if owner==0x1778ac4 else "free")
            ep=0x21000000+plt;assert image.segment(ep,4) is None
            heap_stubs[plt]=(ep,rec)
    for _ in range(64):
        try:
            result=execute(va,raw,seed,args,regions,required_read,allowed_read,required_write,allowed_write,extra,closure,slots,qargs=qargs,math_boundary=(endpoints,math_calls) if math_calls is not None else None,heap_boundary=(heap_endpoints,heap_calls) if heap_calls is not None else None)
            events=result[-1] if math_calls is not None or heap_calls is not None else None
            if math_calls is not None or heap_calls is not None:result=result[:-1]
            trace=result[1];executed=set(trace)
            assert trace[0]==va
            bodies={va:raw,**closure}
            code={v+4*i:(v,w) for v,blob in bodies.items() for i,(w,) in enumerate(struct.iter_unpack("<I",blob))}
            for ep in set(endpoints)|set(heap_endpoints):
                assert ep not in code;code[ep]=(ep,0xd65f03c0)
            # Exact executed control-flow edge verification, including
            # return stack and PLT scratch transfer. No arbitrary BR target.
            links=[STOP];seen_virtual=set();seen_virtual_tail=set();seen_nested=set()
            assert not set(virtual_sites or {})&set(nested_virtual_sites or {})
            assert not set(virtual_sites or {})&set(virtual_tail_sites or {})
            for pc,nxt in zip(trace,trace[1:]+[STOP-bias]):
                start,w=code[pc];next_pc=nxt+bias
                if w&0x7c000000==0x14000000:
                    target=pc+4*lift.sign_value(w&0x3ffffff,26)
                    assert nxt==target
                    if w&0x80000000:links.append(pc+bias+4)
                elif w==0xd65f03c0:
                    assert links and next_pc==links.pop()
                elif w&0xfffffc1f==0xd63f0000:
                    if nested_virtual_sites and pc in nested_virtual_sites:
                        owner,target,digest=nested_virtual_sites[pc]
                        assert start==owner and start in closure and nxt==target
                        assert hashlib.sha256(bodies[start]).hexdigest()==digest
                        seen_nested.add(pc)
                    else:
                        assert virtual_sites and start==va and virtual_sites.get(pc)==nxt
                        seen_virtual.add(pc)
                    links.append(pc+bias+4)
                elif w&0xfffffc1f==0xd61f0000:
                    if start==va and virtual_tail_sites and pc in virtual_tail_sites:
                        assert virtual_tail_sites[pc]==nxt
                        seen_virtual_tail.add(pc)
                    else:
                        assert start in bindings and pc==start+12
                        assert nxt==(math_stubs[start][0] if start in math_stubs else heap_stubs[start][0] if start in heap_stubs else bindings[start]["target_va"])
                else:
                    op=lift.decode(w)
                    if op and op[0] in lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
                    else:assert nxt==pc+4
            assert not links and all(start in executed for start in bodies)
            assert seen_virtual==set(virtual_sites or {})
            assert seen_virtual_tail==set(virtual_tail_sites or {})
            assert seen_nested==set(nested_virtual_sites or {})
            proof=dict(closure=[dict(va=v,size=len(blob),sha256=hashlib.sha256(blob).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",blob)]) for v,blob in sorted(closure.items())],
                       bindings=[bindings[v] for v in sorted(bindings)])
            if math_calls is not None:proof["math_import_events"]=events
            if heap_calls is not None:proof["heap_import_events"]=events
            return (*result,proof)
        except AccessFailure as error:
            k,at,size,pc=error.args[0]
            if k in (16,19) and 1<=size<=32:
                blob=image.immutable(at-bias,size)
                if blob is None or at in extra:raise
                extra[at]=blob;continue
            if k!=21:raise
            target=at-bias
            if target in closure or target==va:raise
            if len(closure)>=16 and (not closure_overflow or target not in closure_overflow or len(closure)>=16+len(closure_overflow)):raise
            if target in STUBS:
                r=STUBS[target]
                if r["kind"]!="defined_plt":
                    if target in math_stubs:
                        ep,rec=math_stubs[target];assert rec==r
                        endpoints[ep]=rec
                    elif target in heap_stubs:
                        ep,rec=heap_stubs[target];assert rec==r
                        heap_endpoints[ep]=rec
                    else:raise
                    v=ep
                else:v=r["target_va"]
                blob=b"".join(int(w,16).to_bytes(4,"little") for w in r["words"])
                slot=r["slot_va"]
                if slot in slots and slots[slot]!=v:raise
                slots[slot]=v;bindings[target]=r
            elif target in symbols:
                sizes={n for n,_ in symbols[target]}
                if len(sizes)!=1:raise
                length=next(iter(sizes))
                if not 4<=length<=4096 or length%4 or target%4 or not text[3]<=target<target+length<=text[3]+text[5]:raise
                if target+length>NEXT_START.get(target,target+length):raise
                off=text[4]+target-text[3];blob=image.data[off:off+length]
            else:raise
            if closure_overflow and target in closure_overflow:
                assert target in symbols and hashlib.sha256(blob).hexdigest()==closure_overflow[target]
            if any(target<v+len(blob2) and v<target+len(blob) for v,blob2 in {va:raw,**closure}.items()):raise
            closure[target]=blob
    raise AssertionError("exact closure discovery budget")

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
        if family in ("multiply","product"):
            regions[bb]=pack(b,width);required_read.update(range(bb,bb+len(input_data)));allowed_read=set(required_read)
            if family=="product":
                target=out;regions[out]=bytes([0x5a])*len(input_data)
                allowed_write=set(range(out,out+len(input_data)))
            required_write=set(allowed_write)
        elif family in ("transpose","transpose_native_last"):
            required_read={aa+i*size+j for i in range(n*n) if i%(n+1)!=0 for j in range(size)}
        elif family=="determinant":allowed_write=set()
        elif family in ("zero","identity"):
            regions={out:bytes([0x5a])*len(input_data)};target=out;required_read=allowed_read=set()
            required_write=allowed_write=set(range(out,out+len(input_data)))
    u,trace,fpsr,reads,writes,immutable,tls,slot_read,proof=checked_execute(image,va,raw,seed,args,regions,required_read,allowed_read,required_write,allowed_write)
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
    if family in ("transpose","transpose_native_last","multiply") or family=="normalize" and not s["copy"]:
        assert u.reg_read(ac.UC_ARM64_REG_X0)==aa
    return a,b,actual,dict(trace=trace,read_bytes=len(reads),write_bytes=len(writes),fpsr=fpsr,immutable=immutable,tls=tls,slot_read=slot_read,**proof)
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==lift.SHA
    text,symbols=lift.read_elf(data)
    image=Image(data);assert not image.textrel
    global IMAGE_SYMBOLS,STUBS,NEXT_START
    IMAGE_SYMBOLS=(text,symbols);STUBS=df.exact_stubs(image,symbols)
    starts=sorted(symbols);NEXT_START=dict(zip(starts,starts[1:]))
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==23355
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    used=set()
    for folder,file,count in ((a.matrix,"transform-evidence.json",6),(a.normalize,"transform-evidence.json",48)):
        report=json.loads((folder/file).read_text());assert report["elf_sha256"]==lift.SHA and len(report["models"])==count
        addresses={r["va"] for r in report["models"]};assert len(addresses)==count and not used&addresses;used.update(addresses)
    starts=sorted(symbols);a.out.mkdir();accepted=[];rejected=[]
    families={"transpose":0,"multiply":1,"determinant":2,"zero":3,"identity":4,"normalize":5,"transpose_native_last":6,"product":7}
    with (a.out/"matrix-closure-fixtures.txt").open("w") as f:
        f.write("gt403-matrix-closure-v1\n")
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
            accepted.append(dict(va=va,name=n["name"],size=size,body_sha256=hashlib.sha256(raw).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)],spec=s,model="MatrixClosureModel::"+s["family"],native_cases=CASES,case_evidence=[e for _,_,_,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,domain=a.mode,models=accepted,rejected=rejected,native_cases=len(accepted)*CASES,excluded_artifacts=[16496586277,16495599171])
    (a.out/"matrix-closure-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected),families=dict(collections.Counter(r["model"] for r in accepted))),indent=2),flush=True)
    for r in rejected:print("rejected",hex(r["va"]),r["name"],r["reason"],r["diagnostic"],flush=True)
    assert accepted
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode",choices=("matrix",),required=True)
    for k in ("elf","catalog","matrix","normalize","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
