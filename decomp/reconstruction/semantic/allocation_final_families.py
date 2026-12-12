#!/usr/bin/env python3
"""Remaining custom ContainerAllocator arithmetic shapes, independently
re-derived from exact rejected body extents and proved argument dataflow."""
from allocation_growth_families import *
from copy_loop_families import load_catalog,CATALOG
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
REJECT_SHA="e9727c0ee668c6de6457c905bd18b86eceb34244e0ca1dc6e3fe43eef2c6170a"
def classify(image,va,b,off):
    code=list(Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(b,va))
    if len(code)*4!=len(b):raise ValueError("undecoded")
    ins=[(i.mnemonic,i.op_str) for i in code]
    prefix=[("stp","x29, x30, [sp, #-0x30]!"),("mov","x29, sp"),("str","x0, [x29, #0x28]"),("str","x1, [x29, #0x20]"),("str","x2, [x29, #0x18]")]
    suffix=[("nop",""),("ldp","x29, x30, [sp], #0x30"),("ret","")]
    if ins[:5]!=prefix or ins[-3:]!=suffix or off!=len(b)-16:raise ValueError("different_frame:"+str(ins))
    regs={};count=(1,0);addr_regs=set();source_proof=[]
    def getreg(s):
        if s in ("xzr","wzr"):return (0,0)
        if s.startswith("#"):return (0,int(s[1:],0)&MASK)
        if s[0] not in "xw" or not s[1:].isdigit():raise ValueError("operand:"+s)
        k=int(s[1:]);v=regs.get(k)
        if v is None or s[0]=="w" and v[0]:raise ValueError("unproven_register:"+s)
        return (0,v[1]&0xffffffff) if s[0]=="w" else v
    def add(a,b,sgn=1):return tuple((x+sgn*y)&MASK for x,y in zip(a,b))
    def scale(a,n):return tuple(x*n&MASK for x in a)
    def mul(a,b):
        if a[0] and b[0]:raise ValueError("nonlinear")
        return scale(a,b[1]) if not b[0] else scale(b,a[1])
    for i in code[5:off//4]:
        op=i.mnemonic;p=i.op_str.split(", ");d=p[0]
        if d[0] not in "xw" or not d[1:].isdigit() or int(d[1:])>15:raise ValueError("unsupported_dest:"+d)
        dst=int(d[1:]);is_addr=False
        if op=="ldr" and p[1:]==["[x29","#0x20]"] and d.startswith("x"):v=count
        elif op=="adrp" and len(p)==2 and d.startswith("x"):
            w,=struct.unpack_from("<I",b,i.address-va);assert w&0x9f000000==0x90000000
            imm=lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
            address=(i.address&~4095)+(imm<<12);assert address==int(p[1][1:],0)
            v=(0,address);is_addr=True;source_proof.append([i.address,w,address])
        elif op=="mov" and len(p)==2:
            v=getreg(p[1]);is_addr=p[1].startswith("x") and p[1][1:].isdigit() and int(p[1][1:]) in addr_regs
        elif op in ("add","sub") and len(p) in (3,4):
            q=getreg(p[2])
            if len(p)==4:
                if not p[3].startswith("lsl #"):raise ValueError("unsupported_shift")
                q=scale(q,1<<int(p[3][5:],0))
            v=add(getreg(p[1]),q,1 if op=="add" else -1)
            is_addr=p[1].startswith("x") and p[1][1:].isdigit() and int(p[1][1:]) in addr_regs and p[2].startswith("#") and len(p)==3 and op=="add"
            if is_addr:source_proof.append([i.address,struct.unpack_from("<I",b,i.address-va)[0],v[1]])
        elif op=="lsl" and len(p)==3:v=scale(getreg(p[1]),1<<int(p[2][1:],0))
        elif op=="mul" and len(p)==3:v=mul(getreg(p[1]),getreg(p[2]))
        elif op=="madd" and len(p)==4:v=add(mul(getreg(p[1]),getreg(p[2])),getreg(p[3]))
        elif op=="movk" and len(p) in (2,3):
            a,c=getreg(d);assert not a
            sh=int(p[2][5:],0) if len(p)==3 and p[2].startswith("lsl #") else 0
            v=(0,(c&~(0xffff<<sh))|(int(p[1][1:],0)<<sh))
        else:raise ValueError("unsupported_instruction:"+op+" "+i.op_str)
        if d.startswith("w"):
            if v[0] or is_addr:raise ValueError("narrow_count_or_address")
            v=(0,v[1]&0xffffffff)
        regs[dst]=v;addr_regs.discard(dst)
        if is_addr:addr_regs.add(dst)
    a=[getreg("x"+str(i)) for i in range(6)];stride,offset=a[0]
    if offset or not 1<=stride<=4096 or a[1]!=(0,4) or a[2]!=(0,1) or a[3]!=(0,0x40c00000) or a[5]!=(0,0x33) or a[4][0] or 4 not in addr_regs or not image.segment(a[4][1],1):
        raise ValueError("different_arguments:"+str(a))
    return stride,a[4][1],source_proof,ins

def derive(data,rank,prior,extra,rejected,native):
    image,base_desc,base_rows,raw,edges,slots,bindings,proof=af.derive(data,rank,prior,extra)
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols);starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));assert native[WRAPPER]["semantic_model"]
    desc={};rows={};excluded=[]
    def exact(va):
        sz={n for n,_ in symbols[va]};assert len(sz)==1;size=sz.pop()
        assert 4<=size<=1024 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)
        return image.file_bytes(va,size)
    def bind(va,b,off,rec):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and va+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        at=rec["branch_va"];assert stubs[at]==rec and rec["kind"]=="defined_plt"
        raw[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);bindings[at]=rec
        assert rec["slot_va"] not in slots or slots[rec["slot_va"]]==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];edges[va+off]=at
    def norm(b,off):
        ws=list(struct.unpack("<"+"I"*(len(b)//4),b));ws[off//4]&=0xfc000000
        return digest(struct.pack("<"+"I"*len(ws),*ws))
    assert rejected["elf_sha256"]==lift.SHA and not rejected["rejected"]
    exclusions=rejected["structural_rejections"];assert len(exclusions)==31
    for r in exclusions:
        if r["reason"]!="different_prologue_or_suffix":continue
        va=r["va"];n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
        b=exact(va);assert digest(b)==r["body_sha256"]
        try:
            off=len(b)-16;w,=struct.unpack_from("<I",b,off);target=va+off+4*lift.sign_value(w&0x3ffffff,26)
            rec=stubs.get(target)
            if w&0xfc000000!=0x94000000 or not rec or rec["kind"]!="defined_plt" or rec["target_va"]!=WRAPPER:raise ValueError("different_wrapper_binding")
            stride,addr,provenance,ins=classify(image,va,b,off)
        except ValueError as ex:
            excluded.append(dict(**r,diagnostic=str(ex),asm=[(i.mnemonic,i.op_str) for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(b,va)]));continue
        bind(va,b,off,rec);raw[va]=b;rows[va]=r
        desc[va]=dict(kind=0,stride=stride,vector=False,source_address=addr,additional_bodies=[WRAPPER],binding=rec,source_proof=provenance,asm=ins,aliases=sorted(a for _,a in symbols[va]))
    containers=set(desc);groups={g["skeleton_sha256"]:g for g in rank["groups"]};deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    pending={r["va"]:r for r in exclusions if r["reason"]=="unproven_container_target"}
    for r in groups[VECTOR]["members"]:
        va=r["va"]
        if va not in pending:continue
        n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
        b=exact(va);assert len(b)==60 and digest(b)==r["body_sha256"]==pending[va]["body_sha256"] and sorted(a for _,a in symbols[va])==r["aliases"]
        e,=r["edges"];assert e["offset"]==36;rec=e["binding"];trait=deps[rec["target_va"]];tb=exact(trait["va"])
        assert len(tb)==44 and digest(tb)==trait["body_sha256"] and sorted(a for _,a in symbols[trait["va"]])==trait["aliases"]
        t,=trait["edges"];assert t["offset"]==28;child=t["binding"];cv=child["target_va"];assert cv==pending[va]["target"]
        if cv not in containers:
            excluded.append(dict(**pending[va],diagnostic="separate_std_allocator_or_remaining_container_shape"));continue
        assert native[trait["va"]]["semantic_model"] and norm(b,36)==VECTOR
        shape=norm(tb,28)
        bind(va,b,36,rec);bind(trait["va"],tb,28,child)
        cd=desc[cv];raw[va]=b;raw[trait["va"]]=tb;rows[va]=r
        desc[va]=dict(kind=0,stride=cd["stride"],vector=True,source_address=cd["source_address"],additional_bodies=[trait["va"],cv,WRAPPER],trait_va=trait["va"],container_va=cv,trait=rec,child=child,trait_sha256=digest(tb),trait_skeleton=shape,root_skeleton=VECTOR)
    assert len(desc)+len(excluded)==31
    return image,desc,rows,raw,edges,slots,bindings,proof,excluded

from allocation_extension_families import fixture
def generate(a):
    data=a.elf.read_bytes()
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    prior=af.load_json(a.closure/"allocator-closure-evidence.json",af.CLOSURE_SHA)
    extra=af.load_json(a.fde/"allocator-fde-evidence.json",af.FDE_SHA)
    native=load_catalog(a.catalog)
    rejected=af.load_json(a.rejected/"allocation-extension-families-evidence.json",REJECT_SHA)
    image,desc,rows,raw,edges,slots,bindings,proof,excluded=derive(data,rank,prior,extra,rejected,native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"allocation-final-families-fixtures.txt").open("w") as f:
        f.write("gt403-allocation-final-families-v1\n")
        for va,d in sorted(desc.items()):
            r=native[va]
            try:cases=[fixture(va,d,seed,raw,edges,slots,bindings) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=r["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=r["name"],size=len(raw[va]),body_sha256=digest(raw[va]),
                model="AllocationFinalFamiliesModel::"+("VectorAllocate" if d["vector"] else "ContainerAllocate"),
                descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,
        global_proof=proof,structural_rejections=excluded,models=models,rejected=rejected,
        native_cases=len(models)*CASES,
        domain="proven affine count/stride shapes; zero count vs nonzero truncated zero; bounded size <=4096; failed/successful synthetic malloc; existing singleton or reentrant accounting; no actual heap, contention, insertion, erase, unwind or arbitrary allocator ABI")
    (a.out/"allocation-final-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert models and len(models)+len(excluded)==31 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","closure","fde","rejected","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
