#!/usr/bin/env python3
"""Exact EndClothingParticles wrapper semantics through the real virtual target
entry, without executing or claiming the target's body. Concrete initialized
receiver, proven primary vtable and RTTI; null and nonnull paths."""
from allocation_growth_families import *
from lift_virtual import primary_tables
from type_layout import typeinfo_records,relocation
SKELETON="b4d3bfce6cdd1aad169bf6e1507162512a4bf0645aac2272a84f5cdd4a51cb4f"
BASE=16729196
BASE_SHA="eccec631fb26ef52ae81894fbca9f413e7a8019826502520a44f42b576b016f9"
OBJ=0x800100
AVATAR=0xb00100

def derive(data,rank,native):
    assert digest(data)==lift.SHA and rank["elf_sha256"]==lift.SHA and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));tables,_=primary_tables(image,set(symbols))
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    def chain(start,goal):
        def walk(name,seen):
            if name==goal:return [[name]]
            if name in seen or name not in types:return []
            paths=[]
            for b in types[name]["bases"]:
                if b["inheritance"]=="single_base_typeinfo_pointer" if "inheritance" in b else (not b["virtual"] and b["encoded_offset"]==0):
                    paths.extend([[name,*p] for p in walk(b["typeinfo"]["symbol"],seen|{name})])
            return paths
        paths=walk(start,set())
        return paths[0] if len(paths)==1 else None
    def exact(va,size):
        assert {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=nxt.get(va,va+size)
        return image.file_bytes(va,size)
    b=exact(BASE,8);assert digest(b)==BASE_SHA and native[BASE]["semantic_model"]
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==SKELETON];assert g["count"]==len(g["members"])==76
    rows={};desc={};raw={BASE:b};excluded=[]
    for r in g["members"]:
        va=r["va"];n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
        assert r["name"].endswith("::EndClothingParticles(AvatarRenderData*)")
        body=exact(va,68);assert digest(body)==r["body_sha256"] and sorted(a for _,a in symbols[va])==r["aliases"]
        e,=r["edges"];assert e["offset"]==20;rec=e["binding"];assert rec["target_va"]==BASE and rec==stubs[rec["branch_va"]] and rec["kind"]=="defined_plt"
        ws=list(struct.unpack("<17I",body));assert ws[5]&0xfc000000==0x94000000 and va+20+4*lift.sign_value(ws[5]&0x3ffffff,26)==rec["branch_va"]
        ws[5]&=0xfc000000;assert digest(struct.pack("<17I",*ws))==SKELETON
        owner=r["name"].rsplit("::",1)[0];t=tables.get(owner)
        def reject(reason):excluded.append(dict(va=va,name=r["name"],body_sha256=digest(body),reason=reason))
        if not t or t["rtti_evidence"]=="null_rtti":reject("unproven_primary_receiver");continue
        root_slots=[s for s in t["slots"].values() if s["target_va"]==va]
        if len(root_slots)!=1 or 0x140 not in t["slots"]:reject("missing_unique_root_or_dispatch_slot");continue
        path=chain("_ZTI"+t["vtable_symbol"][4:],"_ZTI25GenericAvatarRenderObject")
        if not path:reject("unproven_zero_offset_RTTI_path");continue
        s=t["slots"][0x140];target=s["target_va"]
        assert image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==target
        assert image.defined_function(relocation(image,root_slots[0]["slot_va"]),set(symbols))[0]==va
        if target in (va,BASE,rec["branch_va"]):reject("overlapping_boundary");continue
        sizes={size for size,_ in symbols[target]}
        if len(sizes)!=1 or min(sizes)<4:reject("unproven_target_extent");continue
        target_body=exact(target,next(iter(sizes)))
        raw[va]=body;raw[rec["branch_va"]]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);raw[target]=target_body
        rows[va]=r;desc[va]=dict(owner=owner,point=t["address_point"],root_slot=root_slots[0],dispatch_slot=s,base_binding=rec,rtti_path=path,target_size=len(target_body),target_sha256=digest(target_body))
    assert len(desc)+len(excluded)==76
    return image,desc,rows,raw,excluded

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);nonnull=bool(seed//2%2);avatar=AVATAR+0x100*(seed//4) if nonnull else 0
    target=d["dispatch_slot"]["target_va"];slot=d["dispatch_slot"]["slot_va"];rec=d["base_binding"];plt=rec["branch_va"]
    initial=bytearray((seed*19+i*7)&255 for i in range(64));put(initial,0,bias+d["point"]);expected=bytearray(initial);put(expected,24,avatar)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def mem(at,b):
        for page in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
        u.mem_write(at,b)
    for p in (va,BASE,plt):mem(bias+p,raw[p])
    # Map the original target instruction solely to reach its actual entry.
    # No target instruction is executed or credited.
    mem(bias+target,raw[target][:4])
    mem(bias+rec["slot_va"],(bias+BASE).to_bytes(8,"little"))
    mem(bias+slot,(bias+target).to_bytes(8,"little"))
    mem(OBJ,bytes(initial));mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,x in saved.items():u.reg_write(regs[i],x)
    u.reg_write(regs[0],OBJ);u.reg_write(regs[1],avatar);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    reads=set();writes=set();slots=set();stack_writes=set();trace=[];bad=[];events=[]
    rd=span(OBJ,8) if nonnull else set();wr=span(OBJ+24,8)
    sl=span(bias+rec["slot_va"],8)|(span(bias+slot,8) if nonnull else set())
    path=[*range(va,va+24,4),*range(plt,plt+16,4),BASE,BASE+4,va+24]
    path+=list(range(va+28,va+56,4)) if nonnull else list(range(va+56,va+68,4))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_writes.update(s)
            elif not s<=stack_writes:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=sl:slots.update(s)
        elif k==UC_MEM_WRITE and s<=wr:writes.update(s)
        elif k!=UC_MEM_WRITE and s<=rd:reads.update(s)
        else:return fail(("unexpected_access",k,at,n))
    def step(uc,at,n,_):
        pc=at-bias
        if pc==target:
            if not nonnull or trace!=path or n!=4 or [uc.reg_read(regs[i]) for i in range(3)]!=[OBJ,avatar,bias+target]:return fail(("wrong_dispatch",pc))
            events.append([bias+target,OBJ,avatar]);u.emu_stop();return
        if n!=4 or len(trace)>=len(path) or path[len(trace)]!=pc:return fail(("unexpected_pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+va,STOP,count=128)
    assert not bad and trace==path and len(events)==int(nonnull),(hex(va),seed,bad,trace)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==(bias+target if nonnull else STOP)
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(regs[30])==STOP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert reads==rd and writes==wr and slots==sl
    actual=bytes(u.mem_read(OBJ,64));assert actual==expected
    vals=[va,seed,OBJ,avatar,bias+target,*initial]
    out=[*actual,len(events),*[x for e in events for x in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slots),events=events,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    summary=af.load_json(a.catalog/"catalog-summary.json",SUMMARY_SHA);assert summary["unique_modeled_dynamic_starts"]==25463
    p=a.catalog/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    image,desc,rows,raw,excluded=derive(data,rank,native);a.out.mkdir();models=[];rejected=[]
    with (a.out/"avatar-clothing-end-families-fixtures.txt").open("w") as f:
        f.write("gt403-avatar-clothing-end-families-v1\n")
        for va,d in sorted(desc.items()):
            r=native[va]
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=r["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{x:x}" for x in vals)+"\n")
            models.append(dict(va=va,name=r["name"],size=68,body_sha256=digest(raw[va]),model="AvatarClothingEndFamiliesModel::EndBeforeDispatch",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="initialized concrete primary receiver; original base store; null return or exact virtual target entry with restored stack and preserved registers; target body not executed or credited")
    (a.out/"avatar-clothing-end-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert models and len(models)+len(excluded)==76 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
