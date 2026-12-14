#!/usr/bin/env python3
"""Concrete EndClothingParticles tail dispatch and eight-byte animation
definition factories. Exact vtable, RTTI, GOT/slot relocation and original
normal-return closure. Dispatch ends at the proven virtual target entry;
factory executes original operator new on synthetic successful malloc.
No target behavior, actual heap, GPU or complete object lifetime claim.
"""
import argparse,json,pathlib,struct,traceback
import frontier184b as frontier
import matrix_closure as mc
from ordered_tree_single_erase import (
    Image,lift,df,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,digest,span,OBJ,STACK,SP,STOP,MASK)
from lift_virtual import primary_tables
from type_layout import typeinfo_records,relocation
from scalar_state_dispose import exact_pointer,unique_defined
BASE=16729196
BASE_SHA="eccec631fb26ef52ae81894fbca9f413e7a8019826502520a44f42b576b016f9"
NEW=0x1778ac4
NEW_SHA="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
AVATAR=0x1100100
OUT=0x1200100
FRESH=0x1300100
CASES=32
GROUPS={
 "end-always":("44f6547fbb92c3da3dd6582cbca8bf23d551e25ae9e6ac2ff0c5d14ed623f1ff",52,9),
 "end-nonnull":("5f1dd69205a215262a2eb5c49504fef07233557d28238aa9695da22e133d3141",24,7),
 "factory":("14c5acb80e07b05cf88b8ef3e0dd06747e75f433ccc97b16fff6ab713eaaed37",56,7),
}
def words(raw):return [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
def put(b,o,v):b[o:o+8]=v.to_bytes(8,"little")
def derive(data,rank,current,group):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));tables,_=primary_tables(image,set(symbols))
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    vt=unique_defined(image,"_ZTV");rt=unique_defined(image,"_ZTI")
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
    sha,size,count=GROUPS[group]
    g=next(g for g in rank["groups"] if g["skeleton_sha256"]==sha)
    selected=[r for r in g["members"] if current[r["va"]]["defined_symbol"]=="1" and not current[r["va"]]["machine_lift"] and not current[r["va"]]["semantic_model"]]
    assert len(selected)==count
    out={};excluded=[];raw={}
    if group=="end-always":
        b=exact(BASE,8);assert digest(b)==BASE_SHA and current[BASE]["semantic_model"]=="ScalarContractModel::field_write"
        raw[BASE]=b
    if group=="factory":
        b=exact(NEW,112);assert digest(b)==NEW_SHA and current[NEW]["semantic_model"]=="SurfaceConstructionModel::Allocate"
        w,=struct.unpack_from("<I",b,24);assert w&0xfc000000==0x94000000 and NEW+24+4*lift.sign_value(w&0x3ffffff,26)==0x954260
        m=stubs[0x954260];assert m["kind"]=="import_plt" and m["symbol"]=="malloc" and m["target_va"]==0
        assert words(image.file_bytes(m["branch_va"],16))==m["words"]
        raw[NEW]=b;raw[m["branch_va"]]=image.file_bytes(m["branch_va"],16)
    for r in selected:
        v=r["va"];body=exact(v,size)
        assert current[v]["name"]==r["name"] and digest(body)==r["body_sha256"] and sorted(a for _,a in symbols[v])==r["aliases"]
        ws=list(w for w, in struct.iter_unpack("<I",body))
        rec=None;ref=None
        if group!="end-nonnull":
            e,=r["edges"];assert e["offset"]==20
            rec=e["binding"];assert rec==stubs[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==(NEW if group=="factory" else BASE)
            assert ws[5]&0xfc000000==0x94000000 and v+20+4*lift.sign_value(ws[5]&0x3ffffff,26)==rec["branch_va"]
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            stub=image.file_bytes(rec["branch_va"],16);assert words(stub)==rec["words"];raw[rec["branch_va"]]=stub
            ws[5]&=0xfc000000
        else:assert not r["edges"]
        if group=="factory":
            ref,=r["candidate_relocated_adrp_ldr_references"];assert (ref["adrp_offset"],ref["load_offset"])==(24,28)
            aw,lw=ws[6:8];assert aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xf9400108
            imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            slot=((v+24)&~4095)+(imm<<12)+8*((lw>>10)&4095);assert slot==ref["slot"]
            ws[6]&=0x9f00001f;ws[7]&=0xffc003ff
        else:assert not r["candidate_relocated_adrp_ldr_references"]
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==sha
        raw[v]=body
        try:
            if group=="factory":
                assert r["name"].endswith(("::GetTransformation()","::GetFramesDefinition()")) and rec["symbol"]=="_Znwm"
                sym=ref["symbol"];assert sym.startswith(("_ZTV15TurtleAnimation","_ZTV17SplinterAnimation","_ZTV24GenericFramesDefinitions","_ZTVN16ClamCruiserRoyal21RoyalFrameDefinitionsE"))
                gp=exact_pointer(image,slot,vt);assert gp and gp["symbol"]==sym and gp["binding"]!="external_symbol_identity"
                table=vt[sym]["va"];assert table==ref["symbol_va"] and vt[sym]["size"]>=24 and table%8==0
                assert image.file_bytes(table,8)==bytes(8) and not image.overlaps_reloc(table,8)
                typ="_ZTI"+sym[4:];assert typ in types and typ in rt
                tr=exact_pointer(image,table+8,{typ:rt[typ]});assert tr and tr["binding"]!="external_symbol_identity"
                out[v]=dict(root=v,group=group,body_sha256=digest(body),words=words(body),allocation=rec,malloc=m,operator_new_sha256=NEW_SHA,operator_new_words=words(raw[NEW]),
                            got=slot,table=table,point=table+16,vtable_symbol=sym,rtti_symbol=typ,vtable_relocation=gp,rtti_relocation=tr)
            else:
                assert r["name"].endswith("::EndClothingParticles(AvatarRenderData*)")
                owner=r["name"].rsplit("::",1)[0];t=tables.get(owner)
                assert t and t["rtti_evidence"]!="null_rtti","unproven primary receiver"
                roots=[s for s in t["slots"].values() if s["target_va"]==v]
                assert len(roots)==1 and 0x140 in t["slots"],"missing unique root or dispatch slot"
                path=chain("_ZTI"+t["vtable_symbol"][4:],"_ZTI25GenericAvatarRenderObject");assert path,"unproven zero-offset RTTI path"
                s=t["slots"][0x140];target=s["target_va"]
                assert image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==target
                assert image.defined_function(relocation(image,roots[0]["slot_va"]),set(symbols))[0]==v
                assert target not in (v,BASE,rec["branch_va"] if rec else 0)
                n,={n for n,_ in symbols[target]};assert n>=4
                target_body=exact(target,n);raw[target]=target_body
                out[v]=dict(root=v,group=group,body_sha256=digest(body),words=words(body),owner=owner,point=t["address_point"],root_slot=roots[0],dispatch_slot=s,base_binding=rec,rtti_path=path,target_size=n,target_sha256=digest(target_body))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=v,name=r["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)==count
    return image,out,raw,excluded

def dispatch_fixture(v,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);group=d["group"];always=group=="end-always"
    avatar=AVATAR+0x100*(seed//4) if seed//2%2 else 0;dispatch=always or bool(avatar)
    target=d["dispatch_slot"]["target_va"];slot=d["dispatch_slot"]["slot_va"];rec=d["base_binding"]
    initial=bytearray((seed*19+i*7)&255 for i in range(64));put(initial,0,bias+d["point"]);expected=bytearray(initial)
    if dispatch:put(expected,24,avatar)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def mem(at,b):
        for page in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if page not in mapped:u.mem_map(page,4096);mapped.add(page)
        u.mem_write(at,b)
    mem(bias+v,raw[v]);mem(bias+target,raw[target][:4])
    if rec:
        plt=rec["branch_va"];mem(bias+BASE,raw[BASE]);mem(bias+plt,raw[plt]);mem(bias+rec["slot_va"],(bias+BASE).to_bytes(8,"little"))
    mem(bias+slot,(bias+target).to_bytes(8,"little"))
    mem(OBJ-16,bytes([0xa5])*16+initial+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    u.reg_write(regs[0],OBJ);u.reg_write(regs[1],avatar);u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    reads=set();writes=set();slots=set();stack_writes=set();trace=[];bad=[];events=[]
    rd=span(OBJ,8) if dispatch else set();wr=span(OBJ+24,8) if dispatch else set()
    sl=(span(bias+rec["slot_va"],8) if rec else set())|(span(bias+slot,8) if dispatch else set())
    path=[*range(v,v+24,4),*range(plt,plt+16,4),BASE,BASE+4,*range(v+24,v+52,4)] if always else list(range(v,v+20,4)) if dispatch else [v,v+20]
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
            if not dispatch or trace!=path or n!=4 or [uc.reg_read(regs[i]) for i in range(3)]!=[OBJ,avatar,bias+target]:return fail(("wrong_dispatch",pc))
            events.append([bias+target,OBJ,avatar]);u.emu_stop();return
        if n!=4 or len(trace)>=len(path) or path[len(trace)]!=pc:return fail(("unexpected_pc",pc))
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=128)
    assert not bad and trace==path and len(events)==int(dispatch),(hex(v),seed,bad,trace)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==(bias+target if dispatch else STOP)
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(regs[30])==STOP and all(u.reg_read(regs[i])==x for i,x in saved.items())
    assert all((u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&MASK)==x for i,x in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert reads==rd and writes==wr and slots==sl
    actual=bytes(u.mem_read(OBJ,64));assert actual==expected
    assert bytes(u.mem_read(OBJ-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(OBJ+64,16))==bytes([0x5a])*16
    inputs=[v,seed,0 if always else 1,OBJ,avatar,bias+target,*initial]
    result=[*actual,len(events),*[x for e in events for x in e]]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slots),events=events)

def factory_fixture(image,v,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);fresh=FRESH+0x1000*(seed//2)
    src=bytes((seed*17+i*7)&255 for i in range(32));initial=bytes((seed*13+i*19)&255 for i in range(8));heap=bytes((seed*5+i*23)&255 for i in range(8))
    regions={OBJ:src,OUT:initial,fresh:heap};rd=set();wr=span(OUT,8)|span(fresh,8)
    rec=d["allocation"];m=d["malloc"];ep=0x23000000+m["branch_va"]
    assert image.segment(ep,4) is None
    closure={NEW:raw[NEW],rec["branch_va"]:raw[rec["branch_va"]],m["branch_va"]:raw[m["branch_va"]]}
    bindings={rec["branch_va"]:rec,m["branch_va"]:m}
    slots={rec["slot_va"]:NEW,m["slot_va"]:ep,d["got"]:d["table"]}
    args=[OBJ]+[0x5a000000+seed*16+i for i in range(1,8)]+[OUT]
    plan=[(NEW,NEW+24,m["branch_va"],NEW+28,8,fresh)]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=({ep:m},plan))
    assert fpsr==0 and not imm and not tls and len(events)==1
    assert slot_reads==sorted(x+i for x in slots for i in range(8))
    assert trace.count(v)==trace.count(NEW)==1 and not set(trace)&{NEW+i for i in (32,48,72,108)}
    code={va+4*i:(va,w) for va,b in {v:raw[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))};code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*lift.sign_value(w&0x3ffffff,26)
            if owner in (v,NEW) and not owner<=nxt<owner+len(raw[owner]):
                assert (pc,nxt) in ((v+20,rec["branch_va"]),(NEW+24,m["branch_va"]))
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=lift.decode(w)
            if op and op[0] in lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    assert bytes(u.mem_read(OBJ,len(src)))==src and bytes(u.mem_read(OUT,8))==fresh.to_bytes(8,"little") and bytes(u.mem_read(fresh,8))==(bias+d["point"]).to_bytes(8,"little")
    assert u.reg_read(ac.UC_ARM64_REG_X0)==fresh
    inputs=[v,seed,2,OUT,fresh,bias+d["point"],*initial,*heap]
    result=[*bytes(u.mem_read(OUT,8)),*bytes(u.mem_read(fresh,8)),8,fresh]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,heap_import_events=events)
def replay(image,d,seed,raw):
    return factory_fixture(image,d["root"],d,seed,raw) if d["group"]=="factory" else dispatch_fixture(d["root"],d,seed,raw)
def generate(a):
    current,rank=frontier.load(a.catalog,a.old_delta,a.delta,a.inspection);image,ds,raw,excluded=derive(a.elf.read_bytes(),rank,current,a.group)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"renderer_dispatch_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-renderer-dispatch-frontier-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[replay(image,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=frontier.CATALOG,source_delta_artifact=frontier.DELTA,inspection_artifact=frontier.RANK,group=a.group,
        models=models,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"renderer_dispatch_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded+rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert models and len(models)+len(excluded)==GROUPS[a.group][2] and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","old-delta","delta","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--group",choices=GROUPS,required=True)
    generate(p.parse_args())
