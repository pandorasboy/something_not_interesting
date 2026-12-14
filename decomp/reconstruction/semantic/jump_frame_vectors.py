#!/usr/bin/env python3
"""Jump-frame vector factories: original literal load, exact successful
operator new closure and three-pointer return object. Immutable frame data
is independently extracted from the ELF; synthetic heap only.
"""
import argparse,json,pathlib,struct,traceback
import frontier185 as frontier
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
 "9f4c69c00dacd7ee81bff20d9233eeae3daa453a0bc27c3df4a65c1ad7815b1f":3,
 "c65ab52a79db6682c77788f08498788ecc932426546a33a072ef3a2b3e36b2db":3,
 "032b1814742dafb454f05daa76c8f1be0e954985041dae5ea31cd22a3ff1f858":3,
 "65b88860d9bf0669908890810ef00d994b9219cad7b80552b86d552fbd5bd07f":3,
 "e2dff70e1eb8b2ed822139933d670fc9e5f1bcaf27c825080afaae4fab049d35":3,
 "d5c80c2b3fdc59e1d339e2f3bbf8eeef741bb46a621fb77ca0b479e5f52eeb4d":3,
 "e25b194ab23f008603cdd18a2111b576e6c279a044f35af02c06a02cb82bd336":3,
 "2d4ae649110fc3693127f4ebff39e940f11464dc3e36e1f97e949e1b1e819a96":2,
 "82890844350438cc29e5e98a528b904baaf4d8e13970219b670d55490604ec84":2,
}
def words(raw):return [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
def put(b,o,v):b[o:o+8]=v.to_bytes(8,"little")
def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]))
    def exact(v,size):
        assert {n for n,_ in symbols[v]}=={size} and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        return image.file_bytes(v,size)
    b=exact(NEW,112);assert digest(b)==NEW_SHA and current[NEW]["semantic_model"]=="SurfaceConstructionModel::Allocate"
    w,=struct.unpack_from("<I",b,24);assert w&0xfc000000==0x94000000 and NEW+24+4*lift.sign_value(w&0x3ffffff,26)==0x954260
    m=stubs[0x954260];assert m["kind"]=="import_plt" and m["symbol"]=="malloc" and m["target_va"]==0
    raw={NEW:b,m["branch_va"]:image.file_bytes(m["branch_va"],16)}
    assert words(raw[m["branch_va"]])==m["words"]
    out={}
    for g in rank["groups"]:
        sha=g["skeleton_sha256"]
        if sha not in GROUPS:continue
        assert g["size"]==68 and len(g["members"])==GROUPS[sha]
        for r in g["members"]:
            v=r["va"];row=current[v];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
            assert row["name"]==r["name"] and r["name"].endswith(("::GetJumpUpFrames() const","::GetJumpDownFrames() const","::GetCannonJumpDownFrames() const"))
            body=exact(v,68);assert digest(body)==r["body_sha256"] and sorted(a for _,a in symbols[v])==r["aliases"]
            e,=r["edges"];rec=e["binding"];assert e["offset"]==28 and rec==stubs[e["target"]] and rec["kind"]=="defined_plt" and rec["target_va"]==NEW and rec["symbol"]=="_Znwm"
            ws=list(w for w, in struct.iter_unpack("<I",body));assert ws[7]&0xfc000000==0x94000000 and v+28+4*lift.sign_value(ws[7]&0x3ffffff,26)==rec["branch_va"]
            aw,lw=ws[8:10];assert aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xfd400100
            imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            literal=((v+32)&~4095)+(imm<<12)+8*((lw>>10)&4095)
            data8=image.immutable(literal,8);assert len(data8)==8
            ws[7]&=0xfc000000;ws[8]&=0x9f00001f
            assert digest(struct.pack("<17I",*ws))==sha and not r["candidate_relocated_adrp_ldr_references"]
            stub=exact_stub=image.file_bytes(rec["branch_va"],16);assert words(stub)==rec["words"]
            raw[v]=body;raw[rec["branch_va"]]=stub
            out[v]=dict(root=v,body_sha256=digest(body),words=words(body),allocation=rec,malloc=m,operator_new_sha256=NEW_SHA,operator_new_words=words(raw[NEW]),literal_va=literal,literal_bytes=list(data8),skeleton_sha256=sha)
    assert len(out)==25
    return image,out,raw
def replay(image,d,seed,raw):
    v=d['root'];bias=0x40000000+((seed&1)<<32);fresh=FRESH+0x1000*(seed//2)
    src=bytes((seed*17+i*7)&255 for i in range(32));initial=bytes((seed*13+i*19)&255 for i in range(24));heap=bytes((seed*5+i*23)&255 for i in range(8))
    regions={OBJ:src,OUT:initial,fresh:heap};rd=set();wr=span(OUT,24)|span(fresh,8)
    rec=d["allocation"];m=d["malloc"];ep=0x23000000+m["branch_va"]
    assert image.segment(ep,4) is None
    closure={NEW:raw[NEW],rec["branch_va"]:raw[rec["branch_va"]],m["branch_va"]:raw[m["branch_va"]]}
    bindings={rec["branch_va"]:rec,m["branch_va"]:m}
    slots={rec["slot_va"]:NEW,m["slot_va"]:ep}
    literal=bytes(d["literal_bytes"]);extra={bias+d["literal_va"]:literal}
    args=[OBJ]+[0x5a000000+seed*16+i for i in range(1,8)]+[OUT]
    plan=[(NEW,NEW+24,m["branch_va"],NEW+28,8,fresh)]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(v,raw[v],seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs={},heap_boundary=({ep:m},plan))
    assert fpsr==0 and imm==[(d['literal_va']+i,x) for i,x in enumerate(literal)] and not tls and len(events)==1
    assert slot_reads==sorted(x+i for x in slots for i in range(8))
    assert trace.count(v)==trace.count(NEW)==1 and not set(trace)&{NEW+i for i in (32,48,72,108)}
    code={va+4*i:(va,w) for va,b in {v:raw[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))};code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*lift.sign_value(w&0x3ffffff,26)
            if owner in (v,NEW) and not owner<=nxt<owner+len(raw[owner]):
                assert (pc,nxt) in ((v+28,rec["branch_va"]),(NEW+24,m["branch_va"]))
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=lift.decode(w)
            if op and op[0] in lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    assert bytes(u.mem_read(OBJ,len(src)))==src and bytes(u.mem_read(OUT,24))==struct.pack("<3Q",fresh,fresh+8,fresh+8) and bytes(u.mem_read(fresh,8))==literal
    assert u.reg_read(ac.UC_ARM64_REG_X0)==fresh
    inputs=[v,seed,OUT,fresh,*literal,*initial,*heap]
    result=[*bytes(u.mem_read(OUT,24)),*bytes(u.mem_read(fresh,8)),8,fresh]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,immutable=imm,heap_import_events=events)
def generate(a):
    current,rank=frontier.load(a.catalog,a.inspection);image,ds,raw=derive(a.elf.read_bytes(),rank,current)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"jump_frame_vectors_fixtures.txt").open("w") as f:
        f.write("gt403-jump-frame-vectors-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[replay(image,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=frontier.CATALOG,inspection_artifact=frontier.RANK,models=models,cases=cases,structural_rejections=[],rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"jump_frame_vectors_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} cases, {len(rejected)} replay rejects")
    assert len(models)==25 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
