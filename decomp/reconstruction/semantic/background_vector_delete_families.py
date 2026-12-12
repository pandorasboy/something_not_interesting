#!/usr/bin/env python3
"""Simple standard vector buffer release and concrete background destructor
closures. Empty texture slots and empty logical vector intervals (optional
allocated buffers), no audio channels, exact empty COW sentinel identity,
null or nonterminal shared control block. No arbitrary lifetime/ABI claim."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined,relocation
from type_layout import typeinfo_records
from vector_element_destruction_families import current_catalog,CATALOG,af
from vector_capacity_families import asm
from json_cow_dispose import SENT,SLOT
SIMPLE="78aacfb04c4ab7818b32dbecd480f732b1a998eb91178656723fffd427c780bf"
DELETING="9f0eb8ce3d059e9dc15f4625e8dbb62ae0c847c2e65cd9b649c5f69adf70b659"
CUSTOM=0xe5eb8c
BG=0xe4ae38
SOUND=0xab7888
CTRL=0x900100
BUFFERS=(0xa00100,0xb00100,0xc00100)
SIZE=0x280
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(image,text,symbols,rank,native):
    assert rank["elf_sha256"]==mc.lift.SHA and rank["coverage_credit"]==0
    deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV")
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    rel=relocation(image,SLOT);assert rel and rel.kind==1027 and rel.symbol==0 and rel.addend==SENT and image.segment(SENT,24)
    sentinel=dict(relocation=sd.gs.asdict(rel),target=SENT)
    desc={};raws={};rows={};common={};excluded=[]
    def exact(r):
        va=r["va"];size=r["size"];assert {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        b=image.file_bytes(va,size);assert digest(b)==r["body_sha256"] and sorted(n for _,n in symbols[va])==r["aliases"]
        return b
    def new(r):
        n=native[r["va"]];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
    def binding(r,b,off,kind,symbol):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and rec["symbol"]==symbol
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==(0x94000000 if kind=="call" else 0x14000000)
        assert e["kind"]==kind and r["va"]+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        return rec
    def vptr(r,b,ao,lo,owner):
        ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==lo]
        w,=struct.unpack_from("<I",b,ao);v,=struct.unpack_from("<I",b,lo)
        assert w&0x9f000000==0x90000000 and v&0xffc00000==0xf9400000 and (v>>5)&31==w&31
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);got=((r["va"]+ao)&~4095)+(imm<<12)+8*((v>>10)&4095)
        assert got==ref["slot"]
        p=exact_pointer(image,got,vt);assert p and p["symbol"]==ref["symbol"] and p["binding"]!="external_symbol_identity"
        t=tables[owner];assert t["vtable_symbol"]==p["symbol"] and vt[p["symbol"]]["va"]==ref["symbol_va"]==t["vtable_va"]
        assert t["rtti_evidence"]!="null_rtti" and image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8)
        return dict(got=got,table=t["vtable_va"],point=t["address_point"],rtti="_ZTI"+p["symbol"][4:],relocation=p)
    def path(start,goal):
        def walk(name,seen):
            if name==goal:return [[name]]
            if name in seen or name not in types:return []
            paths=[]
            for b in types[name]["bases"]:
                if b.get("inheritance")=="single_base_typeinfo_pointer" or ("virtual" in b and not b["virtual"] and b["encoded_offset"]==0):
                    paths.extend([[name,*p] for p in walk(b["typeinfo"]["symbol"],seen|{name})])
            return paths
        paths=walk(start,set())
        return paths[0] if len(paths)==1 else None
    g=groups[SIMPLE];assert len(g["members"])==34
    for r in g["members"]:
        new(r);va=r["va"];b=exact(r);assert len(b)==16 and (("::~vector()" in r["name"] and "std::allocator<" in r["name"]) or r["name"] in ("FishList::~FishList()","ClientNPCList::~ClientNPCList()","Curve<CL_Vec2<float> >::~Curve()","Curve<float>::~Curve()"))
        ws=list(struct.unpack("<4I",b));assert ws[0]==0xf9400000 and ws[1]==0xb4000040 and ws[3]==0xd65f03c0
        delete=binding(r,b,8,"tail","_ZdlPv");assert delete["target_va"]==sd.DELETE
        ws[2]&=0xfc000000;assert digest(struct.pack("<4I",*ws))==SIMPLE
        raws[va]=b;rows[va]=r;desc[va]=dict(kind=0,delete=delete)
    for va,kind,owner,ao,lo in ((SOUND,1,"LoopingSound",32,44),(BG,2,"Background",12,16),(CUSTOM,3,"Background_Customizable",16,20)):
        r=deps[va];new(r);b=exact(r);d=vptr(r,b,ao,lo,owner)
        t=tables[owner];assert t["slots"][0]["target_va"]==va and image.defined_function(relocation(image,t["slots"][0]["slot_va"]),set(symbols))[0]==va
        if kind==1:
            assert len(b)==544 and asm(b,va)[30][0]=="adrp"
            ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==120 and x["load_offset"]==124];assert ref["slot"]==SLOT
            aw,lw=struct.unpack_from("<II",b,120);imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            assert ((va+120)&~4095)+(imm<<12)+8*((lw>>10)&4095)==SLOT
        elif kind==2:
            assert len(b)==144;d["sound"]=binding(r,b,36,"call","_ZN12LoopingSoundD1Ev");assert d["sound"]["target_va"]==SOUND
        else:
            assert len(b)==332 and path(d["rtti"],common[BG]["rtti"])
            d["background"]=binding(r,b,328,"tail","_ZN10BackgroundD2Ev");assert d["background"]["target_va"]==BG
            d["delete"]=binding(r,b,188,"call","_ZdlPv");assert d["delete"]==binding(r,b,248,"call","_ZdlPv")==binding(r,b,308,"call","_ZdlPv") and d["delete"]["target_va"]==sd.DELETE
        common[va]=d;raws[va]=b;rows[va]=r;desc[va]=dict(kind=kind,**d)
    g=groups[DELETING];candidates=[r for r in g["members"] if r["edges"][0]["binding"] and r["edges"][0]["binding"]["target_va"]==CUSTOM]
    assert len(candidates)==15
    for r in candidates:
        new(r);va=r["va"];b=exact(r);assert len(b)==36 and all(a.endswith("D0Ev") for a in r["aliases"])
        callee=binding(r,b,16,"call","_ZN23Background_CustomizableD2Ev");delete=binding(r,b,32,"tail","_ZdlPv")
        assert callee["target_va"]==CUSTOM and delete==common[CUSTOM]["delete"]
        ws=list(struct.unpack("<9I",b));ws[4]&=0xfc000000;ws[8]&=0xfc000000;assert digest(struct.pack("<9I",*ws))==DELETING
        owner=r["name"].rsplit("::~",1)[0];t=tables.get(owner)
        p=path("_ZTI"+t["vtable_symbol"][4:],common[CUSTOM]["rtti"]) if t else None
        if not t or t["rtti_evidence"]=="null_rtti" or not p or t["slots"].get(8,{}).get("target_va")!=va:
            excluded.append(dict(va=va,name=r["name"],reason="unproven_primary_D0_or_zero_offset_RTTI",body_sha256=digest(b)));continue
        assert image.defined_function(relocation(image,t["slots"][8]["slot_va"]),set(symbols))[0]==va
        raws[va]=b;rows[va]=r;desc[va]=dict(kind=4,initial_point=t["address_point"],callee=callee,delete=delete,rtti_path=p)
    assert len(desc)+len(excluded)==52
    return desc,raws,rows,common,sentinel,excluded
def fixture(image,va,raw,d,seed,raws,common):
    kind=d["kind"];bias=0x40000000+((seed&1)<<32);mode=seed//2;base=sd.gs.OBJ
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));ctrl=bytearray((i*11+seed)&255 for i in range(32))
    sd.put(ctrl,8,2+seed,4);sd.put(ctrl,12,1+seed%9,4)
    regions={CTRL:bytes(ctrl)};rd=set();wr=set();slots={};closure={};bindings={};endpoints={};plan=[];free=[]
    def stub(rec,target):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[at]=rec
    def release(p,ret):free.append(p);plan.append((sd.DELETE,sd.DELETE,0x94dac0,ret,p,None))
    def point(v):
        q=common[v];slots[q["got"]]=q["table"]
    sound_off=0 if kind==1 else 0x40
    sound_point=bias+common[SOUND]["point"] if kind else 0
    bg_point=bias+common[BG]["point"] if kind>=2 else 0
    sent=bias+SENT+24
    if kind==0:
        p=BUFFERS[0] if mode&1 else 0;sd.put(obj,0,p,8)
        sd.put(obj,8,p+(seed+1)*8 if p else 0,8);sd.put(obj,16,p+(seed+1)*8+16 if p else 0,8)
        rd|=sd.span(base,8)
        if p:regions[p]=bytes((j*7+seed)&255 for j in range(256));release(p,mc.STOP-bias)
    else:
        initial=(d["initial_point"] if kind==4 else common[{1:SOUND,2:BG,3:CUSTOM}[kind]]["point"])
        sd.put(obj,0,bias+initial,8);sd.put(obj,sound_off,bias+common[SOUND]["point"],8)
        for off in (8,16,24,32):sd.put(obj,sound_off+off,sent,8);rd|=sd.span(base+sound_off+off,8)
        for off in (0x30,0x38):sd.put(obj,sound_off+off,0,8);rd|=sd.span(base+sound_off+off,8)
        wr|=sd.span(base+sound_off,8);point(SOUND);slots[SLOT]=SENT
        if kind>=2:
            p=CTRL if mode&1 else 0;sd.put(obj,0x10,p,8);rd|=sd.span(base+0x10,8);wr|=sd.span(base,8)
            if p:rd|=sd.span(CTRL+8,4);wr|=sd.span(CTRL+8,4)
            point(BG);stub(common[BG]["sound"],SOUND);closure[SOUND]=raws[SOUND]
        if kind>=3:
            point(CUSTOM);stub(common[CUSTOM]["background"],BG);closure[BG]=raws[BG]
            for off in range(0xa0,0x220,8):sd.put(obj,off,0,8);rd|=sd.span(base+off,8)
            for i,off in enumerate((0x250,0x238,0x220)):
                p=BUFFERS[i] if mode&(1<<i) else 0
                sd.put(obj,off,p,8);sd.put(obj,off+8,p,8);sd.put(obj,off+16,p+0x460 if p else 0,8)
                rd|=sd.span(base+off,16)
                if p:regions[p]=bytes((j*3+seed+i)&255 for j in range(0x460));release(p,CUSTOM+192+i*60)
        if kind==4:
            stub(d["callee"],CUSTOM);closure[CUSTOM]=raws[CUSTOM];release(base,mc.STOP-bias)
    if free:
        rec=d["delete"] if kind==0 else common[CUSTOM]["delete"];stub(rec,sd.DELETE)
        fr=mc.STUBS[0x94dac0];assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
        ep=0x21000000+0x94dac0;assert image.segment(ep,4) is None;stub(fr,ep);endpoints[ep]=fr
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert digest(closure[sd.DELETE])==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    regions[base]=bytes(obj);expected=bytearray(obj);ec=bytearray(ctrl)
    if kind:
        sd.put(expected,sound_off,sound_point,8)
        if kind>=2:
            sd.put(expected,0,bg_point,8)
            if mode&1:sd.put(ec,8,sd.get(ec,8,4)-1,4)
    res=mc.execute(va,raw,seed,[base],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if plan else None)
    events=res[-1] if plan else [];u,trace,fpsr,reads,writes,imm,tls,slot_reads=res[:-1] if plan else res
    assert fpsr==0 and not imm and tls==(list(range(0x28,0x30)) if kind else [])
    assert [e["argument"] for e in events]==free and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,SIZE))==expected and bytes(u.mem_read(CTRL,32))==ec
    for p,b in regions.items():
        if p not in (base,CTRL):assert bytes(u.mem_read(p,len(b)))==b
    if kind:
        assert trace.count(SOUND)==1 and not set(trace)&{SOUND+60,SOUND+92,SOUND+224,SOUND+260,SOUND+296,SOUND+332}
        assert trace.count(BG)==int(kind>=2) and trace.count(CUSTOM)==int(kind>=3)
        assert not set(trace)&{BG+84,BG+124,CUSTOM+60,CUSTOM+84,CUSTOM+112,CUSTOM+160,CUSTOM+220,CUSTOM+280}
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,kind,base,sound_point,bg_point,sent,*obj,*ctrl]
    out=[*expected,*ec,len(free),*free]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,heap_import_events=events,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);native=current_catalog(a.catalog)
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    desc,raws,rows,common,sentinel,excluded=derive(image,text,symbols,rank,native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"background-vector-delete-families-fixtures.txt").open("w") as f:
        f.write("gt403-background-vector-delete-families-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(image,va,raws[va],d,seed,raws,common) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raws[va]),body_sha256=digest(raws[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raws[va])],model="BackgroundVectorDeleteFamiliesModel::"+("ReleaseOwnedBuffer" if d["kind"]==0 else "DestroyBackground"),descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,common=common,sentinel=sentinel,structural_rejections=excluded,models=models,rejected=rejected,native_cases=len(models)*16,domain="simple vector buffer release; concrete background zero-offset deleting destructor and original base/LoopingSound destruction; null textures and audio channels, exact COW sentinel strings, null or positive nonterminal shared ownership, empty logical vectors with optional allocated backing; synthetic free only")
    (a.out/"background-vector-delete-families-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==len(desc) and len(models)+len(excluded)==52 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
