#!/usr/bin/env python3
"""Concrete primary D1/D2 destructor chains: original vptr stores and
zero-offset base calls, constant non-deleting path. No deletion, allocation,
unwind or arbitrary class-layout claim."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined,relocation
from type_layout import typeinfo_records
from vector_element_destruction_families import af
CATALOG=16619828167
INVENTORY_SHA="c5834c606f833d1510163fc888ec6c149fbc94eb7d9a43d12123077215467db8"
SUMMARY_SHA="cdbca2b6c62ea689c1d7251a5929de9b74100acc0c124a781e65eb50225d1e6e"
BASES=(0x1406230,0x140a9c4,0x14111c0,0x1413704,0x1419df4,0x1432e7c)
GROUP="68b27b4b01eff903082f2491b4816728a0fd74fc4589359ef6446665474c3ed4"
REF=0x1406230
SIZE=128
def digest(b):return hashlib.sha256(b).hexdigest()
def current_catalog(path):
    s=af.load_json(path/"catalog-summary.json",SUMMARY_SHA)
    assert s["elf_sha256"]==mc.lift.SHA and s["unique_modeled_dynamic_starts"]==26828
    p=path/"native-functions.tsv";assert digest(p.read_bytes())==INVENTORY_SHA
    with p.open() as f:return {int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
class Proof:
    def __init__(self,image,text,symbols,rank,native):
        self.image=image;self.text=text;self.symbols=symbols;self.native=native
        assert rank["elf_sha256"]==mc.lift.SHA and rank["coverage_credit"]==0
        self.deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
        self.groups={g["skeleton_sha256"]:g for g in rank["groups"]}
        self.tables,_=ed.virt.primary_tables(image,set(symbols))
        self.vt=unique_defined(image,"_ZTV")
        self.types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    def exact(self,r):
        va=r["va"];size=r["size"];text=self.text;symbols=self.symbols
        assert {n for n,_ in symbols[va]}=={size} and 4<=size<=1024 and size%4==0 and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        b=self.image.file_bytes(va,size);assert digest(b)==r["body_sha256"] and sorted(n for _,n in symbols[va])==r["aliases"]
        return b
    def new(self,r):
        n=self.native[r["va"]];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
    def binding(self,r,b,off):
        e,=[e for e in r["edges"] if e["offset"]==off];rec=e["binding"]
        assert rec and rec==mc.STUBS[e["target"]] and rec["kind"]=="defined_plt" and e["kind"]=="call"
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000 and r["va"]+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        return rec
    def vptr(self,r,b,ao,lo):
        image=self.image;va=r["va"];owner=r["name"].rsplit("::~",1)[0]
        if not any(a.endswith("D2Ev") for a in r["aliases"]) or not all(a.endswith(("D1Ev","D2Ev")) for a in r["aliases"]):raise ValueError("not_non_deleting_destructor_aliases")
        ref,=[x for x in r["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==ao and x["load_offset"]==lo]
        w,=struct.unpack_from("<I",b,ao);v,=struct.unpack_from("<I",b,lo)
        assert w&0x9f00001f==0x90000001 and v&0xffc003ff==0xf9400021
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);got=((va+ao)&~4095)+(imm<<12)+8*((v>>10)&4095)
        assert got==ref["slot"]
        p=exact_pointer(image,got,self.vt)
        if not p or p["symbol"]!=ref["symbol"] or p["binding"]=="external_symbol_identity":raise ValueError("unproven_vtable_GOT")
        t=self.tables.get(owner)
        if not t or t["vtable_symbol"]!=p["symbol"] or t["rtti_evidence"]=="null_rtti":raise ValueError("unproven_primary_vtable")
        assert self.vt[p["symbol"]]["va"]==ref["symbol_va"]==t["vtable_va"]
        assert image.file_bytes(t["vtable_va"],8)==bytes(8) and not image.overlaps_reloc(t["vtable_va"],8) and t["address_point"]==t["vtable_va"]+16
        ss=[s for s in t["slots"].values() if s["target_va"]==va]
        if not ss:raise ValueError("no_primary_destructor_slot")
        assert all(image.defined_function(relocation(image,s["slot_va"]),set(self.symbols))[0]==va for s in ss)
        return dict(owner=owner,got=got,table=t["vtable_va"],point=t["address_point"],rtti="_ZTI"+p["symbol"][4:],relocation=p,primary_slots=ss,store_offset=lo+8)
    def path(self,start,goal):
        def walk(name,seen):
            if name==goal:return [[name]]
            if name in seen or name not in self.types:return []
            paths=[]
            for b in self.types[name]["bases"]:
                if b.get("inheritance")=="single_base_typeinfo_pointer" or ("virtual" in b and not b["virtual"] and b["encoded_offset"]==0):
                    paths.extend([[name,*p] for p in walk(b["typeinfo"]["symbol"],seen|{name})])
            return paths
        paths=walk(start,set())
        return paths[0] if len(paths)==1 else None
def normalized(b,ao,lo,edges):
    ws=list(w for w, in struct.iter_unpack("<I",b));ws[ao//4]&=0x9f00001f;ws[lo//4]&=0xffc003ff
    for off in edges:ws[off//4]&=0xfc000000
    return digest(struct.pack("<"+"I"*len(ws),*ws))
def derive(image,text,symbols,rank,native):
    p=Proof(image,text,symbols,rank,native);desc={};raws={};rows={};excluded=[]
    sample=p.exact(p.deps[REF]);assert digest(sample)=="893eb7d1d45c11c9a647dfdd6a804a008ad46fadc2002baf9331b56910bde148"
    template=normalized(sample,16,20,[48])
    g=p.groups[GROUP];assert len(g["members"])==142
    candidate=set(BASES);pending=list(g["members"]);levels=[]
    while True:
        batch=[r for r in pending if r["edges"][0]["binding"] and r["edges"][0]["binding"]["target_va"] in candidate]
        if not batch:break
        levels.append(batch);candidate.update(r["va"] for r in batch);pending=[r for r in pending if r not in batch]
    assert list(map(len,levels))==[34,3] and len(candidate)==43
    for r in [p.deps[v] for v in BASES]+[r for level in levels for r in level]:
        va=r["va"];p.new(r);b=p.exact(r)
        leaf=va in BASES
        assert len(b)==(60 if leaf else 68)
        assert normalized(b,16,20,[48] if leaf else [36,56])==(template if leaf else GROUP)
        delete=p.binding(r,b,48 if leaf else 56)
        assert delete["symbol"] in ("_ZN11ubiservices10RootObjectdlEPv","_ZdlPv")
        try:
            d=p.vptr(r,b,16,20)
            child=None if leaf else p.binding(r,b,36)
            if child:
                target=child["target_va"]
                assert child["symbol"].endswith("D2Ev")
                if target not in desc:raise ValueError("unproved_base")
                path=p.path(d["rtti"],desc[target]["chain"][0]["rtti"])
                if not path:raise ValueError("unproved_zero_offset_RTTI_path")
                d.update(base_binding=child,rtti_path=path)
            chain=[dict(va=va,**d)]+([] if leaf else desc[child["target_va"]]["chain"])
        except ValueError as e:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),reason=str(e)));continue
        raws[va]=b;rows[va]=r;desc[va]=dict(chain=chain,dead_delete=delete)
    assert len(desc)+len(excluded)==43 and REF in desc
    return desc,raws,rows,excluded
def fixture(va,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE));chain=d["chain"]
    sd.put(obj,0,bias+chain[0]["point"],8);expected=bytearray(obj)
    sd.put(expected,0,bias+chain[-1]["point"],8)
    closure={};slots={};bindings={}
    for c in chain:
        slots[c["got"]]=c["table"]
        if c["va"]!=va:closure[c["va"]]=raws[c["va"]]
        if "base_binding" in c:
            rec=c["base_binding"];at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec
    wr=sd.span(base,8)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raws[va],seed,[base],{base:bytes(obj)},set(),set(),wr,wr,{},closure,slots,qargs={})
    assert not imm and not tls and not reads and fpsr==0 and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==expected and slot_reads==sorted(a+i for a in slots for i in range(8))
    stores=[c["va"]+c["store_offset"] for c in chain];assert [pc for pc in trace if pc in stores]==stores
    code={v+4*i:(v,w) for v,b in {va:raws[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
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
    vals=[va,seed,len(chain),*[bias+c["point"] for c in chain],*obj];out=list(expected)
    return vals+out,dict(seed=seed,bias=bias,trace=trace,stores=stores,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data);native=current_catalog(a.catalog)
    rank=af.load_json(a.inspection/"scale-family-evidence.json",af.INSPECT_SHA)
    desc,raws,rows,excluded=derive(image,text,symbols,rank,native)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"refcounted-base-destructors-fixtures.txt").open("w") as f:
        f.write("gt403-refcounted-base-destructors-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raws) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raws[va]),body_sha256=digest(raws[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raws[va])],model="RefcountedBaseDestructorsModel::Destroy",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=af.INSPECTION,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain="concrete primary zero-offset non-deleting D1/D2 chains; exact ordered vptr writes, unchanged other initialized bytes, no allocator, delete or unwind")
    (a.out/"refcounted-base-destructors-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for r in excluded:print("excluded",hex(r["va"]),r["reason"])
    for r in rejected[:5]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==len(desc) and len(models)+len(excluded)==43 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
