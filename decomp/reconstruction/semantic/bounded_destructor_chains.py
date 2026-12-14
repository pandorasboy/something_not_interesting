#!/usr/bin/env python3
"""Original list, concrete renderer state, and C++ exception/RTTI destruction.
Initialized disjoint storage and ordered synthetic free; exact symbol/FDE
extents and original base tails. No allocator, unwind, or lifetime claim."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import renderer_bucket_curve as runner
from renderer_bucket_curve import sd,mc,ed,exact_pointer,unique_defined,relocation,pinned
from fde_batch import fde_extents
CATALOG=16760067238
DELTA=16795611901
INVENTORY_SHA=runner.INVENTORY_SHA
LEDGER_SHA="301e9532129e806956bc2505827d0d4d3040765df4085a58cc0b90bb6c2b57ef"
SUMMARY_SHA="5e749ef05559bf2f353512863d027798dc9c12334881accb6cf7419a90e59d59"
RANK_SHA=runner.RANK_SHA
OBJ=runner.OBJ
SIZE=0x100
CASES=32
GROUPS=("d1ae2c4bbec48592e7090a713650596d8dd52cc03af655ad584d07907a36923b",
"25548488c4b625dc12a633707076a189533d37051e40979e44d989959db6916f",
"d834f803ea71a0c9641940102d44cc9d158e672b5f826052e5f0533cca444ae9",
"ecb156e05fc77ab5d969f256cc2f5b3500be78d729432c2b073ae2b9f4d2a5c0")
ROOTS=(
 {0x9ddf60,0x9ee1d8,0xa110f0,0xabdd7c,0xb82888,0xb82a3c},
 {0xd61fd0,0x10930e8,0x10a3fc0,0x120c0d0},
 {0x1776b8c,0x1777518,0x177753c,0x1777564,0x177758c,0x177863c,0x1778674,0x1778918,0x1778b78,0x1778ca8,0x1778f9c,0x17cb818,0x17cb85c,0x17cb8a0,0x17cba78,0x17cd0d8,0x17cd11c},
 {0x1776b78,0x1778628,0x1778660,0x1778b64,0x1778c94,0x1778f88,0x17cba64})
SIZES=(60,60,36,20)
EXCLUDED={0x1777564:"_ZTVN10__cxxabiv115__forced_unwindE",0x177758c:"_ZTVN10__cxxabiv119__foreign_exceptionE"}
def expected(kind):return ROOTS[kind]-set(EXCLUDED) if kind==2 else ROOTS[kind]
TERMINAL=0x1778f18
def digest(b):return hashlib.sha256(b).hexdigest()
def read(i):
    native={int(r["elf_va"],16):r for r in csv.DictReader(pinned(i/"catalog"/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    rows=list(csv.DictReader(pinned(i/"delta"/"verified-delta.tsv",LEDGER_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"delta"/"verified-delta-summary.json",SUMMARY_SHA))
    defined={v for v,r in native.items() if r["defined_symbol"]=="1"}
    base={v for v in defined if native[v]["machine_lift"] or native[v]["semantic_model"]}
    assert len(defined)==48120 and len(base)==29947 and len(rows)==len(ledger)==268 and set(ledger)<=defined and not base&set(ledger)
    assert summary["elf_sha256"]==mc.lift.SHA and summary["delta_sha256"]==LEDGER_SHA and summary["verified_union_count"]==30215 and summary["parent_catalog_artifact"]==CATALOG
    assert sum(int(r["native_compiled_cases"]) for r in rows)==8672
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    assert rank["elf_sha256"]==mc.lift.SHA and rank["coverage_credit"]==0 and rank["source_catalog_artifact"]==16748304170 and rank["source_delta_artifact"]==16749727666
    return native,defined,base,ledger,rank
def derive(data,native,defined,base,ledger,rank,kind):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    assert defined<=set(symbols)
    tables,_=ed.virt.primary_tables(image,set(symbols))
    vt=unique_defined(image,"_ZTV");ti=unique_defined(image,"_ZTI")
    group,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUPS[kind]]
    assert group["size"]==SIZES[kind] and group["count"]==len(group["members"])==len(ROOTS[kind])
    assert {r["va"] for r in group["members"]}==ROOTS[kind]
    deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    for g in rank["groups"]:
        for r in g["members"]:
            if r["va"] in deps:assert r["body_sha256"]==deps[r["va"]]["body_sha256"]
            else:deps[r["va"]]=r
    raws={}
    fde=None
    if kind>=2:
        fdes,_=fde_extents(data,text,symbols)
        fde=fdes[TERMINAL];assert fde["size"]==4 and TERMINAL not in symbols
        b=image.file_bytes(TERMINAL,4);assert b==struct.pack("<I",0xd65f03c0)
        raws[TERMINAL]=b
    delete=mc.STUBS[0x96c880];fr=mc.STUBS[0x94dac0]
    assert delete["kind"]=="defined_plt" and delete["symbol"]=="_ZdlPv" and delete["target_va"]==sd.DELETE
    assert fr["kind"]=="import_plt" and fr["symbol"]=="free" and fr["target_va"]==0
    def original(v):
        r=deps[v];n=r["size"]
        assert {s for s,_ in symbols[v]}=={n} and sorted(a for _,a in symbols[v])==r["aliases"]
        assert text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n);assert digest(b)==r["body_sha256"] and not r["indirect_sites"]
        raws[v]=b
        return r,b
    def edge(v,b,e,call):
        off=e["offset"];w,=struct.unpack_from("<I",b,off)
        assert w&0xfc000000==(0x94000000 if call else 0x14000000)
        target=v+off+4*mc.lift.sign_value(w&0x3ffffff,26)
        assert target==e["target"]
        rec=e["binding"]
        if rec is None:return target,None
        assert target==rec["branch_va"] and rec==mc.STUBS[target]
        assert image.file_bytes(target,16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        return rec["target_va"],rec
    def primary(v,r,deleting):
        owner=r["name"].rsplit("::~",1)[0];t=tables[owner]
        assert t["rtti_evidence"]!="null_rtti"
        slot=t["slots"][8 if deleting else 0]
        assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==slot["target_va"]==v
        return t,slot
    def got(v,b,r,t,ao,lo):
        ref,=r["candidate_relocated_adrp_ldr_references"]
        assert (ref["adrp_offset"],ref["load_offset"])==(ao,lo)
        aw,lw=struct.unpack_from("<I",b,ao)[0],struct.unpack_from("<I",b,lo)[0]
        assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and ((lw>>5)&31)==(aw&31)
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        p=exact_pointer(image,slot,vt);assert p and slot==ref["slot"] and p["symbol"]==ref["symbol"]==t["vtable_symbol"] and p["binding"]!="external_symbol_identity"
        assert p["relocation_type"]==ref["relocation_type"] and p["symbol_index"]==ref["symbol_index"] and p["addend"]==0
        at=vt[p["symbol"]]["va"];assert at==ref["symbol_va"]==t["vtable_va"] and t["address_point"]==at+16
        ts="_ZTI"+p["symbol"][4:]
        info=exact_pointer(image,at+8,{ts:ti[ts]});assert info and info["symbol"]==ts and info["binding"]!="external_symbol_identity"
        return dict(got=slot,table_va=at,point=at+16,relocation=p,rtti=info)
    def chain(v,seen=()):
        assert v not in seen and len(seen)<5
        if v==TERMINAL:return [dict(va=v,size=4,body_sha256=digest(raws[v]),fde=fde,table=None,tail=None)]
        r,b=original(v)
        assert all(n.endswith(("D1Ev","D2Ev")) for n in r["aliases"])
        t,slot=primary(v,r,False)
        if len(b)==4:
            assert b==struct.pack("<I",0xd65f03c0) and not r["edges"] and not r["candidate_relocated_adrp_ldr_references"]
            return [dict(va=v,size=4,body_sha256=digest(b),primary=slot,table=None,tail=None)]
        assert len(b)==20
        aw,lw,add,store,branch=struct.unpack("<5I",b)
        assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0xf9400021
        assert add==0x91004021 and store==0xf9000001
        g=got(v,b,r,t,0,4)
        e,=r["edges"];assert e["offset"]==16
        child,rec=edge(v,b,e,False)
        if rec is None:assert child==TERMINAL
        else:
            assert rec["kind"]=="defined_plt" and rec["symbol"].endswith("D2Ev")
        return [dict(va=v,size=20,body_sha256=digest(b),primary=slot,table=g,tail=rec)]+chain(child,(*seen,v))
    ds={};rows={};rejected=[]
    for r in group["members"]:
        v=r["va"]
        try:
            assert v in defined and v not in base and v not in ledger and native[v]["name"]==r["name"]
            r,b=original(v);assert len(b)==SIZES[kind]
            assert all(a.endswith("D0Ev") if kind in (1,2) else a.endswith(("D1Ev","D2Ev")) for a in r["aliases"])
            d=dict(kind=kind,owner=r["name"].rsplit("::~",1)[0],initial=0,final=0,stores=[],chain=[],calls=[])
            if kind==0:
                e,=r["edges"];assert e["offset"]==32 and edge(v,b,e,True)==(sd.DELETE,delete)
                assert not r["candidate_relocated_adrp_ldr_references"]
                d["calls"]=[delete]
            elif kind==1:
                t,slot=primary(v,r,True);g=got(v,b,r,t,16,24)
                assert [e["offset"] for e in r["edges"]]==[40,56]
                assert edge(v,b,r["edges"][0],True)==edge(v,b,r["edges"][1],False)==(sd.DELETE,delete)
                assert struct.unpack_from("<I",b,20)[0]==0xf9400660
                d.update(initial=g["point"],final=g["point"],primary=slot,stores=[g],calls=[delete])
            elif kind==2:
                if v in EXCLUDED:
                    sym=EXCLUDED[v]
                    assert sym not in vt and "_ZTI"+sym[4:] not in ti and d["owner"] not in tables
                    rejected.append(dict(va=v,name=r["name"],reason="no_defined_primary_vtable_or_typeinfo",vtable_symbol=sym));continue
                t,slot=primary(v,r,True)
                assert [e["offset"] for e in r["edges"]]==[16,32] and not r["candidate_relocated_adrp_ldr_references"]
                child,rec=edge(v,b,r["edges"][0],True)
                assert rec and rec["kind"]=="defined_plt" and rec["symbol"].endswith("D1Ev") and t["slots"][0]["target_va"]==child
                assert rec["symbol"] in {a[:-4]+"D1Ev" for a in r["aliases"]}
                assert edge(v,b,r["edges"][1],False)==(sd.DELETE,delete)
                ch=chain(child);stores=[x["table"] for x in ch if x["table"]]
                d.update(initial=t["address_point"],final=stores[-1]["point"] if stores else t["address_point"],primary=slot,stores=stores,chain=ch,calls=[rec,delete])
            else:
                t,slot=primary(v,r,False)
                ch=chain(v);stores=[x["table"] for x in ch if x["table"]];assert stores
                d.update(initial=t["address_point"],final=stores[-1]["point"],primary=slot,stores=stores,chain=ch)
            ds[v]=d;rows[v]=r
        except Exception:
            rejected.append(dict(va=v,name=r["name"],diagnostic=traceback.format_exc()))
    return image,ds,raws,rows,rejected
def fixture(image,va,raw,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];mode=seed//2
    obj=bytearray((j*13+seed*17)&255 for j in range(SIZE))
    regions={};rd=set();wr=set();closure={};slots={};bindings={};endpoints={};plan=[]
    def stub(rec,target):
        at=rec["branch_va"];b=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        assert image.file_bytes(at,16)==b;closure[at]=b;slots[rec["slot_va"]]=target;bindings[at]=rec
    def release(p,ret):plan.append(("free",ret,p,0))
    point=bias+d["final"] if kind else 0
    if kind==0:
        n=mode%8
        nodes=[0x1600100+((j*3+mode)%8)*0x1000 for j in range(n)]
        sd.put(obj,0,nodes[0] if nodes else OBJ,8);sd.put(obj,8,nodes[-1] if nodes else OBJ,8)
        rd|=sd.span(OBJ,8)
        for j,p in enumerate(nodes):
            b=bytearray((j*11+k*7+seed)&255 for k in range(64))
            sd.put(b,0,nodes[j+1] if j+1<n else OBJ,8);sd.put(b,8,nodes[j-1] if j else OBJ,8)
            regions[p]=bytes(b);rd|=sd.span(p,8);release(p,va+36)
    else:
        sd.put(obj,0,bias+d["initial"],8)
        for g in d["stores"]:slots[g["got"]]=g["table_va"]
        if d["stores"]:wr|=sd.span(OBJ,8)
        if kind==1:
            p=0x1400100 if mode&1 else 0
            sd.put(obj,8,p,8);rd|=sd.span(OBJ+8,8)
            if p:regions[p]=bytes((j*7+seed)&255 for j in range(32));release(p,va+44)
        if kind>=2:
            for x in d["chain"]:
                if x["va"]!=va:closure[x["va"]]=raws[x["va"]]
                if x["tail"]:stub(x["tail"],x["tail"]["target_va"])
            if kind==2:stub(d["calls"][0],d["calls"][0]["target_va"])
        if kind in (1,2):release(OBJ,0x600000-bias)
    if plan:
        delete=mc.STUBS[0x96c880];stub(delete,sd.DELETE)
        fr=mc.STUBS[0x94dac0];ep=0x21000000+fr["branch_va"];stub(fr,ep);endpoints[ep]=fr
        closure[sd.DELETE]=image.file_bytes(sd.DELETE,4);assert digest(closure[sd.DELETE])==sd.DELETE_SHA and {n for n,_ in mc.IMAGE_SYMBOLS[1][sd.DELETE]}=={4}
    regions[OBJ]=bytes(obj)
    result,events,e=runner.replay(image,va,raw,seed,regions,rd,wr,closure,slots,bindings,endpoints,plan)
    if kind>=2:assert all(e["trace"].count(x["va"])==1 for x in d["chain"])
    if kind:assert int.from_bytes(result[OBJ][:8],"little")==point
    vals=[va,seed,kind,OBJ,point,len(regions)]
    for p,b in sorted(regions.items()):vals.extend([p,len(b),*b])
    out=[]
    for p,b in sorted(result.items()):out.extend([p,len(b),*b])
    out.extend([len(events),*[ev["argument"] for ev in events]])
    return vals+out,dict(seed=seed,inputs=vals,result=out,events=events,**e)
def model(v,d,raw,row,cases):
    return dict(va=v,name=row["name"],descriptor=d,body_sha256=digest(raw),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)],native_cases=CASES,case_evidence=cases,model="BoundedDestructorChainsModel::Destroy")
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--kind",type=int,choices=range(4),required=True);a=p.parse_args()
    native,defined,base,ledger,rank=read(a.inputs)
    image,ds,raws,rows,rejected=derive((a.inputs/"libgrowtopia.so").read_bytes(),native,defined,base,ledger,rank,a.kind)
    a.out.mkdir();models=[]
    with (a.out/"bounded_destructor_chains_fixtures.txt").open("w") as f:
        f.write("gt403-bounded-destructor-chains-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(image,va,raws[va],d,s,raws) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
            models.append(model(va,d,raws[va],rows[va],[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=DELTA,inspection_artifact=16749673188,coverage_credit=0,kind=a.kind,models=models,rejected=rejected,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"bounded_destructor_chains_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"models={len(models)} comparisons={CASES*len(models)} rejected={len(rejected)}")
    assert {m["va"] for m in models}==expected(a.kind)
    assert {e["va"] for e in rejected}==(set(EXCLUDED) if a.kind==2 else set())
    assert all(e.get("reason")=="no_defined_primary_vtable_or_typeinfo" for e in rejected)
if __name__=="__main__":main()
