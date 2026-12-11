#!/usr/bin/env python3
"""JSON index contracts with exact relocation-bound receiver types.
Only valid bounded arrays, empty object trees, and initialized static
fallback storage. No allocation, nonempty string lookup, or live C++ ABI claim.
"""
import argparse,csv,hashlib,json,pathlib,struct,sys
import game_state as gs
import matrix_closure as mc
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"virtual"))
from lift_virtual import primary_tables
from type_layout import typeinfo_records,relocation
ac=mc.ac
CASES=32
CATALOG=16511039399
INSPECTION=16511274199
PREVIOUS=16507581458
ROOTS={
 0xf1410c:("DefaultIndex",0),
 0xf14184:("DefaultKey",1),
 0xf14298:("ArrayIndex",2),
 0xf141fc:("EmptyObjectKey",3),
 0xf13ef8:("DispatchIndex",4),
 0xf13f18:("DispatchKey",5),
}
GUARD=0x1f18790
FALLBACK=0x1f18780
ARRAY=0x800100
CHILD=0x700100
KEY=0x900100
span,put=gs.span,gs.put
def static_proof(image):
    seg=image.segment(FALLBACK,17);sec=image.section(FALLBACK,17)
    assert seg and seg[4]&2 and not seg[4]&1
    assert sec is not None and image.sections[sec][2]&3==3
    assert not image.overlaps_reloc(FALLBACK,17) and seg not in image.unknown_relocation_segments
    return dict(va=FALLBACK,guard=GUARD,size=17,section=image.names[sec],segment=seg,
                classification="synthetic_initialized_static_fallback")
def receiver(image,symbols,owner,offset,target):
    tables,_=primary_tables(image,set(symbols));t=tables[owner];s=t["slots"][offset]
    assert s["target_va"]==target
    r=relocation(image,s["slot_va"]);assert r is not None and image.defined_function(r,set(symbols))[0]==target
    types={r["symbol"]:r for r in typeinfo_records(image)[0]}
    name="_ZTI"+t["vtable_symbol"][4:];chain=[]
    while name!="_ZTIN6json119JsonValueE":
        assert len(chain)<4
        rec=types[name];assert rec["kind"]=="single" and len(rec["bases"])==1
        chain.append(rec);name=rec["bases"][0]["typeinfo"]["symbol"]
    chain.append(types[name])
    return dict(owner=owner,address_point=t["address_point"],slot=s,relocation=gs.asdict(r),rtti_chain=chain)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    count=[0,1,2,3,7,8,16,24][seed%8]
    index=[0,max(0,count-1),count,count+1,0xffffffffffffffff,0x8000000000000000,1,2][seed//4%8]
    concrete=int(kind in (2,3) or (kind in (4,5) and seed%4!=3))
    array=kind==2 or (kind==4 and concrete)
    obj=kind==3 or (kind==5 and concrete)
    receiver_at=CHILD if kind>=4 else gs.OBJ
    a=bytearray((i*13+seed*17)&255 for i in range(0x40))
    wrapper=bytearray((i*7+seed*11)&255 for i in range(0x20))
    put(a,8,ARRAY,8);put(a,16,ARRAY+16*count,8);put(a,24,0 if obj else ARRAY+16*count,8)
    regions={};read=set();virtual={};meta=[]
    if kind>=4:
        target=(0xf14298 if concrete else 0xf1410c) if kind==4 else (0xf141fc if concrete else 0xf14184)
        owner=("json11::JsonArray" if kind==4 else "json11::JsonObject") if concrete else "json11::JsonString"
        offset=72 if kind==4 else 88
        rec=receiver(image,mc.IMAGE_SYMBOLS[1],owner,offset,target)
        meta.append(rec)
        put(a,0,bias+rec["address_point"],8);put(wrapper,0,CHILD,8)
        regions[gs.OBJ]=bytes(wrapper)
        at=bias+rec["slot"]["slot_va"];regions[at]=(bias+target).to_bytes(8,"little")
        read.update(span(gs.OBJ,8)|span(CHILD,8)|span(at,8));virtual={root+20:target}
    regions[receiver_at]=bytes(a)
    regions[ARRAY]=bytes((i*11+seed*13)&255 for i in range(24*16))
    regions[KEY]=bytes((i*3+seed*5)&255 for i in range(16))
    if array:read.update(span(receiver_at+8,16))
    if obj:read.update(span(receiver_at+24,8))
    found=array and index<count
    if found:want=ARRAY+16*index
    else:
        meta.append(static_proof(image))
        regions[bias+FALLBACK]=bytes((i*17+seed*7)&255 for i in range(16))+b"\x01"
        read.update(span(bias+GUARD,1));want=bias+FALLBACK
    args=[gs.OBJ,index if kind in (0,2,4) else KEY]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(
        image,root,raw,seed,args,regions,read,read,set(),set(),virtual_sites=virtual)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==blob
    assert not immutable and not tls and not writes
    actual=u.reg_read(ac.UC_ARM64_REG_X0);assert actual==want,(hex(root),seed,hex(actual),hex(want))
    result=[int(found),16*index if found else 0]
    inputs=[root,seed,kind,concrete,count,index]
    return inputs+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,
        immutable=immutable,tls=tls,metadata=meta,inputs=inputs,result=result,return_address=actual,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23474
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"json-index-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==4
    previous=json.loads((a.previous/"indirect-call-evidence.json").read_text())
    assert previous["elf_sha256"]==mc.lift.SHA
    inspection={r["va"]:r for r in inspected["roots"]+previous["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"json-index-fixtures.txt").open("w") as f:
        f.write("gt403-json-index-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=str(e)));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="JsonIndexModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,previous_inspection_artifact=PREVIOUS,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="valid bounded arrays, empty maps, initialized fallback; exact selected primary receiver bindings")
    (a.out/"json-index-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
