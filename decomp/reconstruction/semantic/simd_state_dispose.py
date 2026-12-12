#!/usr/bin/env python3
"""Exact HarvestJadeHatRenderObject::State destructor and embedded disposal.
The original FMOV/INS/STR Q sequence writes two relocation-proven address
points in one 16-byte store. Same bounded owned-pointer contract as the
scalar field model, including explicit synthetic free. No general lifetime."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc,ed,exact_pointer,unique_defined,relocation
CASES=32
CATALOG=16600597869
PREVIOUS=sd.PREVIOUS
REJECT_SHA=sd.REJECT_SHA
ROOT=0x1156978
TARGET=0x1156bf0
WORDS=[0xb0006529,0xaa0003e8,0xf9430d29,0x9000654a,0xf9400d00,0xf940e54a,0x91004129,0x9e670120,0x91004149,0x4e181d20,0x3d800100,0xb4000040,0x17e05718,0xd65f03c0]
def derive(image,text,symbols,prior):
    rec,=[r for r in prior if r["va"]==ROOT]
    assert rec["reason"]=="target_not_register_only_return" and rec["target"]==TARGET and rec["words"]==[f"{w:08x}" for w in WORDS]
    assert {s for s,_ in symbols[TARGET]}=={56} and {s for s,_ in symbols[ROOT]}=={12}
    for va,n in ((ROOT,12),(TARGET,56)):
        assert text[3]<=va<va+n<=text[3]+text[5] and va+n<=mc.NEXT_START.get(va,va+n)
    assert image.file_bytes(TARGET,56)==struct.pack("<14I",*WORDS)
    wrapper=[0xf8410c08,0xf9400101,0xd61f0020];assert image.file_bytes(ROOT,12)==struct.pack("<3I",*wrapper)
    tables,_=ed.virt.primary_tables(image,set(symbols));vt=unique_defined(image,"_ZTV")
    owner=ed.embedded_owner(rec["name"]);assert owner=="HarvestJadeHatRenderObject::State"
    t=tables[owner];ctrl=tables[rec["name"][:-len(ed.SUFFIX)]]
    assert any(s["target_va"]==ROOT for s in ctrl["slots"].values())
    slot=t["slots"][0];assert t["rtti_evidence"]!="null_rtti" and slot["target_va"]==TARGET
    assert image.defined_function(relocation(image,slot["slot_va"]),set(symbols))[0]==TARGET
    aliases=ed.virt.demangle([n for _,n in symbols[TARGET]])
    assert any(n.startswith(owner+"::~State(") for n in aliases.values())
    def got(i,j,reg,offset):
        w=WORDS[i];ldr=WORDS[j]
        assert w&0x9f00001f==0x90000000|reg and ldr&0xffc003ff==0xf9400000|(reg<<5)|reg
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        va=((TARGET+4*i)&~4095)+(imm<<12)+8*((ldr>>10)&4095)
        proof=exact_pointer(image,va,vt)
        assert proof is not None and proof["symbol"] in vt and proof["binding"]!="external_symbol_identity"
        symbol=vt[proof["symbol"]]
        assert symbol["size"]>=24 and image.file_bytes(symbol["va"],8)==bytes(8) and not image.overlaps_reloc(symbol["va"],8)
        return dict(offset=offset,got=va,table_va=symbol["va"],address_point=symbol["va"]+16,relocation=proof)
    stores=[got(0,2,9,0),got(3,5,10,8)]
    assert stores[0]["table_va"]==t["vtable_va"] and stores[0]["got"]!=stores[1]["got"]
    tail=TARGET+48;assert tail+4*mc.lift.sign_value(WORDS[12]&0x3ffffff,26)==0x96c880
    d=dict(dispose=ROOT,destructor=TARGET,owner=owner,control_vtable=ctrl["vtable_symbol"],control_slots=[s for s in ctrl["slots"].values() if s["target_va"]==ROOT],
        vtable=t["vtable_symbol"],address_point=t["address_point"],slot=slot,field=24,stores=stores,tail=tail,
        destructor_words=rec["words"],dispose_words=[f"{w:08x}" for w in wrapper],
        vector_store=dict(fmov=TARGET+28,insert=TARGET+36,store=TARGET+40,bytes=16,lanes=[0,8]))
    return {ROOT:dict(d,kind=1),TARGET:dict(d,kind=0)}
def fixture(image,root,raw,d,seed):
    vals,e=sd.fixture(image,root,raw,d,seed)
    assert len(e["writes"])==16 and e["writes"]==list(range(sd.gs.OBJ+16,sd.gs.OBJ+32))
    assert all(e["trace"].count(d["vector_store"][k])==1 for k in ("fmov","insert","store"))
    return vals,e
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23885
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    prior=(a.previous/"structural-rejections.json").read_bytes();assert hashlib.sha256(prior).hexdigest()==REJECT_SHA
    descriptors=derive(image,text,symbols,json.loads(prior))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"simd-state-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-simd-state-dispose-v1\n")
        for root,d in sorted(descriptors.items()):
            n=native[root];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            words=d["dispose_words" if d["kind"] else "destructor_words"];size=4*len(words)
            raw=image.file_bytes(root,size);assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==words
            try:cases=[fixture(image,root,raw,d,seed) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=root,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=root,name=n["name"],size=size,words=words,body_sha256=hashlib.sha256(raw).hexdigest(),
                model="SimdStateDisposeModel::"+("DisposeEmbedded" if d["kind"] else "DestroyState"),descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,previous_artifact=PREVIOUS,
        models=models,rejected=rejected,native_cases=len(models)*CASES,
        domain="exact two address points written by one original 16-byte SIMD store; initialized embedded/standalone receiver and optional owned-pointer synthetic free; no allocator or lifetime equivalence")
    (a.out/"simd-state-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
