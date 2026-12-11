#!/usr/bin/env python3
"""Exact FP argument stores and relocation-bound transformation duration calls.

Only selected exact primary vtables, initialized synthetic objects and local
clock closure. No arbitrary callback or inferred complete hierarchy.
"""
import argparse,csv,hashlib,json,pathlib,struct,sys
import game_state as gs
import matrix_closure as mc
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"virtual"))
from lift_virtual import primary_tables
from type_layout import relocation
ac=mc.ac
CATALOG=16500551893
INSPECTION=16498669451
CASES=32
ROOTS={0xb87268:("ClientInit",0),0x1089b30:("IsTransforming",1),0x1089bc4:("TransformationTimeNorm",2)}
DURATIONS={
 0x10821f0:"DalsPhasersRenderObject",
 0x1083790:"GwynHeirloomRenderObject",
 0x10855ec:"JankomMultiMittRenderObject",
 0x10885a8:"StpRokFistsRenderObject",
 0x1126594:"AssassinsCreedEivorRenderObject",
 0x112728c:"AssassinsCreedBayekRenderObject",
 0x1127eec:"AssassinsCreedAltairRenderObject",
 0x11accac:"BodvarRenderObject",
 0x11ad6f0:"BrawlhallaValRenderObject",
 0x11ade5c:"EzioRenderObject",
 0x11af4e4:"SamFisherRenderObject",
}
OTHER=0x700100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval

def duration_tables(image,symbols):
    tables,_=primary_tables(image,set(symbols));accepted=[];rejected=[]
    for va,owner in DURATIONS.items():
        owner+="::Transformation"
        try:
            t=tables[owner];s=t["slots"][0];assert s["target_va"]==va
            r=relocation(image,s["slot_va"]);assert r is not None
            assert image.defined_function(r,set(symbols))[0]==va
            assert {n for n,_ in symbols[va]}=={8}
            raw=image.file_bytes(va,8);w,ret=struct.unpack("<II",raw)
            assert w&0xffe0001f==0x52800000 and ret==0xd65f03c0
            duration=(w>>5)&0xffff;assert 0<duration<=65535
            accepted.append(dict(owner=owner,vtable_symbol=t["vtable_symbol"],vtable_va=t["vtable_va"],
                vtable_size=t["vtable_size"],address_point=t["address_point"],rtti_evidence=t["rtti_evidence"],
                slot=s,relocation=gs.asdict(r),duration=duration,words=[f"{w:08x}",f"{ret:08x}"],
                body_sha256=hashlib.sha256(raw).hexdigest()))
        except (AssertionError,KeyError,TypeError,struct.error) as e:
            rejected.append(dict(owner=owner,target_va=va,reason=type(e).__name__,diagnostic=str(e)))
    return accepted,rejected

def fixture(image,root,raw,kind,seed,binding,tables):
    bias=0x40000000+((seed&1)<<32)
    flag=seed//2%2
    t0=10000+seed*101;t1=40000+seed*103
    if kind==0:
        t0=[0,1,0x7fffffff,0xffffffff,42,100,0x80000000,0xfffffffe][seed%8]
        t1=[1,0xffffffff,0,0x80000000,100,42,0xfffffffe,0x7fffffff][seed%8]
    tick=t0 if flag else t1
    a=bytearray((i*13+seed*17)&255 for i in range(0x80))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    regions={bias+gs.GOT:(bias+binding["target_va"]).to_bytes(8,"little"),
             bias+binding["target_va"]:gs.APP.to_bytes(8,"little"),gs.APP:bytes(app)}
    read=span(bias+gs.GOT,8)|span(bias+binding["target_va"],8)|span(gs.APP+0x1e4,1)|span(gs.APP+(0x1cc if flag else 0x1d4),4)
    write=set();virtual={};qargs={};args=[gs.OBJ];duration=0;start=0;target=0
    x=[0,0x80000000,0x3f800000,0xbf800000,0x00000001,0x7f7fffff,0x3eaaaaab,0xc2480000][seed%8]
    y=[0x3f000000,0,0x80000000,0x00800000,0x80000001,0xff7fffff,0x40400000,0xc0800000][seed//2%8]
    if kind==0:
        qargs={0:x|((0x123456789abcdef0+seed)<<64),1:y|((0xfedcba9876543210-seed)<<64)}
        regions[gs.OBJ]=bytes(a)
        put(a,8,x);put(a,12,y);put(a,0x18,tick);put(a,0x1c,0)
        write=span(gs.OBJ+8,8)|span(gs.OBJ+0x18,8)
        want=[x,y,tick,0]
    else:
        table=tables[seed%len(tables)];duration=table["duration"];target=table["slot"]["target_va"]
        delta=[-1,0,duration-1,duration,duration+1,duration//2,2*duration,-duration][seed%8]
        # Alternate exactly representable fractional starts and integer
        # boundaries; the normalized method truncates the difference first.
        if seed%4==3:delta+=0.5
        start=fbits(tick-delta);put(a,8,start)
        regions[gs.OBJ]=bytes(a)
        point=bias+table["address_point"]
        regions[OTHER]=point.to_bytes(8,"little")
        regions[point]=(bias+target).to_bytes(8,"little")
        read.update(span(gs.OBJ+8,4)|span(OTHER,8)|span(point,8));args.append(OTHER)
        virtual={0x1089b68 if kind==1 else 0x1089c08:target}
        want=[int(fval(fbits(fval(start)+duration))>tick) if kind==1 else fbits(int(tick-fval(start))/duration)]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(
        image,root,raw,seed,args,regions,read,read,write,write,qargs=qargs,virtual_sites=virtual)
    for at,blob in regions.items():
        assert bytes(u.mem_read(at,len(blob)))==(bytes(a) if at==gs.OBJ else blob)
    assert not immutable and not tls
    if kind==0:
        actual=[get(bytes(u.mem_read(gs.OBJ+o,4)),0,4) for o in (8,12,0x18,0x1c)]
    elif kind==1:actual=[u.reg_read(ac.UC_ARM64_REG_X0)]
    else:actual=[u.reg_read(ac.UC_ARM64_REG_Q0)&gs.MASK]
    assert actual==want,(hex(root),seed,actual,want)
    vals=[root,seed,kind,t0,t1,flag,x,y,start,duration,target,*actual]
    return vals,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,
        slot_reads=slots,virtual_sites=virtual,inputs=vals[:11],result=actual,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23444
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"clock-method-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==31
    inspection={r["va"]:r for r in inspected["roots"]}
    tables,table_rejected=duration_tables(image,symbols)
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"clock-extension-fixtures.txt").open("w") as f:
        f.write("gt403-clock-extension-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                if kind:assert tables,"no proved transformation duration table"
                cases=[fixture(image,root,raw,kind,seed,binding,tables) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=str(e)));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="ClockExtensionModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,duration_tables=tables,rejected_tables=table_rejected,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="synthetic initialized singleton; exact local PLT and listed primary duration slots; bounded FPCR=0 inputs")
    (a.out/"clock-extension-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected),duration_tables=len(tables),rejected_tables=table_rejected)))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
