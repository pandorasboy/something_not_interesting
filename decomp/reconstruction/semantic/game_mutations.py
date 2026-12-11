#!/usr/bin/env python3
"""Bounded native game-state mutations; no live object or callback assumptions.

SetClothingItem excludes the transmutation callback, SetDisguise excludes
zero-ID removal, deletion covers an empty particle set, dance covers already
latched or disabled transitions. Robotic wings covers the ordinary lookup
path with no activation; full activation is intentionally deferred.
"""
import argparse,csv,hashlib,json,pathlib,struct
import game_state as gs
import matrix_closure as mc
ac=mc.ac
CASES=32
CATALOG=16507273400
INSPECTION=16497258404
ROOTS={
 0xd98190:("SetDeleteFlagEmptyParticles",0),
 0xdba1bc:("SetClothingItemNoTransmutation",1),
 0xdba01c:("SetNonzeroDisguise",2),
 0x10e29a8:("CheckTurnOnDanceMasterWithoutNewTransition",3),
 0xe2d86c:("CheckRoboticWingsInactive",4),
}
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
OTHER=0x700100
MASK=gs.MASK
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    slot=seed%9
    item=[0,1,0x1d9d,0x1d9e,0x1d9f,65535,0x1234,0x8000][seed%8]
    disguise=[1,65535,0x80000000,0xffffffff,7,0x10000,0x7fffffff,42][seed%8]
    flags=(seed*0x81234567)&MASK
    active=seed%2;allow=seed//2%2;latched=int(seed//4%2 or (active and allow))
    delta=[-4.,-0.5,0.,0.25,1.,2.,3.,4.][seed%8]
    old=[0.,1.,2.,3.,3.25,4.,-1.,-3.][seed//2%8]
    linked=seed%2
    # A matching inline item would dereference a null link in this exact
    # original body; exclude that invalid state.
    wingitem=[0,0x1d9d,0x1d9e,0x1d9f][seed//2%4]
    if not linked and wingitem==0x1d9e:wingitem=0x1d9d
    a=bytearray((i*13+seed*17)&255 for i in range(0x3200))
    b=bytearray((i*7+seed*11)&255 for i in range(0x400))
    put(a,0x2c0+0x1d3c,[0,0xffffffff,0x80000000,0][seed%4])
    put(a,0x2c0+0x1d40,[0xffffffff,0,0x80000000,0][seed%4])
    put(a,0x2c0+0x2528,0x800100,8);put(a,0x2c0+0x2530,0x800100,8)
    put(a,0x1efc,flags);put(a,0x1e18,fbits(delta));put(a,0x272c,fbits(old))
    put(a,0x2730,latched,1)
    put(a,0x24f8,OTHER if linked else 0,8)
    put(a,0x28b0,wingitem,2);put(b,0x228,wingitem,2);put(b,0xa8,0,1)
    regions={gs.OBJ:bytes(a)}
    if kind==4 and linked:regions[OTHER]=bytes(b)
    expected=bytearray(a);read=set();write=set();args=[gs.OBJ]
    def rd(off,n,at=gs.OBJ):read.update(span(at+off,n))
    def wr(off,value,n=4):put(expected,off,value,n);write.update(span(gs.OBJ+off,n))
    if kind==0:
        wr(0x34,1,1);rd(0x2c0+0x1d3c,4);rd(0x2c0+0x1d40,4);rd(0x2c0+0x2528,16)
        fields=[(0x34,1)]
    elif kind==1:
        args=[gs.OBJ,slot,item,0];wr(0x22e+2*slot,item,2);fields=[(0x22e+2*slot,2)]
    elif kind==2:
        args=[gs.OBJ,disguise];wr(0x2cd0,disguise)
        for off in (0x2898,0x1f37,0x1f40):wr(off,1,1)
        rd(0x1efc,4);wr(0x1efc,flags|0x14)
        fields=[(0x2cd0,4),(0x2898,1),(0x1f37,1),(0x1f40,1),(0x1efc,4)]
    elif kind==3:
        args=[gs.OBJ,active,allow]
        if active:
            rd(0x1e18,4);rd(0x272c,4);wr(0x272c,fbits(old+delta))
            if old+delta>3 and allow:rd(0x2730,1);assert latched
        fields=[(0x272c,4),(0x2730,1)]
    else:
        rd(0x24f8,8);rd(0x228 if linked else 0x28b0,2,OTHER if linked else gs.OBJ)
        if wingitem==0x1d9e:assert linked;rd(0xa8,1,OTHER)
        fields=[(0x28b0,2)]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(
        image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==(bytes(expected) if at==gs.OBJ else blob)
    assert not immutable and not tls
    actual=[get(bytes(u.mem_read(gs.OBJ+off,n)),0,n) for off,n in fields]
    vals=[root,seed,kind,slot,item,disguise,flags,active,allow,latched,fbits(delta),fbits(old),linked,wingitem,*actual]
    return vals,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,
        immutable=immutable,tls=tls,inputs=vals[:14],result=actual,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23458
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"game-method-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==29
    inspection={r["va"]:r for r in inspected["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"game-mutations-fixtures.txt").open("w") as f:
        f.write("gt403-game-mutations-v1\n")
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
            accepted.append(dict(**r,model="GameMutationModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded game mutations; empty particles, no transmutation, nonzero disguise, no new dance/wing activation; FPCR 0")
    (a.out/"game-mutations-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
