#!/usr/bin/env python3
"""Clock-bound reset, bounded vector copy and elapsed-day contracts.

The hood model is restricted to the already allocated non-null child.
The MasterMagic models cover disjoint valid source/destination vectors
and the empty path, not arbitrary corrupt vectors or aliasing.
"""
import argparse,csv,hashlib,json,pathlib,struct
import game_state as gs
import matrix_closure as mc
ac=mc.ac
CASES=32
CATALOG=16500551893
INSPECTION=16503394657
ROOTS={
 0xff6c8c:("RaptorLegsReset",0),
 0xff748c:("RaptorLegsOnRespawned",1),
 0x1113f74:("SpringyLegsReset",2),
 0x1114688:("SpringyLegsOnRespawned",3),
 0x100b8ec:("AnimatedHoodResetAllocated",4),
 0x10af680:("MasterMagic12432PunchJustEnded",5),
 0x10af838:("MasterMagic12432PunchJustEndedThunk",6),
 0x10b03c4:("MasterMagic12434PunchJustEnded",7),
 0x10b057c:("MasterMagic12434PunchJustEndedThunk",8),
 0xbed5a0:("TimeGetAsSecondsSinceMidnight",9),
}
OTHER=0x700100
SRC=0x800100
DST=0x900100
span,put,get,fbits=gs.span,gs.put,gs.get,gs.fbits
MASK=gs.MASK

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,999,1000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,1001,999,0x80000001,0x7fffffff,0,1][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    elapsed=[0,1,999,1000,86400000,0xffffffff,0x80000000,123456789][seed%8]
    old=(t0-elapsed)&MASK
    midnight=[0,86399,86400,0xffffffff,0x7fffffff,0x80000000,0xffff0000,172800][seed//4%8]
    count=[0,1,2,3,4,5,7,8][seed%8]
    src=[((seed+1)*0x1020304+i*0x80001001)&MASK for i in range(16)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x10))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    regions={bias+gs.GOT:(bias+binding["target_va"]).to_bytes(8,"little"),
        bias+binding["target_va"]:gs.APP.to_bytes(8,"little"),gs.APP:bytes(app)}
    read=span(bias+gs.GOT,8)|span(bias+binding["target_va"],8)|span(gs.APP+(0x1cc if kind==9 or flag else 0x1d4),4)
    if kind!=9:read.update(span(gs.APP+0x1e4,1))
    write=set();expected={};fields=[];ret=None
    def region(at,blob):
        regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):
        put(expected[at],off,v,n);write.update(span(at+off,n));fields.append((at,off,n))
    if kind<=3:
        region(gs.OBJ,a)
        wr(gs.OBJ,0x14,0,1)
        wr(gs.OBJ,0x18,tick);wr(gs.OBJ,0x1c,tick)
        for off in range(0x20,0x34,4):wr(gs.OBJ,off,0)
        wr(gs.OBJ,0x34,tick);wr(gs.OBJ,0x38,0,2)
        if kind>=2:wr(gs.OBJ,0x15,0,2)
    elif kind==4:
        put(a,0x28,OTHER,8);region(gs.OBJ,a);region(OTHER,b)
        wr(gs.OBJ,0x14,0);wr(gs.OBJ,0x18,tick);wr(gs.OBJ,0x1c,tick)
        rd(gs.OBJ,0x28,8);wr(OTHER,0,0)
    elif kind<=8:
        adj=8 if kind in (6,8) else 0
        put(a,0x10-adj,OTHER,8);put(b,0,SRC,8)
        put(a,0x40-adj,DST,8);put(a,0x48-adj,DST+count*8,8)
        region(gs.OBJ,a);region(OTHER,b)
        region(SRC,struct.pack("<16I",*src));region(DST,bytes((i*19+seed*5)&255 for i in range(64)))
        wr(gs.OBJ,0x20-adj,3);wr(gs.OBJ,0x58-adj,fbits(float(tick)))
        rd(gs.OBJ,0x40-adj,16)
        if count:
            rd(gs.OBJ,0x10-adj,8);rd(OTHER,0,8);rd(SRC,0,count*8)
            for i in range(count*2):wr(DST,i*4,src[i])
    else:
        put(a,0x2e0,midnight);put(a,0x2e8,old);region(gs.OBJ,a)
        rd(gs.OBJ,0x2e0,4);rd(gs.OBJ,0x2e8,4)
        seconds=(midnight+elapsed//1000)&MASK
        signed=seconds if seconds<0x80000000 else seconds-(1<<32)
        ret=((abs(signed)%86400)*(-1 if signed<0 else 1))&MASK
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(
        image,root,raw,seed,[gs.OBJ],regions,read,read,write,write)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected.get(at,blob),(hex(root),seed,at)
    assert not immutable and not tls
    result=[get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields]
    if ret is not None:
        actual=u.reg_read(ac.UC_ARM64_REG_X0);assert actual==ret,(hex(root),seed,actual,ret)
        result=[actual]
    vals=[root,seed,kind,t0,t1,flag,midnight,old,count,*src,*result]
    return vals,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,
        inputs=vals[:25],result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23444
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"clock-followup-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==24
    inspection={r["va"]:r for r in inspected["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"clock-family-fixtures.txt").open("w") as f:
        f.write("gt403-clock-family-v1\n")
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
            accepted.append(dict(**r,model="ClockFamilyModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="synthetic initialized singleton; valid disjoint vector storage; already allocated hood child; FPCR 0")
    (a.out/"clock-family-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
