#!/usr/bin/env python3
"""Exact MechanicalDove Update with successful bounded allocator boundary.
Runs original operator new/delete and original PLT stubs. The malloc/free
bodies are not available: explicit fresh storage and relinquishment only.
No allocation failure, new_handler, concurrent access or live ownership claim.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16534313824
INSPECTION=16535955940
ROOTS={0x11da328:("UpdateConditional",0)}
OTHER=0x700100
OLD=0x900100
B=0xa00100
NEW=0xb00100
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];oldptr=OLD if seed//4%2 else 0
    count=[0,1,4,8][seed//2%4] if oldptr else 0;n2=[0,1,3,5][seed//2%4]
    cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    frame=(seed*0x1020304+0x1234)&MASK;alt=(frame+7)&MASK
    ground=[0,1,255,0][seed//2%4]
    air=fbits([0.,-0.,1.75,-1.75,3.5,-3.5,17.,-31.][seed%8])
    raw_g=image.immutable(0x180f440,16)+image.immutable(0x1810720,16)
    raw_a=image.immutable(0x1826840,16)+image.immutable(0x1826850,16)
    g=list(struct.unpack("<8I",raw_g));aerial=list(struct.unpack("<8I",raw_a))
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0x100,frame);put(a,0x104,alt);put(a,0x18,OTHER,8)
    a[0xd0:0xe8]=struct.pack("<QQQ",oldptr,oldptr+count*8,oldptr+64 if oldptr else 0)
    a[0xe8:0x100]=struct.pack("<QQQ",B,B+n2*8,B+64)
    put(b,0x1c78,ground,1);put(b,0x2504,air)
    regions={};expected={};read=set();write=set();imm={}
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    region(gs.OBJ,a);region(OTHER,b);region(NEW,bytes((i*19+seed*7)&255 for i in range(32)))
    if oldptr:region(OLD,bytes((i*31+seed*11)&255 for i in range(64)))
    rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108)
    if flags&1:
        rd(gs.OBJ,0x108,4)
        if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
        if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
    if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    rd(gs.OBJ,0x18,8);rd(OTHER,0x1c78,1)
    calls=[(0x1778ac4,0x1778adc,0x954260,0x1778ae0,32,NEW)]
    for va,blob in zip((0x180f440,0x1810720) if ground else (0x1826840,0x1826850),(raw_g[:16],raw_g[16:]) if ground else (raw_a[:16],raw_a[16:])):
        imm.update({va+i:v for i,v in enumerate(blob)})
    for i,v in enumerate(g if ground else aerial):wr(NEW,i*4,v)
    rd(gs.OBJ,0xd0,8)
    wr(gs.OBJ,0xd0,NEW,8);wr(gs.OBJ,0xd8,NEW+32,8);wr(gs.OBJ,0xe0,NEW+32,8)
    if oldptr:calls.append((0x1776dc8,0x1776dc8,0x94dac0,0x11da384 if ground else 0x11da3dc,oldptr,None))
    if ground:
        clock();rd(gs.OBJ,0xd0,16);rd(gs.OBJ,0x120,4)
        wr(gs.OBJ,0x100,rext.frame(tick,divisor,4))
    else:
        rd(gs.OBJ,0x18,8);rd(OTHER,0x2504,4);wr(gs.OBJ,0x100,int(fval(air))&MASK)
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={},heap_calls=calls)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(imm.items()) and tls==list(range(0x28,0x30))
    ev=proof["heap_import_events"];assert len(ev)==len(calls)
    actual=bytes(u.mem_read(gs.OBJ,len(a)))
    result=[get(actual,o) for o in (0x100,0x104,0x108)]+[get(actual,o,8) for o in (0xd0,0xd8,0xe0)]
    result+=list(struct.unpack("<8I",bytes(u.mem_read(NEW,32))))
    result.extend((ev[0]["argument"],ev[1]["argument"] if len(ev)==2 else 0))
    vals=[root,seed,kind,tick,flags,count,n2,cached,frame,alt,divisor,ground,oldptr,oldptr+64 if oldptr else 0,NEW,air,flag,t0,t1,*g,*aerial]
    assert len(vals)==35
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23625
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-ownership-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==14
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"mechanical-dove-fixtures.txt").open("w") as f:
        f.write("gt403-mechanical-dove-v1\n")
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
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="MechanicalDoveModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer, exact original new/delete local closures, successful malloc(32) synthetic fresh allocation, optional old pointer free, actual immutable vector bytes, no allocator implementation or failure path")
    (a.out/"mechanical-dove-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
