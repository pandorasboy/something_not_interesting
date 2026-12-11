#!/usr/bin/env python3
"""Bounded initialized renderer update and cached-state lookup.

No allocation, random/sine/color branches, uninitialized virtual dispatch,
or live ABI claim. Generic update covers ordinary tick-driven animation bits
0 and 5 only, with existing non-null initialization marker. PVE covers the
fresh timestamp path and protocol rejection; cached bib lookup has one node.
"""
import argparse,csv,hashlib,json,pathlib,struct
import game_state as gs
import matrix_closure as mc
ac=mc.ac
CASES=32
CATALOG=16505345628
INSPECTION=16503394657
PREVIOUS=16498669451
ROOTS={
 0xff092c:("GenericAvatarUpdateInitialized",0),
 0x101bf0c:("CoveredCapeUpdate",1),
 0x10700d8:("PineapplePizzaPaddleUpdate",2),
 0x11991d0:("SuperSantasSackUpdate",3),
 0x1206090:("MagebladeUpdate",4),
 0x1042eb4:("AllYouCanEatBibGetCachedState",5),
 0x10434e4:("AllYouCanEatBibUpdateCached",6),
 0x10e4438:("PveNpcUpdateFresh",7),
}
OTHER=0x700100
BUCKET=0x800100
HEAD=0x810100
NODE=0x820100
A=0x900100
B=0xa00100
span,put,get,fbits=gs.span,gs.put,gs.get,gs.fbits
MASK=gs.MASK

def quotient(a,b):return a//b if b else 0
def rem(a,b):return a%b if b else a
def frame(t,d,n):return rem(quotient(t,d),n)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4]
    count=[0,1,2,3,4,5,7,8][seed//4%8]
    n2=[0,1,3,5][seed%4]
    cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    action=[0,1,4,255][seed//2%4]
    present=int(seed%8!=0) if kind in (1,2,4,6) else 1
    moving=seed//4%4
    ground=seed//2%2
    blocked=seed//4%2
    timer=[0,tick,0xffffffff,12345][seed//4%4]
    index=[0,1,3,7,8,0xffffffff,0x80000000,2][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    protocol=[0,999998,999999,1000000,0x7fffffff,0x80000000,0xffffffff,1][seed%8]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0xfc8,protocol)
    regions={};expected={};read=set();write=set()
    def region(at,blob):
        regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"))
            region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():
        singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
    put(a,0xd0,A,8);put(a,0xd8,A+count*8,8);put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor)
    put(a,0x18,OTHER if present else 0,8)
    put(b,0x1d38,action,1);put(b,0x1c50,fbits(float(moving&1)));put(b,0x1c54,fbits(float(moving>>1)))
    put(b,0x1c78,ground,1);put(b,0x1c3e,blocked,1)
    put(b,0x2898,timer);put(b,0x2604,timer);put(b,0x292c,index)
    put(a,0x128,BUCKET,8);put(a,0x130,1,8)
    put(a,0x2b4,0);put(a,0x2bc,oldalt)
    region(gs.OBJ,a);region(OTHER,b)
    if kind in (5,6):
        region(BUCKET,HEAD.to_bytes(8,"little"));region(HEAD,NODE.to_bytes(8,"little"))
        region(NODE,struct.pack("<QQ",0,OTHER)+bytes(range(40)))
    def base_update():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4)
        c=cached
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:
                rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:
                clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,frame(tick,divisor,c))
        if flags&32:
            clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,frame(tick,divisor,n2))
    def cached_lookup():
        rd(gs.OBJ,0x128,16);rd(BUCKET,0,8);rd(HEAD,0,8);rd(NODE,0,16)
    if kind<=4:
        if kind==4:rd(gs.OBJ,0x18,8)
        if kind!=4 or present:base_update()
        if kind==1:
            rd(gs.OBJ,0x18,8)
            if present:
                rd(OTHER,0x1d38,1)
                reset=bool(action)
                if not reset:
                    rd(OTHER,0x1c50,4);reset=bool(moving&1)
                    if not reset:
                        rd(OTHER,0x1c54,4);reset=bool(moving>>1)
                    if not reset:
                        rd(OTHER,0x1c78,1);reset=not ground
                if reset:wr(OTHER,0x2898,0)
                else:
                    rd(OTHER,0x2898,4)
                    if not timer:clock();wr(OTHER,0x2898,tick)
        elif kind==2:
            rd(gs.OBJ,0x18,8)
            if present:
                rd(OTHER,0x1d38,1)
                if action:wr(OTHER,0x2604,0)
                else:
                    rd(OTHER,0x2604,4)
                    if not timer:clock();wr(OTHER,0x2604,tick)
                rd(gs.OBJ,0xd0,16);rd(OTHER,0x292c,4)
                result=index
                if index>=count:result=0;wr(OTHER,0x292c,0)
                wr(gs.OBJ,0x100,result)
        elif kind==3:
            rd(gs.OBJ,0x18,8);rd(OTHER,0x1d38,1)
            if action==4:clock();v=(tick//200)%3
            else:v=0
            wr(gs.OBJ,0x100,v)
        elif kind==4 and present:
            rd(gs.OBJ,0xd0,16)
            if count:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,frame(tick,divisor,count))
    elif kind==5:cached_lookup()
    elif kind==6:
        rd(gs.OBJ,0x18,8)
        if present:
            rd(OTHER,0x1c3e,1)
            if not blocked:cached_lookup();clock()
    else:
        singleton();rd(gs.APP,0xfc8,4)
        if 999999<=protocol<0x80000000:
            clock();rd(gs.OBJ,0x2b4,4);wr(gs.OBJ,0x2bc,tick);wr(gs.OBJ,0x2b4,tick)
    args=[gs.OBJ,OTHER] if kind==5 else [gs.OBJ]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(
        image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable
    assert tls==list(range(0x28,0x30)) if kind<=4 and (kind!=4 or present) else not tls
    ret=0
    if kind==5:
        assert u.reg_read(ac.UC_ARM64_REG_X0)==NODE+16
        ret=1
    fields=[(gs.OBJ,0x100),(gs.OBJ,0x104),(gs.OBJ,0x108),(OTHER,0x2898),(OTHER,0x2604),(OTHER,0x292c),(gs.OBJ,0x2b4),(gs.OBJ,0x2bc)]
    result=[get(bytes(u.mem_read(at+off,4)),0,4) for at,off in fields]+[ret]
    vals=[root,seed,kind,t0,t1,flag,flags,count,n2,cached,divisor,action,present,moving,ground,blocked,timer,index,oldframe,oldalt,protocol,*result]
    return vals,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,
        tls=tls,immutable=immutable,inputs=vals[:21],result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23448
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"clock-followup-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==24
    previous=json.loads((a.previous/"clock-method-evidence.json").read_text())
    assert previous["elf_sha256"]==mc.lift.SHA
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]+previous["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-state-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-state-v1\n")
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
            accepted.append(dict(**r,model="RendererStateModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,previous_inspection_artifact=PREVIOUS,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer; animation flags 0/1/32/33; cached single-node bib; fresh PVE; FPCR 0")
    (a.out/"renderer-state-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
