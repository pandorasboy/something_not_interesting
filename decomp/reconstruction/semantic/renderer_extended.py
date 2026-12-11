#!/usr/bin/env python3
"""Initialized renderer position reset and bounded frame-selection family.

Static vector descriptors are explicit synthetic initialized writable image
state at the exact PC-relative addresses; not original constructor contents.
No virtual initialization, allocation or unsupported action-mode calls.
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
 0x102c00c:("DoomStaffCheckPositionReset",0),
 0x102bfb4:("DoomStaffUpdateInitialized",1),
 0x106c2f0:("SombreroAssaultGetFrame",2),
 0x11df11c:("FishTankHeadUpdate",3),
 0x120d514:("GatotkacaGauntletsUpdateAction4",4),
}
OTHER=0x700100
A=0x900100
B=0xa00100
DATA=0xb00100
OUT=0xc00100
VEC=0xd00100
STATIC=(0x1f19c60,0x1f1c818,0x1f1c830)
span,put,get,fbits=gs.span,gs.put,gs.get,gs.fbits
MASK=gs.MASK

def frame(t,d,n):
    q=t//d if d else 0
    return q%n if n else q
def signed(x):return x if x<0x80000000 else x-(1<<32)
def static_provenance(image,va):
    seg=image.segment(va,16);sec=image.section(va,16)
    assert seg is not None and seg[4]&2 and not seg[4]&1
    assert sec is not None and image.sections[sec][2]&3==3 and not image.sections[sec][2]&4
    assert not image.overlaps_reloc(va,16) and seg not in image.unknown_relocation_segments
    raw=image.file_bytes(va,16)
    syms=[s for s in image.symbols if s["section"]==sec and s["va"]<=va<va+16<=s["va"]+s["size"]]
    return dict(va=va,size=16,segment=seg,section=image.names[sec],file_bytes=raw.hex() if raw is not None else None,
        containing_symbols=syms,classification="synthetic_initialized_writable_descriptor")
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
    action=4 if kind==4 else [0,1,4,255][seed//2%4]
    present=int(seed%8!=0) if kind==0 else 1
    link=int(seed%4!=0)
    blocked=int(seed%5==0)
    timer=[0,tick,(tick-199)&MASK,(tick-200)&MASK,(tick-201)&MASK,(tick+1)&MASK,(tick-0x80000000)&MASK,(tick-0x7fffffff)&MASK][seed%8]
    slot=seed%8
    item=(seed*331+44)&65535;match=item if seed%4!=1 else item^1
    posx=fbits(float(seed-16));posy=fbits(float(16-seed)*0.5)
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    vcount=1+seed%8
    framewords=[((seed+1)*0x1020304+i*0x80001001)&MASK for i in range(16)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    regions={};expected={};read=set();write=set();static=[]
    def region(at,blob):
        regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def clock():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"))
            region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
        rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def vec(va):
        static.append(static_provenance(image,va))
        at=bias+va;region(at,struct.pack("<QQ",VEC,VEC+vcount*8));rd(at,0,16)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
    put(a,0xd0,A,8);put(a,0xd8,A+count*8,8);put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor)
    put(a,0x18,OTHER if present else 0,8);put(a,0x20,slot);put(a,0x24,match)
    put(b,0x1d38,action,1);put(b,0x24f8,0x24680000 if link else 0,8)
    put(b,0x203c,blocked,1);put(b,0x28a4+2*slot,item,2)
    put(b,0x262c,timer);put(b,0x1c48,posx);put(b,0x1c4c,posy)
    put(b,0x2630,oldframe);put(b,0x2634,oldalt);put(b,0x2920,oldalt);put(b,0x2924,oldframe)
    region(gs.OBJ,a);region(OTHER,b);region(DATA,bytes(16)+struct.pack("<II",posx,posy));region(OUT,struct.pack("<II",oldframe,oldalt))
    region(VEC,struct.pack("<16I",*framewords))
    def base_update():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cached
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:
                rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:
                clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,frame(tick,divisor,c))
        if flags&32:
            clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,frame(tick,divisor,n2))
    def check_reset():
        rd(gs.OBJ,0x18,8)
        if not present:return
        rd(OTHER,0x24f8,8)
        if not link:return
        rd(OTHER,0x203c,1)
        if blocked:return
        rd(gs.OBJ,0x20,4);rd(OTHER,0x28a4+slot*2,2);clock();rd(gs.OBJ,0x24,4)
        if match!=item:return
        rd(OTHER,0x262c,4)
        if timer and signed((tick-timer)&MASK)<200:return
        rd(OTHER,0x1c48,8);wr(OTHER,0x2630,posx);wr(OTHER,0x2634,posy)
        wr(OTHER,0x2920,0x3f800000);wr(OTHER,0x2924,0x3f800000)
    args=[gs.OBJ]
    if kind==0:check_reset()
    elif kind==1:
        rd(gs.OBJ,0x78,8);base_update();check_reset();clock();rd(gs.OBJ,0x18,8);wr(OTHER,0x262c,tick)
    elif kind==2:
        args=[gs.OBJ,DATA,0,0,0,0,0,0,OUT]
        rd(gs.OBJ,0x18,8);rd(OTHER,0x24f8,8)
        if link:rd(DATA,16,8);pair=[posx,posy]
        else:
            clock();vec(STATIC[0]);rd(gs.OBJ,0x120,4);i=frame(tick,divisor,vcount)
            rd(VEC,8*i,8);pair=framewords[2*i:2*i+2]
        wr(OUT,0,pair[0]);wr(OUT,4,pair[1])
    elif kind==3:
        base_update();rd(gs.OBJ,0x18,8);rd(OTHER,0x1d38,1)
        vec(STATIC[2] if action==4 else STATIC[1]);wr(gs.OBJ,0x108,vcount)
        clock();rd(gs.OBJ,0x120,4);rd(gs.OBJ,0x108,4);wr(gs.OBJ,0x100,frame(tick,divisor,vcount))
    else:
        assert action==4
        rd(gs.OBJ,0x18,8);rd(OTHER,0x1d38,1);clock();rd(gs.OBJ,0xd0,16);rd(gs.OBJ,0x120,4)
        wr(gs.OBJ,0x100,frame(tick,divisor,count))
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable
    assert tls==list(range(0x28,0x30)) if kind in (1,3) else not tls
    fields=[(gs.OBJ,0x100),(gs.OBJ,0x104),(gs.OBJ,0x108),(OTHER,0x262c),(OTHER,0x2630),(OTHER,0x2634),(OTHER,0x2920),(OTHER,0x2924),(OUT,0),(OUT,4)]
    result=[get(bytes(u.mem_read(at+off,4)),0,4) for at,off in fields]
    vals=[root,seed,kind,t0,t1,flag,flags,count,n2,cached,divisor,action,present,link,blocked,timer,slot,item,match,posx,posy,oldframe,oldalt,vcount,*framewords,*result]
    return vals,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,
        tls=tls,immutable=immutable,static_descriptors=static,inputs=vals[:40],result=result,**proof)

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
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]+previous["roots"]+previous["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-extended-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-extended-v1\n")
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
            accepted.append(dict(**r,model="RendererExtendedModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,previous_inspection_artifact=PREVIOUS,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer, inline clothing, synthetic writable vector descriptors, action 4 only for Gatotkaca; FPCR 0")
    (a.out/"renderer-extended-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
