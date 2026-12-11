#!/usr/bin/env python3
"""Bounded vector selection dependencies and their exact tree-guarded callers.
All vector storage is preallocated, disjoint, initialized and capacity bounded.
Pauldron rendering is excluded by the original blocked flag, not stubbed.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16524919937
INSPECTION=16518245139
ROOTS={0x116b124:("PossessingScarfUpdate",0),0x116b1b0:("UpdateAnimFrames",1),0x115f1f0:("RobotLordsCapeUpdate",2),0x115f294:("UpdateCapeAnim",3)}
STATIC=(0x1f1b740,0x1f1b758,0x1f1b770,0x1f1b788,0x1f1b948,0x1f1b960,0x1f1b978,0x1f1b990,0x1f1b9a8,0x1f1b9c0)
OTHER=0x700100
LINK=0x800100
OWNER=0x900100
N0=0xa00100
N1=0xb00100
D=(0xc00100,0xd00100,0xe00100)
B=0xf00100
S=tuple(0x1000100+i*0x10000 for i in range(10))
OFF=(0xd0,0x138,0x150)
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK

def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    frame=(seed*0x1020304+0x1234)&MASK;alt=(frame+7)&MASK;n2=[0,1,3,5][seed//2%4]
    present=int(seed%7!=0) if kind in (0,2) else 1
    mode=seed//2%4;hit=mode in (1,2)
    ground=seed//4%2;action=[0,4,2,4,6,255,1,3][seed//2%8]
    vx=[0.,1.,-1.,0.][seed%4];vy=[0.,1.,-1.,2.,0.,-2.,3.,0.][seed%8]
    linked=1 if kind>=2 else seed//4%2;linkflag=seed//8%2
    counts=[1+(seed*3+i*5)%24 for i in range(10)]
    oldcounts=[(seed*7+i*3)%25 for i in range(3)]
    src=[[( (seed+1)*0x1020304+j*0x80001001+(i+1)*0x314159)&MASK for j in range(48)] for i in range(10)]
    old=[[( (seed+11)*0x4050607+j*0x1020304+(i+1)*0x123456)&MASK for j in range(48)] for i in range(3)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0x100,frame);put(a,0x104,alt)
    put(a,0x18,OTHER if present else 0,8);put(a,0x10,OWNER,8)
    for off,at,n in zip(OFF,D,oldcounts):
        a[off:off+24]=struct.pack("<QQQ",at,at+n*8,at+24*8)
    a[0xe8:0x100]=struct.pack("<QQQ",B,B+n2*8,B+24*8)
    put(b,0x1c78,ground,1);put(b,0x1d38,action,1);put(b,0x1c3e,1,1)
    put(b,0x1c50,fbits(vx));put(b,0x1c54,fbits(vy));put(b,0x24f8,LINK if linked else 0,8)
    link=bytearray(0x100);put(link,0xa8,linkflag,1)
    owner=bytearray(0x200);put(owner,0x168,N0 if mode else 0,8)
    keys=(5,7) if mode==1 else (9,7) if mode==2 else (5,9)
    left0=N1 if mode==2 else 0;right0=N1 if mode in (1,3) else 0
    nodes=[]
    for i,key in enumerate(keys):
        node=bytearray(0x30);put(node,0x20,key);put(node,0x10,left0 if i==0 else 0,8);put(node,0x18,right0 if i==0 else 0,8);nodes.append(node)
    regions={};expected={};read=set();write=set();imm={};static=[];used=set();called=False
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def cur(at,off,n=4):return get(expected[at],off,n)
    def constant(va):
        blob=image.immutable(va,4);assert blob is not None
        return int.from_bytes(blob,"little")
    neg=constant(0x181e1c4);pos=constant(0x181eeb8)
    def clock():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"));region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8);rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def base():
        nonlocal called
        called=True
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108);d=cur(gs.OBJ,0x120)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=(cur(gs.OBJ,0xd8,8)-D[0])//8;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,d,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,d,n2))
    def copy(dst,i):
        va=STATIC[i]
        if i not in used:static.append(rext.static_provenance(image,va));used.add(i)
        read.update(span(bias+va,16));rd(gs.OBJ,OFF[dst],24)
        rd(S[i],0,counts[i]*8)
        for j in range(2*counts[i]):wr(D[dst],j*4,src[i][j])
        wr(gs.OBJ,OFF[dst]+8,D[dst]+counts[i]*8,8)
    def lookup():
        rd(gs.OBJ,0x10,8);rd(OWNER,0x168,8)
        at=N0 if mode else 0;candidate=0
        while at:
            rd(at,0x20,4);k=cur(at,0x20)
            if k<7:off=0x18
            else:off=0x10;candidate=at
            rd(at,off,8);at=cur(at,off,8)
        if candidate:rd(candidate,0x20,4)
        return bool(candidate and cur(candidate,0x20)==7)
    def scarf():
        wr(gs.OBJ,0x108,8);copy(1,4);copy(2,5)
        rd(gs.OBJ,0x18,8);rd(OTHER,0x1c54,4)
        chosen=None
        if vy<0:copy(1,8);copy(2,9);chosen=(0x181e1c4,neg)
        else:
            rd(OTHER,0x24f8,8)
            if linked:rd(LINK,0xa8,1)
            if vy>0 or (linked and linkflag):copy(1,6);copy(2,7);chosen=(0x181eeb8,pos)
        if chosen:
            va,v=chosen;imm.update({va+i:b for i,b in enumerate(v.to_bytes(4,"little"))});wr(gs.OBJ,0x108,v)
    def cape():
        rd(gs.OBJ,0x18,8);wr(gs.OBJ,0x108,0)
        rd(OTHER,0x1c78,1);rd(OTHER,0x1d38,1)
        if action==4:copy(0,3);wr(gs.OBJ,0x108,4);wr(gs.OBJ,0x120,100)
        elif ground:
            rd(OTHER,0x1c50,4)
            if vx:copy(0,2);wr(gs.OBJ,0x108,4);wr(gs.OBJ,0x120,200)
            else:copy(0,0);wr(gs.OBJ,0x108,1)
        else:
            rd(OTHER,0x1c54,4)
            if vy>0:rd(OTHER,0x24f8,8);rd(LINK,0xa8,1)
            copy(0,1 if vy>0 else 0);wr(gs.OBJ,0x108,1)
    region(gs.OBJ,a);region(OTHER,b);region(LINK,link);region(OWNER,owner);region(N0,nodes[0]);region(N1,nodes[1])
    for i in range(3):region(D[i],struct.pack("<48I",*old[i]))
    for i in range(10):region(S[i],struct.pack("<48I",*src[i]))
    # Adjacent descriptors share a guarded blob; all intervening bytes are
    # untouched and are not admitted to the exact read set.
    for group in (range(0,4),range(4,10)):
        lo=STATIC[group.start];blob=bytearray(24*len(group))
        for i in group:blob[STATIC[i]-lo:STATIC[i]-lo+24]=struct.pack("<QQQ",S[i],S[i]+counts[i]*8,S[i]+24*8)
        region(bias+lo,blob)
    run=True
    if kind in (0,2):
        rd(gs.OBJ,0x18,8);run=bool(present and not lookup());assert not present or run!=hit
    if run:
        if kind<=1:scarf()
        else:cape()
        if kind in (0,2):
            base()
            if kind==2:rd(gs.OBJ,0x18,8);rd(OTHER,0x1c3e,1)
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert immutable==sorted(imm.items()) and (tls==list(range(0x28,0x30)) if called else not tls)
    actual=bytes(u.mem_read(gs.OBJ,len(a)))
    result=[get(actual,o) for o in (0x108,0x120,0x100,0x104)]
    result.extend((get(actual,off+8,8)-at)//8 for off,at in zip(OFF,D))
    for at in D:result.extend(struct.unpack("<48I",bytes(u.mem_read(at,192))))
    vals=[root,seed,kind,tick,flags,cached,divisor,frame,alt,n2,present,int(hit),ground,action,fbits(vx),fbits(vy),linked,linkflag,neg,pos,*counts,*[w for v in src for w in v],*oldcounts,*[w for v in old for w in v]]
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,static_descriptors=static,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23579
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"scarf-cape-fixtures.txt").open("w") as f:
        f.write("gt403-scarf-cape-v1\n")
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
            accepted.append(dict(**r,model="ScarfCapeModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="initialized renderer flags 0/1/32/33; exact bounded tree lookup; preallocated vector selection; blocked pauldron branch; no allocation; FPCR 0")
    (a.out/"scarf-cape-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
