#!/usr/bin/env python3
"""Exact bounded preallocated vector, unrotated hand geometry and map copy.

Noodle uses a verified writable image vector descriptor initialized with
synthetic storage; not original constructor contents. No allocation,
trigonometric imports, insertion, or complete live object ABI claim.
"""
import argparse,csv,hashlib,json,pathlib,struct
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16507273400
INSPECTION=16509994336
CLOCK=16503394657
ROOTS={
 0xa453b4:("VectorAssignWithinCapacity",0),
 0x1124a44:("NoodleBowlHatUpdatePreallocated",1),
 0xde75c4:("CalulateHandPosUnrotated",2),
 0x10e3d10:("CalulateHandPosV2Unrotated",3),
 0xdba1e4:("CheckTransmulationCached",4),
}
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
OTHER=0x700100
SRC=0x800100
DST=0x900100
SDESC=0xa00100
SCALE=0xb00100
OUT=0xc00100
NODE=0xd00100
B=0xe00100
STATIC=(0x1f1af70,0x1f1af88)
MASK=gs.MASK
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    oldcount=[0,1,7,8,9,16,17,24][seed%8]
    count=[0,1,7,8,9,16,17,24][seed//4%8]
    n2=[0,1,3,5][seed%4]
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];cached=[0,1,3,0xffffffff][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    moving=[(0,0),(3,4),(-3,4),(5,-12),(0,-7),(8,15),(-6,-8),(1.5,2)][seed%8]
    srcwords=[((seed+1)*0x1020304+i*0x80001001)&MASK for i in range(48)]
    dstwords=[((seed+11)*0x4050607+i*0x1020304)&MASK for i in range(48)]
    a=bytearray((i*13+seed*17)&255 for i in range(0x400))
    b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    regions={};expected={};read=set();write=set();static=[];args=[gs.OBJ];qargs={};vals=[];ret=None
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def clock():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
        rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def vec_copy(at,off,source):
        rd(at,off,24);rd(source,0,16)
        if count:rd(SRC,0,count*8)
        for i in range(2*count):wr(DST,i*4,srcwords[i])
        wr(at,off+8,DST+8*count,8)
    def read_fields(fields):
        return [get(bytes(u.mem_read(at+off,n)),0,n) for at,off,n in fields]
    if kind<=1:
        destoff=0 if kind==0 else 0xd0
        put(a,destoff,DST,8);put(a,destoff+8,DST+8*oldcount,8);put(a,destoff+16,DST+8*24,8)
        put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached)
        put(a,0xe8,B,8);put(a,0xf0,B+8*n2,8)
        put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x120,divisor)
        put(a,0x18,OTHER,8);put(b,0x1c50,fbits(moving[0]));put(b,0x1c54,fbits(moving[1]))
        region(gs.OBJ,a);region(SRC,struct.pack("<48I",*srcwords));region(DST,struct.pack("<48I",*dstwords))
        desc=struct.pack("<QQ",SRC,SRC+8*count)
        if kind==0:
            args=[gs.OBJ,SDESC];region(SDESC,desc);vec_copy(gs.OBJ,0,SDESC);ret=gs.OBJ
        else:
            region(OTHER,b)
            rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cached
            if flags&1:
                rd(gs.OBJ,0x108,4)
                if not c:rd(gs.OBJ,0xd0,16);c=oldcount;wr(gs.OBJ,0x108,c)
                if 0<c<0x80000000:
                    clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
            if flags&32:
                clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
            rd(gs.OBJ,0x18,8);rd(OTHER,0x1c50,8)
            va=STATIC[int(moving!=(0,0))]
            static.append(rext.static_provenance(image,va))
            source=bias+va;region(source,desc);vec_copy(gs.OBJ,0xd0,source)
            clock();rd(gs.OBJ,0xd0,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,count))
        fields=[(gs.OBJ,destoff+8,8),(gs.OBJ,0x100,4),(gs.OBJ,0x104,4),(gs.OBJ,0x108,4)]+[(DST,i*4,4) for i in range(48)]
        vals=[oldcount,count,t0,t1,flag,flags,cached,n2,divisor,oldframe,oldalt,*srcwords,*dstwords]
    elif kind<=3:
        # s0 angle, s1/s2 rotational offsets, s3/s4 base offsets.
        # x8 is an explicit nonaliasing output pointer.
        flip=seed%2
        xy=[float((seed*m+n)%17-8)*0.5 for m,n in ((3,1),(5,2),(7,3),(11,4),(13,5),(17,6),(19,7),(23,8))]
        px,py,hx,hy,sx,sy,ox,oy=xy
        region(gs.OBJ,struct.pack("<ff",px,py));region(OTHER,struct.pack("<ff",hx,hy));region(SCALE,struct.pack("<ff",sx,sy));region(OUT,bytes([0x5c])*8)
        args=[gs.OBJ,OTHER,flip,SCALE,0,seed%2,0,0,OUT]
        qargs={0:fbits(float(seed*9)),1:fbits(3.),2:fbits(-2.),3:fbits(ox),4:fbits(oy)}
        for at in (gs.OBJ,OTHER,SCALE):rd(at,0,8)
        sign=-1 if flip else 1
        wr(OUT,0,fbits(px+(hx+sign*ox)*sx));wr(OUT,4,fbits(py+(hy+oy)*sy))
        vals=[flip,*map(fbits,xy)];fields=[(OUT,0,4),(OUT,4,4)]
    else:
        key=1+seed%8;replacement=(seed*0x12345+0x1234)&MASK;present=seed%2
        ids=[0,key,key+1,max(0,key-1),65535,0,key,3,key+2]
        src=struct.pack("<9H",*ids)
        mb=bytearray(0x40);put(mb,0x10,NODE if present else 0,8)
        node=bytearray(0x30);put(node,0x20,key);put(node,0x24,replacement);put(node,0x10,0,8);put(node,0x18,0,8)
        region(gs.OBJ,src);region(OTHER,mb);region(NODE,node);region(OUT,bytes([0x5c])*18)
        args=[gs.OBJ,OTHER,OUT];rd(gs.OBJ,0,18)
        for i,item in enumerate(ids):
            want=item
            if item:
                rd(OTHER,0x10,8)
                if present:
                    rd(NODE,0x20,4);rd(NODE,0x18 if key<item else 0x10,8)
                    if item==key:rd(NODE,0x24,4);want=replacement&65535
            wr(OUT,2*i,want,2)
        vals=[key,replacement,present,*ids];fields=[(OUT,i*2,2) for i in range(9)]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,args,regions,read,read,write,write,qargs=qargs)
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable
    assert tls==list(range(0x28,0x30)) if kind in (1,4) else not tls
    if ret is not None:assert u.reg_read(ac.UC_ARM64_REG_X0)==ret
    actual=read_fields(fields)
    if kind<=1:actual[0]=(actual[0]-DST)//8
    inputs=[root,seed,kind,*vals];return inputs+actual,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,
        slot_reads=slots,immutable=immutable,tls=tls,static_descriptors=static,inputs=inputs,result=actual,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23458
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"game-dependency-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==9
    clock=json.loads((a.clock/"clock-followup-evidence.json").read_text());assert clock["elf_sha256"]==mc.lift.SHA
    inspection={r["va"]:r for r in inspected["roots"]+clock["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"game-storage-fixtures.txt").open("w") as f:
        f.write("gt403-game-storage-v1\n")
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
            accepted.append(dict(**r,model="GameStorageModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,clock_inspection_artifact=CLOCK,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="preallocated valid vector capacity, unrotated finite hand coordinates, cached single-node map; FPCR 0")
    (a.out/"game-storage-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","clock","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
