#!/usr/bin/env python3
"""Exact bounded hood lookup guards and non-reset OnKillShoes position update.
Hood returns before dynamic_cast: empty/short vector, null receiver, missing
key or matching null payload. Shoes covers null world/receiver, inactive,
wrong emitter kind and active matching clothing. No reset or cast substitution.
"""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import renderer_extended as rext
ac=mc.ac
CASES=32
CATALOG=16529411726
INSPECTION=16518245139
ROOTS={0x100bd58:("AnimatedHoodGuard",0),0x1004060:("OnKillShoesUpdate",1)}
OTHER=0x700100
A=0x900100
B=0xa00100
LOGIC=0xb00100
WORLD=0xc00100
NODES=(0xd00100,0xe00100,0xf00100)
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
MASK=gs.MASK
def signed(x):return x if x<0x80000000 else x-(1<<32)
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    flags=[0,1,32,33][seed%4];cached=[0,1,3,0xffffffff][seed//2%4]
    count=[0,1,2,3,4,5,7,8][seed//4%8];n2=[0,1,3,5][seed//2%4]
    divisor=[0,1,17,100,200,333,0xffffffff,7][seed%8]
    oldframe=(seed*0x1020304+0x1234)&MASK;oldalt=(oldframe+7)&MASK
    mode=seed//4%8
    present=int(mode!=1);world=int(mode!=2)
    if kind==0:count=2 if mode==0 else 3+seed%5
    active=int(mode>=4);emitter=0xc6 if mode>=6 else 0x17
    action=6 if mode>=6 else [0,1,4,255][seed%4]
    clothing=(100+seed)&0xffff;expected_item=clothing if mode>=6 else clothing+1
    index=seed%4
    pos=[fbits((seed%9-4)*.25),fbits((seed%7-3)*.5)]
    delta=[fbits((seed%5-2)*.125),fbits((seed%11-5)*.25)]
    oldpos=[(0x12345678+seed)&MASK,(0x87654321+seed)&MASK]
    keys=[0,0x80000000,0x7fffffff];payload=[0,0x1234,0x5678]
    query=[0,0,0,0x80000001,0xffffffff,0,1,0x7ffffffe][mode]
    tree=0 if mode==2 else 1
    a=bytearray((i*13+seed*17)&255 for i in range(0x400));b=bytearray((i*7+seed*11)&255 for i in range(0x2a00))
    app=bytearray(0x1048);put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1);put(app,0xa08,LOGIC,8)
    logic=bytearray(0x100);put(logic,0xf8,WORLD if world else 0,8)
    put(a,0x78,0x12340000,8);put(a,0x114,flags);put(a,0x108,cached);put(a,0x120,divisor)
    put(a,0x100,oldframe);put(a,0x104,oldalt);put(a,0x18,OTHER if present else 0,8)
    put(a,0xd0,A,8);put(a,0xd8,A+count*8,8);put(a,0xe8,B,8);put(a,0xf0,B+n2*8,8)
    put(a,0x94,oldpos[0]);put(a,0x98,oldpos[1])
    put(a,0x20,index);put(a,0x24,query if kind==0 else expected_item)
    put(b,0x2780,NODES[0] if tree else 0,8)
    put(b,0x24f8,0,8);put(b,0x28a4+index*2,clothing,2)
    put(b,0x1d38,action,1);put(b,index*0x288+0x1c,active,1);put(b,index*0x288+0x88,emitter)
    for i in range(2):put(b,0x1c68+4*i,pos[i]);put(b,0x1c48+4*i,delta[i])
    nodes=[]
    for i in range(3):
        n=bytearray(0x30);put(n,0x10,NODES[1] if i==0 else 0,8);put(n,0x18,NODES[2] if i==0 else 0,8)
        put(n,0x20,keys[i]);put(n,0x28,payload[i],8);nodes.append(n)
    regions={};expected={};read=set();write=set()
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
    def base():
        rd(gs.OBJ,0x78,8);rd(gs.OBJ,0x114,4);c=cur(gs.OBJ,0x108)
        if flags&1:
            rd(gs.OBJ,0x108,4)
            if not c:rd(gs.OBJ,0xd0,16);c=count;wr(gs.OBJ,0x108,c)
            if 0<c<0x80000000:clock();rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x100,rext.frame(tick,divisor,c))
        if flags&32:clock();rd(gs.OBJ,0xe8,16);rd(gs.OBJ,0x120,4);wr(gs.OBJ,0x104,rext.frame(tick,divisor,n2))
    region(gs.OBJ,a);region(OTHER,b);region(LOGIC,logic)
    for at,n in zip(NODES,nodes):region(at,n)
    if kind==0:
        rd(gs.OBJ,0xd0,16)
        if count>=3:
            rd(gs.OBJ,0x18,8)
            if present:
                rd(gs.OBJ,0x24,4);rd(OTHER,0x2780,8)
                node=NODES[0] if tree else 0;candidate=0
                while node:
                    rd(node,0x20,4)
                    if signed(cur(node,0x20))<signed(query):off=0x18
                    else:off=0x10;candidate=node
                    rd(node,off,8);node=cur(node,off,8)
                if candidate:
                    rd(candidate,0x20,4)
                    if signed(cur(candidate,0x20))<=signed(query):
                        rd(candidate,0x28,8);assert cur(candidate,0x28,8)==0
    else:
        base();rd(gs.OBJ,0x18,8)
        if present:
            singleton();rd(gs.APP,0xa08,8);rd(LOGIC,0xf8,8)
            if world:
                rd(gs.OBJ,0x18,8);rd(gs.OBJ,0x20,4);rd(OTHER,index*0x288+0x1c,1)
                if active:
                    rd(OTHER,index*0x288+0x88,4)
                    if emitter==0xc6:
                        rd(OTHER,0x1d38,1);rd(OTHER,0x24f8,8);rd(gs.OBJ,0x20,8);rd(OTHER,0x28a4+2*index,2)
                        assert action==6 and clothing==expected_item
                rd(gs.OBJ,0x18,8);rd(OTHER,0x1c68,8);rd(OTHER,0x1c48,8)
                for i in range(2):wr(gs.OBJ,0x94+i*4,fbits(fval(pos[i])+fval(delta[i])))
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(image,root,raw,seed,[gs.OBJ],regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at],(hex(root),seed,at)
    assert not immutable and tls==(list(range(0x28,0x30)) if kind else [])
    actual=bytes(u.mem_read(gs.OBJ,len(a)))
    result=[get(actual,o) for o in (0x100,0x104,0x108,0x94,0x98)]
    vals=[root,seed,kind,tick,flags,count,n2,cached,oldframe,oldalt,divisor,present,world,active,emitter,action,clothing,expected_item,*pos,*oldpos,query,tree,*keys,*payload,*delta]
    assert len(vals)==32
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,tls=tls,immutable=immutable,inputs=vals,result=result,**proof)

def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23614
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"renderer-family-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==77
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"renderer-guards-fixtures.txt").open("w") as f:
        f.write("gt403-renderer-guards-v1\n")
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
            accepted.append(dict(**r,model="RendererGuardsModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="bounded signed-key hood tree with null or missing logic; initialized world renderer and non-reset inline clothing conditions; finite dyadic positions; FPCR 0")
    (a.out/"renderer-guards-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
