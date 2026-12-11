#!/usr/bin/env python3
"""Exact callback-free respawn, cached punch, and message timer contracts.
The lookup is restricted to an initialized one-node cache with matching key.
No construction, allocator, callback, or full live process ABI claim.
"""
import argparse,csv,hashlib,json,pathlib,struct
import game_state as gs
import matrix_closure as mc
ac=mc.ac
CASES=32
CATALOG=16507273400
INSPECTION=16509994336
PREVIOUS=16497258404
CLOCK=16503394657
ROOTS={
 0xe26324:("RespawnWithoutParticles",0),
 0xe27974:("OnGotNonDeathPacket",1),
 0xb58ed0:("GetCachedCustomizedPunchInfo",2),
 0xdd6d18:("CustomizedPunchDisappearWeapon",3),
 0xd987dc:("CanMessageT4",4),
}
span,put,get,fbits,fval=gs.span,gs.put,gs.get,gs.fbits,gs.fval
OTHER=0x700100
NODE=0x800100
TIMER=0x900100
GUARD=0x1e17278
MESSAGE_GOT=0x1dfd960
MASK=gs.MASK
def message_binding(image):
    rs=image.reloc_by_offset[MESSAGE_GOT]
    assert len(rs)==1
    r=rs[0];assert r.kind in (257,1025) and r.symbol and r.addend==0
    sym=image.symbols[r.symbol]
    assert sym["section"] not in (0,0xfff1,0xfff2) and sym["info"]&15==1 and sym["size"]>=16
    va=sym["va"];seg=image.segment(va,16)
    assert seg and seg[4]&2 and va%4==0
    return dict(relocation=gs.asdict(r),symbol=sym,target_va=va)
def guard_provenance(image):
    seg=image.segment(GUARD,1);sec=image.section(GUARD,1)
    assert seg and seg[4]&2 and not seg[4]&1
    assert sec is not None and image.sections[sec][2]&3==3
    assert not image.overlaps_reloc(GUARD,1) and seg not in image.unknown_relocation_segments
    return dict(va=GUARD,section=image.names[sec],segment=seg,classification="synthetic_initialized_static_guard")
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32)
    a=bytearray((i*13+seed*17)&255 for i in range(0x2b00))
    app=bytearray(0x1048);node=bytearray((i*19+seed*7)&255 for i in range(0x100))
    action=[0,6,1,6,255,6,8,6][seed%8];item=[0,0x12d4,0x12d3,0xffff][seed//2%4]
    ids=[0,0x80000000,0xffffffff,0][seed%4];id2=[0xffffffff,0,0,0x80000000][seed%4]
    posx=fbits((seed-16)*.5);posy=fbits((seed-9)*.25)
    oldflag=(seed*17)&255
    t0=[0,1,199,200,0x7fffffff,0x80000000,0xfffffffe,0xffffffff][seed%8]
    t1=[0xffffffff,0,201,399,0x80000001,0x7fffffff,1,17][seed%8]
    flag=seed//8%2;tick=t0 if flag else t1
    deadline=[tick,(tick-1)&MASK,(tick+1)&MASK,0][seed//2%4]
    interval=[0.,150.,-3.5,1000.,3.25,7.5,-1.,65536.][seed%8]
    jitter=[0.,25.,1.,-3.,0.5,2.,-1.,64.][seed//4%8]
    key=[0,1,0xffffffff,0x7fffffff,0x80000000,0x1234,17,99999][seed%8]
    byte=(seed*19)&255
    put(a,0x1d38,action,1);put(a,0x1d3c,ids);put(a,0x1d40,id2)
    put(a,0x24f8,0,8);put(a,0x28a4,item,2);put(a,0x2708,oldflag,1)
    put(a,0x2528,OTHER,8);put(a,0x2530,OTHER,8)
    put(a,0x2630,posx);put(a,0x2634,posy);put(a,0xd0,deadline)
    put(app,0x1e4,flag,1);put(app,0x1cc,t0);put(app,0x1d4,t1)
    put(app,0xa18+0x30,NODE,8);put(node,0x20,key);put(node,0x10,0,8);put(node,0x18,0,8)
    put(node,0x28+0x52,byte,1)
    regions={};expected={};read=set();write=set();metadata=[];args=[gs.OBJ];ret=None
    def region(at,blob):regions[at]=bytes(blob);expected[at]=bytearray(blob)
    def rd(at,off,n):read.update(span(at+off,n))
    def wr(at,off,v,n=4):put(expected[at],off,v,n);write.update(span(at+off,n))
    def singleton():
        if gs.APP not in regions:
            region(bias+gs.GOT,(bias+binding["target_va"]).to_bytes(8,"little"))
            region(bias+binding["target_va"],gs.APP.to_bytes(8,"little"));region(gs.APP,app)
        rd(bias+gs.GOT,0,8);rd(bias+binding["target_va"],0,8)
    def clock():
        singleton();rd(gs.APP,0x1e4,1);rd(gs.APP,0x1cc if flag else 0x1d4,4)
    def respawn():
        wr(gs.OBJ,0x1d38,0,1)
        for off in (0x1db0,0x1da8,0x1da0):wr(gs.OBJ,off,0,8)
        wr(gs.OBJ,0x223c,0x3c23d70a);wr(gs.OBJ,0x2240,0x3c23d70a)
        rd(gs.OBJ,0x24f8,8);rd(gs.OBJ,0x28a4,2)
        if item==0x12d4:wr(gs.OBJ,0x2708,1,1)
        rd(gs.OBJ,0x1d3c,4);rd(gs.OBJ,0x1d40,4);rd(gs.OBJ,0x2528,16)
        wr(gs.OBJ,0x2744,0,1);wr(gs.OBJ,0x2619,0,1);wr(gs.OBJ,0x2748,0,16)
        rd(gs.OBJ,0x2630,8);wr(gs.OBJ,0x261c,posx);wr(gs.OBJ,0x2620,posy);wr(gs.OBJ,0x2624,0,8)
    if kind<=1:
        region(gs.OBJ,a)
        if kind==1:rd(gs.OBJ,0x1d38,1)
        if kind==0 or action==6:respawn()
        fields=[(0x1d38,1),(0x1da0,4),(0x1da4,4),(0x1da8,4),(0x1dac,4),(0x1db0,4),(0x1db4,4),
                (0x223c,4),(0x2240,4),(0x2708,1),(0x2744,1),(0x2619,1),
                (0x2748,4),(0x274c,4),(0x2750,4),(0x2754,4),(0x261c,4),(0x2620,4),(0x2624,4),(0x2628,4)]
        initial=[get(a,o,n) for o,n in fields]
        vals=[action,item,posx,posy,*initial]
    elif kind<=3:
        region(NODE,node)
        guard=guard_provenance(image);metadata.append(guard)
        region(bias+GUARD,b"\x01");rd(bias+GUARD,0,1)
        if kind==2:
            put(a,0x30,NODE,8);region(gs.OBJ,a);manager=gs.OBJ
        else:
            region(gs.OBJ,a);singleton();manager=gs.APP+0xa18
        rd(manager,0x30,8);rd(NODE,0x20,4);rd(NODE,0x10,8)
        args=[gs.OBJ,key]
        if kind==2:ret=NODE+0x28
        else:rd(NODE,0x7a,1);ret=byte
        fields=[];vals=[key,byte]
    else:
        region(gs.OBJ,a);rd(gs.OBJ,0xd0,4);clock()
        ret=int(deadline<=tick)
        if ret:
            m=message_binding(image);metadata.append(m)
            at=bias+m["target_va"]
            region(bias+MESSAGE_GOT,at.to_bytes(8,"little"))
            blob=bytearray(16);put(blob,0,fbits(interval));put(blob,12,fbits(jitter));region(at,blob)
            rd(bias+MESSAGE_GOT,0,8);rd(at,0,4);rd(at,12,4)
            wr(gs.OBJ,0xd0,(tick+int(interval-.5*jitter))&MASK)
        fields=[(0xd0,4)];vals=[t0,t1,flag,deadline,fbits(interval),fbits(jitter)]
    u,trace,fpsr,reads,writes,immutable,tls,slots,proof=mc.checked_execute(
        image,root,raw,seed,args,regions,read,read,write,write,qargs={})
    for at,blob in regions.items():assert bytes(u.mem_read(at,len(blob)))==expected[at]
    assert not immutable
    assert tls==list(range(0x28,0x30)) if kind in (0,2,3) or (kind==1 and action==6) else not tls
    actual=[get(bytes(u.mem_read(gs.OBJ+o,n)),0,n) for o,n in fields]
    if ret is not None:
        assert u.reg_read(ac.UC_ARM64_REG_X0)==ret
        actual.append(1 if kind==2 else ret)
    inputs=[root,seed,kind,*vals]
    return inputs+actual,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,slot_reads=slots,
        immutable=immutable,tls=tls,metadata=metadata,inputs=inputs,result=actual,**proof)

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
    previous=json.loads((a.previous/"game-method-evidence.json").read_text())
    clock=json.loads((a.clock/"clock-followup-evidence.json").read_text())
    assert previous["elf_sha256"]==clock["elf_sha256"]==mc.lift.SHA
    inspection={r["va"]:r for r in inspected["roots"]+previous["roots"]+clock["roots"]}
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"game-respawn-fixtures.txt").open("w") as f:
        f.write("gt403-game-respawn-v1\n")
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
            accepted.append(dict(**r,model="GameRespawnModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,
        global_binding=binding,previous_inspection_artifact=PREVIOUS,clock_inspection_artifact=CLOCK,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="callback-free respawn; initialized exact one-node cached punch; finite message timer; FPCR 0")
    (a.out/"game-respawn-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert accepted

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","previous","clock","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
