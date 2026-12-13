#!/usr/bin/env python3
"""Named game render-state models: AvatarRenderObject initialized particle
pool lookup, active/on queries, and Background_Customizable position limits.
Only an initialized original static guard, nonnull bounded indexed particle
pool and finite ordered floating-point limits. No lazy initialization,
null fallback/logging, arbitrary pointers, GPU state or live concurrency."""
import argparse,hashlib,json,pathlib,struct,traceback
import game_render_state_inspection as gi
import http_default_construction as hd
import refcounted_base_destructors as rb
import trivial_copy_forwarders as tc
from scalar_state_dispose import mc,span,put
GET=0xfcfef4
ACTIVE=0xfcfedc
ON=0xfcffc4
LIMIT=0xe61310
CLAMP=0xa56444
GUARD=0x1f18d00
OBJ=0x800100
POOL=0xa00100
STRIDE=0x288
OBJ_SIZE=0x420
POOL_SIZE=STRIDE*4
ROOTS={GET:0,ACTIVE:1,ON:2,LIMIT:3}
GRAPH={ACTIVE:{8:GET},ON:{16:GET,32:GET},LIMIT:{36:CLAMP,64:CLAMP}}
DEAD={GET:[72,96,124,136,160,196,204]}
INSPECT_SHA="eb55d85c7b3a4955491c6de40cc7026302182373476bd12e1dbcaed23f53515f"
def digest(b):return hashlib.sha256(b).hexdigest()
def canon(v):return json.loads(json.dumps(v))
def derive(data,rank,current,inspection):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=rb.sd.setup(data)
    assert canon(gi.scan(data,rank,current))=={k:v for k,v in inspection.items() if k!="avatar_initializer_list"}
    literal=inspection["avatar_initializer_list"];assert literal["va"]==0x180e940 and literal["bytes"]==list(image.immutable(0x180e940,72)) and digest(bytes(literal["bytes"]))==literal["sha256"]
    p=rb.Proof(image,text,symbols,rank,current);rows={r["va"]:r for r in inspection["bodies"]};raw={};bindings={};edges={}
    for v in (*ROOTS,CLAMP):
        r=rows[v];b=p.exact(r);raw[v]=b
        assert r["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",b)] and not r["indirect"]
        if v in ROOTS:p.new(r)
        else:assert current[v]["machine_lift"]=="guarded_fp_standalone" and not r["edges"]
        active=GRAPH.get(v,{})
        assert set(active)|set(DEAD.get(v,[]))=={e["offset"] for e in r["edges"]}
        for off,target in active.items():
            rec=p.binding(r,b,off)
            assert rec["target_va"]==target and rec["symbol"] in [a for _,a in symbols[target]]
            at=rec["branch_va"];stub=image.file_bytes(at,16);assert stub==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            if at in raw:assert raw[at]==stub
            raw[at]=stub;bindings[at]=rec;edges[v+off]=rec
    assert raw[CLAMP]==struct.pack("<5I",0x1e222000,0x1e20cc42,0x1e212000,0x1e224c20,0xd65f03c0)
    # This is an original PC-relative address, not a fabricated constant
    # or a GOT slot. Its *value* is an explicit initialized writable fixture.
    aw,lw,ld=struct.unpack_from("<3I",raw[GET],12)
    assert aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0x91000108 and ld==0x08dffd08
    imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert ((GET+12)&~4095)+(imm<<12)+((lw>>10)&4095)==GUARD
    seg=image.segment(GUARD,8);assert seg and seg[4]&2 and not image.overlaps_reloc(GUARD,8)
    ref,=[r for r in rows[GET]["candidate_local_addresses"] if r["adrp_offset"]==12 and r["add_offset"]==16]
    assert ref["address"]==GUARD
    assert struct.unpack_from("<5I",raw[GET],28)==(0xf9400c08,0xb40003c8,0xb9402009,0x5280510a,0x9b0a2128)
    models={v:dict(kind=k,guard=GUARD if k!=3 else 0,record_stride=STRIDE if k!=3 else 0,emitter_offset=24 if k!=3 else 0,active_offset=4 if k!=3 else 0,emitter_token_offset=0x70 if k!=3 else 0,object_token_offset=0x9c if k!=3 else 0,excluded_edges=[e for e in rows[GET]["edges"]] if k!=3 else []) for v,k in ROOTS.items()}
    return models,raw,{v:rows[v] for v in ROOTS},dict(edges=edges,bindings=bindings,guard=dict(va=GUARD,segment=list(seg),synthetic_initialized_value=1,load_offset=20),clamp=dict(va=CLAMP,words=rows[CLAMP]["words"],body_sha256=digest(raw[CLAMP])))
def fixture(va,d,seed,raw,s):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    obj=bytearray((seed*17+i*13)&255 for i in range(OBJ_SIZE))
    pool=bytearray((seed*7+i*19)&255 for i in range(POOL_SIZE))
    guard=bytes([1,0,0,0,0,0,0,0]);idx=mode%4;emitter=POOL+STRIDE*idx+24
    active=int(mode&1);token=0x12400000+seed*3
    put(obj,0x18,POOL,8);put(obj,0x20,idx,4);put(obj,0x9c,token,4)
    put(pool,emitter-POOL+4,active,1);put(pool,emitter-POOL+0x70,token if mode&2 else token+1,4)
    def fput(b,o,x):b[o:o+4]=struct.pack("<f",x)
    def fget(b,o):return struct.unpack_from("<f",b,o)[0]
    for axis,(flag,low,high) in enumerate(((0x3fc,0x400,0x404),(0x408,0x40c,0x410))):
        put(obj,flag,int(bool(mode&(1<<axis))),1)
        lo,hi=(-8.0,12.0) if mode<6 else (3.0,3.0)
        x=((-24.0,4.0,24.0,12.0)[(mode+axis+seed%2)%4])
        fput(obj,0x10+4*axis,x);fput(obj,low,lo);fput(obj,high,hi)
    expected=bytearray(obj);rd=set();wr=set();result=0
    if kind!=3:
        rd|=span(bias+GUARD,1)|span(OBJ+0x18,8)|span(OBJ+0x20,4)
        if kind==0:result=emitter
        else:
            rd|=span(emitter+4,1)
            if kind==1:result=active
            elif active:rd|=span(emitter+0x70,4)|span(OBJ+0x9c,4);result=int(bool(mode&2))
    else:
        for axis,(flag,low,high) in enumerate(((0x3fc,0x400,0x404),(0x408,0x40c,0x410))):
            rd|=span(OBJ+flag,1)
            if obj[flag]:
                off=0x10+4*axis;rd|=span(OBJ+off,4)|span(OBJ+low,8);wr|=span(OBJ+off,4)
                x,lo,hi=fget(obj,off),fget(obj,low),fget(obj,high);assert lo<=hi
                fput(expected,off,lo if x<lo else hi if x>hi else x)
    regions={OBJ:bytes(obj),POOL:bytes(pool),bias+GUARD:guard}
    closure={};slots={};bindings={};seen=set()
    def visit(v):
        if v in seen:return
        seen.add(v)
        if v!=va:closure[v]=raw[v]
        for off,t in GRAPH.get(v,{}).items():
            rec=s["edges"][v+off];at=rec["branch_va"];closure[at]=raw[at];bindings[at]=rec;slots[rec["slot_va"]]=t;visit(t)
    visit(va)
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[OBJ],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not fpsr and not imm and not tls and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(OBJ,len(obj)))==expected and bytes(u.mem_read(POOL,len(pool)))==pool and bytes(u.mem_read(bias+GUARD,8))==guard
    if kind!=3:
        x=u.reg_read(mc.ac.UC_ARM64_REG_X0);assert x==result
        assert trace.count(GET)==(2 if kind==2 and active else 1)
        assert not set(trace)&{GET+off for off in DEAD[GET]} and trace.count(GET+20)==trace.count(GET)
    else:assert trace.count(CLAMP)==int(bool(mode&1))+int(bool(mode&2))
    assert slot_reads==sorted({r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)})
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:
                assert s["edges"][pc]["branch_va"]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,kind,*obj,*pool,*guard];out=[result,*expected,*pool,*guard]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out)
def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    inspection=tc.af.load_json(a.game/"game-render-state-inspection.json",INSPECT_SHA)
    desc,raw,rows,shared=derive(data,rank,hd.current170(a.catalog),inspection)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"game-render-state-models-fixtures.txt").open("w") as f:
        f.write("gt403-game-render-state-models-v1\n")
        for va,d in sorted(desc.items()):
            try:cases=[fixture(va,d,seed,raw,shared) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=rows[va]["words"],model="GameRenderStateModel::"+("GetParticles","AreParticlesActive","AreParticlesOn","PositionLimitCheck")[d["kind"]],descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16640118330,inspection_artifact=tc.af.INSPECTION,game_inspection_artifact=16660023881,coverage_credit=0,common=shared,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*16,domain=__doc__)
    (a.out/"game-render-state-models-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==4 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
