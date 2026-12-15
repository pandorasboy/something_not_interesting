#!/usr/bin/env python3
"""Actual ZombieHorse clothing shutdown: existing pointer-key state lookup,
conditional embedded emitter reset, two original safe pool lookups and resets,
conditional state index invalidation only after a nonnull safe lookup. Initialized nonnull AvatarRenderData,
bounded index, no insertion, particle allocation, callbacks or concurrent access."""
import argparse,json,struct,pathlib,traceback
import particle_shutdown as ps
import refcounted_base_destructors as rb
import game_state as gs
from deleting_wrapper_bulk import mc,lift,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ROOT=0x1113ad4;ROOTS=(ROOT,);GET=0x11131ec;SAFE=0xbaac74
OBJ=ps.OBJ;DATA=ps.DATA;APP=ps.APP;LOGIC=ps.LOGIC;WORLD=ps.WORLD;POOL=ps.POOL
BUCKET=ps.BUCKET;HEAD=ps.HEAD;N0=ps.N0;N1=ps.N1
STRIDE=ps.STRIDE;GENERIC=ps.GENERIC;WORLDGET=ps.WORLDGET;LOGICGET=ps.LOGICGET;RESET=ps.RESET
def read(i):
    current,defined,base,ledger,rank=ps.read(i)
    assert ROOT in defined-base-set(ledger)
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"particle-shutdown-inspection.json",ps.INS_SHA))
    assert ins["elf_sha256"]==lift.SHA and ins["coverage_credit"]==0 and ROOT in ins["roots"]
    rows={r["va"]:r for r in ins["bodies"]}
    pri=json.loads(pinned(i/"primary"/"avatar-update-inspection.json",ps.PRIMARY_SHA))
    assert pri["elf_sha256"]==lift.SHA and pri["coverage_credit"]==0
    q,=[r for r in pri["roots"] if r["owner"]=="ZombieHorseRenderObject"];s,=[s for s in q["slots"] if s["offset"]==0x140]
    t=proof.tables[q["owner"]]
    assert q["zero_offset"] and q["point"]==t["address_point"] and q["path"]==proof.path("_ZTI"+t["vtable_symbol"][4:],"_ZTI18AvatarRenderObject") and q["path"]
    assert s["target"]==ROOT and s["slot"]==q["point"]+0x140 and image.defined_function(rb.relocation(image,s["slot"]),set(symbols))[0]==ROOT
    assert q["root"] in ledger and s["body_sha256"]==rows[ROOT]["body_sha256"]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    bodies={};bindings={};calls={}
    for v in (ROOT,GET,SAFE,GENERIC,WORLDGET,LOGICGET,RESET):
        row=rows[v];raw=proof.exact(row)
        assert current[v]["name"]==row["name"] and int(current[v]["symbol_extent_bytes"])==len(raw) and [[x.mnemonic,x.op_str] for x in dis.disasm(raw,v)]==row["asm"]
        if v==ROOT:proof.new(row)
        else:assert v in base
        bodies[v]=dict(row,words=words(raw))
        for e in row["edges"]:
            if v==GET:continue # insertion and allocation paths deliberately unmapped
            rec=e["binding"];assert rec and rec["kind"]=="defined_plt" and rec["target_va"] in (GET,SAFE,GENERIC,WORLDGET,LOGICGET,RESET)
            w,=struct.unpack_from("<I",raw,e["offset"])
            assert w&0x7c000000==0x14000000 and v+e["offset"]+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and mc.STUBS[rec["branch_va"]]==rec and words(image.file_bytes(rec["branch_va"],16))==rec["words"] and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            bindings[rec["branch_va"]]=rec;calls[v+e["offset"]]=rec["branch_va"]
    assert [e["binding"]["target_va"] for e in rows[ROOT]["edges"]]==[GENERIC,GET,RESET,WORLDGET,SAFE,RESET,WORLDGET,SAFE,RESET]
    assert [e["offset"] for e in rows[ROOT]["edges"]]==[20,32,88,92,104,124,136,148,168]
    assert rows[ROOT]["asm"][0x6c//4]==["cbz","x0, #0x1113b5c"] and rows[ROOT]["asm"][0x98//4]==["cbz","x0, #0x1113b88"]
    assert current[GET]["semantic_model"]=="RendererCachedStateModel::ZombieHorseCachedStateLookup"
    gb=gs.global_binding(image);assert gb["symbol"]["name"]=="g_pApp" and gs.GOT==0x1dfd0e8
    defaults=image.immutable(0x18088e0,16);assert defaults is not None
    return dict(bodies=bodies,bindings=bindings,calls=calls,primary=q,global_binding=gb,defaults=list(defaults))
def fixture(seed,d):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;which=mode&1;index=(0,1,3,7)[mode%4]
    embed=(mode//2)%2==1;id0=(0,31,32,0xffffffff,7,9,15,0)[mode%8];id1=(31,0,0xffffffff,32,7,15,9,0)[mode%8]
    region0={};want={};rd=set();wr=set();events=[];slots={};closure={};binds={}
    def buf(n,k):return bytearray((j*13+seed*17+k)&255 for j in range(n))
    def region(p,b):region0[p]=bytes(b);want[p]=bytearray(b)
    def read(p,o,n):rd.update(span(p+o,n))
    def write(p,o,x,n=4):gs.put(want[p],o,x,n);wr.update(span(p+o,n))
    obj=buf(0x160,1);data=buf(0x2a00,2);pool=buf(32*STRIDE,3)
    gs.put(obj,0,bias+d["primary"]["point"],8);gs.put(obj,24,0x12340000+seed,8);gs.put(obj,32,index);gs.put(obj,0x130,BUCKET,8);gs.put(obj,0x138,1,8)
    off=index*STRIDE+0x18;gs.put(data,off+0x70,500 if embed else 499+2*(mode%2))
    for j in range(32):
        p=j*STRIDE;gs.put(pool,p,0x10000+j*19+seed);gs.put(pool,p+0x70,0x40+j*7+seed);gs.put(pool,p+4,1,1)
    region(OBJ,obj);region(DATA,data);region(POOL,pool);region(BUCKET,struct.pack("<Q",HEAD));region(HEAD,struct.pack("<Q",N0))
    node=N1 if which else N0
    for j,p in enumerate((N0,N1)):
        b=buf(0x28,4+j);gs.put(b,0,N1 if j==0 else 0,8);gs.put(b,8,([DATA+0x4000,DATA] if which else [DATA,DATA+0x4000])[j],8)
        gs.put(b,0x1c,id1 if p==node else 0x11223344);gs.put(b,0x20,id0 if p==node else 0x55667788);region(p,b)
    app=bytearray(0xa10);logic=bytearray(0x100);world=bytearray(0x200)
    gs.put(app,0xa08,LOGIC,8);gs.put(logic,0xf8,WORLD,8);gs.put(world,0x118,POOL,8)
    gv=d["global_binding"]["target_va"];region(bias+gv,struct.pack("<Q",APP));region(APP,app);region(LOGIC,logic);region(WORLD,world)
    slots[gs.GOT]=gv;defaults=bytes(d["defaults"]);extra={bias+0x18088e0:defaults}
    for t,b in d["bodies"].items():
        if t!=ROOT:closure[t]=b"".join(int(w,16).to_bytes(4,"little") for w in b["words"])
    for q,rec in d["bindings"].items():
        closure[q]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];binds[q]=rec
    events.extend([ROOT,GENERIC,GET]);write(OBJ,24,DATA,8);read(OBJ,24,8)
    read(OBJ,0x130,16);read(BUCKET,0,8);read(HEAD,0,8);read(N0,0,16);read(N1,8,8)
    if which:read(N1,0,8)
    read(OBJ,32,4);read(DATA,off+0x70,4);resets=0
    def reset(p,o):
        nonlocal resets
        events.append(RESET);resets+=1
        for a,n in ((4,1),(0x70,4),(0x98,4),(0x2c,1),(0x24,1),(0x28,4),(0x20,4),(8,16),(0x39,8),(0x34,8),(0x30,4),(0x74,2),(0x80,2),(0x84,8),(0x64,4),(0x90,8)):write(p,o+a,0,n)
        write(p,o+0x18,0x100000000,8);write(p,o+0x5c,0x3f8000003f800000,8);write(p,o+0x78,0x3f800000,8);write(p,o+0x44,int.from_bytes(defaults,"little"),16)
    if embed:reset(DATA,off)
    for o,idx in ((0x20,id0),(0x1c,id1)):
        events.extend([WORLDGET,LOGICGET,SAFE]);read(bias+gv,0,8);read(APP,0xa08,8);read(LOGIC,0xf8,8);read(node,o,4)
        if idx<32:
            read(WORLD,0x118,8);reset(POOL,idx*STRIDE);write(node,o,0xffffffff)
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in d["bodies"][ROOT]["words"])
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(ROOT,raw,seed,[OBJ,DATA],region0,rd,rd,wr,wr,extra,closure,slots,qargs={})
    assert reads==sorted(rd) and writes==sorted(wr) and not tls and fpsr==0
    assert [tuple(x) for x in imm]==([(0x18088e0+j,x) for j,x in enumerate(defaults)] if resets else [])
    for p,b in region0.items():assert bytes(u.mem_read(p,len(b)))==want[p],(seed,hex(p))
    assert [pc for pc in trace if pc in d["bodies"]]==events
    ss={gs.GOT}|{binds[pc]["slot_va"] for pc in trace if pc in binds};assert slot_reads==sorted(p+j for p in ss for j in range(8))
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);code={};owners={}
    for t,b in {ROOT:raw,**closure}.items():
        for ii in dis.disasm(b,t):
            assert ii.address not in code;code[ii.address]=(ii.mnemonic,ii.op_str);owners[ii.address]=t
    links=[mc.STOP];assert trace[0]==ROOT
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        op,a=code[pc]
        if op in ("b","bl"):
            assert nxt==int(a[1:],0)
            if owners.get(nxt)!=owners[pc]:assert d["calls"].get(pc)==nxt
            if op=="bl":links.append(bias+pc+4)
        elif op=="ret":assert links and nxt+bias==links.pop()
        elif op=="br":
            rec=binds[owners[pc]];assert pc==rec["branch_va"]+12 and nxt==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,int(a.rsplit("#",1)[1],0)) and owners.get(nxt)==owners[pc]
        else:assert nxt==pc+4 and owners.get(nxt)==owners[pc]
    assert not links
    def compact(p):return [x for j in range(32) for x in p[j*STRIDE:j*STRIDE+160]]
    inp=[ROOT,seed,index,id0,id1,gs.get(obj,24,8),*defaults,*data[off:off+160],*compact(pool)]
    result=[gs.get(bytes(u.mem_read(OBJ+24,8)),0,8),*struct.unpack("<II",u.mem_read(node+0x1c,8)),*u.mem_read(DATA+off,160),*compact(bytes(u.mem_read(POOL,len(pool))))]
    return dict(va=ROOT,seed=seed,inputs=inp,result=result,events=events,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,tls=tls,immutable=imm,resets=resets,embedded_reset=embed,collision=which)
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"zombie_shutdown_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];rejected=[]
    with (a.out/"zombie_shutdown_fixtures.txt").open("w") as f:
        f.write("gt403-zombie-shutdown-v1\n")
        try:
            for seed in range(32):
                c=fixture(seed,d);cases.append(c);print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        except Exception:rejected.append(dict(va=ROOT,diagnostic=traceback.format_exc()))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=ps.baseline.CATALOG,source_delta_artifact=ps.PARENT,source_inspection_artifact=ps.INSPECTION,models=[ROOT] if not rejected else [],descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"zombie_shutdown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(report['models'])} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(cases)==32 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
