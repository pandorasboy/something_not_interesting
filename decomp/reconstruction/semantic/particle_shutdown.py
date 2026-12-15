#!/usr/bin/env python3
"""Actual existing typed AvROStateStorage lookup and clothing emitter shutdown.
Exact single-base RTTI, actual dynamic_cast and SI dispatch, initialized
hash bucket hit, atomic/plain retain and surviving release, exact global
pointer bindings and original valid/invalid emitter disable and InitVars.
No state insertion, missing state, terminal control release, creation,
unwind, thread contention or live game ABI. No synthetic call callbacks."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import mystical_state as ms
import game_state as gs
from deleting_wrapper_bulk import mc,lift,ac,span,digest,words
from ordered_tree_single_erase import pinned
from type_layout import unique_defined,exact_pointer,relocation,raw as original_data,function_slot
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16861486791
PARENT_SHA="ec2a31b8a7f4a208cff749171bbb5427e6848da581e359e370275a2317873eeb"
PARENT_SUMMARY="c233d4f1eb94a31b7a544c4316a79b977cef769d7c23f1a7b865784278fa661c"
INSPECTION=16862570777
INS_SHA="a2f07533d00e9bc75ed9b5df087fe9f3091be89c7e1c32c73fb0bb801809ced7"
PRIMARY_SHA="5e1561a67e14d6eba6c8dd4f9459965395343a43464095dcc6706316136fda6d"
# shutdown -> existing typed Get, ordered handle offsets, base store, world-first
PLANS={
 0x107cd40:(0x107cfcc,(8,20,32,44),True,False),
 0x114f418:(0x114fce4,(8,20,56,68,80,32,44,92),True,False),
 0x118db90:(0x118de1c,(16,28),True,True),
 0x118e764:(0x118e9d4,(32,20,8),True,True),
 0x119d5b4:(0x119d82c,(8,20,32),False,True),
 0x11aa29c:(0x11aa5e8,(16,28),True,True),
 0x11b4900:(0x11b4e64,(20,44,56,8,32),False,False),
 0x11c8d30:(0x11c93d4,(20,8),False,False),
 0x11cca70:(0x11ccdd0,(20,8),True,True),
 0x11d07b8:(0x11d0a08,(20,8),False,True)}
GETS={p[0]:v for v,p in PLANS.items()}
ROOTS=tuple(PLANS)+tuple(GETS)
GENERIC=0xff4464;WORLDGET=0xbe8824;LOGICGET=0xb330cc;TOGGLE=0xbadd74;RESET=0xf1bab0;CAST=0x1776dd0;SI=0x1778ccc
PTHREAD=0x1dfad80;BASEGOT=0x1dfd168
OBJ=0x300100;DATA=0x500100;APP=0x400100;LOGIC=0x600100;WORLD=0x700100;POOL=0x800100
CTRL=0x900100;STATE=CTRL+16;BUCKET=0xa00100;HEAD=0xb00100;N0=0xc00100;N1=0xd00100;OUT=0xe00100
STRIDE=0x288;SIZE=128;CASES=32;MASK=(1<<64)-1
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==130 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==4160
    assert summary["verified_union_count"]==30678 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED and set(ROOTS)<=defined-base-set(ledger)
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i);data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"particle-shutdown-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==lift.SHA and ins["coverage_credit"]==0 and set(PLANS)<=set(ins["roots"])
    rows={r["va"]:r for r in ins["bodies"]}
    primary=json.loads(pinned(i/"primary"/"avatar-update-inspection.json",PRIMARY_SHA))
    assert primary["elf_sha256"]==lift.SHA and primary["coverage_credit"]==0
    pri={s["target"]:(r,s) for r in primary["roots"] for s in r["slots"] if s["offset"]==0x140 and s["target"] in PLANS}
    assert set(pri)==set(PLANS)
    types=unique_defined(image,"_ZTI");vt=proof.vt;records=proof.types
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    bodies={};bindings={};calls={};desc={}
    def exact(v,row=None,sha=None):
        n,={x for x,_ in symbols[v]};assert v in defined and int(current[v]["symbol_extent_bytes"])==n and 4<=n<=1024 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n);rec=dict(va=v,size=n,name=current[v]["name"],aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(b),words=words(b))
        if row:
            assert all(rec[k]==row[k] for k in ("size","name","aliases","body_sha256"))
            assert [[x.mnemonic,x.op_str] for x in dis.disasm(b,v)]==row["asm"]
        if sha:assert rec["body_sha256"]==sha
        bodies[v]=rec
        return b,list(dis.disasm(b,v))
    def bind(v,e):
        rec=e["binding"];assert rec and rec["kind"]=="defined_plt" and mc.STUBS[e["target"]]==rec and words(image.file_bytes(rec["branch_va"],16))==rec["words"] and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
        raw=image.file_bytes(v+e["offset"],4);w,=struct.unpack("<I",raw);assert w&0x7c000000==0x14000000 and v+e["offset"]+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        bindings[rec["branch_va"]]=rec;calls[v+e["offset"]]=rec["branch_va"]
        return rec
    for v in (GENERIC,WORLDGET,LOGICGET,TOGGLE,RESET,CAST):
        assert v in base
        exact(v,rows[v])
    exact(SI,sha=ms.SI_SHA);assert SI in base and bodies[CAST]["body_sha256"]==ms.CAST_SHA
    assert rows[GENERIC]["asm"]==[["str","x1, [x0, #0x18]"],["ret",""]]
    e,=rows[WORLDGET]["edges"];assert e["offset"]==8 and bind(WORLDGET,e)["target_va"]==LOGICGET
    e,=[e for e in rows[TOGGLE]["edges"] if e["offset"]==300];assert bind(TOGGLE,e)["target_va"]==RESET
    assert not rows[LOGICGET]["edges"] and not rows[RESET]["edges"] and not rows[CAST]["edges"]
    gb=gs.global_binding(image);assert gs.GOT==0x1dfd0e8 and gb["symbol"]["name"]=="g_pApp"
    defaults=image.immutable(0x18088e0,16);assert defaults is not None
    pr=relocation(image,PTHREAD);assert pr and pr.kind==1025 and pr.addend==0
    sym=image.symbols[pr.symbol];assert sym["name"]=="pthread_create" and sym["section"]==0 and sym["va"]==0
    bn="_ZTI9AvROState";b=records[bn];assert b["kind"]=="class" and b["va"]==ms.BASE_TI
    assert exact_pointer(image,BASEGOT,{bn:types[bn]})
    sivt=vt["_ZTVN10__cxxabiv120__si_class_type_infoE"]["va"]
    slot=function_slot(image,sivt+16+0x38,set(symbols));assert slot and slot["target_va"]==SI
    for v,(getter,offsets,generic,worldfirst) in PLANS.items():
        rr,ss=pri[v];owner=rr["owner"];t=proof.tables[owner]
        assert rr["zero_offset"] and rr["point"]==t["address_point"] and rr["path"]==proof.path("_ZTI"+t["vtable_symbol"][4:],"_ZTI18AvatarRenderObject") and rr["path"]
        assert rr["root"] in ledger and ss["slot"]==t["address_point"]+0x140 and image.defined_function(relocation(image,ss["slot"]),set(symbols))[0]==v
        raw,ii=exact(v,rows[v]);assert ss["body_sha256"]==digest(raw) and current[v]["name"]==owner+"::SwitchOffClothingParticles(AvatarRenderData*)"
        es=[e for e in rows[v]["edges"] if e["binding"] and e["binding"]["target_va"] in (GENERIC,WORLDGET,TOGGLE,getter)]
        targets=[e["binding"]["target_va"] for e in es]
        assert targets==([GENERIC] if generic else [])+([WORLDGET,getter] if worldfirst else [getter,WORLDGET])+[TOGGLE]*len(offsets)
        for e in es:bind(v,e)
        got_offsets=[]
        for e in es:
            if e["binding"]["target_va"]==TOGGLE:
                k=e["offset"]//4;op=ii[k-4];assert op.mnemonic=="add" and op.op_str.startswith("x1, x8, ") and ii[k-1].op_str=="w2, wzr"
                got_offsets.append(op.operands[2].imm)
        assert tuple(got_offsets)==offsets
        raw,gi=exact(getter,rows[getter]);assert owner+"::State" in rows[getter]["name"] and "AvROStateStorage::Get<" in rows[getter]["name"]
        e,=[e for e in rows[getter]["edges"] if e["binding"] and e["binding"]["target_va"]==CAST];bind(getter,e)
        k=e["offset"]//4;assert gi[k-1].op_str=="x3, xzr"
        def got(a,l):
            aw,lw=struct.unpack_from("<I",raw,4*a)[0],struct.unpack_from("<I",raw,4*l)[0]
            assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and aw&31==(lw>>5)&31
            imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
            return ((getter+4*a)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        assert got(k-5,k-3)==BASEGOT
        sg=got(k-4,k-2);name="_ZTIN"+str(len(owner))+owner+"5StateE"
        st=records[name];assert st["kind"]=="single" and len(st["bases"])==1 and st["bases"][0]["typeinfo"]["symbol"]==bn
        assert exact_pointer(image,sg,{name:types[name]})
        assert st["vptr"]["symbol"]=="_ZTVN10__cxxabiv120__si_class_type_infoE"
        tv=vt["_ZTV"+name[4:]];assert tv["size"]>=32 and original_data(image,tv["va"],8)==bytes(8)
        header=exact_pointer(image,tv["va"]+8,{name:types[name]});assert header
        # The control block is a separately initialized surviving reference;
        # prove the same State template identity without claiming allocation.
        cvname="_ZTVSt23_Sp_counted_ptr_inplaceI"+name[4:]+"SaIS1_ELN9__gnu_cxx12_Lock_policyE2EE"
        cv=vt[cvname];assert original_data(image,cv["va"],8)==bytes(8)
        desc[v]=dict(getter=getter,offsets=list(offsets),generic=generic,worldfirst=worldfirst,owner=owner,point=rr["point"],update=rr["root"],primary_slot=ss["slot"],state=st,state_got=sg,state_vtable=tv["va"],state_header=header,control_vtable=cv["va"])
    return dict(bodies=bodies,bindings=bindings,calls=calls,descriptors=desc,base_type=b,si_slot=slot,si_vtable=sivt,global_binding=gb,pthread_selector=dict(relocation=gs.asdict(pr),symbol=sym),defaults=list(defaults))
def fixture(v,seed,d):
    kind=int(v in GETS);root=GETS[v] if kind else v;q=d["descriptors"][root];getter=q["getter"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    live=bool(kind or mode);atomic=bool(mode&1);which=(mode//2)&1;count=(1,2,7,17,127,0x7fff,0x10000,0x7ffffffe)[mode%8]
    key=(0,1,0x7fffffff,0x80000000,0xffffffff,0x80000001,17,0xfffffffe)[mode%8];buckets=(1,2,4,8)[mode%4]
    hashed=lambda k:((k if k<0x80000000 else k-(1<<32))&MASK)%buckets
    other=(key+buckets)&0xffffffff;assert hashed(key)==hashed(other)
    regions={};expected={};rd=set();wr=set();extra={};slots={};events=[];used_slots=set()
    def region(p,b):regions[p]=bytes(b);expected[p]=bytearray(b)
    def buf(n,k):return bytearray((j*13+seed*17+k)&255 for j in range(n))
    def read(p,o,n):rd.update(span(p+o,n))
    def write(p,o,x,n=4):gs.put(expected[p],o,x,n);wr.update(span(p+o,n))
    def readslot(p):used_slots.add(p)
    def val(p,o,n=4):return gs.get(expected[p],o,n)
    ob=buf(0x160,1);data=buf(0x2a00,2);control=buf(SIZE+16,3);pool=buf(32*STRIDE,4)
    gs.put(ob,0,bias+q["point"],8);gs.put(ob,24,0x12340000+seed,8);gs.put(ob,36,key)
    gs.put(control,0,bias+q["control_vtable"]+16,8);gs.put(control,8,count);gs.put(control,12,2+mode);gs.put(control,16,bias+q["state_vtable"]+16,8)
    for j in range(32):
        o=j*STRIDE;gs.put(pool,o,0x10000+j*19+seed);gs.put(pool,o+0x70,0x40+j*7+seed);gs.put(pool,o+4,1,1)
    for j,off in enumerate(q["offsets"]):
        idx=(seed*7+j*3)%32;tag=gs.get(pool,idx*STRIDE);item=gs.get(pool,idx*STRIDE+0x70);m=(mode+j)%5
        if m==0:idx=0xffffffff
        elif m==1:idx=32
        elif m==2:item^=1
        elif m==3:tag^=1
        struct.pack_into("<III",control,16+off,idx,tag,item)
    gs.put(data,0x28b8,BUCKET,8);gs.put(data,0x28c0,buckets,8)
    bs=bytearray(8*buckets);gs.put(bs,8*hashed(key),HEAD,8)
    region(OBJ,ob);region(DATA,data);region(CTRL,control);region(POOL,pool);region(BUCKET,bs);region(HEAD,struct.pack("<Q",N0));region(OUT,buf(16,5))
    for j,p in enumerate((N0,N1)):
        node=bytearray(32);gs.put(node,0,N1 if j==0 else 0,8);gs.put(node,8,([other,key] if which else [key,other])[j]);gs.put(node,16,STATE,8);gs.put(node,24,CTRL,8);region(p,node)
    app=bytearray(0xa10);logic=bytearray(0x100);world=bytearray(0x200)
    gs.put(app,0xa08,LOGIC,8);gs.put(logic,0xf8,WORLD,8);gs.put(world,0x118,POOL,8)
    gv=d["global_binding"]["target_va"];region(bias+gv,struct.pack("<Q",APP));region(APP,app);region(LOGIC,logic);region(WORLD,world)
    slots[gs.GOT]=gv;slots[PTHREAD]=0x25000000 if atomic else -bias
    st=q["state"];b=d["base_type"];tv=q["state_vtable"];sv=d["si_vtable"];si=d["si_slot"]["slot_va"]
    slots.update({BASEGOT:b["va"],q["state_got"]:st["va"],tv+8:st["va"],st["va"]:sv+16,st["va"]+8:st["type_name_va"],st["va"]+16:b["va"],si:SI})
    extra[bias+tv]=bytes(8)
    defaults=bytes(d["defaults"]);extra[bias+0x18088e0]=defaults
    closure={};binds={};calls={}
    def body(t):
        if t!=v:closure[t]=b"".join(int(w,16).to_bytes(4,"little") for w in d["bodies"][t]["words"])
    for t in (root,getter,GENERIC,WORLDGET,LOGICGET,TOGGLE,RESET,CAST,SI):body(t)
    for site,branch in d["calls"].items():
        if not any(t<=site<t+d["bodies"][t]["size"] for t in (root,getter,WORLDGET,TOGGLE)):continue
        rec=d["bindings"][branch];closure[branch]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];binds[branch]=rec;calls[site]=branch
    def lookup():
        events.extend([getter,CAST,SI])
        read(DATA,0x28b8,16);read(BUCKET,hashed(key)*8,8);read(HEAD,0,8);read(N0,8,4)
        if which:read(N0,0,8);read(N1,8,4)
        selected=N1 if which else N0;read(selected,16,16);read(CTRL,16,8);read(CTRL,8,4)
        for p in (BASEGOT,q["state_got"],tv+8,st["va"],st["va"]+8,si,PTHREAD):readslot(p)
        write(CTRL,8,count+1)
        if kind:write(OUT,0,STATE,8);write(OUT,8,CTRL,8)
    def world_get():
        events.extend([WORLDGET,LOGICGET]);readslot(gs.GOT);read(bias+gv,0,8);read(APP,0xa08,8);read(LOGIC,0xf8,8)
    resets=0
    def disable(off):
        nonlocal resets
        events.append(TOGGLE);o=16+off;read(CTRL,o,4);idx=val(CTRL,o)
        if idx>=32:return
        p=idx*STRIDE;read(WORLD,0x118,8);read(POOL,p+0x70,4);read(CTRL,o+8,4)
        if val(POOL,p+0x70)!=val(CTRL,o+8):return
        read(POOL,p,4);read(CTRL,o+4,4)
        if val(POOL,p)!=val(CTRL,o+4):return
        events.append(RESET);resets+=1
        for off2,n in ((4,1),(0x70,4),(0x98,4),(0x2c,1),(0x24,1),(0x28,4),(0x20,4),(8,16),(0x39,8),(0x34,8),(0x30,4),(0x74,2),(0x80,2),(0x84,8),(0x64,4),(0x90,8)):write(POOL,p+off2,0,n)
        write(POOL,p+0x18,0x100000000,8);write(POOL,p+0x5c,0x3f8000003f800000,8);write(POOL,p+0x78,0x3f800000,8);write(POOL,p+0x44,int.from_bytes(defaults,"little"),16)
        write(CTRL,o,0xffffffff)
    if kind:
        lookup();args=[DATA+0x28b8,key,DATA,0,0,0,0,0,OUT]
    else:
        events.append(root)
        if q["generic"]:events.append(GENERIC);write(OBJ,24,DATA if live else 0,8)
        if live:
            read(OBJ,36,4)
            if root in (0x118db90,0x11aa29c,0x11cca70):read(OBJ,24,8)
            if q["worldfirst"]:world_get();lookup()
            else:lookup();world_get()
            for off in q["offsets"]:disable(off)
            if root==0x107cd40:write(DATA,0x26e4,0)
            write(CTRL,8,count)
        args=[OBJ,DATA if live else 0]
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in d["bodies"][v]["words"])
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw,seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs={})
    assert reads==sorted(rd) and writes==sorted(wr) and tls==list(range(0x28,0x30)) and fpsr==0
    want_imm=([(tv+j,0) for j in range(8)] if live else [])+([(0x18088e0+j,x) for j,x in enumerate(defaults)] if resets else [])
    assert [tuple(x) for x in imm]==sorted(want_imm)
    for p,b in regions.items():assert bytes(u.mem_read(p,len(b)))==expected[p],(hex(v),seed,hex(p))
    assert [pc for pc in trace if pc in d["bodies"]]==events,(hex(v),seed,events,[pc for pc in trace if pc in d["bodies"]])
    used_slots.update(binds[pc]["slot_va"] for pc in trace if pc in binds)
    assert slot_reads==sorted(p+j for p in used_slots for j in range(8))
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);code={};owners={}
    for t,b in {v:raw,**closure}.items():
        for ii in dis.disasm(b,t):
            assert ii.address not in code;code[ii.address]=(ii.mnemonic,ii.op_str);owners[ii.address]=t
    links=[mc.STOP];assert trace[0]==v
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        op,a=code[pc]
        if op in ("b","bl"):
            assert nxt==int(a[1:],0)
            if owners.get(nxt)!=owners[pc]:assert calls.get(pc)==nxt
            if op=="bl":links.append(bias+pc+4)
        elif op=="ret":assert links and nxt+bias==links.pop()
        elif op=="br":
            rec=binds[owners[pc]];assert pc==rec["branch_va"]+12 and nxt==slots[rec["slot_va"]]
        elif op=="blr":assert pc==0x1776e44 and nxt==SI;links.append(bias+pc+4)
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,int(a.rsplit("#",1)[1],0)) and owners.get(nxt)==owners[pc]
        else:assert nxt==pc+4 and owners.get(nxt)==owners[pc]
    assert not links
    def compact(p):return [x for j in range(32) for x in p[j*STRIDE:j*STRIDE+160]]
    # C++ sees the actual original input snapshots and final native bytes.
    inp=[v,seed,kind,int(live),count,gs.get(ob,24,8),gs.get(data,0x26e4),*struct.unpack("<2Q",regions[OUT]),*defaults,*control[16:],*compact(pool)]
    result=[gs.get(bytes(u.mem_read(CTRL+8,4)),0),gs.get(bytes(u.mem_read(OBJ+24,8)),0,8),gs.get(bytes(u.mem_read(DATA+0x26e4,4)),0),*struct.unpack("<2Q",u.mem_read(OUT,16)),*u.mem_read(STATE,SIZE),*compact(bytes(u.mem_read(POOL,len(pool))))]
    return dict(va=v,seed=seed,inputs=inp,result=result,events=events,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,tls=tls,immutable=imm,resets=resets,atomic=atomic,collision=which)
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"particle_shutdown_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"particle_shutdown_fixtures.txt").open("w") as f:
        f.write("gt403-particle-shutdown-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,d) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"particle_shutdown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==20 and len(cases)==640 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
