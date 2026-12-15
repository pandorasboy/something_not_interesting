#!/usr/bin/env python3
"""GuardianArmor concrete shutdown and punch-emitter disable/valid-enable.
Existing initialized state, exact child vtable selection and actual virtual
calls, surviving shared ownership, no allocation, creation, callbacks,
unwind, terminal release or concurrency. Direct enabled fixtures only
exercise already matching emitter handles (no creation).
"""
import argparse,json,struct,traceback,pathlib
import guardian_lookup as gl
from guardian_lookup import baseline,rb,ms,gs,mc,lift,span,digest,words,pinned,unique_defined,exact_pointer,relocation,original_data,function_slot,Cs,CS_ARCH_ARM64,CS_MODE_ARM
from guardian_lookup import GENERIC,WORLDGET,LOGICGET,TOGGLE,RESET,CAST,SI,PTHREAD,BASEGOT,OBJ,DATA,APP,LOGIC,WORLD,POOL,CTRL,STATE,BUCKET,HEAD,N0,N1,OUT,STRIDE,CASES,MASK
PARENT=gl.PARENT
INSPECTION=16862294007
INS_SHA="4d45338db84467cff4d9e9a113963f2a4136c00b0c3a2417bb03a1139742134a"
ROOT=0x11a3c34;GET=0x11a5edc;ROYAL=0x11a4a94;ARMOR=0x11a53d0;RP=0x11a40b0;AP=0x11a4d4c
ROOTS=(ROOT,ROYAL,ARMOR,RP,AP)
SIZE=136
CHILD=0x1000100;PAIR=0x1100100;POS=0x1200100
REFS={ROOT:((0x11a3cac,0x11a3cc0),(0x11a3cec,0x11a3d08),(0x11a3d74,0x11a3d90)),GET:((0x11a61e0,0x11a61fc),),ROYAL:((0x11a4ae8,0x11a4afc),(0x11a4b28,0x11a4b44)),ARMOR:((0x11a5474,0x11a5488),(0x11a54c4,0x11a54e0)),RP:((0x11a4108,0x11a411c),(0x11a41b0,0x11a41cc))}
def derive(i):
    d=gl.derive(i)
    current,defined,base,ledger,rank=gl.read(i)
    assert set(ROOTS)<=defined-base-set(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data)
    proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"punch"/"guardian-punch-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==lift.SHA and ins["coverage_credit"]==0 and set(ROOTS)<=set(ins["roots"])
    rows={r["va"]:r for r in ins["bodies"]}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    def exact(v):
        row=rows[v];n,={x for x,_ in symbols[v]}
        assert v in defined and int(current[v]["symbol_extent_bytes"])==n and 4<=n<=1024 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n);ii=list(dis.disasm(b,v));assert len(ii)*4==n
        rec=dict(va=v,size=n,name=current[v]["name"],aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(b),words=words(b))
        assert all(rec[k]==row[k] for k in ("size","name","aliases","body_sha256"))
        assert [[x.mnemonic,x.op_str] for x in ii]==row["asm"]
        if v in d["bodies"]:assert d["bodies"][v]==rec
        d["bodies"][v]=rec
        return ii
    def bind(v,e):
        rec=e["binding"];assert rec and rec["kind"]=="defined_plt" and mc.STUBS[e["target"]]==rec and words(image.file_bytes(rec["branch_va"],16))==rec["words"] and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
        w,=struct.unpack("<I",image.file_bytes(v+e["offset"],4))
        assert w&0x7c000000==0x14000000 and v+e["offset"]+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        d["bindings"][rec["branch_va"]]=rec;d["calls"][v+e["offset"]]=rec["branch_va"]
    expected={ROOT:[GENERIC,GET],ROYAL:[ARMOR,WORLDGET,TOGGLE],ARMOR:[WORLDGET,TOGGLE,TOGGLE],RP:[WORLDGET,TOGGLE,TOGGLE,TOGGLE,TOGGLE,WORLDGET,TOGGLE],AP:[WORLDGET,TOGGLE,TOGGLE,TOGGLE,TOGGLE]}
    offsets={ROYAL:(104,),ARMOR:(68,80),RP:(8,20,32,56,92),AP:(8,20,32,56)}
    for v in ROOTS:
        ii=exact(v)
        es=[e for e in rows[v]["edges"] if e["binding"] and e["binding"]["target_va"] in (GENERIC,GET,ARMOR,WORLDGET,TOGGLE)]
        assert [e["binding"]["target_va"] for e in es]==expected[v]
        for e in es:bind(v,e)
        if v in offsets:
            found=[]
            for e in es:
                if e["binding"]["target_va"]!=TOGGLE:continue
                k=e["offset"]//4
                a=[x for x in ii[max(0,k-8):k] if x.mnemonic=="add" and x.op_str.startswith("x1, ")]
                assert len(a)==1;found.append(a[0].operands[2].imm)
            assert tuple(found)==offsets[v]
    # The parent's virtual receiver is the concrete child from Init.
    init=exact(0x11a1fe0);exact(0x11a1ee8)
    bypc={x.address:x for x in init}
    assert bypc[0x11a2014].op_str=="w8, #0x2d20" and bypc[0x11a2018].op_str=="w21, w8" and bypc[0x11a201c].operands[0].imm==0x11a202c
    assert bypc[0x11a2034].operands[2].imm==16 and bypc[0x11a2038].op_str=="x8, [x0]" and bypc[0x11a2040].op_str=="x0, [x19, #0x128]"
    children={}
    vt=unique_defined(image,"_ZTV")
    for s in ins["child_slots"]:
        owner=s["owner"];t=proof.tables[owner];point=t["address_point"]
        assert point==s["point"]==s["table_va"]+16 and t["vtable_symbol"]==s["table"] and proof.types["_ZTI"+s["table"][4:]]==s["rtti"]
        assert original_data(image,s["table_va"],8)==bytes(8)
        key="royal" if owner.endswith("::RoyalArmorData") else "armor"
        assert owner=="GuardianArmorRenderObject::"+("RoyalArmorData" if key=="royal" else "ArmorData")
        shutdown=function_slot(image,point+0x60,set(symbols));punch=function_slot(image,point+0x40,set(symbols))
        assert shutdown and punch and shutdown["slot_va"]==s["slot"] and punch["slot_va"]==s["punch_slot"]
        assert shutdown["target_va"]==s["target"]==(ROYAL if key=="royal" else ARMOR)
        assert punch["target_va"]==s["punch_target"]==(RP if key=="royal" else AP)
        assert shutdown["binding"]==s["relocation_kind"] and punch["binding"]==s["punch_relocation_kind"]
        children[key]=dict(point=point,table=s["table"],shutdown=shutdown,punch=punch,rtti=s["rtti"])
    choices={c["table"]:vt[c["table"]] for c in children.values()}
    got0=exact_pointer(image,0x1dfb4f0,choices);got1=exact_pointer(image,0x1df81d0,choices)
    assert got0 and got1 and got0["symbol"]!=got1["symbol"]
    assert bypc[0x11a2020].operands[1].imm+bypc[0x11a2024].operands[1].mem.disp==0x1dfb4f0
    assert bypc[0x11a202c].operands[1].imm+bypc[0x11a2030].operands[1].mem.disp==0x1df81d0
    special,=[k for k,c in children.items() if c["table"]==got0["symbol"]]
    d.update(children=children,special_child=special,construction_bindings=[got0,got1])
    return d
def fixture(v,seed,d):
    q=d["descriptors"][ROOT];getter=GET;mode=seed//2;bias=0x40000000+((seed&1)<<32)
    royal=bool(v in (ROYAL,RP) or (mode//2)&1);child_name="royal" if royal else "armor";child=d["children"][child_name]
    live=bool(v!=ROOT or mode);atomic=bool(mode&1);which=(mode//2)&1;count=(1,2,7,17,127,0x7fff,0x10000,0x7ffffff0)[mode%8]
    enabled=bool(v in (RP,AP) and mode>=12)
    key=0x2d20 if child_name==d["special_child"] else (0,1,0x7fffffff,0x80000000,0xffffffff,0x80000001,17,0xfffffffe)[mode%8]
    buckets=(1,2,4,8)[mode%4]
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
    gs.put(ob,0,bias+q["point"],8);gs.put(ob,24,0x12340000+seed,8);gs.put(ob,36,key);gs.put(ob,0x128,CHILD,8)
    gs.put(control,0,bias+q["control_vtable"]+16,8);gs.put(control,8,count);gs.put(control,12,2+mode);gs.put(control,16,bias+q["state_vtable"]+16,8)
    for j in range(32):
        o=j*STRIDE;gs.put(pool,o,0x10000+j*19+seed);gs.put(pool,o+0x70,0x40+j*7+seed);gs.put(pool,o+4,1,1)
    for j,off in enumerate((8,20,32,56,68,80,92,104)):
        idx=(seed*7+j*3)%32;tag=gs.get(pool,idx*STRIDE);item=gs.get(pool,idx*STRIDE+0x70);m=4 if enabled else (mode+j)%5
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
    region(CHILD,struct.pack("<Q",bias+child["point"]))
    region(PAIR,struct.pack("<2Q",STATE,CTRL))
    region(POS,struct.pack("<2I",0x3f800000+seed,0xbf800000+seed))
    app=bytearray(0xa10);logic=bytearray(0x100);world=bytearray(0x200)
    gs.put(app,0xa08,LOGIC,8);gs.put(logic,0xf8,WORLD,8);gs.put(world,0x118,POOL,8)
    gv=d["global_binding"]["target_va"];region(bias+gv,struct.pack("<Q",APP));region(APP,app);region(LOGIC,logic);region(WORLD,world)
    slots[gs.GOT]=gv;slots[PTHREAD]=0x25000000 if atomic else -bias
    st=q["state"];b=d["base_type"];tv=q["state_vtable"];sv=d["si_vtable"];si=d["si_slot"]["slot_va"]
    slots.update({BASEGOT:b["va"],q["state_got"]:st["va"],tv+8:st["va"],st["va"]:sv+16,st["va"]+8:st["type_name_va"],st["va"]+16:b["va"],si:SI})
    extra[bias+tv]=bytes(8)
    defaults=bytes(d["defaults"]);extra[bias+0x18088e0]=defaults
    slots[child['shutdown']['slot_va']]=child['shutdown']['target_va'];slots[child['punch']['slot_va']]=child['punch']['target_va']
    closure={};binds={};calls={};ref_expected=[]
    def body(t):
        if t!=v:closure[t]=b"".join(int(w,16).to_bytes(4,"little") for w in d["bodies"][t]["words"])
    for t in (*ROOTS,getter,GENERIC,WORLDGET,LOGICGET,TOGGLE,RESET,CAST,SI):body(t)
    for site,branch in d["calls"].items():
        if not any(t<=site<t+d["bodies"][t]["size"] for t in (*ROOTS,getter,WORLDGET,TOGGLE)):continue
        rec=d["bindings"][branch];closure[branch]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];binds[branch]=rec;calls[site]=branch
    def lookup():
        events.extend([getter,CAST,SI])
        read(DATA,0x28b8,16);read(BUCKET,hashed(key)*8,8);read(HEAD,0,8);read(N0,8,4)
        if which:read(N0,0,8);read(N1,8,4)
        selected=N1 if which else N0;read(selected,16,16);read(CTRL,16,8);read(CTRL,8,4)
        for p in (BASEGOT,q["state_got"],tv+8,st["va"],st["va"]+8,si,PTHREAD):readslot(p)
        ref_expected.append(REFS[GET][0][0 if atomic else 1]);write(CTRL,8,count+1)
    def world_get():
        events.extend([WORLDGET,LOGICGET]);readslot(gs.GOT);read(bias+gv,0,8);read(APP,0xa08,8);read(LOGIC,0xf8,8)
    resets=0
    def disable(off,on=False):
        nonlocal resets
        events.append(TOGGLE);o=16+off;read(CTRL,o,4);idx=val(CTRL,o)
        if idx>=32:assert not on;return
        p=idx*STRIDE;read(WORLD,0x118,8);read(POOL,p+0x70,4);read(CTRL,o+8,4)
        if val(POOL,p+0x70)!=val(CTRL,o+8):assert not on;return
        read(POOL,p,4);read(CTRL,o+4,4)
        if val(POOL,p)!=val(CTRL,o+4):assert not on;return
        if on:return
        events.append(RESET);resets+=1
        for off2,n in ((4,1),(0x70,4),(0x98,4),(0x2c,1),(0x24,1),(0x28,4),(0x20,4),(8,16),(0x39,8),(0x34,8),(0x30,4),(0x74,2),(0x80,2),(0x84,8),(0x64,4),(0x90,8)):write(POOL,p+off2,0,n)
        write(POOL,p+0x18,0x100000000,8);write(POOL,p+0x5c,0x3f8000003f800000,8);write(POOL,p+0x78,0x3f800000,8);write(POOL,p+0x44,int.from_bytes(defaults,"little"),16)
        write(CTRL,o,0xffffffff)
    def refchange(owner,site,delta):
        readslot(PTHREAD);read(CTRL,8,4)
        n=val(CTRL,8)+delta;assert 1<=n<0x7fffffff
        write(CTRL,8,n);ref_expected.append(REFS[owner][site][0 if atomic else 1])
    def punch(is_royal,on=False):
        events.append(RP if is_royal else AP)
        if is_royal:refchange(RP,0,1)
        world_get()
        for h in (8,20,32,56):disable(h,on)
        if is_royal:
            refchange(RP,1,-1);world_get();disable(92,on)
    def base_shutdown():
        events.append(ARMOR);world_get();disable(68);disable(80)
        read(CHILD,0,8);readslot(child["punch"]["slot_va"])
        refchange(ARMOR,0,1);punch(royal);refchange(ARMOR,1,-1)
    def child_shutdown():
        if royal:
            events.append(ROYAL);refchange(ROYAL,0,1);base_shutdown();refchange(ROYAL,1,-1);world_get();disable(104)
        else:base_shutdown()
    if v==ROOT:
        events.extend([ROOT,GENERIC]);write(OBJ,24,DATA if live else 0,8)
        if live:
            read(OBJ,36,4);lookup();read(OBJ,0x128,8);read(CHILD,0,8);readslot(child["shutdown"]["slot_va"])
            refchange(ROOT,0,1);child_shutdown();refchange(ROOT,1,-1);refchange(ROOT,2,-1)
        args=[OBJ,DATA if live else 0]
    elif v in (ROYAL,ARMOR):
        read(PAIR,0,16)
        if v==ROYAL:child_shutdown()
        else:base_shutdown()
        args=[CHILD,PAIR]
    else:
        read(PAIR,0,16 if v==RP else 8);read(POS,0,8);punch(v==RP,enabled)
        args=[CHILD,PAIR,int(enabled),POS]
    assert val(CTRL,8)==count
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in d["bodies"][v]["words"])
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw,seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs={})
    assert reads==sorted(rd) and writes==sorted(wr) and tls==list(range(0x28,0x30)) and fpsr==0
    want_imm=([(tv+j,0) for j in range(8)] if v==ROOT and live else [])+([(0x18088e0+j,x) for j,x in enumerate(defaults)] if resets else [])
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
        elif op=="blr":
            assert {0x1776e44:SI,0x11a3cc8:child["shutdown"]["target_va"],0x11a54a0:child["punch"]["target_va"]}.get(pc)==nxt
            links.append(bias+pc+4)
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,int(a.rsplit("#",1)[1],0)) and owners.get(nxt)==owners[pc]
        else:assert nxt==pc+4 and owners.get(nxt)==owners[pc]
    assert not links
    ref_sites={pc for sites in REFS.values() for pair in sites for pc in pair}
    assert [pc for pc in trace if pc in ref_sites]==ref_expected
    def compact(p):return [x for j in range(32) for x in p[j*STRIDE:j*STRIDE+160]]
    # C++ sees the actual original input snapshots and final native bytes.
    inp=[v,seed,int(royal),int(live),count,gs.get(ob,24,8),gs.get(data,0x26e4),*struct.unpack("<2Q",regions[OUT]),int(enabled),*defaults,*control[16:],*compact(pool)]
    result=[gs.get(bytes(u.mem_read(CTRL+8,4)),0),gs.get(bytes(u.mem_read(OBJ+24,8)),0,8),gs.get(bytes(u.mem_read(DATA+0x26e4,4)),0),*struct.unpack("<2Q",u.mem_read(OUT,16)),*u.mem_read(STATE,SIZE),*compact(bytes(u.mem_read(POOL,len(pool))))]
    return dict(va=v,seed=seed,inputs=inp,result=result,events=events,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,tls=tls,immutable=imm,resets=resets,atomic=atomic,collision=which,royal=royal,enabled=enabled,reference_sites=ref_expected)
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"guardian_shutdown_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"guardian_shutdown_fixtures.txt").open("w") as f:
        f.write("gt403-guardian-shutdown-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,d) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,source_lookup_inspection_artifact=gl.INSPECTION,domain=__doc__)
    (a.out/"guardian_shutdown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==5 and len(cases)==160 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
