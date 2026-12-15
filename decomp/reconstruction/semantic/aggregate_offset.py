#!/usr/bin/env python3
"""Aggregate AvatarRenderData offset: actual mixed primary virtual dispatch
and ordered float32 accumulation; bounded initialized receivers and vectors.
No callbacks, allocation, arbitrary dynamic type or concurrent access."""
import remaining_offsets as ro
from remaining_offsets import *
PARENT=16866418098
PARENT_SHA="3253d1f58085158ccc89e678b2bf408ac672e48310e389728aac6566587a5390"
PARENT_SUMMARY="60a00a836d432490c1f5e7e6641119f9a6cfc70d29f6690397c1b4d3a07d5d03"
INSPECTION=16867120823
INS_SHA="c6715b4c3dd00ad542cd16a201d4ac35f42c61f0e198ad83d46c39e9416b461f"
AGG=0xe266e4;ROOTS=(AGG,)
OWNER=0x1200100;VEC=0x1300100;RADOBJ=0x1400100
def read(i):
    current,defined,base,prior,rank=ro.read(i)
    rows=list(csv.DictReader(pinned(i/"frontier_r"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"frontier_r"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==169 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==5408
    assert all(ledger[v]==row for v,row in prior.items()) and set(ledger)-set(prior)==set(ro.ROOTS)
    assert summary["verified_union_count"]==30717 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert AGG in defined-base-set(ledger) and not (base|set(ledger))&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i);d=ro.derive(i)
    ev=json.loads(pinned(i/"remaining_offsets"/"remaining_offsets_evidence.json","9bc8a50f391ea51d5a0e4a9dd4c6c938f744cc20954a697ff33c0c6f4eb476c8"))
    assert not ev["rejected"] and set(ev["models"])==set(ro.ROOTS) and ev["descriptor"]==json.loads(json.dumps(d))
    data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"aggregate"/"avatar-data-offset-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==lift.SHA and ins["coverage_credit"]==0 and ins["roots"]==[AGG]
    row,=ins["bodies"];assert row["va"]==AGG
    n,={x for x,_ in symbols[AGG]};assert n==row["size"]==int(current[AGG]["symbol_extent_bytes"])==164 and text[3]<=AGG<AGG+n<=text[3]+text[5] and AGG+n<=mc.NEXT_START.get(AGG,AGG+n)
    raw=image.file_bytes(AGG,n);dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True;ii=list(dis.disasm(raw,AGG))
    rec=dict(va=AGG,size=n,name=current[AGG]["name"],aliases=sorted(a for _,a in symbols[AGG]),body_sha256=digest(raw),words=words(raw))
    assert all(rec[k]==row[k] for k in ("size","name","aliases","body_sha256")) and [[x.mnemonic,x.op_str] for x in ii]==row["asm"]
    e,=row["edges"];assert e["offset"]==160 and e["binding"]==mc.STUBS[e["target"]] and e["binding"]["symbol"]=="__stack_chk_fail" and e["binding"]["kind"]=="import_plt" and words(image.file_bytes(e["target"],16))==e["binding"]["words"]
    assert ii[13].op_str=="x22, [x0, #0x2528]" and ii[14].op_str=="x23, [x0, #0x2530]" and ii[21].op_str=="x9, [x8, #0x180]" and ii[23].mnemonic=="blr" and ii[23].op_str=="x9" and ii[26].op_str=="v8.2s, v0.2s, v8.2s"
    d["bodies"][AGG]=rec;slots={}
    for v,owner in ((NEW,"NewLegsRenderObject"),(SPRING,"SpringyLegsRenderObject"),(RAD,"RadicalRollerRidersRenderObject")):
        t=proof.tables[owner];point=t["address_point"];assert point==d["points"][v]
        q=function_slot(image,point+0x180,set(symbols));assert q and q["target_va"]==v
        slots[v]=q
    d.update(aggregate_slots=slots,excluded_canary_call=e)
    return d
def fixture(v,seed,d):
    assert v==AGG
    mode=seed//2;bias=0x40000000+((seed&1)<<32)
    v=NEW if mode%2==0 else SPRING
    sequence=((),(v,),(RAD,),(v,RAD),(RAD,v),(v,v),(RAD,RAD),(RAD,v,RAD),(v,RAD,v),(v,RAD),(RAD,v),(v,),(v,RAD,v,RAD),(RAD,),(v,RAD),(RAD,v,v))[mode]
    item=[0,0x100,0x102,0x104,0x106,0x12d6,0x6de,0x2fe,0x250,0xe43,0x110,0x112,0x114,0x116,0x2aee,0x2c2e][mode]
    typ={2:1,3:2,4:3}.get(mode,0);flag=int(mode==13);net=bool(mode&1)
    live=mode!=0;pose=3;bed=0x119;flag1=0;flag2=0;tf=0;other=0x100;bodyitem=0x101;head=0x100;hand=0x100;feet=0x100
    scale=(0.5,1.0,2.0,-0.5,-1.0,-2.0,4.0,-4.0)[mode%8]
    ltarget=SPRINGLOG if v in (SPRING,SPRINGLOG) else RAPTOR
    if v==RAD:
        other=0x13e0 if mode==1 else 0x2740 if mode==6 else 0x100
        feet=0x2c3e if mode==2 else 0x100;tf=4 if mode==3 else 0;flag2=int(mode==4);bodyitem=0xd88 if mode==5 else 0x101
        if mode==7:item=0x12d6
        if mode==8:pose=9;bed=0x118
        if mode==9:pose=9
        if mode==10:flag1=1
        typ=2 if mode==14 else 0
        if mode>=8:item=0x100+mode
    else:
        if v in (NEW,SPRING) and mode==1:item=0x23b0
        if mode==2:tf=0x40
        if mode==5:flag1=1
        if mode==6:pose=9;bed=0x118
        if mode==7:flag2=1
        if mode==8:item=0x2fe
        if mode==9:item=0x12d6
        if mode==10:item=0x1d08
        if mode==11:item=0x25b2
        if mode>=12:item=0x100+mode
        typ=0
    table=d["tables"][typ]
    lhit=mode!=3;lvalue=mode!=4;cached=not(v==SPRING and mode==12)
    lkey=(0,1,0x7ffffffd,0x80000002,0xfffffffd,17,0x80000008,0x1234)[mode%8]
    lsigned=lkey if lkey<0x80000000 else lkey-(1<<32)
    lks=[lsigned-1,lsigned,lsigned+1] if lhit else [lsigned+1,lsigned+2,lsigned+3]
    if lhit and mode%3==1:lks=[lsigned,lsigned+1,lsigned+2]
    if lhit and mode%3==2:lks=[lsigned-2,lsigned-1,lsigned]
    offset=struct.pack("<ff",mode+0.25,-mode-0.5)
    extra={};imm_expected={}
    signed=lambda x:x if x<0x80000000 else x-(1<<32)
    hit=mode not in (0,10,11,12);empty=mode==10;nullhit=mode==12
    key=signed(item)
    # Use three valid ordered nodes with a genuine header. Rotate matching
    # key between left, root and right; miss keys are distinct.
    ks=[key-2,key,key+2] if hit or nullhit else [key+1,key+2,key+3]
    if mode%3==1 and (hit or nullhit):ks=[key,key+1,key+2]
    if mode%3==2 and (hit or nullhit):ks=[key-2,key-1,key]
    if not all(-2**31<=k<2**31 for k in ks):ks=[-10,0,10];hit=False
    def packq(*x):return struct.pack("<"+"Q"*len(x),*x)
    regions={};rd=set();wr=set();events=[];used=set();slots={}
    def region(p,b):regions[p]=bytes(b)
    def read(p,o,n):rd.update(span(p+o,n))
    cache=bytearray(48);root=0 if empty else NODES[1];gs.put(cache,16,root,8);gs.put(cache,24,NODES[0] if root else CACHE+8,8);gs.put(cache,32,NODES[2] if root else CACHE+8,8);gs.put(cache,40,3 if root else 0,8);region(CACHE,cache)
    for j,p in enumerate(NODES):
        b=bytearray(48);gs.put(b,0,1 if j==1 else 0);gs.put(b,8,CACHE+8 if j==1 else NODES[1],8)
        if j==1:gs.put(b,16,NODES[0],8);gs.put(b,24,NODES[2],8)
        gs.put(b,32,ks[j]&0xffffffff);gs.put(b,40,0 if nullhit and ks[j]==key else RENDER,8);region(p,b)
    region(RENDER,packq(bias+table["point"]))
    logic=d["logic"][ltarget];st=logic["state"];b=logic["base"];tv=logic["vtable"];si=logic["si_slot"]["slot_va"]
    ob=bytearray(128);gs.put(ob,0,bias+d["points"][v],8);gs.put(ob,24,DATA if cached else 0,8);gs.put(ob,36,lkey);region(OBJ,ob)
    radob=bytearray(128);gs.put(radob,0,bias+d["points"][RAD],8);region(RADOBJ,radob)
    owner=bytearray(0x2540);gs.put(owner,0x2528,VEC,8);gs.put(owner,0x2530,VEC+8*len(sequence),8);region(OWNER,owner)
    region(VEC,packq(*(RADOBJ if q==RAD else OBJ for q in sequence),*([0]*(4-len(sequence)))))
    lo=bytearray(0x80);gs.put(lo,0,bias+tv+16,8);lo[0x68:0x70]=offset;region(LOGIC,lo)
    for j,p in enumerate(LNODES):
        lb=bytearray(48);gs.put(lb,0,1 if j==1 else 0);gs.put(lb,8,DATA+0x2778 if j==1 else LNODES[1],8)
        if j==1:gs.put(lb,16,LNODES[0],8);gs.put(lb,24,LNODES[2],8)
        gs.put(lb,32,lks[j]&0xffffffff);gs.put(lb,40,LOGIC if lvalue else 0,8);region(p,lb)
    out=bytes((seed*13+j*19)&255 for j in range(8));region(OUT,out)
    slots.update({0x1df8758:b["va"],logic["got"]:st["va"],tv+8:st["va"],st["va"]:logic["si"]+16,st["va"]+8:st["type_name_va"],st["va"]+16:b["va"],si:SI})
    extra[bias+tv]=bytes(8)
    for vv,l in d["literals"].items():extra[bias+l["addr"]]=bytes(l["bytes"])

    data=bytearray(0x2a00);gs.put(data,0x24f8,NET if net else 0,8);gs.put(data,0x1c81,flag,1);gs.put(data,0x1e11,flag1,1);gs.put(data,0x1c3e,flag2,1);gs.put(data,0x1c44,tf<<16 if v==RAD else tf);gs.put(data,0x1d38,pose,1);gs.put(data,0x1c70,bed);gs.put(data,0x2240,gs.fbits(scale))
    gs.put(data,0x2780,LNODES[1],8);gs.put(data,0x2788,LNODES[0],8);gs.put(data,0x2790,LNODES[2],8);gs.put(data,0x2798,3,8)
    nb=bytearray(0x260)
    for buf,o,active in ((data,0x28a4,not net),(nb,0x21c,net)):
        for off,val in ((2,other),(4,bodyitem),(6,item),(8,hand),(10,feet)):gs.put(buf,o+off,val if active else 0x2740,2)
    region(DATA,data);region(NET,nb)
    cg=d["cache_global"]["target"];gv=d["global_binding"]["target_va"]
    region(bias+cg,packq(CACHE));region(bias+gv,packq(APP))
    app=bytearray(0xa40);gs.put(app,0xa20,ITEMS,8);gs.put(app,0xa28,ITEMS,8);region(APP,app)
    cb=CARBUF+8*(mode%4);hb=HORSEBUF+8*((mode+1)%4)
    region(cb,struct.pack("<"+"I"*len(CARS),*CARS));region(hb,struct.pack("<"+"I"*len(HORSES),*HORSES))
    glob=bytearray(0x80)
    for at,buf,vals in ((0,cb,CARS),(0x60,hb,HORSES)):
        gs.put(glob,at,buf,8);gs.put(glob,at+8,buf+4*len(vals),8);gs.put(glob,at+16,buf+4*len(vals),8);gs.put(glob,at+24,1,1)
    region(bias+CARVA,glob)
    slots[CGOT]=cg;slots[gs.GOT]=gv
    for slot in table["slots"]:slots[slot["slot_va"]]=slot["target_va"]
    def singleton():
        events.append(GET);used.add(CGOT);read(bias+cg,0,8);return CACHE
    def lookup():
        events.append(CACHEGET)
        if item==0:return 0
        read(CACHE,16,8)
        def search():
            j=1 if root else None;candidate=None
            while j is not None:
                p=NODES[j];read(p,32,4);less=ks[j]<key;read(p,24 if less else 16,8)
                if not less:candidate=j
                j=(2 if less else 0) if j==1 else None
            if candidate is not None:
                read(NODES[candidate],32,4)
                if ks[candidate]==key:return candidate
            return None
        found=search()
        if found is not None:
            assert search()==found;read(NODES[found],40,8)
            if not nullhit:return RENDER
        events.extend([MANAGER,SAFE]);used.add(gs.GOT);read(bias+gv,0,8)
        if key>=0:read(APP,0xa20,16)
        return 0
    def list_get(which):
        va,buf,vals=(CARVA,cb,CARS) if which==CAR else (HORSEVA,hb,HORSES)
        events.append(which);read(bias+va,24,1);read(bias+va,0,16);return bias+va,buf,vals
    def vehicle():
        events.append(VEHICLE)
        for k in (CAR,HORSE):
            va,buf,vals=list_get(k);read(va,0,16)
            for j,x in enumerate(vals):
                read(buf,4*j,4)
                if item==x:return 1
            if k==CAR and 0xe43<=item<0xe52:return 1
        return int(item in FIXED)
    def predicate(which):
        events.append(which);read(DATA,0x24f8,8)
        if net:events.append(CLOTH)
        read(NET if net else DATA,0x222 if net else 0x28aa,2)
        singleton();obj=lookup()
        if which==RIDING:
            if vehicle():return 1
        else:
            events.append(SURF)
            if item in SURFS:return 1
        if obj:
            for j in ((0,1,2) if which==RIDING else (1,2)):
                read(RENDER,0,8);slot=table["slots"][j];used.add(slot["slot_va"]);events.append(slot["target_va"])
                if table["values"][j]:return 1
        if which==RIDING:
            events.append(SURF)
            if item in SURFS:return 1
        events.append(SKATE)
        if item in SKATES:return 1
        read(DATA,0x1c81,1);return flag
    def clothing(off,call=True):
        if call:events.append(CLOTHING)
        read(DATA,0x24f8,8)
        if net:events.append(CLOTH)
        read(NET if net else DATA,(0x21c if net else 0x28a4)+off,2)
    def clothread(off):read(NET if net else DATA,(0x21c if net else 0x28a4)+off,2)
    def star():
        events.append(STAR);clothing(6,False)
        if item!=0x23b0:
            clothing(6,False)
            if item!=0x23b2:return False
        read(DATA,0x1c3e,1)
        if flag2:return False
        read(DATA,0x1e11,1)
        if flag1:return False
        clothing(8,False)
        if hand==0x10a4:return False
        clothing(8,False)
        if hand==0x10c0:return False
        clothing(2,False);return other!=0x2740
    def sleep(call=True):
        if call:events.append(SLEEP)
        read(DATA,0x1d38,1)
        if pose!=9:return False
        events.append(BED);read(DATA,0x1c70,4);return bed in BEDS
    def literal(v):
        l=d["literals"][v];imm_expected.update({l["addr"]+j:x for j,x in enumerate(l["bytes"])});return bytes(l["bytes"])
    def tail():
        events.append(ltarget)
        if live:
            read(DATA,0x1e11,1)
            if flag1:return bytes(8)
            if sleep(False):return bytes(8)
            read(DATA,0x1c3e,1)
            if flag2:return bytes(8)
            if predicate(RIDING) and not predicate(SURFING):return bytes(8)
            clothing(6)
            if item in ({0xc9e,0x1b54,0x1d08,0x1ee4,0x24e2,0x2cc0}|({0x25b2} if ltarget==SPRINGLOG else set())):return bytes(8)
        read(LOGIC,0x68,8);return offset
    def wrapper():
        events.append(v)
        if not live or star():return bytes(8)
        if v==NEW:
            events.append(TRANS);read(DATA,0x1c44,4)
            if tf&0x40:return bytes(8)
            read(DATA,0x1c40,4)
        read(OBJ,24,8)
        if v==NEW:
            assert cached;read(DATA,0x1c44,1)
            if tf&0x80:return bytes(8)
        fallback=lambda:literal(NEW) if v==NEW else bytes(8)
        if not cached:return fallback()
        read(OBJ,36,4);events.append(TREE);read(DATA,0x2780,8)
        j=1;candidate=None
        while j is not None:
            p=LNODES[j];read(p,32,4);less=lks[j]<lsigned;read(p,24 if less else 16,8)
            if not less:candidate=j
            j=(2 if less else 0) if j==1 else None
        if candidate is None:return fallback()
        read(LNODES[candidate],32,4)
        if lks[candidate]!=lsigned:return fallback()
        read(LNODES[candidate],40,8)
        if not lvalue:return fallback()
        events.extend([CAST,SI]);read(LOGIC,0,8)
        used.update((0x1df8758,logic["got"],tv+8,st["va"],st["va"]+8,si))
        imm_expected.update({tv+j:0 for j in range(8)})
        return tail()
    def radical():
        events.append(RAD);initial=literal(RAD)
        if not live:return initial
        def yzero():return initial[:4]+bytes(4)
        clothing(2)
        if other==0x13e0:return yzero()
        clothread(10)
        if feet==0x2c3e:return yzero()
        read(DATA,0x1c46,1)
        if tf&4:return yzero()
        read(DATA,0x1c3e,1)
        if flag2:return yzero()
        clothread(4)
        if bodyitem==0xd88:return yzero()
        clothing(2)
        if other==0x2740:return yzero()
        if predicate(SURFING) or sleep():return yzero()
        read(DATA,0x1e11,1)
        if flag1:return yzero()
        read(DATA,0x2240,4);return initial[:4]+struct.pack("<f",-4.0/scale)
    events.append(AGG);read(OWNER,0x2528,16)
    x=y=0.0;parts=[]
    for j,q in enumerate(sequence):
        read(VEC,8*j,8);read(RADOBJ if q==RAD else OBJ,0,8)
        slot=d["aggregate_slots"][q];slots[slot["slot_va"]]=q;used.add(slot["slot_va"])
        part=radical() if q==RAD else wrapper();parts.append(list(struct.unpack("<2I",part)))
        a,b=struct.unpack("<2f",part);x=gs.fval(gs.fbits(x+a));y=gs.fval(gs.fbits(y+b))
    want=struct.pack("<2f",x,y)
    v=AGG;wr.update(span(OUT,8));args=[OWNER,DATA if live else 0,0,0,0,0,0,0,OUT]
    closure={t:rawbody(b) for t,b in d["bodies"].items() if t!=v}
    for t,b in d["bindings"].items():closure[t]=rawbody(b);slots[b["slot_va"]]=b["target_va"]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,rawbody(d["bodies"][v]),seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs={})
    assert reads==sorted(rd) and writes==sorted(wr) and not fpsr
    assert [tuple(x) for x in imm]==sorted(imm_expected.items())
    assert tls==(list(range(0x28,0x30)) if AGG in events else [])
    assert all(bytes(u.mem_read(p,len(b)))==(want if p==OUT else b) for p,b in regions.items())
    actual=struct.unpack("<2I",u.mem_read(OUT,8));assert actual==struct.unpack("<2I",want),(hex(v),seed,actual,want)
    assert [pc for pc in trace if pc in d["bodies"]]==events,(hex(v),seed,events,[pc for pc in trace if pc in d["bodies"]])
    used.update(d["bindings"][pc]["slot_va"] for pc in trace if pc in d["bindings"])
    assert slot_reads==sorted(p+j for p in used for j in range(8))
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);code={};owners={}
    for t,b in {v:rawbody(d["bodies"][v]),**closure}.items():
        for ii in dis.disasm(b,t):
            assert ii.address not in code;code[ii.address]=(ii.mnemonic,ii.op_str);owners[ii.address]=t
    indirect={0xe08988:0,0xe089a0:1,0xe089b8:2,0xe08a64:1,0xe08a7c:2}
    links=[mc.STOP];assert trace[0]==v
    dispatched=[]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        op,a=code[pc]
        if op in ("b","bl"):
            assert nxt==int(a[1:],0)
            if owners.get(nxt)!=owners[pc]:assert d["calls"].get(pc)==nxt
            if op=="bl":links.append(bias+pc+4)
        elif op=="ret":assert links and nxt+bias==links.pop()
        elif op=="br":
            rec=d["bindings"][owners[pc]];assert pc==rec["branch_va"]+12 and nxt==slots[rec["slot_va"]]
        elif op=="blr":
            if pc==AGG+92:
                assert len(dispatched)<len(sequence) and nxt==sequence[len(dispatched)];dispatched.append(nxt)
            else:assert nxt==(SI if pc==0x1776e44 else table["slots"][indirect[pc]]["target_va"])
            links.append(bias+pc+4)
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,int(a.rsplit("#",1)[1],0)) and owners.get(nxt)==owners[pc]
        else:assert nxt==pc+4 and owners.get(nxt)==owners[pc]
    assert not links and dispatched==list(sequence)
    # The independent C++ model receives the actual initialized keys/values,
    # vector contents and dynamic predicate truth table, not a native verdict.
    inp=[v,seed,int(live),int(net),item,flag,flag1,flag2,tf,pose,bed,other,bodyitem,hand,feet,gs.fbits(scale),int(lhit),int(lvalue),int(cached),int(hit),int(empty),int(nullhit),*table["values"],*struct.unpack("<2I",offset),*struct.unpack("<2I",bytes(d["literals"][NEW]["bytes"])),*struct.unpack("<2I",bytes(d["literals"][RAD]["bytes"]))]
    inp+=[len(sequence),*sequence,*([0]*(4-len(sequence)))]
    return dict(va=v,seed=seed,inputs=inp,result=list(actual),trace=trace,events=events,reads=reads,writes=writes,slot_reads=slot_reads,tls=tls,immutable=imm,dispatch=dispatched,parts=parts)
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"aggregate_offset_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"aggregate_offset_fixtures.txt").open("w") as f:
        f.write("gt403-aggregate-offset-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,d) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"aggregate_offset_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==1 and len(cases)==32 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
