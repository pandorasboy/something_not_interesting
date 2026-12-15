#!/usr/bin/env python3
"""Actual initialized renderer cache and vehicle predicates.
Initialized nonempty car/horse vectors, signed-key cache hit/zero/missing
item (actual empty or bounded item manager), concrete original primary
vehicle/surf/skate predicates. No cache insertion, lazy initialization,
allocation, arbitrary dynamic type or concurrent access. Synthetic data only."""
import argparse,csv,json,pathlib,struct,traceback
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
import game_state as gs
from deleting_wrapper_bulk import mc,lift,ac,span,digest,words
from ordered_tree_single_erase import pinned
from type_layout import unique_defined,exact_pointer,relocation,raw as original_data,function_slot
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16863573071
PARENT_SHA="ca8cafa9b60ed157851ee4cfd6843ec97b22834030f2b1f9d3393388d096d9b8"
PARENT_SUMMARY="734af952a58ee83cb704004ae111ced39716fb4c7c68f40e562215fe6f6e35de"
INSPECTION=16863893557
INS_SHA="4ee1ddea8828274302f7806e84c9f1ad137f4c9419ae92d1b29023c692c60134"
OFFSET_SHA="0b2b904d575c357a3d3fdcedfae142d3f41763d8d1f39037b4a6728b07ab28b2"
GET=0xfe75f0;CACHEGET=0xfe76f8;CAR=0xb5144c;HORSE=0xb51c80;VEHICLE=0xb53f60;RIDING=0xe08924;SURFING=0xe08a00
MANAGER=0xb33c90;SAFE=0xb4d2b8;CLOTH=0xdba1b4;SURF=0xb54538;SKATE=0xb54398
ROOTS=(GET,CACHEGET,CAR,HORSE,VEHICLE,RIDING,SURFING)
CASES=32
CGOT=0x1df9c70;CARVA=0x1e16f60;HORSEVA=0x1e16fc0
CACHE=0x300100;APP=0x400100;DATA=0x500100;NET=0x600100;RENDER=0x700100
NODES=(0x800100,0x810100,0x820100);CARBUF=0x900100;HORSEBUF=0xa00100;ITEMS=0xb00100
CARS=(0x2fe,0x382,0x4f8,0x4fa,0x62e,0x726,0x79e,0x7ae,0x8a8,0x8ac,0x8b6,0x950,0x95a,0xbfc,0xe42,0xe52,0x1038,0x1048,0x10a6,0x1214,0x1354,0x126a,0x139e,0x145c,0x152e,0x17e0,0x18e8,0x1b46,0x1c80,0x1c82,0x1f0e,0x1cd8,0x1f52,0x234a,0x22fc,0x22fe,0x22f8,0x24d2,0x24da,0x24e2,0x25b2,0x2908,0x29e0,0x2aee)
HORSES=(0x250,0x3f4,0x3fa,0x498,0x49a,0x528,0x7ba,0x8a6,0x962,0xb34,0xba8,0xc2e,0xcb2,0x1010,0x1016,0x1236,0x1394,0x1386,0x139a,0x1cb4,0x145a,0x1796,0x1798,0x1832,0x1834,0x18c2,0x1b36,0x1bbc,0x1bea,0x1d8a,0x1dd8,0x1dda,0x1ee2,0x1f28,0x1f76,0x207a,0x20b0,0x20a4,0x21a0,0x23f8,0x2490,0x24fe,0x2752,0x27fc,0x2808,0x2908,0x2c2e,0x1d8a)
FIXED={0x1d5e,0x1d6a,0xd72,0xe70,0x1360,0x1458,0x24d2,0x25b0,0x29ac,0x1e52,0x1f3a,0x2f8,0x5d8,0x6cc,0x113c,0x113e,0x2360,0x23ae,0x23e0,0x1b54,0x1bce,0x1be8,0xb9e,0xc02,0xc9e,0x29c0,0x2a8a,0x2ba0,0x800,0x810,0xa0e,0x11b8,0x1352,0x1de6,0x1e4c,0x212e,0x226c,0xecc,0x1058}|set(range(0xe43,0xe52))|set(range(0x1011,0x1016))|set(range(0x2060,0x2067))|{0x15a8+j for j in range(39) if (0x4100444401>>j)&1}
SURFS={0x12d6,0x12d8,0x12da,0x12dc,0x1b54,0x25b0,0x2896,0x29c0,0x2d96}
SKATES={0x5d8,0x6cc,0x2282,0x22f4,0xc9e,0x137e,0x28a4,0x2a7e,0x6de,0xa0e,0x25b0,0x2896,0x18e4,0x1eee,0x2b84,0x2e80}
OWNERS=("GuardianArmorRenderObject","ClamCruiserRenderObject","CruisinCrabRenderObject","RadicalStageRenderObject")
TARGETS=((0xfd053c,0xfd057c,0xfd0574),(0x1165a18,0xfd057c,0xfd0574),(0xfd053c,0x1095f7c,0xfd0574),(0xfd053c,0xfd057c,0x11aa5d0))
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==157 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==5024
    assert summary["verified_union_count"]==30705 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED and set(ROOTS)<=defined-base-set(ledger)
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    ins=json.loads(pinned(i/"inspection"/"offset-cache-inspection.json",INS_SHA))
    offs=json.loads(pinned(i/"offsets"/"remaining-offset-inspection.json",OFFSET_SHA))
    assert all(x["elf_sha256"]==lift.SHA and x["coverage_credit"]==0 for x in (ins,offs))
    rows={r["va"]:r for r in offs["bodies"]};rows.update({r["va"]:r for r in ins["bodies"]})
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    bodies={};bindings={};calls={};active={};decoded={}
    def exact(v,require=True):
        n,={x for x,_ in symbols[v]};assert v in defined and int(current[v]["symbol_extent_bytes"])==n and 4<=n<=4096 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n);ii=list(dis.disasm(b,v));assert len(ii)*4==n
        rec=dict(va=v,size=n,name=current[v]["name"],aliases=sorted(a for _,a in symbols[v]),body_sha256=digest(b),words=words(b))
        if require:
            row=rows[v]
            assert all(rec[k]==row[k] for k in ("size","name","aliases","body_sha256"))
            assert [[x.mnemonic,x.op_str] for x in ii]==row["asm"]
        bodies[v]=rec;decoded[v]=ii
        return ii
    for v in (*ROOTS,MANAGER,SAFE,CLOTH,SURF,SKATE):exact(v)
    # Verify every exterior direct branch of inspected bodies, even when the
    # fixture excludes allocation or unwind. Only active callsites are mapped.
    allowed={GET:(),CACHEGET:(0x104,0x10c),CAR:(),HORSE:(),VEHICLE:(0x10,0x48),RIDING:(0x1c,0x30,0x38,0x48,0xa0,0xac),SURFING:(0x1c,0x30,0x38,0x48,0x88),MANAGER:(),SAFE:(),CLOTH:(),SURF:(),SKATE:()}
    for v,ii in decoded.items():
        edges=[]
        for x in ii:
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+bodies[v]["size"]:continue
            rec=mc.STUBS.get(t)
            edges.append(dict(offset=x.address-v,target=t,binding=rec))
            if x.address-v not in allowed[v]:continue
            assert rec and rec["kind"]=="defined_plt" and rec["target_va"] in bodies and words(image.file_bytes(t,16))==rec["words"] and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            bindings[t]=rec;calls[x.address]=t
        assert edges==rows[v]["edges"]
        assert {k-v for k in calls if v<=k<v+bodies[v]["size"]}==set(allowed[v])
    r=relocation(image,CGOT);assert r
    s=image.symbols[r.symbol]
    if r.kind==1027:
        assert r.symbol==0;cg=r.addend
    else:
        assert r.kind in (257,1025) and r.addend==0 and s["section"] not in (0,0xfff1,0xfff2) and s["info"]&15==1 and s["size"]>=8
        cg=s["va"];assert "AvatarRenderObjectCache" in s["name"]
    assert image.segment(cg,8) and image.segment(cg,8)[4]&2
    assert decoded[GET][3].operands[1].imm+decoded[GET][4].operands[1].mem.disp==CGOT
    gb=gs.global_binding(image);assert gb["symbol"]["name"]=="g_pApp"
    for v,va,vals,guard in ((CAR,CARVA,CARS,CARVA+24),(HORSE,HORSEVA,HORSES,HORSEVA+24)):
        ii=decoded[v]
        k=next(j for j,x in enumerate(ii) if x.mnemonic=="ldarb")
        assert ii[k-2].mnemonic=="adrp" and ii[k-1].mnemonic=="add" and ii[k-2].operands[1].imm+ii[k-1].operands[2].imm==guard
        assert ii[k+2].mnemonic=="adrp" and ii[k+3].mnemonic=="add" and ii[k+2].operands[1].imm+ii[k+3].operands[2].imm==va
        # Decode the explicit immediate initialization sequence, including
        # the repeated saved horse constant on the last push.
        vals2=[];regs={}
        for x in ii:
            if x.mnemonic=="mov" and x.op_str.startswith(("w8, #","w21, #")):regs[x.operands[0].reg]=x.operands[1].imm
            if x.mnemonic=="str" and x.op_str.endswith("[sp, #4]"):vals2.append(regs[x.operands[0].reg])
        assert tuple(vals2)==vals
        assert image.segment(va,25) and image.segment(va,25)[4]&2 and not image.overlaps_reloc(va,25)
    tables=[]
    for owner,targets in zip(OWNERS,TARGETS):
        t=proof.tables[owner];point=t["address_point"]
        assert point==t["vtable_va"]+16 and original_data(image,t["vtable_va"],8)==bytes(8)
        path=proof.path("_ZTI"+t["vtable_symbol"][4:],"_ZTI18AvatarRenderObject");assert path
        slots=[]
        for off,target in zip((0x1d0,0x210,0x208),targets):
            slot=function_slot(image,point+off,set(symbols));assert slot and slot["target_va"]==target and target in base
            if target not in bodies:
                ii=exact(target,False);assert len(ii)==2 and ii[0].mnemonic=="mov" and ii[0].op_str in ("w0, wzr","w0, #1") and ii[1].mnemonic=="ret"
            slots.append(slot)
        tables.append(dict(owner=owner,point=point,path=path,slots=slots,values=[int(decoded[t][0].op_str=="w0, #1") for t in targets]))
    assert [t["values"] for t in tables]==[[0,0,0],[1,0,0],[0,1,0],[0,0,1]]
    return dict(bodies=bodies,bindings=bindings,calls=calls,cache_global=dict(slot=CGOT,target=cg,relocation=gs.asdict(r),symbol=s),global_binding=gb,tables=tables,car_items=CARS,horse_items=HORSES)
def rawbody(b):return b"".join(int(w,16).to_bytes(4,"little") for w in b["words"])
def fixture(v,seed,d):
    mode=seed//2;bias=0x40000000+((seed&1)<<32)
    item=[0,0x100,0x102,0x104,0x106,0x12d6,0x6de,0x2fe,0x250,0xe43,0x110,0x112,0x114,0x116,0x2aee,0x2c2e][mode]
    if v in (CACHEGET,VEHICLE) and mode==14:item=0xffffffff
    if v==VEHICLE and mode==15:item=0x7fffffff
    typ={2:1,3:2,4:3}.get(mode,0);table=d["tables"][typ]
    flag=int(mode==13);net=bool(mode&1)
    signed=lambda x:x if x<0x80000000 else x-(1<<32)
    hit=mode not in (0,10,11,12);empty=mode==10;nullhit=mode==12
    if mode==14 and v==CACHEGET:hit=True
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
    data=bytearray(0x2a00);gs.put(data,0x24f8,NET if net else 0,8);gs.put(data,0x28aa,(item&0xffff) if not net else 0x23b0,2);gs.put(data,0x1c81,flag,1);region(DATA,data)
    nb=bytearray(0x260);gs.put(nb,0x222,(item&0xffff) if net else 0x23b0,2);region(NET,nb)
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
    if v==GET:want=singleton();args=[]
    elif v==CACHEGET:want=lookup();args=[CACHE,item]
    elif v in (CAR,HORSE):want=list_get(v)[0];args=[]
    elif v==VEHICLE:want=vehicle();args=[item]
    else:want=predicate(v);args=[DATA]
    closure={t:rawbody(b) for t,b in d["bodies"].items() if t!=v}
    for t,b in d["bindings"].items():closure[t]=rawbody(b);slots[b["slot_va"]]=b["target_va"]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,rawbody(d["bodies"][v]),seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert reads==sorted(rd) and writes==[] and not imm and not fpsr
    assert tls==(list(range(0x28,0x30)) if any(t in events for t in (CACHEGET,CAR,HORSE)) else [])
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items())
    actual=u.reg_read(ac.UC_ARM64_REG_X0);assert actual==want,(hex(v),seed,actual,want)
    assert [pc for pc in trace if pc in d["bodies"]]==events,(hex(v),seed,events,[pc for pc in trace if pc in d["bodies"]])
    used.update(d["bindings"][pc]["slot_va"] for pc in trace if pc in d["bindings"])
    assert slot_reads==sorted(p+j for p in used for j in range(8))
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);code={};owners={}
    for t,b in {v:rawbody(d["bodies"][v]),**closure}.items():
        for ii in dis.disasm(b,t):
            assert ii.address not in code;code[ii.address]=(ii.mnemonic,ii.op_str);owners[ii.address]=t
    indirect={0xe08988:0,0xe089a0:1,0xe089b8:2,0xe08a64:1,0xe08a7c:2}
    links=[mc.STOP];assert trace[0]==v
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
            assert nxt==table["slots"][indirect[pc]]["target_va"];links.append(bias+pc+4)
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,int(a.rsplit("#",1)[1],0)) and owners.get(nxt)==owners[pc]
        else:assert nxt==pc+4 and owners.get(nxt)==owners[pc]
    assert not links
    # The independent C++ model receives the actual initialized keys/values,
    # vector contents and dynamic predicate truth table, not a native verdict.
    inp=[v,seed,item,flag,int(net),int(empty),*(k&0xffffffff for k in ks),*(gs.get(regions[p],40,8) for p in NODES),*table["values"],CACHE,bias+CARVA,bias+HORSEVA,*CARS,*HORSES]
    return dict(va=v,seed=seed,inputs=inp,result=[actual],trace=trace,events=events,reads=reads,writes=writes,slot_reads=slot_reads,tls=tls,cache_hit=bool(item and hit),virtual_calls=sum(pc in TARGETS[typ] for pc in events))
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"offset_cache_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"offset_cache_fixtures.txt").open("w") as f:
        f.write("gt403-offset-cache-v1\n")
        for v in ROOTS:
            try:batch=[fixture(v,s,d) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch);models.append(v)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"offset_cache_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} roots, {len(cases)} native cases, {len(rejected)} rejects")
    assert len(models)==7 and len(cases)==224 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
