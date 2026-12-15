#!/usr/bin/env python3
"""Actual RidingBull and CloudyHorse character offset closures, including
StarFighterRenderCheck(false), original local/transmutated clothing getter,
sleep/bed predicates, hidden x8 result, plus actual base-update revalidation.
Finite normal/signed-zero inputs; initialized bounded objects, no callbacks."""
import argparse,csv,json,pathlib,struct,math,traceback
import avatar_update as au
import auto_ptr_frontier_families as baseline
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,ac,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
PARENT=16861490736
PARENT_SHA="d09421c99cb9dcdfd0ea8b324d77e166194fc1f18adc1b2a8c7fcaf8bbd1856b"
PARENT_SUMMARY="1cb9b3f970de425686a143faa1a7a4431cb000a65d18fd0f7b79ffb645c99f29"
INSPECTION=16860827524
INS_SHA="f3ff598204131ece33f5eaf7c1de190319c76f3eaf8385ee8c84baad160ca5fd"
ROOTS=au.HORSES;BASE=au.BASE;GET=au.GET;LENGTH=au.LENGTH
STAR=0xdf1d4c;CLOTH=0xdba1b4;SLEEP=0x10e3cb8;BED=0xb57f38
OBJ=0x710100;DATA=0x800100;NET=0x900100;OUT=0xa00100
BEDS={0x118,0x4e8,0x1810,0x191a,0x2350,0x261c,0x2a38}
def read(i):
    current,defined,base,rank=baseline.read(i)
    raw=pinned(i/"parent"/"verified-delta.tsv",PARENT_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"parent"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==128 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==4096
    assert summary["verified_union_count"]==30676 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert not (base|set(ledger))&baseline.EXCLUDED and set(ROOTS)<=defined-base-set(ledger)
    assert ledger[BASE]["model"]=="AvatarRenderUpdateModel::UpdateBase"
    return current,defined,base,ledger,rank
def derive(i):
    current,defined,base,ledger,rank=read(i)
    class PriorInputs:
        def __truediv__(self,k):return i/("prior187k" if k=="parent" else "avatar_inspection" if k=="inspection" else k)
    av=au.derive(PriorInputs())
    data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data)
    ins=json.loads(pinned(i/"inspection"/"horse-offset-inspection.json",INS_SHA))
    assert ins["elf_sha256"]==lift.SHA and ins["coverage_credit"]==0 and set(ins["roots"])==set(ROOTS)
    rows={r["va"]:r for r in ins["bodies"]};assert set(rows)==set(ROOTS)|{STAR,CLOTH,SLEEP,BED}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    bodies={v:av["bodies"][v] for v in (BASE,GET,LENGTH)};bindings={};calls={}
    rec=av["bindings"][av["calls"][BASE+88]];bindings[rec["branch_va"]]=rec;calls[BASE+88]=rec["branch_va"]
    for v,row in rows.items():
        n,={x for x,_ in symbols[v]};assert v in defined and n==row["size"]==int(current[v]["symbol_extent_bytes"]) and n%4==0 and text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n)
        assert current[v]["name"]==row["name"] and row["aliases"]==sorted(a for _,a in symbols[v]) and digest(b)==row["body_sha256"]
        ii=list(dis.disasm(b,v));assert len(ii)*4==n and [[x.mnemonic,x.op_str] for x in ii]==row["asm"]
        es=[]
        for x in ii:
            assert x.mnemonic not in ("br","blr","adr","adrp","mrs")
            if x.mnemonic not in ("b","bl"):continue
            t=x.operands[0].imm
            if v<=t<v+n:continue
            rec=mc.STUBS[t]
            assert rec["kind"]=="defined_plt" and rec["target_va"] in rows and words(image.file_bytes(t,16))==rec["words"] and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            es.append(dict(offset=x.address-v,target=t,binding=rec));bindings[t]=rec;calls[x.address]=t
        assert es==row["edges"]
        if v in ROOTS:
            assert n==108 and [e["offset"] for e in es]==[32,72] and [e["binding"]["target_va"] for e in es]==[STAR,SLEEP]
            assert av["tables"][v]["slots"][0x180]["body"]["body_sha256"]==row["body_sha256"]
        else:assert v in base
        bodies[v]=dict(va=v,size=n,name=row["name"],aliases=row["aliases"],body_sha256=row["body_sha256"],words=words(b))
    assert rows[STAR]["size"]==280 and [e["offset"] for e in rows[STAR]["edges"]]==[28,68,164,204,244] and all(e["binding"]["target_va"]==CLOTH for e in rows[STAR]["edges"])
    assert rows[SLEEP]["size"]==32 and len(rows[SLEEP]["edges"])==1 and rows[SLEEP]["edges"][0]["offset"]==20 and rows[SLEEP]["edges"][0]["binding"]["target_va"]==BED
    assert rows[CLOTH]["asm"]==[["add","x0, x0, #0x21c"],["ret",""]] and not rows[BED]["edges"]
    return dict(bodies=bodies,bindings=bindings,calls=calls,tables={v:av["tables"][v] for v in ROOTS})
def fixture(v,seed,d):
    mode=(seed//2)%16;bias=0x40000000+((seed&1)<<32);horse=ROOTS[seed//32] if v==BASE else v
    live=mode!=0;ptr=DATA if live else 0
    net=mode in (4,5,8,13,14);netptr=NET if net else 0
    item=0x23b0 if mode in (2,4,7,9,13) else 0x23b2 if mode in (3,8) else 0x100
    hand=0x10a4 if mode==7 else 0x10c0 if mode==8 else 0x1234
    other=0x2740 if mode==9 else 0x5678
    flag=1 if mode in (5,) else 0;flag2=1 if mode in (6,13) else 0
    pose=9 if mode in (10,11,12,14,15) else 3
    bed={10:0x118,11:0x119,12:0x261c,14:0x2a38,15:0x1919}.get(mode,0x2350)
    scale=[(1.0,1.0),(-2.0,0.0),(0.5,-0.5),(-0.0,2.0),(3.0,1.5),(1.0,-2.0),(-1.0,0.25),(2.0,-0.0)][mode%8]
    accum=(au.f32(mode-4.25),au.f32(8.5-mode))
    obj=bytearray((seed*19+j*7)&255 for j in range(128));data=bytearray((seed*11+j*13)&255 for j in range(0x2a00));netbuf=bytearray((seed*7+j*3)&255 for j in range(0x260));out=bytes((seed*13+j*19)&255 for j in range(8))
    struct.pack_into("<Q",obj,0,bias+d["tables"][horse]["point"]);struct.pack_into("<Q",obj,24,ptr)
    struct.pack_into("<Q",data,0x24f8,netptr);data[0x1e11]=flag;data[0x1c3e]=flag2;data[0x1d38]=pose;struct.pack_into("<I",data,0x1c70,bed)
    struct.pack_into("<ff",data,0x223c,*scale);struct.pack_into("<ff",data,0x1c68,*accum)
    # Both clothing locations are initialized with different values, proving
    # selection rather than accidental agreement of the two sources.
    for buf,o,active in ((data,0x28a4,not net),(netbuf,0x21c,net)):
        struct.pack_into("<H",buf,o+2,other if active else 0x2740)
        struct.pack_into("<H",buf,o+6,item if active else 0x23b0)
        struct.pack_into("<H",buf,o+8,hand if active else 0x10a4)
    rd=set();wr=set();events=[];star=False;offset=0.0
    def clothing(off):
        rd.update(span(DATA+0x24f8,8))
        if net:events.append(CLOTH)
        rd.update(span((NET+0x21c if net else DATA+0x28a4)+off,2))
    def star_predicate():
        events.append(STAR);clothing(6)
        if item!=0x23b0:
            clothing(6)
            if item!=0x23b2:return False
        rd.update(span(DATA+0x1c3e,1))
        if flag2&1:return False
        rd.update(span(DATA+0x1e11,1))
        if flag:return False
        clothing(8)
        if hand==0x10a4:return False
        clothing(8)
        if hand==0x10c0:return False
        clothing(2)
        return other!=0x2740
    def horse_value():
        events.append(horse);negative=-4.0 if horse==ROOTS[0] else -7.0
        if not live:return negative
        if star_predicate():return 0.0
        rd.update(span(DATA+0x1e11,1))
        if flag:return 0.0
        rd.update(span(DATA+0x1c3e,1))
        if flag2&1:return 0.0
        events.append(SLEEP);rd.update(span(DATA+0x1d38,1))
        if pose!=9:return negative
        events.append(BED);rd.update(span(DATA+0x1c70,4))
        return 0.0 if bed in BEDS else negative
    wanted=bytearray(data);wantout=out
    slots={};closure={};binds={};calls={}
    for q,b in d["bodies"].items():
        if q!=v:closure[q]=b"".join(int(w,16).to_bytes(4,"little") for w in b["words"])
    for q,rec in d["bindings"].items():
        closure[q]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];binds[q]=rec
    calls.update(d["calls"])
    if v==BASE:
        events.append(BASE);rd.update(span(OBJ+24,8))
        if live:
            events.append(GET);rd.update(span(OBJ,8));offset=horse_value()
            t=d["tables"][horse]["slots"]
            for off in (0x178,0x180):slots[t[off]["slot"]]=t[off]["target"]
            events.append(LENGTH);rd.update(span(DATA+0x223c,8));x=au.f32(0.0*scale[0]);y=au.f32(offset*scale[1])
            length=au.f32(math.sqrt(au.f32(au.f32(x*x)+au.f32(y*y))))
            if length>0:
                rd.update(span(DATA+0x1c68,8));wr.update(span(DATA+0x1c68,8));struct.pack_into("<ff",wanted,0x1c68,au.f32(x+accum[0]),au.f32(y+accum[1]))
        args=[OBJ]
    else:
        offset=horse_value();wantout=struct.pack("<ff",0.0,offset);wr.update(span(OUT,8));args=[OBJ,ptr,0,0,0,0,0,0,OUT]
    raw=b"".join(int(w,16).to_bytes(4,"little") for w in d["bodies"][v]["words"])
    regions={OBJ:bytes(obj),DATA:bytes(data),NET:bytes(netbuf),OUT:out}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw,seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not imm and tls==(list(range(0x28,0x30)) if v==BASE else [])
    assert reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(OBJ,len(obj)))==obj and bytes(u.mem_read(DATA,len(data)))==wanted and bytes(u.mem_read(NET,len(netbuf)))==netbuf and bytes(u.mem_read(OUT,8))==wantout
    assert [pc for pc in trace if pc in d["bodies"]]==events,(hex(v),seed,events,[pc for pc in trace if pc in d["bodies"]])
    assert BASE+152 not in trace and LENGTH+36 not in trace
    seen_slots={binds[pc]["slot_va"] for pc in trace if pc in binds}
    if v==BASE and live:seen_slots.update(d["tables"][horse]["slots"][off]["slot"] for off in (0x178,0x180))
    assert slot_reads==sorted(a+j for a in seen_slots for j in range(8))
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);code={};owners={}
    for q,b in {v:raw,**closure}.items():
        for ii in dis.disasm(b,q):
            assert ii.address not in code;code[ii.address]=(ii.mnemonic,ii.op_str);owners[ii.address]=q
    links=[mc.STOP];assert trace[0]==v
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        op,a=code[pc]
        if op in ("b","bl"):
            assert nxt==int(a[1:],0)
            if owners.get(nxt)!=owners[pc]:assert calls.get(pc)==nxt
            if op=="bl":links.append(bias+pc+4)
        elif op=="ret":assert links and nxt+bias==links.pop()
        elif op=="br":
            if owners[pc] in binds:
                rec=binds[owners[pc]];assert pc==rec["branch_va"]+12 and nxt==slots[rec["slot_va"]]
            else:assert pc==GET+16 and nxt==horse
        elif op=="blr":assert pc==BASE+56 and nxt==GET;links.append(bias+pc+4)
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,int(a.rsplit("#",1)[1],0)) and owners.get(nxt)==owners[pc]
        else:assert nxt==pc+4 and owners.get(nxt)==owners[pc]
    assert not links
    inp=[v,seed,horse,int(live),int(net),item,hand,other,flag,flag2,pose,bed,*map(au.bits,scale),*map(au.bits,accum),*struct.unpack("<II",out)]
    result=[*struct.unpack("<II",u.mem_read(DATA+0x1c68,8)),*struct.unpack("<II",u.mem_read(OUT,8)),len(events),*events]
    return dict(va=v,seed=seed,inputs=inp,result=result,events=events,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,tls_reads=tls,fpsr=fpsr)
def generate(a):
    a.out.mkdir()
    try:d=derive(a.inputs)
    except Exception:
        (a.out/"horse_offset_structural_failure.txt").write_text(traceback.format_exc());raise
    cases=[];models=[];rejected=[]
    with (a.out/"horse_offset_fixtures.txt").open("w") as f:
        f.write("gt403-horse-offset-v1\n")
        for v in (*ROOTS,BASE):
            try:batch=[fixture(v,s,d) for s in range(64 if v==BASE else 32)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
            cases.extend(batch)
            if v!=BASE:models.append(v)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_inspection_artifact=INSPECTION,models=models,revalidated_roots=[BASE] if len(cases)==128 else [],descriptor=d,cases=cases,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"horse_offset_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(f"{len(models)} new roots, {len(cases)} native cases including base revalidation, {len(rejected)} rejects")
    assert len(models)==2 and len(cases)==128 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);generate(p.parse_args())
