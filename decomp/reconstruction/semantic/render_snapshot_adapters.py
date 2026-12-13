#!/usr/bin/env python3
"""Read-only render classification and preallocated pointer append.
Synthetic initialized snapshots only; no live game, ownership, allocations,
renderer execution, network activity or capacity-growth semantics."""
import argparse,csv,json,pathlib,struct
from iterator_predicate_search import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,digest,pinned,span,
    CATALOG,SUMMARY_SHA,INVENTORY_SHA)
from scalar_state_dispose import mc

ROOTS={0xdf1d4c:0,0xde5d04:1}
GET=0xdba1b4
GAME_SHA="eb55d85c7b3a4955491c6de40cc7026302182373476bd12e1dbcaed23f53515f"
OBJ=0x800100
NET=0x900100
DATA=0xa00100
VALUE=0xb00100
CASES=64

def store(b,off,value,width=8):
    assert 0<=off<=len(b)-width and 0<=value<1<<(width*8)
    b[off:off+width]=value.to_bytes(width,"little")

def derive(data,current,game):
    assert digest(data)==lift.SHA==game["elf_sha256"] and game["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in game["bodies"]}
    def exact(v):
        r=saved[v];size=r["size"]
        assert {n for n,_ in symbols[v]}=={size} and 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=current[v]["name"],size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases","words")) and not r["indirect"]
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    out={}
    for root,kind in ROOTS.items():
        row=current[root];assert row["defined_symbol"]=="1" and not row["machine_lift"] and not row["semantic_model"]
        b=exact(root)
        assert b["size"]==(260 if kind else 280)
        es={e["offset"]:e for e in saved[root]["edges"]}
        assert set(es)==({148,196,216,256} if kind else {28,68,164,204,244})
        calls={};bindings={};excluded=[]
        bodies=[b]
        if not kind:
            helper=exact(GET);assert helper["words"]==["91087000","d65f03c0"]
            assert current[GET]["semantic_model"]=="CoreReadModel::address" and not saved[GET]["edges"]
            bodies.append(helper)
        for i,word in enumerate(b["words"]):
            w=int(word,16);off=4*i;pc=root+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if root<=t<root+b["size"]:continue
            e=es[off];assert e["target"]==t
            if kind and off==256:
                assert t==0x17c00e8 and e["binding"] is None and t not in symbols
                assert current[t]["defined_symbol"]=="0" and current[t]["name"]=="FUN_018c00e8"
                assert text[3]<=t<t+4<=text[3]+text[5]
                excluded.append(dict(owner=root,offset=off,target=t,defined_dynamic=False,name=current[t]["name"]));continue
            rec=stubs[t];assert rec==e["binding"]
            assert image.file_bytes(t,16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            if kind:
                assert rec["symbol"]=={148:"_Znwm",196:"memmove",216:"_ZdlPv"}[off]
                excluded.append(dict(owner=root,offset=off,binding=rec))
            else:
                assert rec["kind"]=="defined_plt" and rec["target_va"]==GET
                assert rec["symbol"] in [a for _,a in symbols[GET]]
                calls[pc]=t;bindings[t]=rec
        assert len(excluded)==(4 if kind else 0)
        out[root]=dict(root=root,kind=kind,bodies=bodies,bindings=list(bindings.values()),
            calls=sorted(calls.items()),excluded=excluded)
    return out

def replay(d,seed):
    root=d["root"];kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    rd=set();wr=set();result=0
    if not kind:
        # Cases exercise both source locations and both matching first IDs,
        # missing first ID, disabled/transformed fields, conditional flag,
        # each independently rejected secondary ID, and positive cases.
        present=seed&1
        check=int(bool(mode&1))
        case=mode//2
        head,body,face,flags,sleep,gate=0x23b0,0x1234,0x5678,0,0,1
        if case==1:head=0x23b2
        if case==2:head=0
        if case==3:flags=1
        if case==4:sleep=2
        if case==5:gate=0
        if case==6:body=0x10a4
        if case==7:body=0x10c0
        if case==8:face=0x2740
        if case==9:head=0x23b2;flags=3
        if case==10:head=0x23b2;gate=0
        if case==11:head=0x23b2;body=0x10a4
        if case==12:head=0x23b2;face=0x2740
        if case==13:head=0x23af
        if case==14:flags=0xfe
        if case==15:gate=255
        obj=bytearray((seed*19+i*7)&255 for i in range(0x2940));net=bytearray((seed*11+i*23)&255 for i in range(0x300))
        store(obj,0x24f8,NET if present else 0)
        store(obj,0x1c3e,flags,1);store(obj,0x1e11,sleep,1);store(obj,0x2930,gate,1)
        for buf,off,flip in ((obj,0x28a4,present),(net,0x21c,not present)):
            for idx,value in ((6,head),(8,body),(2,face)):store(buf,off+idx,0x7ffe if flip else value,2)
        regions={OBJ:bytes(obj),NET:bytes(net)}
        base=(NET+0x21c) if present else (OBJ+0x28a4);calls_count=0
        def clothing(off):
            nonlocal calls_count
            rd.update(span(OBJ+0x24f8,8));rd.update(span(base+off,2))
            if present:calls_count+=1
            return {6:head,8:body,2:face}[off]
        if clothing(6)==0x23b0 or clothing(6)==0x23b2:
            rd.update(span(OBJ+0x1c3e,1))
            if not flags&1:
                rd.update(span(OBJ+0x1e11,1))
                if not sleep:
                    gate_ok=True
                    if check:
                        rd.update(span(OBJ+0x2930,1));gate_ok=bool(gate)
                    if gate_ok and clothing(8)!=0x10a4 and clothing(8)!=0x10c0:
                        result=int(clothing(2)!=0x2740)
        expected=regions;args=[OBJ,check]
        inputs=[root,seed,kind,present,check,head,body,face,flags,sleep,gate]
    else:
        count=mode%8;capacity=count+1+(mode//8)
        pointer=(0,0x12340000,0x10000000000,0xffffffffffffffff)[mode//8]
        initial=[((seed+1)*0x1020304050607+i*0x314159265)&((1<<64)-1) for i in range(12)]
        obj=struct.pack("<3Q",DATA,DATA+count*8,DATA+capacity*8)
        payload=struct.pack("<12Q",*initial);src=struct.pack("<Q",pointer)
        regions={OBJ:obj,DATA:payload,VALUE:src}
        new=initial[:];new[count]=pointer
        expected={OBJ:struct.pack("<3Q",DATA,DATA+8*(count+1),DATA+8*capacity),DATA:struct.pack("<12Q",*new),VALUE:src}
        rd=span(OBJ+8,16)|span(VALUE,8);wr=span(OBJ+8,8)|span(DATA+count*8,8)
        args=[OBJ,VALUE]
        inputs=[root,seed,kind,count,capacity,pointer,*initial]
    raw={b["va"]:b"".join(int(w,16).to_bytes(4,"little") for w in b["words"]) for b in d["bodies"]}
    closure={v:b for v,b in raw.items() if v!=root};bindings={r["branch_va"]:r for r in d["bindings"]};calls=dict(d["calls"]);slots={}
    for v,r in bindings.items():
        closure[v]=b"".join(int(w,16).to_bytes(4,"little") for w in r["words"]);slots[r["slot_va"]]=r["target_va"]
    u,trace,fpsr,reads,writes,im,tls,slot_reads=mc.execute(root,raw[root],seed,args,regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert reads==sorted(rd) and writes==sorted(wr) and not tls and not im and not fpsr
    assert not set(trace)&{e["owner"]+e["offset"] for e in d["excluded"]}
    assert slot_reads==sorted({r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)})
    code={i.address:(v,i.mnemonic,i.op_str) for v,b in {root:raw[root],**closure}.items() for i in Cs(CS_ARCH_ARM64,CS_MODE_ARM).disasm(b,v)}
    returns=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,op,ops=code[pc]
        if op in ("b","bl"):
            assert nxt==int(ops[1:],0)
            if op=="bl":assert calls[pc]==nxt;returns.append(bias+pc+4)
        elif op=="ret":assert returns and nxt+bias==returns.pop()
        elif op=="br":assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert nxt in (pc+4,int(ops.rsplit("#",1)[1],0))
        else:assert nxt==pc+4
    assert not returns
    assert all(bytes(u.mem_read(p,len(b)))==expected[p] for p,b in regions.items())
    if not kind:
        assert trace.count(GET)==calls_count
        actual=u.reg_read(mc.ac.UC_ARM64_REG_X0);assert actual==result
        output=[actual,calls_count]
    else:
        output=list(struct.unpack("<3Q",bytes(u.mem_read(OBJ,24))))+list(struct.unpack("<12Q",bytes(u.mem_read(DATA,96))))
    return dict(va=root,seed=seed,inputs=inputs,result=output,reads=reads,writes=writes,slot_reads=slot_reads,trace=trace)

def generate(a):
    data=a.elf.read_bytes()
    game=json.loads(pinned(a.inspection,GAME_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29126
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models=derive(data,native,game);a.out.mkdir();cases=[]
    with (a.out/"render_snapshot_adapters_fixtures.txt").open("w") as f:
        f.write("gt403-render-snapshot-adapters-v1\n")
        for root,d in sorted(models.items()):
            for seed in range(CASES):
                e=replay(d,seed);cases.append(e);print(*(f"{v:x}" for v in e["inputs"]+e["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16660023881,models=list(models.values()),
        cases=cases,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"render_snapshot_adapters_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    print(f"{len(models)} roots, {len(cases)} native cases, pending compiled comparison")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
