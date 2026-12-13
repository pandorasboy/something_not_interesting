#!/usr/bin/env python3
"""Boost inline tagged functor assignment, move and swap closures.
Exact stored_vtable GLOB_DAT provenance, original local call bodies,
initialized empty or tagged inline storage only. No untagged manager calls,
invocation of bound member functions, object ownership, unwind or registration.
"""
import argparse,collections,hashlib,json,pathlib,struct,traceback
import iterator_copy_bulk as ib
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from scalar_state_dispose import mc,span,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

GROUP="e94b7f5dff654d1db1a28c85b21973670c20d8d19d83a2bd24c6c434dcfc513f"
EMPTY=0xa192f4
MOVE_REF=0xa19324
MOVE_SHA="01274917d50a63e521ee15c0c8d6deb3f43731930c9797972200dde811553a85"
OBJ=0x800100
SRC=0x900100
CASES=16

def digest(b):return hashlib.sha256(b).hexdigest()
def canon(v):return json.loads(json.dumps(v))
def words(b):return [f"{w:08x}" for w, in struct.iter_unpack("<I",b)]
def derive(data,rank,current):
    assert digest(data)==mc.lift.SHA and rank["elf_sha256"]==mc.lift.SHA and rank["coverage_credit"]==0
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    g=p.groups[GROUP];assert len(g["members"])==89
    raw={};models={};rows={};common={};excluded=[]
    def exact(v):
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        return dict(va=v,name=current[v]["name"],size=size,body_sha256=digest(b),words=words(b),aliases=sorted(a for _,a in symbols[v]))
    def external(v):
        b=raw[v];edges={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=v+4*i
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+len(b):continue
            assert w&0xfc000000==0x94000000
            edges[i*4]=dict(target=t,binding=mc.STUBS.get(t))
        return edges
    def binding(v,off):
        rec=external(v)[off]["binding"]
        assert rec and rec["kind"]=="defined_plt" and rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
        stub=image.file_bytes(rec["branch_va"],16);assert words(stub)==rec["words"]
        raw[rec["branch_va"]]=stub;return rec
    def indirect(v):
        return [i*4 for i,(w,) in enumerate(struct.iter_unpack("<I",raw[v])) if w&0xfffffc1f in (0xd61f0000,0xd63f0000)]
    def prove_old(r):
        q=exact(r["va"]);assert all(q[k]==r[k] for k in ("name","size","body_sha256","aliases"))
        assert external(r["va"])=={e["offset"]:dict(target=e["target"],binding=e["binding"]) for e in r["edges"]}
        return q
    def addroot(r,d):
        v=r["va"];assert v not in models
        n=current[v];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==r["name"]
        rows[v]=r;models[v]=d
    er=exact(EMPTY);assert current[EMPTY]["machine_lift"] and not external(EMPTY) and not indirect(EMPTY)
    assert er["body_sha256"]==p.deps[EMPTY]["body_sha256"]
    mr=exact(MOVE_REF);assert mr["body_sha256"]==MOVE_SHA and mr["size"]==184
    tables=collections.defaultdict(list);swaps={}
    for rr in g["members"]:
        r=prove_old(rr);v=r["va"];b=raw[v]
        assert len(b)==272 and indirect(v)==[156,252] and set(external(v))=={56,112,200,204,264,268}
        assert binding(v,56)["target_va"]==EMPTY
        w=list(struct.unpack("<68I",b))
        for off in (56,112,200,204,264,268):w[off//4]&=0xfc000000
        w[18]&=0x9f00001f;w[21]&=0xffc003ff
        assert digest(struct.pack("<68I",*w))==GROUP
        ref,=[x for x in rr["candidate_relocated_adrp_ldr_references"] if x["adrp_offset"]==72 and x["load_offset"]==84]
        aw,lw=struct.unpack_from("<I",b,72)[0],struct.unpack_from("<I",b,84)[0]
        assert aw&0x9f00001f==0x90000009 and lw&0xffc003ff==0xf9400129
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
        slot=((v+72)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        rel=rb.relocation(image,slot);assert rel and rel.kind==1025 and rel.addend==0
        sym=image.symbols[rel.symbol];assert slot==ref["slot"] and rel.symbol==ref["symbol_index"] and sym["name"]==ref["symbol"] and sym["va"]==ref["symbol_va"] and sym["section"]==ref["symbol_section"]
        assert sym["section"] not in (0,0xfff1,0xfff2) and sym["info"]&15==1 and sym["va"]%2==0 and sym["size"]>=16
        assert sym["name"].endswith("13stored_vtable") and "9assign_to" in sym["name"]
        # Exact two relocated function pointers in original stored table,
        # neither is invoked by the tagged-inline normal path.
        fields=[]
        for off in (0,8):
            tr=rb.relocation(image,sym["va"]+off)
            assert tr is not None
            target,kind=image.defined_function(tr,set(symbols))
            assert target is not None
            ts=image.symbols[tr.symbol]["name"] if tr.symbol else ""
            fields.append(dict(offset=off,target=target,binding=kind,relocation=dict(kind=tr.kind,symbol=tr.symbol,addend=tr.addend,encoding=tr.encoding),symbol=ts,aliases=sorted(n for _,n in symbols[target])))
        table=dict(slot=slot,va=sym["va"],symbol=sym["name"],size=sym["size"],relocation=dict(kind=rel.kind,symbol=rel.symbol,addend=rel.addend,encoding=rel.encoding),fields=fields)
        swaprec=binding(v,112);sv=swaprec["target_va"]
        if sv not in swaps:
            sr=prove_old(p.deps[sv]);assert sr["size"]==244 and indirect(sv)==[128,224]
            se=external(sv);assert set(se)=={60,72,84,172,176,236,240}
            rec=binding(sv,60);assert binding(sv,72)==binding(sv,84)==rec
            mv=rec["target_va"];m=exact(mv);assert m["size"]==184 and raw[mv][:152]==raw[MOVE_REF][:152] and indirect(mv)==[64,108]
            me=external(mv);assert set(me)=={152,160,168,176,180}
            assert "move_assign" in rec["symbol"] and "swap" in swaprec["symbol"]
            swaps[sv]=dict(swap=sv,move=mv,swap_body=sr,move_body=m,move_binding=rec,swap_excluded=se,move_excluded=me)
        # Match the exact assign_to stored table's owner prefix with swap's
        # mangled function0/function1 type; compare full type encoding.
        owner=swaprec["symbol"].split("4swapE")[0][3:]
        assert sym["name"].startswith("_ZZN"+owner+"9assign_to")
        tables[sv].append(table)
        c=swaps[sv];calls=[(v,56,binding(v,56)),(v,112,swaprec)]+[(sv,o,c["move_binding"]) for o in (60,72,84)]
        addroot(r,dict(kind=0,swap=sv,move=c["move"],table=table,local_calls=calls,closure=[EMPTY,sv,c["move"]],excluded_edges=external(v)))
    for sv,c in sorted(swaps.items()):
        ts=sorted(tables[sv],key=lambda t:t["va"])
        # Exercise all five actual signature-specific shared helper pairs.
        for k,r in ((1,c["swap_body"]),(2,c["move_body"])):
            v=r["va"];n=current[v]
            if n["machine_lift"] or n["semantic_model"]:continue
            calls=[(sv,o,c["move_binding"]) for o in (60,72,84)] if k==1 else []
            addroot(r,dict(kind=k,swap=sv,move=c["move"],tables=ts,local_calls=calls,closure=[c["move"]] if k==1 else []))
    assert len(swaps)==5 and len(models)>=89 and len(models)<=99
    common=dict(empty=er,signatures=[dict(c,tables=tables[v]) for v,c in sorted(swaps.items())])
    return models,rows,raw,common,excluded

def fixture(va,d,seed,raw):
    mode=seed//2;bias=0x40000000+((seed&1)<<32);kind=d["kind"]
    table=d["table"] if kind==0 else d["tables"][mode%len(d["tables"])]
    tag=bias+table["va"]+1
    other_tag=tag if kind==0 else bias+d["tables"][(mode+1)%len(d["tables"])]["va"]+1
    dest=bytearray((seed*19+i*7)&255 for i in range(32))
    src=bytearray((seed*13+i*11)&255 for i in range(32 if kind else 24))
    put(dest,0,tag if mode&1 else 0,8)
    if kind:put(src,0,other_tag if mode&2 else 0,8)
    alias=kind!=0 and mode>=6
    want=bytearray(dest);ws=bytearray(src)
    rd=set();wr=set()
    if kind==0:
        rd|=span(SRC,24)|span(OBJ,8);wr|=span(OBJ,32)
        if mode&1:rd|=span(OBJ+8,24)
        put(want,0,tag,8);want[8:]=src
    else:
        def move(dst,source,da,sa):
            # Byte-level independent effect, treating temporary storage
            # as local, never assigning synthetic payload to a real object.
            if da==sa:return
            if sa:
                rd.update(span(sa,8))
            st=int.from_bytes(source[:8],"little")
            if st:
                if sa:rd.update(span(sa+8,24));wr.update(span(sa,8))
                if da:wr.update(span(da,32))
                dst[:]=source;put(source,0,0,8)
            else:
                if da:rd.update(span(da,8))
                if int.from_bytes(dst[:8],"little"):
                    if da:wr.update(span(da,8))
                    put(dst,0,0,8)
        if not alias:
            if kind==1:
                tmp=bytearray(32)
                move(tmp,want,0,OBJ);move(want,ws,OBJ,SRC);move(ws,tmp,SRC,0)
            else:move(want,ws,OBJ,SRC)
    regions={OBJ:bytes(dest)}
    if not alias:regions[SRC]=bytes(src)
    closure={v:raw[v] for v in d["closure"]};slots={};bindings={};calls={}
    for own,off,rec in d["local_calls"]:
        at=rec["branch_va"];closure[at]=raw[at];bindings[at]=rec;slots[rec["slot_va"]]=rec["target_va"];calls[own+off]=at
    if kind==0:slots[table["slot"]]=table["va"]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[OBJ,OBJ if alias else SRC],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    assert not fpsr and not imm and tls==(list(range(0x28,0x30)) if kind in (0,1) else [])
    assert reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(OBJ,32))==want
    if not alias:assert bytes(u.mem_read(SRC,len(src)))==ws
    if kind==0:assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==OBJ
    expected_slots={r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)}
    if kind==0:expected_slots|=span(table["slot"],8)
    assert slot_reads==sorted(expected_slots)
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        own,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:assert calls[pc]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert own in bindings and pc==own+12 and nxt==slots[bindings[own]["slot_va"]]
        elif w&0xfffffc1f==0xd63f0000:raise AssertionError("untagged_manager_path")
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    assert trace.count(d["move"])==(3 if kind==0 or kind==1 and not alias else 1 if kind==2 else 0)
    vals=[va,seed,kind,int(alias),tag,other_tag,*dest,*src]
    out=[*want,*ws]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,tls=tls,slot_reads=slot_reads,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    ds,rows,raw,common,excluded=derive(data,rank,ib.latest(a.catalog));a.out.mkdir();models=[];rejected=[]
    with (a.out/"boost-inline-assignment-fixtures.txt").open("w") as f:
        f.write("gt403-boost-inline-assignment-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="BoostInlineAssignmentModel::"+("Assign","Swap","Move")[d["kind"]],descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=ib.CATALOG,inspection_artifact=tc.af.INSPECTION,coverage_credit=0,common=common,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"boost-inline-assignment-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:10]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected),kinds=dict(collections.Counter(m["descriptor"]["kind"] for m in models)))))
    assert models and len(models)+len(rejected)==len(ds)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
