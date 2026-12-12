#!/usr/bin/env python3
"""Exact scalar vptr-store destructor and embedded disposal contracts.

Recover only the previously rejected nine/thirteen-word scalar bodies,
including both null and non-null owned-pointer paths. The original
delete wrapper and relocation-backed PLT run; free is an explicit synthetic
boundary on disjoint initialized storage. No lifetime/allocator claim.
"""
import argparse,collections,csv,hashlib,json,pathlib,struct,sys,traceback
import game_state as gs
import matrix_closure as mc
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
import embedded_dispose as ed
from type_layout import exact_pointer,unique_defined,relocation
CASES=32
CATALOG=16598779232
PREVIOUS=16597883914
REJECT_SHA="6c2be7410e768153c260afe68f7dccfbb30f5295dc5e8f84a6e638d9d1d3e000"
DELETE=0x1776dc8
DELETE_SHA="3a2e81e9d9dc3fbd523458c96e4230c579e483b49f13fdcc0abaaaaca0bcffab"
PAYLOAD=0x900100
OBJ_SIZE=0x100
span,put,get=gs.span,gs.put,gs.get
def derive(image,text,symbols,prior):
    tables,stats=ed.virt.primary_tables(image,set(symbols))
    vt=unique_defined(image,"_ZTV")
    out={};excluded=[]
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    def body(va):
        size,={s for s,_ in symbols[va]}
        assert 4<=size<=64 and size%4==0 and va+size<=next_start.get(va,va+size)
        assert text[3]<=va<va+size<=text[3]+text[5]
        raw=image.file_bytes(va,size)
        return list(struct.unpack("<"+"I"*(size//4),raw))
    def load(w,rt,rn):
        assert w&0xffc003ff==0xf9400000|(rn<<5)|rt
        return ((w>>10)&4095)*8
    def store(w,rt,rn):
        assert w&0xffc003ff==0xf9000000|(rn<<5)|rt
        return ((w>>10)&4095)*8
    def address(va,w,ldr):
        assert w&0x9f00001f==0x90000009
        imm=mc.lift.sign_value((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)
        return (va&~4095)+(imm<<12)+load(ldr,9,9)
    def got(va):
        proof=exact_pointer(image,va,vt)
        assert proof is not None and proof["symbol"] in vt and proof["binding"]!="external_symbol_identity"
        symbol=vt[proof["symbol"]]
        assert symbol["size"]>=24 and image.file_bytes(symbol["va"],8)==bytes(8)
        assert not image.overlaps_reloc(symbol["va"],8)
        return dict(got=va,table_va=symbol["va"],address_point=symbol["va"]+16,relocation=proof)
    for rec in prior:
        if rec["reason"]!="target_not_register_only_return":continue
        root,target=rec["va"],rec["target"]
        ws=body(target);assert [f"{w:08x}" for w in ws]==rec["words"]
        if len(ws) not in (9,13):
            excluded.append(dict(va=root,target=target,reason="outside_scalar_nine_thirteen_word_body"));continue
        wrapper=body(root);assert wrapper==[0xf8410c08,0xf9400101,0xd61f0020]
        name=rec["name"];owner=ed.embedded_owner(name);t=tables[owner];ctrl=tables[name[:-len(ed.SUFFIX)]]
        assert any(s["target_va"]==root for s in ctrl["slots"].values())
        slot=t["slots"][0];assert t["rtti_evidence"]!="null_rtti" and slot["target_va"]==target
        rel=relocation(image,slot["slot_va"]);assert image.defined_function(rel,set(symbols))[0]==target
        aliases=ed.virt.demangle([n for _,n in symbols[target]])
        assert any(n.startswith(owner+"::~"+owner.split("::")[-1]+"(") for n in aliases.values())
        if len(ws)==9:
            assert ws[0]==0xaa0003e8 and ws[4]==0x91004129
            field=load(ws[2],0,8);assert store(ws[5],9,8)==0
            stores=[dict(offset=0,**got(address(target+4,ws[1],ws[3])))]
        else:
            assert ws[2]==0xaa0003e8 and ws[4]==ws[8]==0x91004129
            field=load(ws[3],0,8);assert store(ws[5],9,8)==0
            second=store(ws[9],9,8);assert second>0
            stores=[dict(offset=0,**got(address(target,ws[0],ws[1]))),
                    dict(offset=second,**got(address(target+24,ws[6],ws[7])))]
        assert stores[0]["table_va"]==t["vtable_va"]
        assert ws[-3]==0xb4000040 and ws[-1]==0xd65f03c0 and ws[-2]&0xfc000000==0x14000000
        tail=target+4*(len(ws)-2);assert tail+4*mc.lift.sign_value(ws[-2]&0x3ffffff,26)==0x96c880
        assert 0<field<=OBJ_SIZE-24 and field%8==0 and all(s["offset"]+24<=OBJ_SIZE and s["offset"]!=field for s in stores)
        assert len({s["got"] for s in stores})==len(stores)
        d=dict(dispose=root,destructor=target,owner=owner,control_vtable=ctrl["vtable_symbol"],control_slots=[s for s in ctrl["slots"].values() if s["target_va"]==root],
               vtable=t["vtable_symbol"],address_point=t["address_point"],slot=slot,field=field,stores=stores,tail=tail,
               destructor_words=rec["words"],dispose_words=[f"{w:08x}" for w in wrapper])
        assert not {root,target}&set(out)
        for v,kind in ((root,1),(target,0)):out[v]=dict(d,kind=kind)
    assert len(out)==50 and len(excluded)==1
    return out,excluded
def fixture(image,root,raw,d,seed):
    kind=d["kind"];bias=0x40000000+((seed&1)<<32)
    base=gs.OBJ+16;ptr=PAYLOAD+0x1000*(seed//4) if seed//2%2 else 0
    obj=bytearray((i*13+seed*17)&255 for i in range(OBJ_SIZE))
    put(obj,16,bias+d["address_point"],8);put(obj,16+d["field"],ptr,8)
    regions={gs.OBJ:bytes(obj)};expected=bytearray(obj)
    if ptr:regions[ptr]=bytes((i*7+seed)&255 for i in range(32))
    rd=span(base+d["field"],8);wr=set()
    closure={};slots={};bindings={};endpoints={};plan=[]
    for s in d["stores"]:
        slots[s["got"]]=s["table_va"]
        put(expected,16+s["offset"],bias+s["address_point"],8);wr|=span(base+s["offset"],8)
    if kind:
        rd|=span(base,8);slots[d["slot"]["slot_va"]]=d["destructor"]
        closure[d["destructor"]]=bytes.fromhex("".join(struct.pack("<I",int(w,16)).hex() for w in d["destructor_words"]))
        assert closure[d["destructor"]]==image.file_bytes(d["destructor"],len(closure[d["destructor"]]))
    if ptr:
        for plt,target,sym,external in ((0x96c880,DELETE,"_ZdlPv",False),(0x94dac0,0x21000000+0x94dac0,"free",True)):
            rec=mc.STUBS[plt];assert rec["kind"]==("import_plt" if external else "defined_plt")
            assert rec["target_va"]==(0 if external else target) and rec["symbol"]==sym
            closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
            slots[rec["slot_va"]]=target;bindings[plt]=rec
            if external:assert image.segment(target,4) is None;endpoints[target]=rec
        assert {n for n,_ in mc.IMAGE_SYMBOLS[1][DELETE]}=={4}
        closure[DELETE]=image.file_bytes(DELETE,4);assert hashlib.sha256(closure[DELETE]).hexdigest()==DELETE_SHA
        plan=[(DELETE,DELETE,0x94dac0,mc.STOP-bias,ptr,None)]
    result=mc.execute(root,raw,seed,[gs.OBJ if kind else base],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan) if ptr else None)
    events=result[-1] if ptr else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if ptr else result
    assert fpsr==0 and not imm and not tls and len(events)==bool(ptr)
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(gs.OBJ,OBJ_SIZE))==expected
    if ptr:assert bytes(u.mem_read(ptr,32))==regions[ptr] and events[0]["symbol"]=="free" and events[0]["argument"]==ptr
    assert trace.count(d["destructor"])==1 and trace.count(d["tail"])==bool(ptr)
    assert trace.count(d["tail"]+4)==int(not ptr)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:
            if kind and pc==root+8:assert nxt==d["destructor"] and w==0xd61f0020
            else:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    # The independently compiled field model sees only the descriptor,
    # initialized byte storage, and expected free argument, not trace ops.
    vals=[root,seed,kind,d["field"],len(d["stores"]),*[v for s in d["stores"] for v in (s["offset"],bias+s["address_point"])],*obj]
    out=[*expected,ptr]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,
        bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def setup(data):
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    return image,text,symbols
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image,text,symbols=setup(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text());assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23834
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    prior=(a.previous/"structural-rejections.json").read_bytes();assert hashlib.sha256(prior).hexdigest()==REJECT_SHA
    descriptors,excluded=derive(image,text,symbols,json.loads(prior))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"scalar-state-dispose-fixtures.txt").open("w") as f:
        f.write("gt403-scalar-state-dispose-v1\n")
        for root,d in sorted(descriptors.items()):
            n=native[root];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            words=d["dispose_words" if d["kind"] else "destructor_words"];size=4*len(words)
            raw=image.file_bytes(root,size);assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==words
            try:cases=[fixture(image,root,raw,d,seed) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=root,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=root,name=n["name"],size=size,words=words,body_sha256=hashlib.sha256(raw).hexdigest(),
                model="ScalarStateDisposeModel::"+("DisposeEmbedded_" if d["kind"] else "DestroyState_")+f"{root:x}",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,previous_artifact=PREVIOUS,excluded=excluded,
        models=models,rejected=rejected,native_cases=len(models)*CASES,
        domain="scalar vptr stores and explicit null or nonnull owned-pointer delete/free path; bounded initialized embedded/standalone storage, no allocator, control block lifetime or arbitrary destructor")
    (a.out/"scalar-state-dispose-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],excluded=excluded,rejected=len(rejected))))
    assert len(models)==50 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
