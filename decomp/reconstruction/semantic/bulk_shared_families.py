#!/usr/bin/env python3
"""Bulk original make_shared RTTI deleter lookup and SmartPtr release.
Every distinct root has its own exact original extent, digest and binding.
Deleter comparison uses exact immutable type-name bytes and a bounded
synthetic strcmp; SmartPtr executes original atomic exchange and decrement
closure with null or surviving positive counts. No terminal disposal,
dynamic interposition, thread contention or general C++ RTTI ABI claims."""
import argparse,collections,csv,hashlib,json,pathlib,struct,traceback
import scale_family_evidence as sc
import scalar_state_dispose as sd
from scalar_state_dispose import mc
from type_layout import relocation
from unicorn import arm64_const as ac
CATALOG=sc.CATALOG
INSPECTION=16609809024
INSPECT_SHA="e63031d0722a6d273a569776861b7463c499bfc881aae60d4f737226c8c3e1a1"
DELETER="2fe0fad2fa19520b908e07c8c95e1a2ca59ba4858000f859129ea589142d2cd3"
SMART="2136ca18ebe4cde1704452fedabf530cc14826c4498aca34bc20db9f6ffaaae8"
TAG_SLOT=31449944
TAG_VA=25035680
COMPARE=0x936410
DECREF=0x1226754
DEC=0x122672c
EXCHANGE_SHA="01912f99dee7918d651880b31d14acefd3274511aa99ee85e235496abb257a23"
DECREF_SHA="af6f8eba3016b2dbc53b8d3b3c1ecdc3b3eddb089f312f143169fd4fe90096d9"
CASES=16
OTHER=0x900100
NAME=0xa00100
def digest(b):return hashlib.sha256(b).hexdigest()
def derive(image,text,symbols,report):
    assert report["elf_sha256"]==mc.lift.SHA and report["source_catalog_artifact"]==CATALOG and report["coverage_credit"]==0
    assert report["remaining"]==24178
    groups={g["skeleton_sha256"]:g for g in report["groups"]}
    deps={r["va"]:r for r in report["bounded_direct_dependencies"]}
    assert groups[DELETER]["count"]==211 and groups[SMART]["count"]==135
    r=relocation(image,TAG_SLOT);assert r and r.kind==1025 and r.addend==0
    sym=image.symbols[r.symbol];assert sym["name"]=="_ZTSSt19_Sp_make_shared_tag" and sym["va"]==TAG_VA and sym["section"]!=0
    tag=image.immutable(TAG_VA,sym["size"]);assert tag and tag==b"St19_Sp_make_shared_tag\0"
    proof=dict(relocation=sd.gs.asdict(r),symbol=sym,bytes=list(tag),sha256=digest(tag))
    def body(va,size,sha=None):
        assert {n for n,_ in symbols[va]}=={size} and text[3]<=va<va+size<=text[3]+text[5] and va+size<=mc.NEXT_START.get(va,va+size)
        raw=image.file_bytes(va,size);assert len(raw)==size
        if sha:assert digest(raw)==sha
        return raw
    dec_ref=body(DECREF,72,DECREF_SHA)
    dec=body(DEC,40);assert any(n=="_ZN11ubiservices6Atomic9decrementERVi" for _,n in symbols[DEC])
    dec_edge,=deps[DECREF]["edges"];assert dec_edge["offset"]==20
    b=mc.STUBS[dec_edge["target"]];assert b==dec_edge["binding"] and b["kind"]=="defined_plt" and b["target_va"]==DEC and b["symbol"]=="_ZN11ubiservices6Atomic9decrementERVi"
    def edge(raw,va,off,rec):
        w,=struct.unpack_from("<I",raw,off)
        assert w&0xfc000000==0x94000000 and va+off+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"] and rec==mc.STUBS[rec["branch_va"]]
    edge(dec_ref,DECREF,20,b)
    # Exact original decrement extent: no escaping branches, calls or
    # indirect transfer. Native replay verifies its complete observed effect.
    for i,(w,) in enumerate(struct.iter_unpack("<I",dec)):
        assert w&0x7c000000!=0x14000000 and w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
        if w==0xd65f03c0:assert 4*i==36
    rows={};descriptors={};raws={DECREF:dec_ref,DEC:dec}
    for key,kind,n in ((DELETER,0,211),(SMART,1,135)):
        g=groups[key];assert len(g["members"])==n
        for row in g["members"]:
            va=row["va"];assert va not in rows
            size=92 if kind==0 else 56
            assert row["size"]==size and row["aliases"]==sorted(name for _,name in symbols[va])
            raw=body(va,size,row["body_sha256"]);raws[va]=raw
            words=list(struct.unpack("<"+"I"*(size//4),raw));norm=words[:]
            if kind==0:
                assert row["name"].startswith("std::_Sp_counted_ptr_inplace<") and row["name"].endswith("::_M_get_deleter(std::type_info const&)")
                assert len(row["edges"])==1 and row["edges"][0]["offset"]==60
                rec=row["edges"][0]["binding"];assert rec["kind"]=="import_plt" and rec["symbol"]=="strcmp" and rec["branch_va"]==COMPARE and rec["target_va"]==0
                edge(raw,va,60,rec);norm[15]&=0xfc000000
                refs=row["candidate_relocated_adrp_ldr_references"];assert len(refs)==2
                for ref,ao,lo,reg in zip(refs,(12,48),(20,52),(9,1)):
                    assert ref["adrp_offset"]==ao and ref["load_offset"]==lo and ref["slot"]==TAG_SLOT and ref["symbol"]==sym["name"] and ref["symbol_index"]==r.symbol
                    aw,lw=words[ao//4],words[lo//4]
                    assert aw&0x9f00001f==0x90000000|reg and lw&0xffc003ff==0xf9400000|(reg<<5)|reg
                    imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
                    assert ((va+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)==TAG_SLOT
                    norm[ao//4]&=0x9f00001f;norm[lo//4]&=0xffc003ff
                d=dict(kind=kind,compare=rec,tag_slot=TAG_SLOT,tag_va=TAG_VA)
            else:
                assert row["name"].startswith("ubiservices::SmartPtr<") and row["name"].endswith("::~SmartPtr()") and not row["candidate_relocated_adrp_ldr_references"]
                assert [e["offset"] for e in row["edges"]]==[20,44]
                ex,dr=[e["binding"] for e in row["edges"]]
                assert ex["kind"]==dr["kind"]=="defined_plt" and ex["symbol"].startswith("_ZN11ubiservices6Atomic8exchange") and dr["symbol"]=="_ZN11ubiservices16RefCountedObject11decRefCountEv" and dr["target_va"]==DECREF
                target=ex["target_va"];assert deps[target]["body_sha256"]==EXCHANGE_SHA
                raws[target]=body(target,44,EXCHANGE_SHA)
                for off,rec in ((20,ex),(44,dr)):edge(raw,va,off,rec);norm[off//4]&=0xfc000000
                d=dict(kind=kind,exchange=ex,decref=dr,decrement=b,atomic_decrement_sha256=digest(dec))
            assert digest(struct.pack("<"+"I"*len(norm),*norm))==key
            descriptors[va]=d;rows[va]=row
    assert len(rows)==346
    return descriptors,raws,rows,proof
def fixture(image,va,raw,d,seed,raws,proof):
    bias=0x40000000+((seed&1)<<32);kind=d["kind"];base=sd.gs.OBJ
    obj=bytearray((i*13+seed*17)&255 for i in range(32));other=bytearray((i*7+seed*11)&255 for i in range(32))
    tag=bytes(proof["bytes"]);tag_at=bias+TAG_VA
    mode=seed//2;name=bytes([0]);name_at=0;ctrl=0
    rd=set();wr=set();slots={};closure={};bindings={};extra={};cmp=None;endpoint=None
    def stub(rec,target):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[at]=rec
    if kind==0:
        choices=(tag,tag,b"*"+tag,b"",b"A"+tag,b"z"+tag,tag[:-2]+b"X\0",b"\xff\0")
        name=choices[mode]
        if mode==3:name=b"\0"
        name_at=tag_at if mode==0 else NAME
        sd.put(other,8,name_at,8);rd|=sd.span(OTHER+8,8)
        slots[TAG_SLOT]=TAG_VA;extra[tag_at]=tag
        regions={base:bytes(obj),OTHER:bytes(other)}
        if name_at!=tag_at:regions[NAME]=name;rd|=sd.span(NAME,1)
        if name_at!=tag_at and name[:1]!=b"*":
            rec=d["compare"];endpoint=0x23000000+COMPARE;assert image.segment(endpoint,4) is None
            stub(rec,endpoint);cmp=(rec,tag_at,NAME,tag,name)
        args=[base,OTHER];out=base+16 if name_at==tag_at or (name[:1]!=b"*" and name==tag) else 0
    else:
        ctrl=OTHER if mode>=2 else 0
        count=(2,3,7,17,0x7ffffffe,0x7fffffff)[max(0,mode-2)]
        sd.put(obj,0,ctrl,8);sd.put(other,8,count)
        regions={base:bytes(obj),OTHER:bytes(other)};rd|=sd.span(base,8);wr|=sd.span(base,8)
        ex=d["exchange"];stub(ex,ex["target_va"]);closure[ex["target_va"]]=raws[ex["target_va"]]
        if ctrl:
            for rec in (d["decref"],d["decrement"]):stub(rec,rec["target_va"]);closure[rec["target_va"]]=raws[rec["target_va"]]
            rd|=sd.span(OTHER+8,4);wr|=sd.span(OTHER+8,4)
        args=[base];out=0
    expected=bytearray(obj);want_other=bytearray(other)
    if kind:
        sd.put(expected,0,0,8)
        if ctrl:sd.put(want_other,8,sd.get(other,8)-1)
    result=mc.execute(va,raw,seed,args,regions,rd,rd,wr,wr,extra,closure,slots,qargs={},deleter_compare=cmp)
    events=result[-1] if cmp else []
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result[:-1] if cmp else result
    assert fpsr==0 and not tls and not imm and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,32))==expected and bytes(u.mem_read(OTHER,32))==want_other
    if kind==0:
        assert u.reg_read(ac.UC_ARM64_REG_X0)==out and len(events)==bool(cmp)
        if cmp:assert events[0]["response"]==int(name>tag)-int(name<tag)
        if name_at==NAME:assert bytes(u.mem_read(NAME,len(name)))==name
        assert trace.count(va+60)==bool(cmp)
    else:
        assert not events and trace.count(ex["target_va"])==1 and trace.count(DECREF)==trace.count(DEC)==bool(ctrl)
        assert DECREF+60 not in trace
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    if endpoint:code[endpoint]=(endpoint,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,kind,base,ctrl,tag_at,name_at,len(tag),*tag,len(name),*name,*obj,*other]
    output=[*expected,*want_other,out]
    return vals+output,dict(seed=seed,bias=bias,kind=kind,control=ctrl,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,compare_events=events,inputs=vals,result=output,
        closure=[dict(va=v,size=len(b),sha256=digest(b),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    p=(a.catalog/"native-functions.tsv");assert digest(p.read_bytes())==sc.INVENTORY_SHA
    with p.open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    p=(a.inspection/"scale-family-evidence.json").read_bytes();assert digest(p)==INSPECT_SHA
    descriptors,raws,rows,proof=derive(image,text,symbols,json.loads(p))
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"bulk-shared-families-fixtures.txt").open("w") as f:
        f.write("gt403-bulk-shared-families-v1\n")
        for va,d in sorted(descriptors.items()):
            n=native[va];assert n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"] and n["name"]==rows[va]["name"]
            try:cases=[fixture(image,va,raws[va],d,seed,raws,proof) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(va=va,name=n["name"],reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=n["name"],size=len(raws[va]),body_sha256=digest(raws[va]),model="BulkSharedFamiliesModel::"+("SmartPtrDispose" if d["kind"] else "GetMakeSharedDeleter"),descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,tag=proof,models=models,rejected=rejected,native_cases=len(models)*CASES,domain="exact make_shared tag pointer identity, marked name rejection, bounded synthetic strcmp equality and mismatch; SmartPtr null or surviving nonterminal atomic release, no terminal dispatch, actual libc implementation, concurrent access or allocator")
    (a.out/"bulk-shared-families-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    for r in rejected[:10]:print("rejected",hex(r["va"]),r["diagnostic"])
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected),kinds=dict(collections.Counter(r["descriptor"]["kind"] for r in models)))))
    assert len(models)==346 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
