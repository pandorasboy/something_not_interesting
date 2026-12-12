#!/usr/bin/env python3
"""Typed Boost member invokers with actual, already verified simple game callbacks.
Synthetic initialized member-pointer buffer; exact direct defined entry or
concrete primary slot relocation. No claim about runtime registration,
nonzero this-adjustment, arbitrary callbacks, or original class lifetimes."""
import argparse,collections,hashlib,json,pathlib,re,struct,traceback
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from scalar_state_dispose import mc,ed,relocation
from vector_capacity_families import asm
sd=rb.sd
GROUP="027f2367fa5026a96c54a1cbccb2d1bded14409522fba57a35982a306a2ff5c6"
LEAF_SHA="4848850181bc5dc366f1347f945e08ed88dbe2d2d4d49c78230395fb50a97303"
BUF=0x900100
ARG=0xa00100
SIZE=2048
CASES=16
def digest(b):return hashlib.sha256(b).hexdigest()
def canonical(v):return json.loads(json.dumps(v))
def effects(ops):
    # Only the small audited callback family: constant object-field writes,
    # optional single constant register setup, and normal return.
    if not ops or ops[-1]!=["return",0,0,0,64]:return None
    regs={31:0};writes=[]
    for op in ops[:-1]:
        k=op[0]
        if k=="const":
            _,r,z,v,bits=op
            if r!=8 or z or bits!=32 or v not in (0,1):return None
            regs[r]=v
        elif k in ("store","storepair"):
            _,r,base,off,width,*rest=op
            if base or r not in regs or width not in (8,32,64):return None
            n=width//8
            writes.append([off,n,regs[r]])
            if k=="storepair":
                if len(rest)!=1 or rest[0] not in regs:return None
                writes.append([off+n,n,regs[rest[0]]])
            elif rest:return None
        else:return None
    if len(writes)>2 or any(o<8 or o+n>SIZE or o%n for o,n,v in writes):return None
    if len({i for o,n,v in writes for i in range(o,o+n)})!=sum(n for _,n,_ in writes):return None
    return writes

def derive(data,rank,native,leaf):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    p=rb.Proof(image,text,symbols,rank,native)
    table,_=ed.virt.primary_tables(image,set(symbols))
    indexed={m["va"]:m for m in leaf};assert len(indexed)==len(leaf)
    g=p.groups[GROUP];assert len(g["members"])==82 and g["size"]==28
    # Match exact owner, const qualification and single argument spelling;
    # Itanium non-template function names do not prove a return type.
    names=collections.defaultdict(list)
    for v,m in indexed.items():
        n=native.get(v)
        if not n or n["machine_lift"]!="generated" or n["defined_symbol"]!="1":continue
        match=re.fullmatch(r"(.+)::([A-Za-z_][A-Za-z_0-9]*)\((VariantList\*|Variant\*|Entity\*)\)( const)?",n["name"])
        if match:names[match[1],match[3],bool(match[4])].append((v,m,n["name"]))
    models={};raw={};rows={};excluded=[]
    for r in g["members"]:
        va=r["va"];p.new(r);b=p.exact(r);raw[va]=b
        assert len(b)==28 and digest(b)==GROUP and not r["edges"] and not r["candidate_relocated_adrp_ldr_references"]
        assert asm(b,va)==[("ldp","x9, x8, [x0, #8]"),("ldr","x2, [x0]"),("add","x0, x8, x9, asr #1"),("tbz",f"w9, #0, #0x{va+24:x}"),("ldr","x8, [x0]"),("ldr","x2, [x8, x2]"),("br","x2")]
        assert ed.virt.demangle(r["aliases"])=={a:r["name"] for a in r["aliases"]}
        q=re.search(r"boost::_mfi::(c?mf1)<void, ([^,]+), ([^>]+)>",r["name"]);assert q
        kind,owner,arg=q.groups()
        assert f"boost::_bi::value<{owner}*>" in r["name"] and r["name"].endswith(f"function_buffer&, {arg})")
        candidates=[];bad=[]
        t=table.get(owner)
        for v,m,name in sorted(names[owner,arg,kind=="cmf1"]):
            e=effects(m["ops"])
            if e is None:
                bad.append(dict(va=v,name=name,reason="outside_simple_constant_callback_domain"));continue
            size=m["size"]
            assert {s for s,_ in symbols[v]}=={size} and 4<=size<=16 and size%4==0
            assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
            target=image.file_bytes(v,size)
            assert m["aliases"]==sorted(a for _,a in symbols[v])
            assert set(ed.virt.demangle(m["aliases"]).values())=={name}
            assert m["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",target)]
            # Independently re-decode the actual original words, not just
            # the archived disassembly or the fixture's proposed effects.
            assert canonical([mc.lift.decode(w) for w, in struct.iter_unpack("<I",target)])==m["ops"]
            raw[v]=target
            slots=[] if t is None or t["rtti_evidence"]=="null_rtti" else [s for s in t["slots"].values() if s["target_va"]==v]
            for s in slots:
                assert image.defined_function(relocation(image,s["slot_va"]),set(symbols))[0]==v
            # A matching real primary slot provides the virtual fixture.
            # Otherwise a direct pointer is an explicit conditional input,
            # not evidence that the game registered this PMF representation.
            if slots:
                for s in slots:
                    candidates.append(dict(va=v,name=name,body_sha256=digest(target),words=m["words"],effects=e,virtual=True,slot=s,vtable=t["vtable_symbol"],point=t["address_point"],rtti_evidence=t["rtti_evidence"]))
            else:
                candidates.append(dict(va=v,name=name,body_sha256=digest(target),words=m["words"],effects=e,virtual=False))
        if not candidates:
            excluded.append(dict(va=va,name=r["name"],body_sha256=digest(b),reason="no_exact_typed_simple_leaf_callback",rejected_targets=bad));continue
        # Deterministic bounded fixtures exercise a virtual and direct
        # alternative where both exist, and up to eight distinct bindings.
        virtual=[c for c in candidates if c["virtual"]];direct=[c for c in candidates if not c["virtual"]]
        chosen=[]
        for i in range(max(len(virtual),len(direct))):
            if i<len(direct):chosen.append(direct[i])
            if i<len(virtual):chosen.append(virtual[i])
        models[va]=dict(owner=owner,arg=arg,const=kind=="cmf1",bindings=chosen[:8],other_proven_bindings=chosen[8:],rejected_targets=bad);rows[va]=r
    assert len(models)+len(excluded)==82
    assert models
    return models,raw,rows,excluded

def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ
    binding=d["bindings"][(seed//2)%len(d["bindings"])]
    target=binding["va"];virt=binding["virtual"];arg=ARG+8*(seed//2)
    obj=bytearray((i*13+seed*17)&255 for i in range(SIZE))
    buf=bytearray((i*11+seed*7)&255 for i in range(32))
    sd.put(buf,0,binding["slot"]["slot_offset"] if virt else bias+target,8)
    sd.put(buf,8,int(virt),8);sd.put(buf,16,base,8)
    slots={}
    if virt:
        sd.put(obj,0,bias+binding["point"],8)
        slots[binding["slot"]["slot_va"]]=target
    want=bytearray(obj)
    rd=sd.span(BUF,24)|(sd.span(base,8) if virt else set())
    wr=set()
    for off,width,value in binding["effects"]:
        sd.put(want,off,value,width);wr.update(sd.span(base+off,width))
    regions={base:bytes(obj),BUF:bytes(buf),ARG:bytes((i*3+seed)&255 for i in range(128))}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(va,raw[va],seed,[BUF,arg],regions,rd,rd,wr,wr,{}, {target:raw[target]},slots,qargs={})
    assert not imm and not tls and not fpsr and reads==sorted(rd) and writes==sorted(wr)
    assert bytes(u.mem_read(base,SIZE))==want and bytes(u.mem_read(BUF,32))==buf and bytes(u.mem_read(ARG,128))==regions[ARG]
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace==[va+o for o in ([0,4,8,12,16,20,24] if virt else [0,4,8,12,24])]+list(range(target,target+len(raw[target]),4))
    assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==base and u.reg_read(mc.ac.UC_ARM64_REG_X1)==arg and u.reg_read(mc.ac.UC_ARM64_REG_X2)==bias+target
    # The C++ side independently resolves the buffer and exact slot
    # binding, then applies the bounded concrete callback effects.
    fx=binding["effects"]
    vals=[va,seed,base,arg,bias+target,bias+binding["point"] if virt else 0,binding["slot"]["slot_offset"] if virt else 0,len(fx),*[v for e in fx for v in e],*buf,*obj]
    result=[base,arg,bias+target,*want]
    return vals+result,dict(seed=seed,bias=bias,binding=binding,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,inputs=vals,result=result)

def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    leaf=tc.af.load_json(a.leaf/"manifest.json",LEAF_SHA)
    models,raw,rows,excluded=derive(data,rank,tc.current_catalog(a.catalog),leaf)
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"boost-member-invokers-fixtures.txt").open("w") as f:
        f.write("gt403-boost-member-invokers-v1\n")
        for va,d in sorted(models.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw[va])],model="BoostMemberInvokersModel::Invoke",descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=tc.CATALOG,inspection_artifact=tc.af.INSPECTION,leaf_artifact=16325867956,coverage_credit=0,models=accepted,rejected=rejected,structural_rejections=excluded,native_cases=len(accepted)*CASES,domain=__doc__)
    (a.out/"boost-member-invokers-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected),virtual_cases=sum(e["binding"]["virtual"] for r in accepted for e in r["case_evidence"]))))
    assert len(accepted)==len(models) and accepted and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","leaf","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
