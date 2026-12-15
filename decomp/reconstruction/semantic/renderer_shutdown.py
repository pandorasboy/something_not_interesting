#!/usr/bin/env python3
"""Candidate Frontier188aj: exact renderer shutdown roots, initialized bounded
four-record particle data, active and matching-token guard, original InitVars.
No null data, lazy initialization, allocation, GPU or lifetime claim.
Evidence remains uncredited until successful independent delta audit."""
import argparse,csv,json,pathlib,struct,traceback
import refcounted_base_destructors as rb
import game_render_state_models as gm
from deleting_wrapper_bulk import mc,lift,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM

ROOTS={0x102d9b4,0x102e974}
GROUP="95685c3467a59f5dadabc0730b9584b7940044d4089cdb91129324336e92c19a"
GET,ON,RESET=gm.GET,gm.ON,0xf1bab0
GUARD,OBJ,DATA,STRIDE=gm.GUARD,gm.OBJ,gm.POOL,gm.STRIDE
LITERAL=0x18088e0
EXCLUDED={0x1777564,0x177758c}
INV="18f17dd1fecd2ff8b9364beed94fd056362d394d1e61a02e2b28534d16ec9341"
LEDGER="c8250d98a6447fde6c8918a84410314dbd748ceb9eb42bc63fe848b3cb51b1fa"
SUMMARY="69a9f1a27194a57783746025c2093aca5968f19ae01149aec2235a486f390549"
RANK="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"

def derive(i):
    rows=list(csv.DictReader(pinned(i/"catalog"/"native-functions.tsv",INV).decode().splitlines(),delimiter="\t"))
    current={int(r["elf_va"],16):r for r in rows}
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    delta_rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",LEDGER).decode().splitlines(),delimiter="\t"))
    delta={int(r["elf_va"],16) for r in delta_rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",SUMMARY))
    assert len(rows)==len(current)==57572 and len(defined)==48120 and len(base)==30855
    assert len(delta_rows)==len(delta)==273 and delta<=defined-base
    assert sum(int(r["native_compiled_cases"]) for r in delta_rows)==8736
    assert summary["verified_union_count"]==31128 and summary["delta_sha256"]==LEDGER
    assert ROOTS<=defined-base-delta and not (base|delta|ROOTS)&EXCLUDED
    assert {GET,ON,RESET}<=base
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK))
    data=(i/"libgrowtopia.so").read_bytes()
    assert len(data)==31481784 and digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data)
    proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP]
    assert g["count"]==len(g["members"])==2 and g["size"]==84 and {r["va"] for r in g["members"]}==ROOTS
    members={r["va"]:r for r in g["members"]}
    raw={};bindings={};calls={};descs={}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    types=rb.unique_defined(image,"_ZTI")
    for v,n in [(GET,208),(ON,72),(RESET,96),*((v,84) for v in sorted(ROOTS))]:
        assert {x for x,_ in symbols[v]}=={n} and int(current[v]["symbol_extent_bytes"])==n
        assert text[3]<=v<v+n<=text[3]+text[5] and v+n<=mc.NEXT_START.get(v,v+n)
        b=image.file_bytes(v,n)
        assert not image.overlaps_reloc(v,n)
        row=members.get(v) or proof.deps.get(v)
        if row is not None:assert proof.exact(row)==b
        raw[v]=b
        ins=list(dis.disasm(b,v));assert len(ins)*4==n
        edges=[]
        for x in ins:
            if x.mnemonic in ("br","blr"):raise ValueError("unexpected indirect branch")
            if x.mnemonic not in ("b","bl"):continue
            t=int(x.op_str[1:],0);off=x.address-v
            if v<=t<v+n:continue
            rec=mc.STUBS.get(t)
            assert rec is not None
            if v==GET and off in gm.DEAD[GET]:
                edges.append((off,"excluded",t));continue
            assert rec["kind"]=="defined_plt" and rec["target_va"] in (GET,ON,RESET)
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            stub=image.file_bytes(t,16);assert words(stub)==rec["words"]
            assert not image.overlaps_reloc(t,16)
            bindings[t]=rec;calls[x.address]=t
            edges.append((off,x.mnemonic,rec["target_va"]))
        if v==GET:assert {e[0] for e in edges}==set(gm.DEAD[GET]) and all(e[1]=="excluded" for e in edges)
        elif v==ON:assert edges==[(16,"bl",GET),(32,"bl",GET)]
        elif v==RESET:assert not edges
        else:
            row=members[v];proof.new(row)
            assert [e[2] for e in edges]==[ON,RESET] and [e[1] for e in edges]==["bl","b"]
            assert {e[0] for e in edges}=={e["offset"] for e in row["edges"]}
            assert all(e["binding"]==bindings[e["target"]] for e in row["edges"])
            owner=row["name"].split("::",1)[0]
            assert "SwitchOffClothingParticles" in row["name"]
            rt="_ZTI"+str(len(owner))+owner
            path=proof.path(rt,"_ZTI18AvatarRenderObject")
            assert path and path[0]==rt and path[-1]=="_ZTI18AvatarRenderObject"
            table=proof.tables[owner];at=table["vtable_va"];point=table["address_point"]
            assert point==at+16 and image.file_bytes(at,8)==bytes(8) and not image.overlaps_reloc(at,8)
            rtti=rb.exact_pointer(image,at+8,{rt:types[rt]})
            assert rtti and rtti["binding"]!="external_symbol_identity"
            slot,=[s for s in table["slots"].values() if s["target_va"]==v]
            assert image.defined_function(rb.relocation(image,slot["slot_va"]),set(symbols))[0]==v
            descs[v]=dict(name=row["name"],point=point,path=path,slot=slot)
        descs.setdefault(v,{})
        descs[v].update(body_sha256=digest(b),words=words(b),edges=edges)
    aw,lw,ld=struct.unpack_from("<3I",raw[GET],12)
    assert aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0x91000108 and ld==0x08dffd08
    imm=lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert ((GET+12)&~4095)+(imm<<12)+((lw>>10)&4095)==GUARD
    seg=image.segment(GUARD,8)
    assert seg and seg[4]&2 and not image.overlaps_reloc(GUARD,8)
    assert struct.unpack_from("<5I",raw[GET],28)==(0xf9400c08,0xb40003c8,0xb9402009,0x5280510a,0x9b0a2128)
    defaults=image.immutable(LITERAL,16);assert defaults is not None and len(defaults)==16
    return raw,bindings,calls,descs,defaults

def fixture(v,seed,raw,bindings,calls,descs,defaults):
    bias=0x40000000+((seed&1)<<32);mode=seed//2
    idx=(mode//4)%4;active=mode&1;match=bool(mode&2);on=bool(active and match)
    obj=bytearray((seed*17+j*13)&255 for j in range(0x420))
    data=bytearray((seed*7+j*19)&255 for j in range(4*STRIDE))
    guard=bytes([1])+bytes(7);off=idx*STRIDE+24;token=0x12400000+seed*3
    struct.pack_into("<Q",obj,0,bias+descs[v]["point"])
    struct.pack_into("<Q",obj,24,0x12340000+seed)
    struct.pack_into("<I",obj,32,idx);struct.pack_into("<I",obj,0x9c,token)
    data[off+4]=active;struct.pack_into("<I",data,off+0x70,token if match else token+1)
    wo=bytearray(obj);wd=bytearray(data)
    struct.pack_into("<Q",wo,24,DATA)
    rd=span(bias+GUARD,1)|span(OBJ+24,8)|span(OBJ+32,4)|span(DATA+off+4,1)
    wr=span(OBJ+24,8)
    if active:rd|=span(DATA+off+0x70,4)|span(OBJ+0x9c,4)
    if on:
        for a,n in ((4,1),(0x70,4),(0x98,4),(0x2c,1),(0x24,1),(0x28,4),(0x20,4),(8,16),(0x39,8),(0x34,8),(0x30,4),(0x74,2),(0x80,2),(0x84,8),(0x64,4),(0x90,8)):
            wd[off+a:off+a+n]=bytes(n);wr|=span(DATA+off+a,n)
        for a,n,x in ((0x18,8,0x100000000),(0x5c,8,0x3f8000003f800000),(0x78,8,0x3f800000)):
            wd[off+a:off+a+n]=x.to_bytes(n,"little");wr|=span(DATA+off+a,n)
        wd[off+0x44:off+0x54]=defaults;wr|=span(DATA+off+0x44,16)
    closure={t:raw[t] for t in (GET,ON,RESET)}
    slots={};selected={}
    for pc,t in calls.items():
        if not any(start<=pc<start+len(raw[start]) for start in (v,GET,ON,RESET)):continue
        rec=bindings[t];selected[t]=rec
        closure[t]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"]
    regions={OBJ:bytes(obj),DATA:bytes(data),bias+GUARD:guard}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,[OBJ,DATA],regions,rd,rd,wr,wr,{bias+LITERAL:defaults},closure,slots,qargs={})
    assert reads==sorted(rd) and writes==sorted(wr) and not fpsr and not tls
    assert [tuple(x) for x in imm]==([(LITERAL+j,x) for j,x in enumerate(defaults)] if on else [])
    assert bytes(u.mem_read(OBJ,len(obj)))==wo and bytes(u.mem_read(DATA,len(data)))==wd and bytes(u.mem_read(bias+GUARD,8))==guard
    events=[pc for pc in trace if pc in (v,GET,ON,RESET)]
    assert events==[v,ON,GET]+([GET] if active else [])+([RESET] if on else [])
    assert not set(trace)&{GET+off for off in gm.DEAD[GET]}
    assert slot_reads==sorted({rec["slot_va"]+j for t,rec in selected.items() if t in trace for j in range(8)})
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);code={};owners={}
    for start,b in {v:raw[v],**closure}.items():
        for x in dis.disasm(b,start):
            assert x.address not in code;code[x.address]=(x.mnemonic,x.op_str);owners[x.address]=start
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        op,a=code[pc]
        if op in ("b","bl"):
            assert nxt==int(a[1:],0)
            if owners.get(nxt)!=owners[pc]:assert calls.get(pc)==nxt
            if op=="bl":links.append(bias+pc+4)
        elif op=="ret":assert links and nxt+bias==links.pop()
        elif op=="br":
            rec=selected[owners[pc]];assert pc==rec["branch_va"]+12 and nxt==slots[rec["slot_va"]]
        elif op.startswith("b.") or op in ("cbz","cbnz","tbz","tbnz"):
            assert nxt in (pc+4,int(a.rsplit("#",1)[1],0)) and owners.get(nxt)==owners[pc]
        else:assert nxt==pc+4 and owners.get(nxt)==owners[pc]
    assert not links
    inputs=[v,seed,DATA,*defaults,*obj,*data]
    result=[*u.mem_read(OBJ,len(obj)),*u.mem_read(DATA,len(data))]
    return dict(va=v,seed=seed,inputs=inputs,result=result,events=events,trace=trace,reads=reads,writes=writes,immutable=imm,slot_reads=slot_reads)

def generate(i,out):
    out.mkdir()
    try:
        raw,bindings,calls,descs,defaults=derive(i)
        cases=[]
        with (out/"renderer_shutdown_fixtures.txt").open("w") as f:
            f.write("gt403-renderer-shutdown-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    c=fixture(v,seed,raw,bindings,calls,descs,defaults);cases.append(c)
                    print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
        report=dict(elf_sha256=lift.SHA,catalog_artifact=16885785508,ledger_artifact=16909338543,rank_artifact=16749673188,coverage_credit=0,candidate_roots=sorted(ROOTS),descriptors=descs,bindings=bindings,defaults=list(defaults),cases=cases,domain=__doc__)
        (out/"renderer_shutdown_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(ROOTS)} candidates, {len(cases)} native cases; independent audit still required")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
