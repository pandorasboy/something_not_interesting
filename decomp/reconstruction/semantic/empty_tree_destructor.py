#!/usr/bin/env python3
"""Actual null-root std::map/set destructor and independent _M_erase entries.
Only initialized empty headers, no element destruction/deallocation/unwind.
"""
import argparse,csv,json,pathlib,struct,traceback
import empty_statcard_copy as prior
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
baseline=prior.baseline
rb=prior.rb
mc=prior.mc
PARENT=16888548277
PARENT_SHA="45b247615effcfecac104e978e2c0b074ee685a8c41ad61f63db10481e6215b7"
PARENT_SUMMARY="2c96c985c8734a84614a93879837216c2a8513d76ddf5493e67d7ee520a44e54"
GROUP="48c49bd08c652e34c43e88173a961ed77f7cd42140426204f02ad4fa027a662c"
WRAPPERS={0xaaa588:0xaab7b8,0xb51320:0xb5a368,0xb51430:0xb5a3b4,0xb828c4:0xb860d8,0xbb105c:0xbeeadc,0xbb11c8:0xbeebb8,0xcf07d4:0xd044e0,0xd666c0:0xd85500,0xdc18c8:0xbaa5b4,0xfe75d4:0xfe8074,0xffc978:0xffdf90,0x10c57e0:0x10c9f5c}
DIRECT={0xaab7b8,0xbeeadc,0xd044e0,0xffdf90}
ROOTS=set(WRAPPERS)|DIRECT
SIZES={v:220 if v in (0xaab7b8,0xbeeadc) else 84 if v==0xd044e0 else 88 if v==0xffdf90 else 76 for v in WRAPPERS.values()}
OBJ=0x900100
SIZE=64
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==115 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==3680
    assert summary["verified_union_count"]==30970 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and set(WRAPPERS.values())-DIRECT<=base and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def offsets(n):
    return [*range(0,48,4),*range(176,216,4)] if n==220 else [*range(0,28,4),*range(n-16,n,4)]
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    g=proof.groups[GROUP];assert len(g["members"])==12 and {r["va"] for r in g["members"]}==set(WRAPPERS)
    rows={r["va"]:r for r in g["members"]};rows.update({v:proof.deps[v] for v in WRAPPERS.values()})
    raw={};bindings={};records={}
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    for v,r in sorted(rows.items()):
        body=proof.exact(r);raw[v]=body;n=28 if v in WRAPPERS else SIZES[v]
        assert v in defined and len(body)==n==int(current[v]["symbol_extent_bytes"]) and current[v]["name"]==r["name"] and not image.overlaps_reloc(v,n) and not r["indirect_sites"]
        if v in ROOTS:proof.new(r)
        di=list(dis.disasm(body,v));assert len(di)*4==n
        asm=[dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in di]
        if v in WRAPPERS:
            assert r["name"].endswith("()") and all(a.endswith(("D1Ev","D2Ev")) for a in r["aliases"]) and len(r["aliases"]) in (1,2)
            for x,t in zip(asm,g["representative_asm"]):
                assert x["offset"]==t["offset"] and x["mnemonic"]==t["mnemonic"]
                if x["offset"] not in (12,24):assert x==t
            assert di[6].operands[0].imm==0x9dc7bc
        else:
            assert "::_M_erase(" in r["name"] and len(r["aliases"])==1 and asm==r["asm"]
            branch=44 if n==220 else 24;target=176 if n==220 else n-16
            assert di[branch//4].mnemonic=="cbz" and di[branch//4].op_str==f"x20, #0x{v+target:x}"
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+n}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];inactive=[]
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];w,=struct.unpack_from("<I",body,off)
            assert di[off//4].mnemonic=="bl" and w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==e["target"]
            if rec:
                assert rec==mc.STUBS[e["target"]] and rec["kind"] in ("defined_plt","import_plt")
                plt=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);assert plt==image.file_bytes(rec["branch_va"],16)
                if rec["kind"]=="defined_plt":assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                if v in WRAPPERS and off==12:
                    assert rec["kind"]=="defined_plt" and rec["target_va"]==WRAPPERS[v] and rec["symbol"] in rows[WRAPPERS[v]]["aliases"]
                    bindings[v]=rec;active.append(e);continue
                inactive.append(e)
            else:
                # The rank supplies an exact direct branch but no resolved symbol.
                # Preserve the unbound target as excluded evidence, never map or execute it.
                assert e["target"] in (0x9dc7bc,0x17c58dc) and text[3]<=e["target"]<text[3]+text[5]
                target_bytes=image.file_bytes(e["target"],4);assert target_bytes is not None and not image.overlaps_reloc(e["target"],4)
                inactive.append(dict(e,target_first_word_sha256=rb.digest(target_bytes),target_aliases=[a for _,a in symbols.get(e["target"],[])]))
        assert len(active)==int(v in WRAPPERS)
        refs=r["candidate_relocated_adrp_ldr_references"]
        if n==220:
            assert len(refs)==2
            for q in refs:
                ao,lo=q["adrp_offset"],q["load_offset"];assert (ao,lo) in ((48,56),(52,60))
                aw,lw=struct.unpack_from("<I",body,ao)[0],struct.unpack_from("<I",body,lo)[0]
                imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
                slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
                rel=rb.relocation(image,slot);assert slot==q["slot"] and rel and (rel.kind,rel.symbol,rel.addend)==(q["relocation_type"],q["symbol_index"],q["addend"])
                assert image.symbols[rel.symbol]["name"]==q["symbol"]
        else:assert not refs
        records[v]=dict(va=v,body_sha256=rb.digest(body),active=active,inactive=inactive,inactive_relocations=refs)
    return raw,bindings,rows,records
def fixture(v,seed,raw,bindings):
    obj=OBJ+(seed//2)*8
    before=bytearray((j*13+seed*17+v)&255 for j in range(SIZE))
    struct.pack_into("<I",before,8,0)
    struct.pack_into("<QQQQ",before,16,0,obj+8,obj+8,0)
    before=bytes(before)
    wrapped=v in WRAPPERS;t=WRAPPERS[v] if wrapped else v;n=SIZES[t]
    rd=set(range(obj+16,obj+24)) if wrapped else set()
    closure={};slots={};expected=[]
    if wrapped:
        rec=bindings[v];p=rec["branch_va"]
        closure={p:b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]),t:raw[t]}
        slots={rec["slot_va"]:t}
        expected=[v+o for o in range(0,16,4)]+list(range(p,p+16,4))
    expected.extend(t+o for o in offsets(n))
    if wrapped:expected.extend((v+16,v+20))
    args=[obj] if wrapped else [obj,0]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,{obj:before},rd,rd,set(),set(),{},closure,slots,qargs={})
    assert trace==expected,(hex(v),trace,expected)
    assert reads==sorted(rd) and not writes and not imm and fpsr==0
    assert tls==(list(range(0x28,0x30)) if n==220 else [])
    assert slot_reads==sorted(a+j for a in slots for j in range(8))
    after=bytes(u.mem_read(obj,SIZE));assert before==after
    return [v,seed,obj,*before,*after],dict(va=v,seed=seed,args=args,trace=trace,reads=reads,writes=writes,tls_reads=tls,slot_reads=slot_reads)
def generate(i,out):
    out.mkdir()
    try:
        raw,bindings,rows,records=derive(i);cases=[]
        with (out/"empty_tree_destructor_fixtures.txt").open("w") as f:
            f.write("gt403-empty-tree-destructor-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,bindings);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_rank_artifact=baseline.RANK,models=[dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])) for v in sorted(ROOTS)],rejected=[],closure_only=[],bodies=list(records.values()),cases=cases)
        (out/"empty_tree_destructor_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(ROOTS)} distinct roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
