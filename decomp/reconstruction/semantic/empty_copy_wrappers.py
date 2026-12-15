#!/usr/bin/env python3
"""Actual uninitialized-copy and forward/backward-copy wrappers and direct entries.
Bounded equal input iterators, returned destination, unchanged synthetic storage.
No construction, assignment, allocation, unwind or nonempty-copy claim.
"""
import argparse,csv,json,pathlib,struct,traceback
import empty_statcard_copy as prior
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
baseline=prior.baseline
rb=prior.rb
mc=prior.mc
PARENT=16893005787
PARENT_SHA="434505068eeea4d65318068eec6a5cbe6ac7104b06eeb5395d53b72ff95c4c97"
PARENT_SUMMARY="c773b5313c20679387528bf60d4fe4a07b10bdb36fba22842cfe86f3e03e26cd"
GROUPS={
    "59535b8fd5840a07996a26d30c44cd27d46fa648ae18e78521c52c5f0c5aec8f":(56,{0x122ba5c,0x122bb50,0x122bd6c,0x16684c4}),
    "052f94513b860c139c1d6233994c2bc51e269b24466f1fe6f4546426a8d1e944":(52,{0x122b9b4,0x122c1d4,0x122c254}),
}
WRAPPERS={0x122ba5c:0xab590c,0x122bb50:0xa70f30,0x122bd6c:0x122c29c,0x122b9b4:0x122c060,0x122c1d4:0x122c4d8,0x122c254:0x122c5b8}
DIRECT=set(WRAPPERS.values())
ROOTS=set(WRAPPERS)|DIRECT
SIZES={0xab590c:296,0xa70f30:296,0x122c29c:148,0x122c060:116,0x122c4d8:116,0x122c5b8:116}
STRIDES={v:32 if WRAPPERS.get(v,v)==0x122c29c else 8 for v in ROOTS}
SRC=0x900100
DST=0xa00100
SIZE=128
def read(i):
    current,defined,base,rank=baseline.read(i)
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==131 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==4192
    assert summary["verified_union_count"]==30986 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==baseline.CATALOG and summary["parent_inventory_sha256"]==baseline.INV_SHA
    assert ROOTS<=defined-base-set(ledger) and len(ROOTS)==12 and not (base|set(ledger)|ROOTS)&baseline.EXCLUDED
    return current,defined,base,ledger,rank
def offsets(n):
    if n==296:return [*range(0,56,4),*range(92,140,4)]
    if n==148:return [*range(0,36,4),*range(76,100,4),*range(136,148,4)]
    assert n==116
    return [*range(0,44,4),*range(92,116,4)]
def derive(i):
    current,defined,base,ledger,rank=read(i)
    data=(i/"libgrowtopia.so").read_bytes();assert rb.digest(data)==mc.lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);dis.detail=True
    groups={};rows={};raw={};bindings={};records={}
    for gid,(size,expected) in GROUPS.items():
        g=proof.groups[gid]
        assert len(g["members"])==len(expected) and {r["va"] for r in g["members"]}==expected
        for r in g["members"]:
            if r["va"] in WRAPPERS:
                rows[r["va"]]=r;groups[r["va"]]=(size,g)
    rows.update({v:proof.deps[v] for v in DIRECT})
    assert set(rows)==ROOTS
    for v,r in sorted(rows.items()):
        proof.new(r);body=proof.exact(r);raw[v]=body
        wrapped=v in WRAPPERS;n=groups[v][0] if wrapped else SIZES[v]
        assert v in defined and len(body)==n==int(current[v]["symbol_extent_bytes"]) and current[v]["name"]==r["name"] and len(r["aliases"])==1
        assert not image.overlaps_reloc(v,n) and not r["indirect_sites"]
        di=list(dis.disasm(body,v));assert len(di)*4==n
        asm=[dict(offset=x.address-v,mnemonic=x.mnemonic,operands=x.op_str) for x in di]
        call=n-16 if wrapped else None
        if wrapped:
            g=groups[v][1];assert len(g["representative_asm"])==len(asm)
            for x,t in zip(asm,g["representative_asm"]):
                assert x["offset"]==t["offset"] and x["mnemonic"]==t["mnemonic"]
                if x["offset"]!=call:assert x==t
        else:
            assert asm==r["asm"]
            assert "__uninit_copy" in r["name"] or "__copy_move" in r["name"]
        actual={x.address-v:x.operands[0].imm for x in di if x.mnemonic in ("b","bl") and not v<=x.operands[0].imm<v+n}
        assert actual=={e["offset"]:e["target"] for e in r["edges"]}
        active=[];inactive=[]
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];w,=struct.unpack_from("<I",body,off)
            assert e["kind"]=="call" and di[off//4].mnemonic=="bl" and w&0xfc000000==0x94000000 and v+off+4*mc.lift.sign_value(w&0x3ffffff,26)==e["target"]
            if rec:
                assert rec==mc.STUBS[e["target"]] and rec["kind"] in ("defined_plt","import_plt")
                assert b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])==image.file_bytes(rec["branch_va"],16)
                if rec["kind"]=="defined_plt":assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
                if wrapped:
                    assert off==call and rec["kind"]=="defined_plt" and rec["target_va"]==WRAPPERS[v] and rec["symbol"] in rows[WRAPPERS[v]]["aliases"]
                    bindings[v]=rec;active.append(e);continue
                inactive.append(e)
            else:
                assert not wrapped and e["target"] in (0x17c5a60,0x17c58dc,0x9dc7bc,0x17c5af0) and text[3]<=e["target"]<text[3]+text[5]
                target_bytes=image.file_bytes(e["target"],4);assert target_bytes is not None and not image.overlaps_reloc(e["target"],4)
                inactive.append(dict(e,target_first_word_sha256=rb.digest(target_bytes),target_aliases=[a for _,a in symbols.get(e["target"],[])]))
        assert len(active)==int(wrapped)
        if wrapped:assert len(r["edges"])==1
        else:assert not set(offsets(n))&set(actual)
        refs=r["candidate_relocated_adrp_ldr_references"]
        if n==296:
            assert {(q["adrp_offset"],q["load_offset"]) for q in refs}=={(156,164),(160,168)}
            for q in refs:
                ao,lo=q["adrp_offset"],q["load_offset"]
                aw,lw=struct.unpack_from("<I",body,ao)[0],struct.unpack_from("<I",body,lo)[0]
                assert aw&0x9f000000==0x90000000 and lw&0xffc00000==0xf9400000 and aw&31==(lw>>5)&31
                imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
                slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
                rel=rb.relocation(image,slot);assert slot==q["slot"] and rel and (rel.kind,rel.symbol,rel.addend)==(q["relocation_type"],q["symbol_index"],q["addend"])
                assert image.symbols[rel.symbol]["name"]==q["symbol"]
                assert ao not in offsets(n) and lo not in offsets(n)
        else:assert not refs
        records[v]=dict(va=v,body_sha256=rb.digest(body),active=active,inactive=inactive,inactive_relocations=refs)
    return raw,bindings,rows,records
def fixture(v,seed,raw,bindings):
    mode=seed//2;stride=STRIDES[v]
    first=(0,SRC,SRC+stride,SRC+2*stride)[mode%4]
    result=(0,DST,DST+stride,DST+2*stride)[mode//4]
    args=[first,first,result]
    regions={p:bytes((j*13+seed*17+k*29+v)&255 for j in range(SIZE)) for k,p in enumerate((SRC,DST))}
    wrapped=v in WRAPPERS;t=WRAPPERS.get(v,v);n=SIZES[t]
    closure={};slots={};expected=[]
    if wrapped:
        rec=bindings[v];p=rec["branch_va"];call=len(raw[v])-16
        closure={p:b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]),t:raw[t]}
        slots={rec["slot_va"]:t}
        expected=[v+o for o in range(0,call+4,4)]+list(range(p,p+16,4))
    expected.extend(t+o for o in offsets(n))
    if wrapped:expected.extend(v+o for o in range(call+4,len(raw[v]),4))
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,args,regions,set(),set(),set(),set(),{},closure,slots,qargs={})
    assert trace==expected,(hex(v),trace,expected)
    assert not reads and not writes and not imm and fpsr==0
    assert tls==(list(range(0x28,0x30)) if n==296 else [])
    assert slot_reads==sorted(a+j for a in slots for j in range(8))
    actual=u.reg_read(mc.ac.UC_ARM64_REG_X0);assert actual==result
    after={p:bytes(u.mem_read(p,SIZE)) for p in regions};assert after==regions
    return [v,seed,*args,actual,*[x for p in regions for x in regions[p]],*[x for p in after for x in after[p]]],dict(va=v,seed=seed,args=args,result=actual,trace=trace,reads=reads,writes=writes,tls_reads=tls,slot_reads=slot_reads)
def generate(i,out):
    out.mkdir()
    try:
        raw,bindings,rows,records=derive(i);cases=[]
        with (out/"empty_copy_wrappers_fixtures.txt").open("w") as f:
            f.write("gt403-empty-copy-wrappers-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    vals,e=fixture(v,seed,raw,bindings);cases.append(e);f.write(" ".join(f"{n:x}" for n in vals)+"\n")
        report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=baseline.CATALOG,source_delta_artifact=PARENT,source_rank_artifact=baseline.RANK,models=[dict(va=v,name=rows[v]["name"],native_cases=32,body_sha256=rb.digest(raw[v])) for v in sorted(ROOTS)],rejected=[],closure_only=[],bodies=list(records.values()),cases=cases)
        (out/"empty_copy_wrappers_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(ROOTS)} distinct roots, {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
