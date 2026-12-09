#!/usr/bin/env python3
"""Verify the independently compiled immutable-data and virtual artifacts.

Catalog imports never increase coverage merely for a static reference or
vtable slot. Data cases are an additional evidence dimension of existing leaf
addresses. Conditional virtual roots require two completed native/C++ cases,
exact original words, exact relocation-backed primary header and full closure.
"""
import hashlib,json,pathlib,re,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"elf_data"),str(ROOT/"leaf"),str(ROOT/"virtual"),str(ROOT/"calls")]
from elf_image import Image
from lift import SHA,CODE_BIAS
from lift_virtual import primary_tables,owner_for

def verify_immutable(data,image,artifact,leaf_rows,oracle,image_base):
    report=json.loads((artifact/"data-summary.json").read_text())
    assert report["elf_sha256"]==SHA
    assert report["dynamic_relocations"]==len(image.relocs) and report["load_segments"]==len(image.loads)
    records=json.loads((artifact/"manifest.json").read_text())
    rows={r["va"]:r for r in records}
    assert len(rows)==len(records)==report["data_backed_models"]
    assert report["complete_native_cases"]==2*len(rows)
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(rows)} direct native/compiled C++ fixture cases passed"
    assert all(va+image_base in leaf_rows and oracle[va+image_base]==2 for va in rows)
    # Recheck exact immutable byte provenance and read sets in both captured
    # native fixture cases, against the independently hash-verified input.
    seen=set();observed={va:set() for va in rows}
    def in_image(addr,bias):
        va=addr-bias
        return any(p[0]<=va<p[2] for p in image.loads)
    with (artifact/"data-fixtures.txt").open() as f:
        assert f.readline().strip()=="gt403-immutable-data-fixtures-v1"
        ended=False
        for line in f:
            parts=line.split()
            assert parts
            if parts[0]=="end":
                assert [int(x,16) for x in parts[1:]]==[2*len(rows),0] and not f.read().strip()
                ended=True;break
            assert parts[0]=="case"
            values=[int(x,16) for x in parts[1:]]
            va,seed,exhausted,base=values[:4]
            assert va in rows and seed in (0,1) and not exhausted and (va,seed) not in seen
            seen.add((va,seed))
            bias=CODE_BIAS+(0x100000000 if seed else 0)
            assert base==bias+va
            pos=200
            count=values[pos];pos+=1
            written={values[pos+2*j]:values[pos+2*j+1] for j in range(count)}
            assert len(written)==count and all(b<256 for b in written.values())
            pos+=2*count
            count=values[pos];pos+=1
            initial={values[pos+2*j]:values[pos+2*j+1] for j in range(count)}
            assert len(initial)==count and all(b<256 for b in initial.values())
            pos+=2*count
            read_count=values[pos];pos+=1
            reads=set(values[pos:])
            assert len(reads)==read_count==len(values)-pos
            expected={}
            for load in rows[va]["loads"]:
                target,size=load["target_va"],load["size"]
                assert image.classify(target,size)==load["classification"]
                raw=image.immutable(target,size)
                if raw is not None:
                    expected.update({bias+target+j:b for j,b in enumerate(raw)})
            assert expected and initial==expected
            image_reads={a for a in reads if in_image(a,bias)}
            assert image_reads and image_reads<=initial.keys()
            assert not any(in_image(a,bias) for a in written)
            observed[va].update(a-bias for a in image_reads)
        assert ended
    assert seen=={(va,seed) for va in rows for seed in (0,1)}
    for va,row in rows.items():
        assert row["native_cases"]==2 and sorted(observed[va])==row["immutable_read_vas"]
    return {va+image_base:len(row["immutable_read_vas"]) for va,row in rows.items()},report

def verify_virtual(data,image,artifact,text,symbols,prior,native,image_base):
    report=json.loads((artifact/"coverage.json").read_text())
    assert report["elf_sha256"]==SHA
    records=json.loads((artifact/"manifest.json").read_text())
    closure_records=json.loads((artifact/"closure-manifest.json").read_text())
    closure={r["va"]:r for r in closure_records}
    roots={r["va"]+image_base:r for r in records}
    assert len(closure)==len(closure_records)==report["closure_functions"]
    assert len(roots)==len(records)==report["lifted"] and set(roots)<=set(native) and not set(roots)&set(prior)
    assert report["native_cases_passed"]==2*len(roots)
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(roots)} direct native/compiled C++ fixture cases passed"
    oracle=json.loads((artifact/"native-oracle-functions.json").read_text())
    assert len(oracle)==len(roots) and {r["va"]+image_base:r["native_cases_passed"] for r in oracle}=={a:2 for a in roots}
    tables,table_report=primary_tables(image,set(symbols))
    assert table_report==report["table_report"]
    guarded={}
    binding={}
    for row in sorted(closure_records,key=lambda r:r["depth"]):
        va=row["va"]
        assert all(t in guarded and closure[t]["depth"]<row["depth"] for t in row["targets"])
        guarded[va]=any(op[0].startswith("fp_") for op in row["ops"]) or any(guarded[t] for t in row["targets"])
        assert guarded[va]==row["contains_fp"]
        if row["kind"]=="text":
            assert va in symbols and {size for size,name in symbols[va]}=={row["size"]}
            off=text[4]+va-text[3]
            assert data[off:off+row["size"]]==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
        else:
            assert row["kind"]=="plt" and row["size"]==16
            assert image.file_bytes(va,16)==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            rels=image.reloc_by_offset[row["got_slot"]]
            assert len(rels)==1 and rels[0].kind==1026
            assert image.defined_function(rels[0],set(symbols))[0]==row["targets"][0]
        if "virtual_binding" in row:
            assert va+image_base in roots
            expected=owner_for(row["native_symbol"],tables)
            assert expected is not None
            evidence=row["virtual_binding"]
            assert {k:v for k,v in expected.items() if k!="slots"}=={k:v for k,v in evidence.items() if k!="slots"}
            for slot in evidence["slots"]:
                assert slot==expected["slots"][slot["slot_offset"]]
            virtual_ops=[op for op in row["ops"] if op[0] in ("virtual_call","virtual_tail")]
            assert len(virtual_ops)==row["virtual_sites"] and virtual_ops
            assert {op[3] for op in virtual_ops}=={s["target_va"] for s in evidence["slots"]}
            binding[va+image_base]=evidence["vtable_symbol"]
    assert set(binding)==set(roots)
    for a,row in roots.items():
        assert row==closure[row["va"]] and row["kind"]=="text"
    assert sum(guarded[a-image_base] for a in roots)==report["guarded_fp_roots"]
    return roots,binding,{a:guarded[a-image_base] for a in roots},report


def verify_fp_immutable(image,artifact,call_rows,guarded_fp,image_base):
    """Check actual immutable-byte evidence independently of replay producer.

    Require identical prior standalone guarded root, exact original code,
    full sequential trace at both biases, and original relocation-free byte
    data observed at every admitted image address. Counts stay separate.
    """
    report=json.loads((artifact/"fp-data-summary.json").read_text())
    assert report["elf_sha256"]==SHA
    records=json.loads((artifact/"manifest.json").read_text())
    rows={r["va"]:r for r in records}
    closure_records=json.loads((artifact/"closure-manifest.json").read_text())
    closure={r["va"]:r for r in closure_records}
    assert len(rows)==len(records)==report["data_backed_models"]==len(closure)==len(closure_records)
    assert set(rows)==set(closure) and report["complete_native_cases"]==2*len(rows)
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(rows)} direct native/compiled C++ fixture cases passed"
    exact={}
    for va,row in rows.items():
        a=va+image_base
        assert a in call_rows and guarded_fp[a]
        root=call_rows[a]
        assert root==closure[va] and not root["targets"] and root["kind"]=="text" and row["native_cases"]==2
        code=b"".join(int(w,16).to_bytes(4,"little") for w in root["words"])
        assert len(code)==root["size"] and image.file_bytes(va,len(code))==code
        assert hashlib.sha256(code).hexdigest()==row["original_words_sha256"]
        byte_data={}
        for load in row["loads"]:
            target,size=load["target_va"],load["size"]
            assert va<=load["instruction_va"]<va+len(code) and (load["instruction_va"]-va)%4==0
            assert load["classification"]==image.classify(target,size)=="immutable_file_data"
            raw=image.immutable(target,size)
            assert raw and raw.hex()==load["bytes_hex"]
            for j,b in enumerate(raw):
                assert target+j not in byte_data or byte_data[target+j]==b
                byte_data[target+j]=b
        assert byte_data and sorted(byte_data)==row["immutable_read_vas"]
        exact[va]=byte_data
    header=(artifact/"leaf.hpp").read_text()
    match=re.search(r"std::array<std::uint64_t,\s*(\d+)>\s+x",header)
    assert match is not None
    integer_registers=int(match.group(1))
    # Fixture register layout follows the exact generated Registers type.
    # TPIDR support extended x[33] to x[34], shifting the trailing records.
    fpsr_position=70+integer_registers
    seen=set()
    with (artifact/"fp-data-fixtures.txt").open() as f:
        assert f.readline().strip()=="gt403-call-immutable-fixtures-v1"
        ended=False
        for line in f:
            parts=line.split()
            assert parts
            if parts[0]=="end":
                assert [int(x,16) for x in parts[1:]]==[2*len(rows),0] and not f.read().strip()
                ended=True;break
            assert parts[0]=="case"
            values=[int(x,16) for x in parts[1:]]
            va,seed,exhausted,base=values[:4]
            assert va in rows and seed in (0,1) and not exhausted and (va,seed) not in seen
            seen.add((va,seed))
            bias=CODE_BIAS+(0x100000000 if seed else 0)
            assert base==bias+va and values[fpsr_position]&~16==0
            def in_image(address):
                return any(p[0]<=address-bias<p[2] for p in image.loads)
            pos=135+2*integer_registers
            count=values[pos];pos+=1
            written={values[pos+2*j]:values[pos+2*j+1] for j in range(count)}
            assert len(written)==count and all(b<256 for b in written.values())
            assert not any(in_image(a) for a in written)
            pos+=2*count
            assert values[pos]==0 # standalone roots have no GOT/vptr bindings
            pos+=1
            trace_count=values[pos];pos+=1
            trace=values[pos:pos+trace_count];pos+=trace_count
            assert trace==list(range(base,base+closure[va]["size"],4))
            count=values[pos];pos+=1
            initial={values[pos+2*j]:values[pos+2*j+1] for j in range(count)}
            assert len(initial)==count and initial=={bias+a:b for a,b in exact[va].items()}
            pos+=2*count
            read_count=values[pos];pos+=1
            reads=set(values[pos:])
            assert len(reads)==read_count==len(values)-pos
            assert {a for a in reads if in_image(a)}==set(initial)
        assert ended
    assert seen=={(va,seed) for va in rows for seed in (0,1)}
    return {va+image_base:len(raw) for va,raw in exact.items()}
