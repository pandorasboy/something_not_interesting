#!/usr/bin/env python3
"""Actual immutable ELF bytes for previously verified guarded FP roots.

Only exact, straight-line standalone bodies from the pinned call artifact are
eligible. No inferred constants, relocation binding, or synthetic image data.
This is extra evidence for existing models, not new machine coverage.
"""
import argparse,collections,hashlib,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"leaf")]
import lift
import lift_calls as calls
from elf_image import Image
from replay import static_loads
def generate(elf,artifact,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("original ELF hash mismatch")
    image=Image(data)
    report=json.loads((artifact/"coverage.json").read_text())
    rows={r["va"]:r for r in json.loads((artifact/"manifest.json").read_text())}
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((artifact/"native-oracle-functions.json").read_text())}
    assert report["elf_sha256"]==lift.SHA and len(rows)==len(oracle)==report["lifted"] and set(rows)==set(oracle)
    assert (artifact/"native-cpp-result.txt").read_text().strip()==f"{2*len(rows)} direct native/compiled C++ fixture cases passed"
    text,symbols=lift.read_elf(data)
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];details=[];skips=collections.Counter();candidates=[]
    with (out/"fp-data-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va,row in sorted(rows.items()):
            if oracle[va]!=2 or not row["contains_fp"] or row["targets"] or not lift.has_pc_relative(row["ops"]):continue
            if any(o[0] in lift.BRANCHES for o in row["ops"]):
                skips["nonlinear_root"]+=1;continue
            size=row["size"]
            assert va in symbols and {n for n,_ in symbols[va]}=={size}
            assert text[3]<=va<=va+size<=text[3]+text[5]
            offset=text[4]+va-text[3]
            original=data[offset:offset+size]
            words=[int(w,16) for w in row["words"]]
            assert original==b"".join(w.to_bytes(4,"little") for w in words)
            decoded,reason=calls.decode_extent(va,words)
            assert not reason and not decoded[1] and [list(o) for o in decoded[0]]==row["ops"]
            loads=static_loads(row["ops"],va,image,guarded_fp=True)
            record=dict(va=va,name=row["aliases"],original_words_sha256=hashlib.sha256(original).hexdigest(),loads=loads)
            candidates.append(record)
            if not loads:
                record["rejection"]="no_static_image_load";skips[record["rejection"]]+=1;continue
            if any(x["classification"]!="immutable_file_data" for x in loads):
                record["rejection"]="nonimmutable_image_load";skips[record["rejection"]]+=1;continue
            # Only one exact closed standalone function, no new dependencies.
            cases=[]
            for seed in (0,1):
                fixture,reason=calls.native_case(va,{va:row},seed,immutable_image=image,immutable_loads=loads)
                if reason:
                    record["rejection"]=reason;skips[reason]+=1;break
                cases.append(fixture)
            if len(cases)!=2:continue
            for seed,fixture in enumerate(cases):calls.write_fixture(f,va,seed,fixture)
            accepted.append(va)
            proven=[]
            for load in loads:
                item=dict(load);item["bytes_hex"]=image.immutable(load["target_va"],load["size"]).hex();proven.append(item)
            details.append(dict(va=va,original_words_sha256=record["original_words_sha256"],loads=proven,native_cases=2,
                immutable_read_vas=sorted({a-lift.CODE_BIAS-(0x100000000 if seed else 0)
                    for seed,c in enumerate(cases) for a,b in c[3]["image_bytes"]})))
        f.write(f"end {2*len(accepted):x} 0\n")
    (out/"candidate-review.json").write_text(json.dumps(candidates,indent=2)+"\n")
    if not accepted:raise ValueError("no complete guarded immutable-data roots")
    needed=calls.write_cpp(out,rows,accepted,immutable_evidence=True)
    assert needed==len(accepted)
    (out/"manifest.json").write_text(json.dumps(details,indent=2)+"\n")
    result=dict(elf_sha256=lift.SHA,standalone_candidates=len(candidates),data_backed_models=len(accepted),complete_native_cases=2*len(accepted),
                skipped_candidates=dict(skips),classification="extra_actual_immutable_data_evidence_candidate_until_compiled_replay")
    (out/"fp-data-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","artifact","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    a=p.parse_args();generate(a.elf,a.artifact,a.out)
