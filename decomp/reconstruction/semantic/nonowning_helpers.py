#!/usr/bin/env python3
"""Recover non-owning library helpers from exact spill/reload native bodies.

The native ABI word at x0 is modeled as an address, not a host pointer.
Selection-on-copy denotes the observed returned allocator reference only.
No constructor, destructor, reference count, transfer, or allocation is inferred.
"""
import argparse,collections,csv,hashlib,json,pathlib,re,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
import lift
P=(("sub",32,32,16,64),("store",0,32,8,64),("load",0,32,8,64))
E=(("add",32,32,16,64),("return",0,0,0,64))
IDENTITY=P+E
INDIRECT=P+(("load",0,0,0,64),)+E
PREFIX="NonOwningHelperModel::"

def classify(name,ops):
    if ops==IDENTITY:
        if re.fullmatch(r"std::_Vector_base<.+>::_M_get_Tp_allocator\(\)(?: const)?",name) or re.fullmatch(r"std::_Rb_tree<.+>::_M_get_Node_allocator\(\)(?: const)?",name):
            return "allocator_reference"
        if re.fullmatch(r".+\* std::__addressof<.+>\(.+&\)",name):
            return "address_of"
        if re.fullmatch(r"std::_Iter_base<.+\*, false>::_S_base\(.+\*\)",name):
            return "iterator_base"
        if re.fullmatch(r"__gnu_cxx::__alloc_traits<std::allocator<.+> >::_S_select_on_copy\(std::allocator<.+> const&\)",name):
            return "allocator_selection_reference"
    if ops==INDIRECT:
        if re.fullmatch(r"ubiservices::SmartPtr<.+>::(?:getPtr|operator->|operator\*)\(\)(?: const)?",name) or re.fullmatch(r"std::auto_ptr<.+>::(?:get|operator->|operator\*)\(\) const",name):
            return "smart_pointer_get"
        if re.fullmatch(r"std::_Deque_iterator<.+>::(?:operator->|operator\*)\(\) const",name):
            return "iterator_dereference_address"

def generate(leaf,catalog,manifest,out,verify):
    report=json.loads((leaf/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["leaf_machine_lifts"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:
        native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted={}
    with (out/"nonowning-helpers.inc").open("w") as cpp:
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"]
            if oracle[va]!=2 or va in existing and not existing[va].startswith(PREFIX):continue
            n=native[va]
            if n["defined_symbol"]!="1" or int(n["symbol_extent_bytes"] or 0)!=row["size"]:continue
            # Re-decode every admitted candidate from the preserved original words.
            words=[int(w,16) for w in row["words"]]
            decoded,reason=lift.decode_body(words)
            assert not reason and [list(o) for o in decoded]==row["ops"] and 4*len(words)==row["size"]
            rule=classify(n["name"],tuple(map(tuple,decoded)))
            if not rule:continue
            assert va not in accepted
            accepted[va]=dict(elf_va=f"{va:08x}",model=PREFIX+rule,native_symbol=n["name"],
                exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),native_cases=2)
            cpp.write(f"{{0x{va:x}ULL,{json.dumps(n['name'])},Rule::{rule}}},\n")
    assert accepted
    seen=set()
    with (leaf/"native-fixtures.txt").open() as f,(out/"nonowning-helpers-fixtures.txt").open("w") as g:
        assert f.readline().strip()=="gt403-native-fixtures-v4"
        g.write("gt403-nonowning-helpers-v1\n")
        ended=False
        for line in f:
            a=line.split()
            if a[0]=="end":
                assert int(a[1],16)==sum(oracle.values()) and not f.read().strip()
                ended=True;break
            assert a[0]=="case"
            va=int(a[1],16)
            if va not in accepted:continue
            v=[int(x,16) for x in a[1:]]
            _,seed,exhausted=v[:3]
            assert not exhausted and seed in (0,1) and (va,seed) not in seen
            seen.add((va,seed))
            count=v[200]
            assert count==8 and len(v)==201+2*count
            owner,sp=v[5],v[37]
            # Native writes must be the exact argument spill at SP-8.
            written=dict(zip(v[201::2],v[202::2]))
            assert written=={sp-8+i:(owner>>(8*i))&255 for i in range(8)}
            assert v[135]==sp and v[102]==v[4] and v[136:200]==v[38:102]
            # Input memory formula from the existing independent oracle, not
            # the observed returned word. Non-owning model omits stack spill.
            stored=sum((((owner+i)^((owner+i)>>8)^0x5a)&255)<<(8*i) for i in range(8))
            g.write("case "+" ".join(f"{x:x}" for x in (va,seed,owner,stored,v[103]))+"\n")
        assert ended and seen=={(va,s) for va in accepted for s in (0,1)}
        g.write(f"end {len(seen):x}\n")
    if verify:
        assert {va:r["model"] for va,r in accepted.items()}=={va:m for va,m in existing.items() if m.startswith(PREFIX)}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("nonowning-helpers-evidence.tsv",list(next(iter(accepted.values()))))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted.values())
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=len(seen),models=dict(collections.Counter(r["model"] for r in accepted.values())),classification="candidate_until_compiled_semantic_replay_pass")
    (out/"nonowning-helpers-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.catalog,a.manifest,a.out,a.verify_promoted)
