#!/usr/bin/env python3
"""Named constant properties backed by exact immutable ELF bytes.

Only complete, straight-line literal-load/return or literal-load/store bodies
are accepted. Derive the model from the original instruction words and
immutable input overlay, then check it against the separately captured native
outputs at both load biases. Output words and initializer offsets remain raw
evidence, not assertions about C++ return ABI, member types or object layout.
"""
import argparse, csv, hashlib, json, pathlib, re, sys, collections
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
import lift

RET=("return",0,0,0,64)
INIT_NAMES={
    "HarvestScarfRenderObject::Init()",
    "PrismaticAuraRenderObject::Init()",
    "LightningGauntlets::Init()",
    "WaterfallCapeRenderObject::Init()",
    "SwappingTilesHelper::Clear()",
}
SCALAR_NAMES={"App::GetVersion()", "MysticTonfaRenderObject::HandItemImpl::GetMannequinArmAngle() const"}

def classify(name,va,ops):
    if len(ops)<3 or ops[-1]!=RET:return None
    adr,load=ops[:2]
    if adr[0]!="pcaddr" or adr[1] not in (8,9) or adr[4:]!=(64,True):return None
    if load[:3]!=("v_mem",0,adr[1]) or load[4] not in (32,64,128) or load[5:]!=(True,0,-1,0,0):return None
    size=load[4]//8
    target=(va&~4095)+adr[3]+load[3]
    rest=ops[2:-1]
    if not rest and size==4 and (name in SCALAR_NAMES or re.fullmatch(r"(?:Turtle|Splinter)Animation<.*>::AppearanceTimeMs\(\) const",name)):
        return "scalar",target,size,0,()
    if size==8 and rest==(("v_mem",0,8,0,64,False,0,-1,0,0),) and re.search(r"::Get\w+(?:Frame|Offset)\((?:float|AvatarRenderData const\*)?\)(?: const)?$",name):
        return "pair",target,size,0,()
    if name in INIT_NAMES:
        zeros=()
        if name=="WaterfallCapeRenderObject::Init()" and len(rest)==2 and rest[0]==("store",31,0,144,32):
            zeros=tuple(range(144,148));rest=rest[1:]
        if len(rest)==1 and rest[0][:3]==("v_mem",0,0) and rest[0][4:]==(size*8,False,0,-1,0,0):
            offset=rest[0][3]
            if 0<=offset<=144 and not set(range(offset,offset+size))&set(zeros):
                return "initialize",target,size,offset,zeros
    return None

def read_cases(data):
    with (data/"data-fixtures.txt").open() as f:
        assert f.readline().strip()=="gt403-immutable-data-fixtures-v1"
        result={};ended=False
        for line in f:
            a=line.split()
            if a[0]=="end":
                assert [int(x,16) for x in a[1:]]==[len(result),0] and not f.read().strip()
                ended=True;break
            assert a[0]=="case"
            v=[int(x,16) for x in a[1:]]
            va,seed,exhausted,base=v[:4]
            assert not exhausted and seed in (0,1) and (va,seed) not in result
            assert base==va+lift.CODE_BIAS+(0x100000000 if seed else 0)
            pos=200
            def mapping():
                nonlocal pos
                n=v[pos];pos+=1
                m={v[pos+2*j]:v[pos+2*j+1] for j in range(n)}
                assert len(m)==n and all(0<=b<256 for b in m.values())
                pos+=2*n
                return m
            written=mapping();overlay=mapping()
            n=v[pos];pos+=1;reads=set(v[pos:])
            assert n==len(reads)==len(v)-pos
            result[va,seed]=(base-va,v[5:38],v[103:136],v[136:138],written,overlay,reads)
        assert ended
    return result

def generate(leaf,data,catalog,manifest,out,verify):
    coverage=json.loads((leaf/"coverage.json").read_text())
    ds=json.loads((data/"data-summary.json").read_text())
    cs=json.loads((catalog/"catalog-summary.json").read_text())
    assert coverage["elf_sha256"]==ds["elf_sha256"]==cs["elf_sha256"]==lift.SHA
    rows={r["va"]:r for r in json.loads((leaf/"manifest.json").read_text())}
    original={r["va"]:r for r in json.loads((data/"manifest.json").read_text())}
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==coverage["lifted"]==cs["leaf_machine_lifts"]
    assert len(original)==ds["data_backed_models"]==cs["immutable_elf_data_verified_models"]
    assert ds["complete_native_cases"]==2*len(original)
    assert (data/"native-cpp-result.txt").read_text().strip()==f"{2*len(original)} direct native/compiled C++ fixture cases passed"
    cases=read_cases(data)
    assert set(cases)=={(va,s) for va in original for s in (0,1)}
    with (catalog/"native-functions.tsv").open() as f:
        native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];counts=collections.Counter();tests=0
    with (out/"immutable-properties.inc").open("w") as cpp,(out/"immutable-properties-fixtures.txt").open("w") as fixtures:
        fixtures.write("gt403-immutable-properties-v1\n")
        for va,record in sorted(original.items()):
            assert oracle[va]==2
            if va in existing and not existing[va].startswith("ImmutablePropertyModel::"):continue
            row=rows[va];name=native[va]["name"]
            words=[int(w,16) for w in row["words"]]
            decoded,reason=lift.decode_body(words)
            assert not reason and [list(op) for op in decoded]==row["ops"] and 4*len(words)==row["size"]
            spec=classify(name,va,tuple(map(tuple,decoded)))
            if not spec:continue
            rule,target,size,offset,zeros=spec
            assert record["native_cases"]==2
            assert any(r["target_va"]==target and r["size"]==size and r["classification"]=="immutable_file_data" for r in record["loads"])
            assert set(range(target,target+size))==set(record["immutable_read_vas"])
            constant=None
            for seed in (0,1):
                bias,regs,end,vec,written,overlay,reads=cases[va,seed]
                addresses=set(range(bias+target,bias+target+size))
                assert set(overlay)==reads==addresses
                raw=bytes(overlay[bias+target+i] for i in range(size))
                if constant is None:constant=raw
                assert raw==constant
                expected={}
                if rule=="scalar":
                    assert not written and vec[1]==0 and vec[0] < 2**32
                    native_bytes=vec[0].to_bytes(4,"little")
                else:
                    base=regs[8 if rule=="pair" else 0]
                    span=set(range(offset,offset+size))|set(zeros)
                    assert set(written)=={base+i for i in span}
                    native_bytes=bytes(written[base+offset+i] for i in range(size))
                    expected={i:written[base+i] for i in sorted(span)}
                # The test input is the original read overlay, not the
                # captured output. Compare the latter in compiled C++.
                patch=" ".join(f"{i:x} {b:x}" for i,b in expected.items())
                fixtures.write(f"case {va:x} {seed:x} {native_bytes.hex()} {len(expected):x}"+(" "+patch if patch else "")+"\n")
                tests+=1
            padded=constant+bytes(16-size)
            init=",".join(f"0x{b:02x}" for b in padded)
            cpp.write(f"{{0x{va:x}ULL,{json.dumps(name)},ImmutableRule::{rule},{size}U,{offset}U,{str(bool(zeros)).lower()},{{{init}}}}},\n")
            accepted.append(dict(elf_va=f"{va:08x}",model="ImmutablePropertyModel::"+rule,native_symbol=name,
                literal_va=f"{target:08x}",literal_bytes=constant.hex(),offset=offset,zero_offsets=",".join(map(str,zeros)),
                exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),native_cases=2))
            counts[rule]+=1
        fixtures.write(f"end {tests:x}\n")
    assert len(accepted)>40 and tests==2*len(accepted)
    if verify:
        assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith("ImmutablePropertyModel::")}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("immutable-properties-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted)
    summary=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=tests,models=dict(counts),
                 classification="candidate_until_compiled_semantic_replay_pass")
    (out/"immutable-properties-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","data","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.data,a.catalog,a.manifest,a.out,a.verify_promoted)
