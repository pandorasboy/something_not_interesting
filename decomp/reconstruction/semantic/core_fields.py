#!/usr/bin/env python3
"""Independent read and write semantic passes over exact verified leaf bodies.

Use only pinned complete native cases, not Python-generated expected outputs.
The generated C++ replays the original captured return channel and exact write
set. Scratch-register effects remain covered by the existing machine model.
"""
import argparse, collections, csv, hashlib, json, pathlib, re, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
import lift
RET=("return",0,0,0,64)
OWNER=re.compile(r"^(?:NetAvatar|AvatarData|World\w*|ItemInfo\w*|AudioManager\w*|GameLogicComponent|Tile\w*|Inventory\w*)::(\w+)\((.*)\)(?: const)?$")
READ=re.compile(r"^(?:Get|Is|Has|Can|Should|OnSolid|SolidObjectRecentlyAdded|ConsumablesAreJammed)")
WRITE=re.compile(r"^(?:Set|Clear|Toggle|Remove|Cancel|OnAdd|OnRemove|OnMod|OnSet|OnHide|OnShow|OnRaceEnd)")
WIDTHS=(8,16,32,64)

def classify(name,ops,mode):
    m=OWNER.fullmatch(name)
    if not m or not ops or ops[-1]!=RET:return
    method,args=m.groups()
    b=ops[:-1]
    if mode=="read" and READ.match(method):
        if len(b)==1:
            a=b[0]
            if not args and a[:3]==("load",0,0) and a[4] in WIDTHS and a[3]>=0:
                return "load",a[3],a[4]//8,0
            if not args and a[:3]==("add",0,0) and a[4]==64:
                return "address",a[3],0,0
            if not args and a[:3]==("v_mem",0,0) and a[4:]==(32,True,0,-1,0,0) and a[3]>=0:
                return "float_load",a[3],4,0
            if a[:3]==("const",0,0) and a[4] in (32,64):
                return "constant",0,0,a[3]
            if a in (("move",0,31,0,32),("move",0,31,0,64)):
                return "constant",0,0,0
        if not args and len(b)==2:
            a,c=b
            if a[:3]==("load",8,0) and a[3]>=0:
                if a[4]==64 and c[:3]==("add",0,8) and c[4]==64:
                    return "pointer_offset",a[3],8,c[3]
                if a[4] in WIDTHS and c[:3]==("bitfield",0,8) and c[3]==c[5] and c[4]==32 and not c[6] and c[3]<a[4]:
                    return "bit",a[3],a[4]//8,c[3]
        if len(b)==3:
            a,c,d=b
            if a[:3]==("load",8,0) and a[3]>=0 and a[4] in (8,16,32):
                if not args and c[:3]==("flagimm",31,8) and c[4:]==(32,"sub"):
                    if d==("select",0,31,31,32,1,1):return "equal",a[3],a[4]//8,c[3]
                    if d==("select",0,31,31,32,0,1):return "unequal",a[3],a[4]//8,c[3]
                if args=="unsigned int" and c==("flagreg",31,8,1,32,"and",0,0) and d==("select",0,31,31,32,0,1):
                    return "mask_nonzero",a[3],a[4]//8,0
    if mode=="write" and WRITE.match(method):
        if len(b)==1:
            a=b[0]
            if a[0]=="store" and a[2]==0 and a[3]>=0 and a[4] in WIDTHS and a[1] in (1,31):
                return ("store_arg" if a[1]==1 else "clear"),a[3],a[4]//8,0
            if args=="float" and a[:3]==("v_mem",0,0) and a[4:]==(32,False,0,-1,0,0) and a[3]>=0:
                return "float_store",a[3],4,0
        if len(b)==2:
            a,s=b
            if s[:3]==("store",8,0) and s[3]>=0 and s[4] in WIDTHS:
                if args=="bool" and a==("logicimm",8,1,1,32,"and") and s[4]==8:
                    return "bool_store",s[3],1,0
                if a[:3]==("const",8,0) and a[4] in (32,64):
                    return "store_constant",s[3],s[4]//8,a[3]
                if a[:3]==("load",8,0) and a[3]>=0 and a[4]==s[4]:
                    return "copy",s[3],s[4]//8,a[3]
        if len(b)==3:
            a,c,s=b
            if a[:3]==("load",8,0) and s[:3]==("store",8,0) and a[3]>=0 and s[3]>=0 and a[4]==s[4] and a[4] in (8,16,32):
                if a[3]==s[3] and c[0] in ("add","sub") and c[1:3]==(8,8) and c[4]==32:
                    return c[0],s[3],s[4]//8,c[3]
                if c[:5]==("regop",8,8,1,32) and c[5] in ("add","or","bic","xor") and c[6:]==(0,0):
                    return "arg_"+c[5],s[3],s[4]//8,a[3]

def generate(leaf,catalog,manifest,out,mode,verify):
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
    prefix="Core"+mode.title()+"Model::"
    out.mkdir(parents=True,exist_ok=False)
    accepted={}
    with (out/"core-fields.inc").open("w") as cpp:
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"]
            if oracle[va]!=2 or va in existing and not existing[va].startswith(prefix):continue
            n=native[va]
            if n["defined_symbol"]!="1" or int(n["symbol_extent_bytes"] or 0)!=row["size"]:continue
            words=[int(w,16) for w in row["words"]]
            decoded,reason=lift.decode_body(words)
            assert not reason and [list(o) for o in decoded]==row["ops"] and 4*len(words)==row["size"]
            spec=classify(n["name"],tuple(map(tuple,decoded)),mode)
            if not spec:continue
            rule,offset,size,param=spec
            assert va not in accepted
            accepted[va]=dict(elf_va=f"{va:08x}",model=prefix+rule,native_symbol=n["name"],offset=offset,size=size,parameter=param,
                exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),native_cases=2)
            cpp.write(f"{{0x{va:x}ULL,{json.dumps(n['name'])},Rule::{rule},{offset}U,{size}U,0x{param:x}ULL}},\n")
    assert accepted
    seen=set()
    with (leaf/"native-fixtures.txt").open() as f,(out/"core-fields-fixtures.txt").open("w") as g:
        assert f.readline().strip()=="gt403-native-fixtures-v4"
        g.write("gt403-core-fields-v1 "+mode+"\n")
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
            assert len(v)==201+2*count
            expected=v[136] if accepted[va]["model"].endswith("::float_load") else v[103]
            if mode=="read":assert count==0
            else:
                assert count==accepted[va]["size"]
                assert v[103]==v[5]
            g.write("case "+" ".join(f"{x:x}" for x in (va,seed,v[5],v[6],v[38],expected,count,*v[201:]))+"\n")
        assert ended and seen=={(va,s) for va in accepted for s in (0,1)}
        g.write(f"end {len(seen):x}\n")
    if verify:
        assert {va:r["model"] for va,r in accepted.items()}=={va:m for va,m in existing.items() if m.startswith(prefix)}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("core-fields-evidence.tsv",list(next(iter(accepted.values()))))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted.values())
    result=dict(elf_sha256=lift.SHA,mode=mode,accepted_addresses=len(accepted),native_cases=len(seen),models=dict(collections.Counter(r["model"] for r in accepted.values())),classification="candidate_until_compiled_semantic_replay_pass")
    (out/"core-fields-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--mode",choices=("read","write"),required=True)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.catalog,a.manifest,a.out,a.mode,a.verify_promoted)
