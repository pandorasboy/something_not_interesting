#!/usr/bin/env python3
"""The ten previously structurally excluded deque node creation variants.
Exact root, allocator adapter and block-size bodies, and separately pinned
previously verified allocator implementation/stride for each typed boundary.
No actual heap, allocator execution, element lifetime or unwind."""
import argparse,csv,json,pathlib,struct,traceback
from deque_node_lifecycle import (Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,digest,pinned,
    RANK_SHA,GROUPS,CASES,replay)
from ordered_tree_position import CATALOG,SUMMARY_SHA,INVENTORY_SHA
PRIOR=(
    ("allocation-growth-families",16613848984,"1eb9307d263bc385c05bb92766ea6049c5f07f1b85cf1ebe5a70a4c213604a69"),
    ("allocation-extension-families",16614752886,"e9727c0ee668c6de6457c905bd18b86eceb34244e0ca1dc6e3fe43eef2c6170a"),
    ("allocation-final-families",16616859911,"ab14bc1dd146e7796deca7a784869185488bf3448214ed4782eb8818b7b030b5"),
)
TARGETS={
    0x1641740:(0x160f070,96,80),0x167d2d4:(0x16642e0,40,80),
    0x1687970:(0x1640d7c,32,72),0x168dbd4:(0x1643de0,32,72),
    0x168f4c8:(0x16648b0,40,80),0x16907b8:(0x166ba94,48,80),
    0x1692b0c:(0x167218c,40,80),0x1694b60:(0x1663d2c,48,80),
    0x169597c:(0x1672be4,104,100),0x1696d4c:(0x16731c8,48,80),
}
def load_allocators(inputs):
    out={}
    wanted={x[0] for x in TARGETS.values()}
    for folder,artifact,sha in PRIOR:
        d=json.loads(pinned(inputs/folder/(folder+"-evidence.json"),sha))
        assert d["elf_sha256"]==lift.SHA
        for m in d["models"]:
            if m["va"] not in wanted:continue
            assert m["va"] not in out
            assert m["model"].endswith("::ContainerAllocate") and m["native_cases"]==16
            assert m["descriptor"]["kind"]==0 and m["descriptor"]["vector"] is False
            out[m["va"]]=dict(artifact=artifact,body_sha256=m["body_sha256"],size=m["size"],
                name=m["name"],model=m["model"],stride=m["descriptor"]["stride"],native_cases=m["native_cases"])
    assert set(out)==wanted
    return out

def derive(data,rank,current,proofs):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    assert len(groups[GROUPS[2][0]]["members"])==16
    def new(v):
        r=current[v]
        return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    selected={r["va"]:2 for r in groups[GROUPS[2][0]]["members"] if new(r["va"])}
    assert set(selected)==set(TARGETS)
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=current[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    def edges(b):
        v=b["va"];size=b["size"];es={}
        for i,word in enumerate(b["words"]):
            w=int(word,16);off=4*i;pc=v+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+size:continue
            rec=stubs.get(t);assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
            assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            es[off]=rec
        if v in saved:assert es=={e["offset"]:e["binding"] for e in saved[v]["edges"]}
        return es
    def shape(v,kind):
        skeleton,size,suffix,offsets=GROUPS[kind]
        b=exact(v)
        assert b["size"]==size and b["name"].startswith("std::_Deque_base<") and suffix in b["name"]
        es=edges(b);assert set(es)==offsets
        ws=[int(w,16) for w in b["words"]]
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==skeleton
        return b,es
    out={};excluded=[]
    for root,kind in sorted(selected.items()):
        try:
            b,recs=shape(root,kind)
            receiver=b["name"].split(GROUPS[kind][2])[0]
            boundaries={};bodies={};bindings={};calls={};dead=[]
            target,expected_stride,size=TARGETS[root]
            proof=proofs[target]
            assert proof["stride"]==expected_stride and proof["size"]==size
            node=recs[40]["target_va"];nb=exact(node);ne=edges(nb)
            assert nb["name"]==receiver+"::_M_allocate_node()" and nb["size"]==60 and set(ne)=={24,40}
            assert current[node]["semantic_model"]=="OrderedDelegationModel::calls_2"
            assert ne[24]["symbol"]=="_ZSt16__deque_buf_sizem" and ne[40]["target_va"]==target
            w=int(nb["words"][5],16);assert w&0xffe0001f==0xd2800000
            stride=(w>>5)&0xffff
            assert stride==expected_stride
            leaf=ne[24]["target_va"];lb=exact(leaf)
            assert lb["name"]=="std::__deque_buf_size(unsigned long)" and current[leaf]["machine_lift"] and not edges(lb)
            tb=exact(target)
            assert tb["name"].startswith("ubiservices::ContainerAllocator<") and tb["name"].endswith(">::allocate(unsigned long, void const*)")
            assert current[target]["semantic_model"]==proof["model"]
            assert all(tb[k]==proof[k] for k in ("body_sha256","size","name"))
            assert tb["size"]==size and current[target]["defined_symbol"]=="1"
            for off,rec in recs.items():
                if off==40:
                    calls[root+off]=rec["branch_va"];bindings[rec["branch_va"]]=rec
                else:
                    if off==120:
                        assert current[rec["target_va"]]["semantic_model"]=="DequeNodeLifecycle::Apply"
                        assert current[rec["target_va"]]["name"].startswith(receiver+"::_M_destroy_nodes(")
                    else:assert rec["symbol"]=={92:"__cxa_end_catch",100:"_Unwind_Resume",104:"__cxa_begin_catch",124:"__cxa_rethrow"}[off]
                    dead.append(dict(owner=root,offset=off,binding=rec))
            for off,rec in ne.items():
                calls[node+off]=rec["branch_va"];bindings[rec["branch_va"]]=rec
            boundaries[node+40]=dict(kind=0,body=tb,binding=ne[40])
            assert len(dead)==5
            out[root]=dict(root=root,kind=2,stride=stride,boundaries=sorted(boundaries.items()),
                bodies=[lb,nb,b],bindings=list(bindings.values()),calls=sorted(calls.items()),excluded=dead,
                prior_allocator=proof)
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    return out,excluded
def generate(a):
    data=a.elf.read_bytes()
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29461
    raw=pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA)
    native={int(r["elf_va"],16):r for r in csv.DictReader(raw.decode().splitlines(),delimiter="\t")}
    models,excluded=derive(data,rank,native,load_allocators(a.prior));cases=[];accepted=[];rejected=[];a.out.mkdir()
    with (a.out/"deque_node_variants_fixtures.txt").open("w") as f:
        f.write("gt403-deque-node-lifecycle-v1\n")
        for v,d in sorted(models.items()):
            try:batch=[replay(d,seed) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            cases.extend(batch);accepted.append(d)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,
        models=accepted,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"deque_node_variants_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded[:4]+rejected[:4]:print(e)
    print(f"{len(accepted)} roots, {len(cases)} native cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert accepted and len(accepted)+len(excluded)+len(rejected)==10
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","prior","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
