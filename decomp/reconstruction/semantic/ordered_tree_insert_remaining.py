#!/usr/bin/env python3
"""Remaining 116-byte tree and 68-byte map hinted-insert entries with
already machine-modeled 836-byte hinted lookup closures. Execute original
adapters, hint/unique traversal and iterator FDEs; typed comparator and
normal-return insertion snapshot boundaries, not insertion/rebalancing,
allocator or key-object lifetime semantics. No closure-only root credit.
The two optimized string entries are deliberately separate.
"""
import argparse,csv,json,pathlib,struct,sys,traceback
import ordered_tree_insert_forward as forward
import ordered_tree_hint as hints
import ordered_tree_position as pos
from ordered_tree_single_erase import (
    Image,lift,df,Cs,CS_ARCH_ARM64,CS_MODE_ARM,digest,pinned,CATALOG,SUMMARY_SHA,INVENTORY_SHA,RANK_SHA)
TREE,MAP=forward.TREE,forward.MAP
CASES=32
PREDECESSOR,SUCCESSOR=pos.PREDECESSOR,hints.SUCCESSOR

def derive(data,rank,current):
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    groups={g["skeleton_sha256"]:g for g in rank["groups"]}
    assert len(groups[TREE]["members"])==54 and len(groups[MAP]["members"])==53
    def new(v):
        r=current[v]
        return r["defined_symbol"]=="1" and not r["machine_lift"] and not r["semantic_model"]
    trees={m["va"]:next(e["binding"]["target_va"] for e in m["edges"] if e["offset"]==44)
           for m in groups[TREE]["members"] if new(m["va"])}
    allmaps={m["va"]:next(e["binding"]["target_va"] for e in m["edges"] if e["offset"]==52)
             for m in groups[MAP]["members"] if new(m["va"])}
    assert len(trees)==len(allmaps)==31 and set(allmaps.values())==set(trees)
    string_tree={v:h for v,h in trees.items() if current[h]["symbol_extent_bytes"]=="568"}
    assert string_tree=={0x122b01c:0xab6988}
    assert {v:t for v,t in allmaps.items() if t in string_tree}=={0x122a328:0x122b01c}
    trees={v:h for v,h in trees.items() if v not in string_tree}
    maps={v:t for v,t in allmaps.items() if t in trees}
    assert len(trees)==len(maps)==30 and len(set(trees.values()))==30
    assert all(current[h]["machine_lift"]=="bulk_closed_fde_local_binding" and
               current[h]["symbol_extent_bytes"]=="836" for h in trees.values())
    sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
    from fde_batch import fde_extents
    fdes,_=fde_extents(data,text,symbols)
    fbody={}
    for v,n,sha in ((PREDECESSOR,112,pos.PREDECESSOR_SHA),(SUCCESSOR,96,hints.SUCCESSOR_SHA)):
        fde=fdes[v]
        assert fde["size"]==n and current[v]["defined_symbol"]=="0" and v not in symbols
        raw=image.file_bytes(v,n)
        assert digest(raw)==sha and len(list(dis.disasm(raw,v)))*4==n
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        for i,x in enumerate(words):
            w=int(x,16)
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000)
            if w&0x7c000000==0x14000000:
                assert not w&0x80000000 and v<=v+4*i+4*lift.sign_value(w&0x3ffffff,26)<v+n
        fbody[v]=dict(va=v,name=current[v]["name"],size=n,aliases=[],body_sha256=sha,words=words,fde=fde,coverage_credit=0)
    cache={}
    def exact(v):
        if v in cache:return cache[v]
        size,={n for n,_ in symbols[v]}
        assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=current[v]["name"]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),
               words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)])
        assert current[v]["defined_symbol"]=="1" and int(current[v]["symbol_extent_bytes"])==size
        if v in saved:assert all(saved[v][k]==b[k] for k in ("name","size","body_sha256","aliases"))
        assert len(list(dis.disasm(raw,v)))*4==size
        cache[v]=b
        return b
    def edges(b,allowed_fde=None):
        v=b["va"];size=b["size"];es={}
        for i,x in enumerate(b["words"]):
            w=int(x,16);off=4*i;pc=v+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+size:continue
            if t==allowed_fde:
                assert size==48 and off==20 and w&0xfc000000==0x94000000
                es[off]=dict(offset=off,target=t,kind="call",binding=None,aliases=[])
                continue
            rec=stubs.get(t)
            assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
            assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            assert w&0xfc000000==0x94000000 or w&0xfc000000==0x14000000
            es[off]=dict(offset=off,target=t,kind="call" if w&0x80000000 else "tail",binding=rec,aliases=[])
        if v in saved:assert {k:x["binding"] for k,x in es.items()}=={e["offset"]:e["binding"] for e in saved[v]["edges"]}
        return es
    def bound(b,offsets,sha):
        es=edges(b);assert set(es)==offsets
        ws=[int(w,16) for w in b["words"]]
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<"+"I"*len(ws),*ws))==sha
        return {k:x["binding"] for k,x in es.items()}
    out={};excluded=[]
    for root in sorted(set(trees)|set(maps)):
        try:
            kind=int(root in maps);tree=maps[root] if kind else root;hint=trees[tree]
            tb=exact(tree);assert tb["size"]==116 and "::_M_insert_unique_(" in tb["name"]
            te=bound(tb,{28,44,80,96},TREE)
            hb=exact(hint);assert hb["size"]==836 and "::_M_get_insert_hint_unique_pos(" in hb["name"]
            he=bound(hb,hints.OFFSETS,hints.GROUP)
            receiver=tb["name"].split("::_M_insert_unique_(")[0]
            assert hb["name"].startswith(receiver+"::_M_get_insert_hint_unique_pos(")
            assert te[44]["target_va"]==hint
            fallback=he[204]["target_va"];assert he[204]==he[492]==he[780]
            fb=exact(fallback);assert fb["size"]==384 and fb["name"].startswith(receiver+"::_M_get_insert_unique_pos(")
            assert current[fallback]["machine_lift"]=="bulk_closed_fde_local_binding"
            fe=bound(fb,pos.OFFSETS,pos.GROUP)
            assert fe[88]==fe[284] and fe[236]==fe[328]==fe[360]
            comp=fe[88]["target_va"];cb=exact(comp)
            assert comp in saved and cb["name"].startswith(("std::less<","ubiservices::CaseInsensitiveStringComp::operator()")) and "operator()(" in cb["name"]
            assert not new(comp) and all(he[off]==fe[88] for off in hints.CMP)
            dec=he[352]["target_va"];inc=he[640]["target_va"]
            assert dec==fe[256]["target_va"] and dec!=inc
            for v,fn,target in ((dec,"--",PREDECESSOR),(inc,"++",SUCCESSOR)):
                b=exact(v)
                assert b["name"].startswith("std::_Rb_tree_iterator<") and b["name"].endswith("::operator"+fn+"()")
                assert current[v]["machine_lift"]=="bulk_closed_tree" and b["size"]==48
                assert edges(b,target)=={20:dict(offset=20,target=target,kind="call",binding=None,aliases=[])}
            insert=te[80]["target_va"];ib=exact(insert)
            assert ib["name"].startswith(receiver+"::_M_insert_(") and ib["size"]==264 and insert in saved
            assert current[te[28]["target_va"]]["semantic_model"]=="LibraryQueryModel::pair_first_reference"
            assert current[te[96]["target_va"]]["semantic_model"]=="PointerIteratorModel::from_pointer"
            if kind:
                mb=exact(root);assert mb["size"]==68 and mb["name"].startswith("std::map<") and "::insert(" in mb["name"]
                me=bound(mb,{36,52},MAP)
                assert me[52]["target_va"]==tree and current[me[36]["target_va"]]["semantic_model"]=="PointerIteratorModel::from_reference"
            bodies=dict(fbody);bindings={};calls={};visiting=set();boundary_sites=[]
            def visit(v,depth):
                assert depth<=12 and v not in visiting
                if v in bodies:return
                assert len(bodies)<80
                if v not in (root,tree):assert not new(v)
                b=exact(v);visiting.add(v)
                assert ("std::" in b["name"] or "__gnu_cxx::" in b["name"]) and any(a.startswith(("_ZSt","_ZNSt","_ZNKSt","_ZN9__gnu_cxx","_ZNK9__gnu_cxx")) for a in b["aliases"])
                for off,e in edges(b,{dec:PREDECESSOR,inc:SUCCESSOR}.get(v)).items():
                    site=v+off;t=e["target"];rec=e["binding"]
                    calls[site]=t
                    if rec is None:
                        assert (v,t) in ((dec,PREDECESSOR),(inc,SUCCESSOR))
                        continue
                    target=rec["target_va"];bindings[t]=rec
                    if target==comp:
                        assert (v==hint and off in hints.CMP) or (v==fallback and off in (88,284))
                        boundary_sites.append(site)
                    elif target==insert:
                        assert (v,off)==(tree,80)
                    else:visit(target,depth+1)
                visiting.remove(v);bodies[v]=b
            visit(root,0)
            assert len(boundary_sites)==7 and all(v in bodies for v in (root,tree,hint,fallback,dec,inc)) and insert not in bodies and comp not in bodies
            out[root]=dict(root=root,kind=kind,tree=tree,hint=hint,compare=comp,comparator_body=cb,
                           comparator_binding=fe[88],boundary_sites=sorted(boundary_sites),fallback=fallback,
                           decrement=dec,increment=inc,insert=insert,insert_body=ib,insert_binding=te[80],insert_site=tree+80,
                           bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()))
        except (AssertionError,KeyError,ValueError,TypeError):
            excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)==60
    return out,excluded

def generate(a):
    data=a.elf.read_bytes()
    rank=json.loads(pinned(a.inspection,RANK_SHA))
    summary=json.loads(pinned(a.catalog/"catalog-summary.json",SUMMARY_SHA))
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==29566
    current={int(r["elf_va"],16):r for r in csv.DictReader(pinned(a.catalog/"native-functions.tsv",INVENTORY_SHA).decode().splitlines(),delimiter="\t")}
    ds,excluded=derive(data,rank,current);a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"ordered_tree_insert_remaining_fixtures.txt").open("w") as f:
        f.write("gt403-ordered-tree-insert-forward-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[forward.replay(d,i) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=16609809024,
        models=models,cases=cases,structural_rejections=excluded,rejected=rejected,coverage_credit_pending_compiled_comparison=True,domain=__doc__,
        separate_optimized_string_entries=[0x122a328,0x122b01c])
    (a.out/"ordered_tree_insert_remaining_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in excluded[:4]+rejected[:4]:print(x)
    print(f"{len(models)} roots, {len(cases)} cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(models)==60 and not excluded and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","inspection","catalog","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
