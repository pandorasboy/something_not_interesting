#!/usr/bin/env python3
"""Original non-deleting D1/D2 chains through already modeled base bodies.
Concrete zero-offset RTTI path, primary destructor slot, exact GOT and
dead deleting branch proof. No allocator, unwind or object lifetime."""
from refcounted_base_destructors import *
import refcounted_base_destructors as rb
import frontier185e as frontier
from ordered_tree_single_erase import pinned
CASES=16
def derive(data,current,rank,prior,old):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    p=Proof(image,text,symbols,rank,current)
    # Re-derive historical chain proof with the original inventory rather
    # than treating the previously modeled roots as fresh candidates.
    deps={r["va"]:r for r in old["bounded_direct_dependencies"]}
    deps.update({r["va"]:r for g in old["groups"] for r in g["members"]})
    deps.update(p.deps);deps.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    g=p.groups[GROUP];assert len(g["members"])==61
    desc={};raws={};rows={};excluded=[]
    ref=p.exact(deps[REF]);assert digest(ref)=="893eb7d1d45c11c9a647dfdd6a804a008ad46fadc2002baf9331b56910bde148"
    template=normalized(ref,16,20,[48]);cache={}
    def chain(v,seen=frozenset()):
        if v in cache:return cache[v]
        assert v not in seen and len(seen)<4 and v in deps
        r=deps[v];b=p.exact(r);raws[v]=b
        assert not r["indirect_sites"]
        es={e["offset"]:e["binding"] for e in r["edges"]}
        leaf=len(b)==60
        assert len(b)==(60 if leaf else 68) and sorted(es)==([48] if leaf else [36,56])
        assert normalized(b,16,20,list(es))==(template if leaf else GROUP)
        for o in es:
            rec=p.binding(r,b,o);assert rec["symbol"] in [n for _,n in symbols[rec["target_va"]]]
            assert image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        dead=es[48 if leaf else 56];assert dead["symbol"] in ("_ZN11ubiservices10RootObjectdlEPv","_ZdlPv")
        d=p.vptr(r,b,16,20)
        if leaf:
            assert v in BASES and current[v]["semantic_model"]=="RefcountedBaseDestructorsModel::Destroy"
            out=[dict(va=v,**d)]
        else:
            child=es[36];t=child["target_va"];assert child["symbol"].endswith("D2Ev")
            # Only previously modeled base dependencies. Do not retry
            # historical rejected roots merely as nested dependencies.
            assert current[t]["semantic_model"]=="RefcountedBaseDestructorsModel::Destroy"
            sub=chain(t,seen|{v});path=p.path(d["rtti"],sub[0]["rtti"]);assert path
            d.update(base_binding=child,rtti_path=path)
            out=[dict(va=v,**d),*sub]
        assert len(out)<=3
        cache[v]=out;return out
    for r in g["members"]:
        v=r["va"];assert frontier.eligible(current,prior,v) and current[v]["name"]==r["name"]
        try:
            c=chain(v);desc[v]=dict(chain=c,dead_delete=p.binding(r,raws[v],56));rows[v]=r
        except (ValueError,AssertionError,KeyError):
            excluded.append(dict(va=v,name=r["name"],reason="unproved_base_chain_or_primary_RTTI",diagnostic=traceback.format_exc()))
    assert len(desc)+len(excluded)==61
    return desc,raws,rows,excluded
def generate(a):
    current,rank,prior,_,_=frontier.load(a);old=json.loads(pinned(a.old_rank,"e63031d0722a6d273a569776861b7463c499bfc881aae60d4f737226c8c3e1a1"))
    ds,raws,rows,excluded=derive(a.elf.read_bytes(),current,rank,prior,old)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"refcounted_frontier_fixtures.txt").open("w") as f:
        f.write("gt403-refcounted-base-destructors-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raws) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],body_sha256=digest(raws[va]),descriptor=d,model="RefcountedBaseDestructorsModel::Destroy",native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=frontier.DELTA,inspection_artifact=16749673188,coverage_credit=0,structural_rejections=excluded,models=models,rejected=rejected,native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"refcounted_frontier_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded+rejected:print(e)
    print(f"models={len(models)} comparisons={len(models)*CASES} structural={len(excluded)} replay_rejected={len(rejected)}")
    assert models and len(models)+len(excluded)==61 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","game","prior","next-prior","latest","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
