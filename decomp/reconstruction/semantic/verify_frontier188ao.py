#!/usr/bin/env python3
"""Independent Frontier188ao standard container release replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import std_container_release as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16915612214
EVIDENCE_SHA="f626460ce1b1c84f6aede1ae1280908e4446646e60441373ef5bc5e7aa6b840a"
FIXTURES_SHA="d588f1b633b7443212020f26051416f5efff47e93f4fd1b15f8bcdd710bc6dd8"
VERDICT_SHA="8060e1221391e3e29ff809bf9f60874a2788f3336b403e32325b47f6a8381f15"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();started=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"std_container_release_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"std_container_release_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"6 distinct roots, 192 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==6 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==192 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    from collections import Counter
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    counts=Counter()
    for v,d in desc.items():
        mode=d["mode"]
        assert d["root"]==v and d["name"]==current[v]["name"] and v in fc.ROOTSETS[mode]
        assert set(map(int,d["bodies"]))==({v,fc.DELETE} if not mode else {v,fc.DELETE,*fc.TRAITS[v]})
        assert set(d["bodies"])==set(d["body_sha256"])
        for t,ws in d["bodies"].items():
            at=int(t);b=b"".join(int(w,16).to_bytes(4,"little") for w in ws)
            assert fc.digest(b)==d["body_sha256"][t] and len(b)==int(current[at]["symbol_extent_bytes"])
            if at!=v:assert at in base and at not in roots
        calls={int(t):at for t,at in d["calls"].items()}
        binds={int(t):b for t,b in d["bindings"].items()}
        targets={pc:binds[at]["target_va"] for pc,at in calls.items()}
        wanted={fc.DELETE:0}
        if mode:
            trait,child=fc.TRAITS[v];wanted.update({v+44:trait,trait+32:child,child+24:fc.DELETE})
        else:wanted.update({v+56:fc.DELETE,v+84:fc.DELETE})
        assert targets==wanted and set(binds)==set(calls.values())
        for at,rec in binds.items():
            assert rec["branch_va"]==at and len(rec["words"])==4
            if rec["target_va"]:assert rec["kind"]=="defined_plt"
            else:assert rec["kind"]=="import_plt" and rec["symbol"]=="free"
    fixture_lines=["gt403-std-container-release-v1"]
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2
        assert len(x)==182 and len(y)==187 and x[:3]==[v,seed,d["mode"]]
        mode,n,first,count=x[2:6];live=n!=0
        assert n==m%8 and first==m%2 and count==(0,1,2,7,0xffffffff,0x100000000,0xffffffffffffffff,128)[m%8]
        obj=bytearray((seed*19+j*7)&255 for j in range(96))
        table=bytearray((seed*31+j*13)&255 for j in range(80))
        nodes=[fc.NODE+0x1000*j for j in range(8)]
        for j,p in enumerate(nodes):table[j*8:j*8+8]=p.to_bytes(8,"little")
        if not mode:
            obj[:8]=(fc.MAP if live else 0).to_bytes(8,"little")
            obj[0x28:0x30]=(fc.MAP+8*first).to_bytes(8,"little")
            obj[0x48:0x50]=(fc.MAP+8*(first+n-1) if live else 0).to_bytes(8,"little")
        assert bytes(x[6:102])==obj and bytes(x[102:])==table
        releases=(nodes[first:first+n]+[fc.MAP] if not mode else [fc.ALLOC]) if live else []
        calls={int(t):at for t,at in d["calls"].items()}
        binds={int(t):b for t,b in d["bindings"].items()}
        rd=set();wr=set();trace=[];events=[]
        def read(at,sz):rd.update(range(at,at+sz))
        def write(at,sz):wr.update(range(at,at+sz))
        def seq(at,lo,hi):trace.extend(range(at+lo,at+hi+4,4))
        def branch(pc,target):
            at=calls[pc];rec=binds[at]
            assert (rec["target_va"] or fc.FREE)==target
            seq(at,0,12);read(bias+rec["slot_va"],8)
        def release(pc,p,lr,sp):
            branch(pc,fc.DELETE);trace.append(fc.DELETE);branch(fc.DELETE,fc.FREE);trace.append(fc.FREE)
            events.append([p,lr,sp])
        if not mode:
            for off in (-48,-32,-24,-16,-8):read(fc.SP+off,8);write(fc.SP+off,8)
            read(fc.OBJ,8);seq(v,0,24)
            if live:
                read(fc.OBJ+0x28,8);read(fc.OBJ+0x48,8);read(fc.MAP+8*first,8*n)
                seq(v,28,48)
                for p in releases[:-1]:
                    seq(v,52,56);release(v+56,p,bias+v+60,fc.SP-48);seq(v,60,64)
                seq(v,68,84);release(v+84,fc.MAP,fc.STOP,fc.SP)
            else:seq(v,88,100)
        else:
            def frame(sp,used):
                write(sp-48,16);write(sp-24,24);read(sp-48,16)
                for off in used:read(sp+off,8)
            frame(fc.SP,(-24,-16,-8) if live else (-16,))
            seq(v,0,28)
            if live:
                trait,child=fc.TRAITS[v];seq(v,32,44);branch(v+44,trait)
                frame(fc.SP-48,(-24,-16,-8));seq(trait,0,32);branch(trait+32,child)
                frame(fc.SP-96,(-16,));seq(child,0,24);release(child+24,fc.ALLOC,bias+child+28,fc.SP-144)
                seq(child,28,32);seq(trait,36,40)
            seq(v,48,52)
        assert c["trace"]==trace and c["reads"]==sorted(rd) and c["writes"]==sorted(wr) and c["events"]==events
        assert [e[0] for e in events]==releases and len(set(releases))==len(releases)
        assert y==[len(rd),len(wr),len(events),*releases,*([0]*(8-len(releases))),*obj,*table]
        gp=c["gp_in"];assert len(gp)==31 and gp[0]==fc.OBJ and gp[30]==fc.STOP
        if mode:assert gp[1:3]==[fc.ALLOC if live else 0,count]
        assert len(c["gp_out"])==31 and c["gp_out"][19:]==gp[19:]
        q=[str(((0x123456789abcdef0+j+seed)<<64)|((0xace00000+j)<<32)|(seed*0x12345+j)) for j in range(32)]
        assert c["simd"]==q
        counts[(mode,live)]+=1
        fixture_lines.append(" ".join(f"{n:x}" for n in x+y))
    assert counts=={(0,False):16,(0,True):112,(1,False):8,(1,True):56},counts
    assert ("\n".join(fixture_lines)+"\n").encode()==fixtures
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188ao-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"std_container_release.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"std_container_release_evidence.json").read_bytes()==evidence
        assert (out/"std_container_release_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"std_container_release_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"std_container_release_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v];mode=d["mode"]
        domain=["actual_original_standard_container_deallocation","initialized_disjoint_bounded_storage_and_null_path","original_deque_node_map_release_in_order" if not mode else "original_vector_traits_new_allocator_chain","exact_guarded_memory_and_release_arguments","no_real_heap_element_destruction_unwind_or_invalid_container_claim"]
        callbacks=["free:explicit_successful_release_boundary_for_distinct_initialized_allocations"]
        ledger[v]=dict(elf_va=f"{v:08x}",model="StdContainerReleaseModel::"+("DequeBaseRelease","VectorDeallocate")[mode],native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==301 and len(union)==31156 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==9632
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==302
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31150,new_roots_this_run=6,new_native_compiled_cases_this_run=192,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-started,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
