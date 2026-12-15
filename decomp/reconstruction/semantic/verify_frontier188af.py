#!/usr/bin/env python3
"""Independent Frontier188af concrete TcpSocket zero-offset base destruction replay and disjoint ledger."""
import argparse,json,os,pathlib,subprocess,sys,tempfile,time
import socket_destructor_chain as fc
from verify_frontier185b import FIELDS
from ordered_tree_single_erase import pinned
ARTIFACT=16907774456
EVIDENCE_SHA="afb923f1897fa59269be1af4cb8843d44792e1acfa9f9eaf43798bc9a666672d"
FIXTURES_SHA="11249074502d7f73e6bc72f06bedb02c3a4297df1c2fee5c9d75f3cd10f95f88"
VERDICT_SHA="72c8fa85bfeb3db74739761570eb3a7a84492943eec4b2199789b7142caf43bf"
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args()
    i=a.inputs.resolve();start=time.monotonic();current,defined,base,ledger,rank=fc.read(i);prior=dict(ledger)
    data=(i/"libgrowtopia.so").read_bytes();assert fc.digest(data)==fc.lift.SHA
    _,symbols=fc.lift.read_elf(data)
    folder=i/"dispatch"
    evidence=pinned(folder/"socket_destructor_chain_evidence.json",EVIDENCE_SHA)
    fixtures=pinned(folder/"socket_destructor_chain_fixtures.txt",FIXTURES_SHA)
    verdict=pinned(folder/"compiled-native-result.txt",VERDICT_SHA)
    assert verdict==b"2 distinct roots, 64 native/compiled comparisons passed\n"
    report=json.loads(evidence)
    assert report["elf_sha256"]==fc.lift.SHA and report["source_catalog_artifact"]==fc.CATALOG and report["inspection_artifact"]==fc.RANK and report["source_delta_artifact"]==fc.PARENT
    roots=set(report["models"]);desc={int(v):d for v,d in report["descriptors"].items()}
    assert roots==set(desc)==fc.ROOTS and len(report["models"])==2 and roots<=defined-base-set(prior) and not roots&fc.EXCLUDED and roots<=set(symbols)
    assert len(report["cases"])==64 and {(c["va"],c["seed"]) for c in report["cases"]}=={(v,s) for v in roots for s in range(32)}
    assert not report["rejected"]
    assert [(c["va"],c["seed"]) for c in report["cases"]]==[(v,s) for v in sorted(roots) for s in range(32)]
    for v,d in desc.items():
        assert d["root"]==v and d["name"]==current[v]["name"]
        chain=d["chain"];assert [x["root"] for x in chain]==([fc.STREAM,fc.SOCKET] if v==fc.STREAM else [fc.SOCKET])
        assert d["path"]==["_ZTIN11ubiservices12StreamSocketE","_ZTIN11ubiservices6SocketE"]
        tcp=d["concrete"];assert tcp["root"]==0x143abbc and tcp["size"]==140 and tcp["point"]==tcp["table"]["va"]+16==31106512
        assert tcp["path"]==["_ZTIN11ubiservices9TcpSocketE",*d["path"]] and tcp["primary_slots"] and tcp["direct_base_calls"]
        assert all(x["target_va"]==tcp["root"] for x in tcp["primary_slots"])
        assert [x["offset"] for x in tcp["direct_base_calls"]]==[60,116]
        assert all(x["binding"]["target_va"]==fc.STREAM and x["binding"]["symbol"]=="_ZN11ubiservices12StreamSocketD2Ev" for x in tcp["direct_base_calls"])
        assert d["receiver_point"]==(tcp["point"] if v==fc.STREAM else 31106800)
        assert d["close"]["va"]==fc.CLOSE and len(d["close"]["words"])==4 and fc.CLOSE in base and not tcp["root"] in roots
        for c in chain:
            assert len(c["words"])==17 and c["point"]==c["table"]["va"]+16 and c["header"]["symbol"]==c["rtti"]
            assert c["binding"]["target_va"]==(fc.CLOSE if c["root"]==fc.SOCKET else fc.SOCKET)
            assert c["dead_delete"]["target_va"]==fc.DELETE
    for c in report["cases"]:
        v=c["va"];seed=c["seed"];d=desc[v];x=c["inputs"];y=c["result"];bias=0x40000000+((seed&1)<<32);m=seed//2;chain=d["chain"];depth=len(chain)
        assert len(x)==166 and len(y)==166 and x[:3]==[v,seed,bias]
        obj,receiver,basepoint=x[3:6];assert obj==fc.OBJ+16*(m%4) and receiver==bias+d["receiver_point"] and basepoint==bias+chain[-1]["point"]
        before=bytearray(x[6:166]);assert int.from_bytes(before[16:24],"little")==receiver;before[16:24]=basepoint.to_bytes(8,"little")
        trace=[];rd=set();wr=fc.span(obj,8)
        for k,b in enumerate(chain):
            frame=fc.SP-32*(k+1);saved=fc.span(frame,16)|fc.span(frame+24,8);rd|=saved|fc.span(bias+b["got"],8)|fc.span(bias+b["binding"]["slot_va"],8);wr|=saved
            t=b["root"];plt=b["binding"]["branch_va"];trace.extend(range(t,t+40,4));trace.extend(range(plt,plt+16,4))
        wr|=fc.span(fc.SP-32*depth-8,8);trace.extend(range(fc.CLOSE,fc.CLOSE+16,4))
        for b in reversed(chain):
            t=b["root"];trace.extend(range(t+40,t+52,4));trace.extend((t+60,t+64))
        assert c["trace"]==trace and c["reads"]==sorted(rd) and c["writes"]==sorted(wr)
        assert c["vptr_events"]==[bias+b["point"] for b in chain]
        assert y==[0,basepoint,0x60000000,len(rd),len(wr),depth,*before]
        gp=c["gp_in"].copy();assert len(gp)==31 and gp[0]==obj and gp[30]==fc.STOP and len(c["simd"])==32
        gp[0]=0;gp[1]=basepoint;gp[16]=bias+chain[-1]["binding"]["slot_va"];gp[17]=bias+fc.CLOSE
        assert c["gp_out"]==gp
    reconstruction=pathlib.Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(prefix="gt403-frontier188af-") as tmp:
        tmp=pathlib.Path(tmp);out=tmp/"verified"
        subprocess.run([sys.executable,str(reconstruction/"semantic"/"socket_destructor_chain.py"),"--inputs",str(i),"--out",str(out)],check=True)
        assert (out/"socket_destructor_chain_evidence.json").read_bytes()==evidence
        assert (out/"socket_destructor_chain_fixtures.txt").read_bytes()==fixtures
        exe=tmp/"native"
        subprocess.run(["c++","-std=c++17","-O2","-ffp-contract=off","-Wall","-Wextra","-Wpedantic","-Werror","-I",str(reconstruction/"include"),str(reconstruction/"tests"/"socket_destructor_chain_native.cpp"),"-o",str(exe)],check=True)
        assert subprocess.check_output([str(exe),str(out/"socket_destructor_chain_fixtures.txt")])==verdict
    for v in sorted(roots):
        d=desc[v]
        domain=["actual_original_Socket_non_deleting_base_destructor_chain","concrete_TcpSocket_primary_RTTI_and_direct_StreamSocket_D2_call_proof","unique_zero_offset_StreamSocket_Socket_base_path","initialized_base_subobject_not_standalone_abstract_StreamSocket","actual_original_noop_Socket_Close_body","exact_vptr_stores_trace_stack_and_register_state","no_OS_close_deletion_unwind_or_complete_TcpSocket_lifetime"]
        callbacks=[]
        ledger[v]=dict(elf_va=f"{v:08x}",model="SocketDestructorChainModel::DestroyBase",native_compiled_cases="32",conditional_objects=json.dumps(domain),callbacks=json.dumps(callbacks))
    assert all(ledger.get(v)==row for v,row in prior.items())
    union=base|set(ledger);assert len(base)==30855 and len(defined)==48120 and len(ledger)==261 and len(union)==31116 and union<=defined and not base&set(ledger) and not fc.EXCLUDED&union
    cases=sum(int(r["native_compiled_cases"]) for r in ledger.values());assert cases==8352
    a.out.mkdir()
    with (a.out/"verified-delta.tsv").open("w") as f:
        print("\t".join(FIELDS),file=f)
        for v in sorted(ledger):
            vals=[ledger[v][k] for k in FIELDS];assert all("\t" not in x and "\n" not in x for x in vals)
            print("\t".join(vals),file=f)
    assert len((a.out/"verified-delta.tsv").read_bytes().splitlines())==262
    summary=dict(elf_sha256=fc.lift.SHA,parent_catalog_artifact=fc.CATALOG,parent_inventory_sha256=fc.INV_SHA,source_delta_artifact=fc.PARENT,source_evidence_artifacts=[ARTIFACT],source_commit=os.environ.get("GITHUB_SHA","local"),full_historical_replay=False,defined_dynamic_starts=len(defined),parent_modeled=len(base),prior_verified_union_count=31114,new_roots_this_run=2,new_native_compiled_cases_this_run=64,verified_new_roots=len(ledger),verified_new_native_compiled_cases=cases,lost_prior_roots=len((base|set(prior))-union),duplicate_roots=len(base&set(ledger)),verified_union_count=len(union),remaining=len(defined-union),retained_excluded_roots=sorted(fc.EXCLUDED),elapsed_seconds=round(time.monotonic()-start,2),delta_sha256=fc.digest((a.out/"verified-delta.tsv").read_bytes()))
    (a.out/"verified-delta-summary.json").write_text(json.dumps(summary,indent=2)+"\n");print(json.dumps(summary,indent=2),flush=True)
if __name__=="__main__":main()
