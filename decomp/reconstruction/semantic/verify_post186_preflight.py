#!/usr/bin/env python3
"""Replay every catalog186 incremental verification stage in isolated namespaces.
Pin each original input/output ZIP, reproduce each cumulative ledger exactly,
and reconcile newly executed roots against the final 301 rows.
No full historical catalog claim is made by this preflight."""
import argparse,concurrent.futures,csv,hashlib,io,json,os,pathlib,re,subprocess,sys,tempfile,time

HERE=pathlib.Path(__file__).resolve().parent
REPO=HERE.parents[2]
ELF_SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
CATALOG=16802044176
INVENTORY_SHA="0943ebe6a0a56837e9d1c42432523e480d5edf6d83ae31f999524e795414a19d"
CATALOG_SUMMARY_SHA="bc52c6b0ef095a38a3390a072d3b61500f18496e42d44b63bf3aca48519f288c"
FINAL=16849568304
FINAL_ZIP_SHA="eadaf6690f69f7d71fb50f3f9729c0723c50989383097d283301b91fafa643d3"
FINAL_SHA="feab0857a3b0c7dc01c4f35b73877551760944a16577e807fb0c1979f353a6b9"
FINAL_SUMMARY_SHA="18edf9558f7b3b2e44ad7fda29c9fcd76e33c5a8cbc802a7b49d03b6fc9db209"
FIELDS=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
EXCLUDED={0x1777564,0x177758c}
# Historical workflow blobs at checkpoint 5760f183ef1bcec96757ab755569d182e6aea1f9.
# These contain the individually pinned SHA-256 ZIP digests and stage aliases.
# Each output ledger is the exact archive used by the next historical stage.
STAGES=(
 ("186","b2056e18bc2611981305228266f3c52748494348",16803152506,19),
 ("186b","c49c75b4234652e1af7b54405c7e691e92e6ca00",16804452982,40),
 ("186c","b6f23e15e1b651460485894703796f1f4fe936e1",16843709948,55),
 ("186d","f72bbb327266f00d3411dd86a1cc533ae4a86d14",16844873454,62),
 ("186e","ee5fee8ab7d6082759ded2d3240226920c0d5b9f",16845473673,66),
 ("186f","e98568022c633fc8deffbb14134f2c06d8826cd3",16845857188,68),
 ("186g","49b733549e7bc3b29d6fa1c362b2eb7d566fad07",16846614156,121),
 ("186h","ea1ab4f7ff724ee9d650a3e1b1f606cc43d07683",16847926721,184),
 ("186i","5b1d29128444932fd6c229d33993db8e36c81608",16849305170,247),
 ("186j","ec389131664a60be006501ae211237850d38a79e",FINAL,301),
)
def sha(b):return hashlib.sha256(b).hexdigest()
def pinned(p,h):
    b=p.read_bytes()
    assert sha(b)==h,(str(p),"SHA-256 mismatch")
    return b
def manifest():
    pins={};stages=[]
    for name,blob,output,count in STAGES:
        path=REPO/".github"/"workflows"/f"reconstruction-incremental{name}.yml"
        raw=path.read_bytes()
        assert hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()==blob,(name,"historical workflow changed")
        aliases={}
        for id,digest,alias in re.findall(r"^\s+'(\d+) ([0-9a-f]{64}) ([A-Za-z0-9_-]+)'",raw.decode(),re.M):
            assert id not in pins or pins[id]==digest,(name,id,"conflicting pin")
            assert alias not in aliases
            pins[id]=digest;aliases[alias]=int(id)
        script=f"verify_frontier{name}.py"
        assert f"decomp/reconstruction/semantic/{script} --inputs " in raw.decode()
        assert (HERE/script).is_file()
        assert aliases["catalog"]==CATALOG and aliases["rank"]==16749673188
        stages.append(dict(stage=name,workflow_blob=blob,verifier=script,inputs=aliases,output=output,cumulative_roots=count))
    pins[str(FINAL)]=FINAL_ZIP_SHA
    assert {str(i) for s in stages for i in [*s["inputs"].values(),s["output"]]}==set(pins)
    return dict(format="gt403-post186-consolidation-v1",baseline_commit="5760f183ef1bcec96757ab755569d182e6aea1f9",artifacts=pins,stages=stages)
def manifest_bytes():return (json.dumps(manifest(),sort_keys=True,indent=2)+"\n").encode()
def download(inputs):
    m=manifest();dest=inputs/"artifacts"
    assert not dest.exists(),"Use a fresh input directory for pinned downloads"
    records=[f"{k} {v} id-{k}" for k,v in sorted(m["artifacts"].items(),key=lambda x:int(x[0]))]
    subprocess.run(["bash",str(HERE/"fetch_pinned_artifacts.sh"),str(dest),*records],check=True)
    (inputs/"source-manifest.json").write_bytes(manifest_bytes())
    print(f"Downloaded {len(records)} individually pinned archives",flush=True)
def artifact(inputs,id):
    p=inputs/"artifacts"/f"id-{id}"
    assert p.is_dir(),f"missing pinned artifact {id}"
    return p
def rows(raw,ledger=False):
    reader=csv.DictReader(io.StringIO(raw.decode()),delimiter="\t")
    if ledger:assert reader.fieldnames==FIELDS
    entries=list(reader);result={int(r["elf_va"],16):r for r in entries}
    assert len(entries)==len(result)
    if ledger:
        for v,r in result.items():
            assert r["elf_va"]==f"{v:08x}" and r["model"] and int(r["native_compiled_cases"])>0
            for key in ("conditional_objects","callbacks"):
                q=json.loads(r[key]);assert isinstance(q,list) and all(isinstance(z,str) for z in q)
    return result
def baseline(inputs):
    p=artifact(inputs,CATALOG)
    s=json.loads(pinned(p/"catalog-summary.json",CATALOG_SUMMARY_SHA))
    assert s["elf_sha256"]==ELF_SHA and s["unique_modeled_dynamic_starts"]==30247 and s["defined_dynamic_starts"]==48120
    current=rows(pinned(p/"native-functions.tsv",INVENTORY_SHA))
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    modeled={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(modeled)==30247
    return current,defined,modeled
def final_ledger(inputs):
    p=artifact(inputs,FINAL);raw=pinned(p/"verified-delta.tsv",FINAL_SHA)
    s=json.loads(pinned(p/"verified-delta-summary.json",FINAL_SUMMARY_SHA))
    out=rows(raw,True)
    assert s["elf_sha256"]==ELF_SHA and s["parent_catalog_artifact"]==CATALOG and s["parent_inventory_sha256"]==INVENTORY_SHA
    assert s["full_historical_replay"] is False and s["delta_sha256"]==FINAL_SHA
    assert s["defined_dynamic_starts"]==48120 and s["parent_modeled"]==30247 and s["verified_union_count"]==30548
    assert s["verified_new_roots"]==len(out)==301 and s["verified_new_native_compiled_cases"]==9632==case_count(out)
    assert s["remaining"]==17572 and s["duplicate_roots"]==s["lost_prior_roots"]==0 and set(s["retained_excluded_roots"])==EXCLUDED
    return raw,out
def case_count(ledger):return sum(int(r["native_compiled_cases"]) for r in ledger.values())
def stable(s):return {k:v for k,v in s.items() if k not in ("source_commit","elapsed_seconds")}
def replay_stage(inputs,elf,stage,workers,work):
    start=time.monotonic();name=stage["stage"]
    root=work/name;root.mkdir();isolated=root/"inputs";isolated.mkdir()
    (isolated/"libgrowtopia.so").symlink_to(elf.resolve(strict=True))
    for alias,id in stage["inputs"].items():
        (isolated/alias).symlink_to(artifact(inputs,id).resolve(strict=True),target_is_directory=True)
    dest=root/"result"
    command=[sys.executable,str(HERE/stage["verifier"]),"--inputs",str(isolated),"--out",str(dest)]
    # The first historical verifier is serial and has no --workers option.
    if name!="186":command.extend(["--workers",str(workers)])
    with (root/"replay.log").open("w") as log:
        proc=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT)
    log=(root/"replay.log").read_text()
    if proc.returncode:
        print(f"{name} failed:\n{log}",flush=True)
        proc.check_returncode()
    expected=artifact(inputs,stage["output"])
    want=(expected/"verified-delta.tsv").read_bytes()
    got=(dest/"verified-delta.tsv").read_bytes()
    assert got==want,(name,"cumulative ledger bytes differ",sha(got),sha(want))
    historical=json.loads((expected/"verified-delta-summary.json").read_text())
    report=json.loads((dest/"verified-delta-summary.json").read_text())
    assert stable(historical)==stable(report),(name,"summary fields differ",stable(historical),stable(report))
    assert report["delta_sha256"]==sha(got) and report["verified_new_roots"]==stage["cumulative_roots"]
    assert report["full_historical_replay"] is False and report["duplicate_roots"]==report["lost_prior_roots"]==0
    ledger=rows(got,True)
    assert len(ledger)==stage["cumulative_roots"] and case_count(ledger)==report["verified_new_native_compiled_cases"]
    print(f"{name}: {report['new_roots_this_run']} new roots / {report['new_native_compiled_cases_this_run']} comparisons; {len(ledger)} cumulative; exact ledger {sha(got)}; {time.monotonic()-start:.2f}s",flush=True)
    return ledger,report
def replay(inputs,elf,out,parallel=2,workers=1):
    m=manifest();start=time.monotonic()
    assert 1<=parallel<=3 and 1<=workers<=2 and parallel*workers<=4
    assert (inputs/"source-manifest.json").read_bytes()==manifest_bytes()
    assert sha(elf.read_bytes())==ELF_SHA
    current,defined,base=baseline(inputs);want_bytes,want=final_ledger(inputs)
    assert set(want)<=defined-base and not EXCLUDED&(base|set(want))
    for id in m["artifacts"]:artifact(inputs,id)
    out.mkdir(parents=True,exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="gt403-post186-") as tmp:
        work=pathlib.Path(tmp)
        with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
            futures=[pool.submit(replay_stage,inputs,elf,s,workers,work) for s in m["stages"]]
            results=[f.result() for f in futures]
    merged={};summaries=[]
    for stage,(ledger,report) in zip(m["stages"],results):
        assert all(ledger.get(v)==r for v,r in merged.items()),stage["stage"]
        new=set(ledger)-set(merged)
        assert not new&base and new<=defined and not new&EXCLUDED
        assert all(want.get(v)==r for v,r in ledger.items())
        new_cases=sum(int(ledger[v]["native_compiled_cases"]) for v in new)
        assert len(new)==report["new_roots_this_run"] and new_cases==report["new_native_compiled_cases_this_run"]
        assert report["prior_verified_union_count"]==len(base)+len(merged)
        assert report["verified_union_count"]==len(base)+len(ledger)
        merged.update({v:ledger[v] for v in new})
        assert merged==ledger
        summaries.append(dict(stage=stage["stage"],source_artifact=stage["output"],new_roots=len(new),new_native_compiled_cases=new_cases,cumulative_roots=len(merged),cumulative_cases=case_count(merged),ledger_sha256=report["delta_sha256"]))
    assert merged==want and len(merged)==301 and case_count(merged)==9632
    assert sum(x["new_roots"] for x in summaries)==301 and sum(x["new_native_compiled_cases"] for x in summaries)==9632
    (out/"verified-delta.tsv").write_bytes(want_bytes)
    (out/"source-manifest.json").write_bytes(manifest_bytes())
    result=dict(format="gt403-post186-consolidation-preflight-v1",elf_sha256=ELF_SHA,parent_catalog_artifact=CATALOG,parent_inventory_sha256=INVENTORY_SHA,source_ledger_artifact=FINAL,source_ledger_sha256=FINAL_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),manifest_sha256=sha(manifest_bytes()),pinned_artifacts=len(m["artifacts"]),independent_stages=len(summaries),defined_dynamic_starts=len(defined),parent_modeled=len(base),new_roots=len(merged),native_compiled_comparisons=case_count(merged),verified_union_count=len(base|set(merged)),remaining=len(defined-base-set(merged)),lost_prior_roots=0,duplicate_roots=0,retained_excluded_roots=sorted(EXCLUDED),full_historical_replay=False,stages=summaries,elapsed_seconds=round(time.monotonic()-start,2))
    (out/"consolidation-preflight.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="stages"},indent=2),flush=True)
    return merged
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs",required=True,type=pathlib.Path)
    p.add_argument("--elf",type=pathlib.Path)
    p.add_argument("--out",type=pathlib.Path)
    p.add_argument("--download",action="store_true")
    p.add_argument("--parallel",type=int,default=2)
    p.add_argument("--workers",type=int,default=1)
    a=p.parse_args()
    if a.download:
        download(a.inputs)
        if a.out is None:return
    assert a.out is not None
    replay(a.inputs,a.elf or a.inputs/"libgrowtopia.so",a.out,a.parallel,a.workers)
if __name__=="__main__":main()
