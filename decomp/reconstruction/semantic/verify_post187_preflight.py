#!/usr/bin/env python3
"""Replay every catalog187 incremental verification stage in isolated namespaces.
Pin each original input/output ZIP, reproduce each cumulative ledger exactly,
and reconcile newly executed roots against the final 307 rows.
No full historical catalog claim is made by this preflight."""
import argparse,concurrent.futures,csv,hashlib,io,json,os,pathlib,re,subprocess,sys,tempfile,time

HERE=pathlib.Path(__file__).resolve().parent
REPO=HERE.parents[2]
ELF_SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
CATALOG=16852918811
INVENTORY_SHA="203358b93c856d9f9a9055dd45c8c7d4c80a31045d35ad006531095f6cc3b19d"
CATALOG_SUMMARY_SHA="802ed0aad15fe19291ec8df7dd4e74dc350693c7181cdce7b23fa1334305005f"
FINAL=16877493511
FINAL_ZIP_SHA="824bf081adb67b93d888852d660f81aa46f3144e99623284a11124fb7a00d0f5"
FINAL_SHA="529a6a9804c00cd8dd215e59b7cd7b85ed75c0fd9c1bb0e4ec1cbb441fb2b15f"
FINAL_SUMMARY_SHA="7d5c55ffc6f5629f9b36506465c951d4e39a70cb03757fa31a98572585a6af33"
FIELDS=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
EXCLUDED={0x1777564,0x177758c}
# Historical workflow blobs at checkpoint 02f1d56e5fdabc59888b30645d4d6e4bf1793d0d.
# These contain the individually pinned SHA-256 ZIP digests and stage aliases.
# Each output ledger is the exact archive used by the next historical stage.
STAGES=(
 ("187","ff448a6d791872c473c7d7304ea6de688e6f52fe",16855170219,54),
 ("187b","9517e0125fddd2845c69f8cd936715f20615e65c",16855252280,56),
 ("187c","9a450721172dbaae40708770055873cf83cf3b31",16855472906,71),
 ("187d","3caaf4319ab8ed7b69b79fa93acb5c4e32a95d1c",16855928134,75),
 ("187e","8a92c02cd4e1431d38d895322ccfd5a050ef5dee",16857720822,81),
 ("187f","a9592a85f7ae4e76b654a9e7eef9c275e896f8df",16856399703,85),
 ("187gh","9287b9067484202d884e1f789703f23d9532f3d2",16858761270,105),
 ("187ijk","9824b536588efad20c7f806a037047207ff013d4",16860186087,115),
 ("187l","7b150e73953f981d17aab54ce3fdf08ec62f7a44",16861490736,128),
 ("187m","1a3b6f0cb30106c4ab3c3707433171d6601f0f44",16861486791,130),
 ("187no","689f420fb39436460cdeca4ac31a764d2fd8f6bf",16862847584,151),
 ("187p","894f8af9801f6d8486c8835a97f71abb8135743d",16863573071,157),
 ("187q","563342e7600272481a54f811717a2d9d03b69ba9",16864648980,164),
 ("187r","a91b83fe8e7059dcf0153822ada72cbfc774b5f0",16866418098,169),
 ("187s","b09570cc36f66b5d6bb48f12785d41272f80e24c",16866192506,170),
 ("187t","58ca88c5b336156e055ce08641a329c9d8704243",16867123059,190),
 ("187u","b52bcd2214dd5c38ea6fc93942712af78a93e566",16868647390,205),
 ("187v","7b197741d3d722de10f0e8d560f184058a6928d2",16869032331,213),
 ("187w","64ca2ced489455229f54802cecbf6a365f1cee92",16867479786,214),
 ("187x","dffd4703ee0b2f8a27bfe3bb018d631af5c27778",16870452523,216),
 ("187y","585aef393983bde5109a8d5a589a184fc8848c5c",16872110001,221),
 ("187z","4b5d6b8c15063df09d01d3b43ea55d871ec3ac1a",16872120445,225),
 ("188a","3cf84260a092b33c38a0328ef66b0b49f2d370f0",16872721476,249),
 ("188b","c23d0167e5553f84ddd3f2aa5478a0a8b18c3c98",16872842346,261),
 ("188c","31eff802503e8cfbe99e79598ba71b2886a7a138",16873089470,266),
 ("188de","36edad47601076d64040747c9b5fe79a765d6f1b",16877950934,287),
 ("188f","65978fc9a91bfcd474d60401d13cf60fb9b7be98",16877493511,307),
)
def sha(b):return hashlib.sha256(b).hexdigest()
def pinned(p,h):
    b=p.read_bytes()
    assert sha(b)==h,(str(p),"SHA-256 mismatch")
    return b
def manifest():
    pins={};stages=[]
    for name,blob,output,count in STAGES:
        prefix="reconstruction-incremental" if name in ("187","187b","187c","187d","187e") else "verify-frontier"
        path=REPO/".github"/"workflows"/f"{prefix}{name}.yml"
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
    return dict(format="gt403-post187-consolidation-v1",baseline_commit="02f1d56e5fdabc59888b30645d4d6e4bf1793d0d",artifacts=pins,stages=stages)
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
    assert s["elf_sha256"]==ELF_SHA and s["unique_modeled_dynamic_starts"]==30548 and s["defined_dynamic_starts"]==48120
    current=rows(pinned(p/"native-functions.tsv",INVENTORY_SHA))
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    modeled={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(current)==57572 and len(defined)==48120 and len(modeled)==30548
    return current,defined,modeled
def final_ledger(inputs):
    p=artifact(inputs,FINAL);raw=pinned(p/"verified-delta.tsv",FINAL_SHA)
    s=json.loads(pinned(p/"verified-delta-summary.json",FINAL_SUMMARY_SHA))
    out=rows(raw,True)
    assert s["elf_sha256"]==ELF_SHA and s["parent_catalog_artifact"]==CATALOG and s["parent_inventory_sha256"]==INVENTORY_SHA
    assert s["full_historical_replay"] is False and s["delta_sha256"]==FINAL_SHA
    assert s["defined_dynamic_starts"]==48120 and s["parent_modeled"]==30548 and s["verified_union_count"]==30855
    assert s["verified_new_roots"]==len(out)==307 and s["verified_new_native_compiled_cases"]==9824==case_count(out)
    assert s["remaining"]==17265 and s["duplicate_roots"]==s["lost_prior_roots"]==0 and set(s["retained_excluded_roots"])==EXCLUDED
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
     # Only these two historical CLIs accept --workers.
    if name in ("187","187b"):command.extend(["--workers",str(workers)])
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
    with tempfile.TemporaryDirectory(prefix="gt403-post187-") as tmp:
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
    assert merged==want and len(merged)==307 and case_count(merged)==9824
    assert sum(r.get("supplemental_base_revalidation_cases",0) for _,r in results)==64
    assert sum(x["new_roots"] for x in summaries)==307 and sum(x["new_native_compiled_cases"] for x in summaries)==9824
    (out/"verified-delta.tsv").write_bytes(want_bytes)
    (out/"source-manifest.json").write_bytes(manifest_bytes())
    result=dict(format="gt403-post187-consolidation-preflight-v1",elf_sha256=ELF_SHA,parent_catalog_artifact=CATALOG,parent_inventory_sha256=INVENTORY_SHA,source_ledger_artifact=FINAL,source_ledger_sha256=FINAL_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),manifest_sha256=sha(manifest_bytes()),pinned_artifacts=len(m["artifacts"]),independent_stages=len(summaries),defined_dynamic_starts=len(defined),parent_modeled=len(base),new_roots=len(merged),native_compiled_comparisons=case_count(merged),verified_union_count=len(base|set(merged)),remaining=len(defined-base-set(merged)),lost_prior_roots=0,duplicate_roots=0,retained_excluded_roots=sorted(EXCLUDED),full_historical_replay=False,stages=summaries,elapsed_seconds=round(time.monotonic()-start,2))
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
