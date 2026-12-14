#!/usr/bin/env python3
"""Replay every catalog185 incremental verification stage in isolated namespaces.
Pin each original input/output ZIP, reproduce each cumulative ledger exactly,
and reconcile newly executed roots against the final 300 rows.
No full historical catalog claim is made by this preflight."""
import argparse,concurrent.futures,csv,hashlib,io,json,os,pathlib,re,subprocess,sys,tempfile,time

HERE=pathlib.Path(__file__).resolve().parent
REPO=HERE.parents[2]
ELF_SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
CATALOG=16760067238
INVENTORY_SHA="a49de8ed4aead4911e4a6a1d5f0822eade84b1cd2c0990d7615d0554d08e2235"
CATALOG_SUMMARY_SHA="801ff29dfaccf59bf941f67b9c0965cc32022093922739a1aaf12fd22ee9666c"
FINAL=16796110925
FINAL_ZIP_SHA="3a4c861c0e6ac7ac2e06bad2e066080003f71ab520043c1eb05b67978a559c7c"
FINAL_SHA="76683e943a2e7415f52dc7be0a85ad6244a573e18b37451f5b606e587a44dc40"
FINAL_SUMMARY_SHA="550a76a48a78eb4ff23e2141bfaf56a56d800d69055e6857cdc179775d7bc33e"
FIELDS=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
EXCLUDED={0x1777564,0x177758c}
# Historical workflow blobs at checkpoint 5662ece9a93ea1d5f0813d8cc505ffc526f27667.
# These contain the individually pinned SHA-256 ZIP digests and stage aliases.
# Each output ledger is the exact archive used by the next historical stage.
STAGES=(
 ("185","91a87adda058599a806854273905eb8313467464",16760986288,60),
 ("185b","8494b2259e2491b0716b625e09d81b8c72ee1518",16763661881,64),
 ("185c","aa35e218446cdebe4ecf29bfc4523d86a96bfd38",16764906689,89),
 ("185d","bad14a02e9b035a520193cdf2bac744c9e862351",16768507545,91),
 ("185e","56ab81d97bfdc7bf7701eb02b5ac3abaa81d98ab",16768857936,95),
 ("185f","160d9bc8fd44af85bc8fd77ee504394845c0dc7a",16775232725,123),
 ("185g","9a932b615e671ea866675f40b30bfe4ef410bc5d",16774878900,124),
 ("185h","facb2d6082d87a87a12b033255a76588c0616c23",16775353970,128),
 ("185i","39ca34d19afd3647ba25bbc2a8d1583038ba7834",16784537508,130),
 ("185j","eb569cdafb999561b89bfe9e03ec80862235fc33",16785985681,134),
 ("185k","dd2c02d681c7594401d08f11865a5225bf430b73",16786350978,149),
 ("185l","5e5ec63c32dd64aeaf3de0e5e66f901f63ab5ce8",16788873654,157),
 ("185m","033e5beb3c8b9827d37b4e9febfb3466319ba029",16788983372,169),
 ("185n","adc0bea0c34e2fe358339636e390d308f150ddaf",16789855750,174),
 ("185o","b17fbae38fb9ec8f4d4747390d40b8bfa9850854",16790011190,178),
 ("185p","e42e1a983da137b4a9ecd0b07e99ae455bd4aaad",16791308466,230),
 ("185q","b99b73da459bb1660835dd165385b283b263103f",16793355911,244),
 ("185r","7eec10f62d560829d0b6babc4d5d2f4c0f284091",16795611901,268),
 ("185s","9ce9f98f3b498cc484d4b67e273f033d07096d80",FINAL,300),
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
        script="verify_renderer_deleting_frontier.py" if name=="185c" else f"verify_frontier{name}.py"
        assert f"decomp/reconstruction/semantic/{script} --inputs " in raw.decode()
        assert (HERE/script).is_file()
        assert aliases["catalog"]==CATALOG and aliases["rank"]==16749673188
        stages.append(dict(stage=name,workflow_blob=blob,verifier=script,inputs=aliases,output=output,cumulative_roots=count))
    pins[str(FINAL)]=FINAL_ZIP_SHA
    assert {str(i) for s in stages for i in [*s["inputs"].values(),s["output"]]}==set(pins)
    return dict(format="gt403-post185-consolidation-v1",baseline_commit="5662ece9a93ea1d5f0813d8cc505ffc526f27667",artifacts=pins,stages=stages)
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
    assert s["elf_sha256"]==ELF_SHA and s["unique_modeled_dynamic_starts"]==29947 and s["defined_dynamic_starts"]==48120
    current=rows(pinned(p/"native-functions.tsv",INVENTORY_SHA))
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    modeled={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(defined)==48120 and len(modeled)==29947
    return current,defined,modeled
def final_ledger(inputs):
    p=artifact(inputs,FINAL);raw=pinned(p/"verified-delta.tsv",FINAL_SHA)
    s=json.loads(pinned(p/"verified-delta-summary.json",FINAL_SUMMARY_SHA))
    out=rows(raw,True)
    assert s["elf_sha256"]==ELF_SHA and s["parent_catalog_artifact"]==CATALOG and s["parent_inventory_sha256"]==INVENTORY_SHA
    assert s["full_historical_replay"] is False and s["delta_sha256"]==FINAL_SHA
    assert s["defined_dynamic_starts"]==48120 and s["parent_modeled"]==29947 and s["verified_union_count"]==30247
    assert s["verified_new_roots"]==len(out)==300 and s["verified_new_native_compiled_cases"]==9696==case_count(out)
    assert s["remaining"]==17873 and s["duplicate_roots"]==s["lost_prior_roots"]==0 and set(s["retained_excluded_roots"])==EXCLUDED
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
    command=[sys.executable,str(HERE/stage["verifier"]),"--inputs",str(isolated),"--out",str(dest),"--workers",str(workers)]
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
    with tempfile.TemporaryDirectory(prefix="gt403-post185-") as tmp:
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
    assert merged==want and len(merged)==300 and case_count(merged)==9696
    assert sum(x["new_roots"] for x in summaries)==300 and sum(x["new_native_compiled_cases"] for x in summaries)==9696
    (out/"verified-delta.tsv").write_bytes(want_bytes)
    (out/"source-manifest.json").write_bytes(manifest_bytes())
    result=dict(format="gt403-post185-consolidation-preflight-v1",elf_sha256=ELF_SHA,parent_catalog_artifact=CATALOG,parent_inventory_sha256=INVENTORY_SHA,source_ledger_artifact=FINAL,source_ledger_sha256=FINAL_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),manifest_sha256=sha(manifest_bytes()),pinned_artifacts=len(m["artifacts"]),independent_stages=len(summaries),defined_dynamic_starts=len(defined),parent_modeled=len(base),new_roots=len(merged),native_compiled_comparisons=case_count(merged),verified_union_count=len(base|set(merged)),remaining=len(defined-base-set(merged)),lost_prior_roots=0,duplicate_roots=0,retained_excluded_roots=sorted(EXCLUDED),full_historical_replay=False,stages=summaries,elapsed_seconds=round(time.monotonic()-start,2))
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
