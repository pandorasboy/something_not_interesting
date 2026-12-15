#!/usr/bin/env python3
"""Replay all 31 successful catalog188 incremental stages in isolated namespaces.
Pin every historical workflow and source/output ZIP; reproduce every cumulative ledger
and verify all 301 distinct new roots against the unchanged catalog188 baseline.
No whole historical catalog claim is made by preflight."""
import argparse,concurrent.futures,csv,hashlib,io,json,os,pathlib,re,subprocess,sys,tempfile,time

HERE=pathlib.Path(__file__).resolve().parent
REPO=HERE.parents[2]
ELF_SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
CATALOG=16885785508
INVENTORY_SHA="18f17dd1fecd2ff8b9364beed94fd056362d394d1e61a02e2b28534d16ec9341"
CATALOG_SUMMARY_SHA="d44537b90be73d1a9073a824afa61d5563f479281abf405c5ba66f3efc53d60a"
FINAL=16914859279
FINAL_ZIP_SHA="a6463c33fc1201252a2a3870dce617e56bcd0d1ae8198a98bdafb4a978aa1ff8"
FINAL_SHA="830939425b6b479e8b9716f07b748dcdb065a2c4e516062ec056af65c371fcca"
FINAL_SUMMARY_SHA="f866e07c03d57b1f51131c42fe94536a6457aa52d585f6a0846c3093bc7cc4e7"
FIELDS=["elf_va","model","native_compiled_cases","conditional_objects","callbacks"]
EXCLUDED={0x1777564,0x177758c}
# Historical workflow blobs at checkpoint 1db8f7d1eeaa05e995044faa7f35db244e15a62d.
# These contain the individually pinned SHA-256 ZIP digests and stage aliases.
# Each output ledger is the exact archive used by the next historical stage.
STAGES=(
 ("188g","1a72ad854dce6383c5659eb69d76c548f68fe46b",16886660627,61),
 ("188h","ecdc6c86ff3dd13d4cddeed1e5094c2c644c7ae8",16885839094,68),
 ("188i","04fcd3d42d334f9f3f6b5973aa137203ec7b5c71",16886988731,70),
 ("188jk","053e4402212a54010616dd768c300db6d681bb6b",16888548277,115),
 ("188l","14a118955a5b9bd8bd571b674ce6c0fffe866100",16893005787,131),
 ("188m","ab9ba9b47b0bdccbd00921a52d965a3b82dd954e",16892582692,143),
 ("188n","d02dee19e5e2c397488c822e579bff63ec731613",16891778850,150),
 ("188o","2b1ccacdfc3294f2873b4fde97b93c63f78cc67a",16893755918,156),
 ("188p","49d1c64a5c3d90680cb03374df1e59f1fb137c15",16895480743,162),
 ("188q","25cb57574c51b52e99840d4a4349021541005528",16895773022,178),
 ("188r","9c3e5c094df9a5082428044cadc12da8c01a5ae8",16895959088,187),
 ("188s","610d1a1b05b10b77139d2e1061ee8557ccb6de42",16896633029,194),
 ("188t","e00591be5c5f7559f998c65e60b1b8340bd642a0",16896914219,197),
 ("188u","262247304fede3c2d0ce4bb287b548676b32bf61",16897197998,201),
 ("188v","68cfc56c393357c0e7edabf0c06848588d23eeaa",16901158752,202),
 ("188x","ca75bbc58f4fda3991f61c99fe9505cbecf790d0",16903200446,210),
 ("188y","f555f6ebd0ac454cf173a63c6ee0b5dfc8f691dc",16905585674,221),
 ("188z","ec2e09cd994930bc3d8f177a952e1153d5909f91",16903374499,240),
 ("188aa","b9de065952b7795137438886c05d9e37bc808f60",16906521459,252),
 ("188ab","8232254095d3498f29132342a6386d9c6a7104cd",16906414026,254),
 ("188ad","67fc1bea15cb1d99610b31974cffb844ce3461c6",16906278999,255),
 ("188ae","cc7ac1790e5c7c9ed2332823804a60fb949ac90e",16908463774,259),
 ("188af","c431b9f71e08da5a53c04f70e287ae1919a87b9c",16908198741,261),
 ("188ag","5e2aa34c12ddf1d681adc2906ccf9b9c0a00be64",16910980577,265),
 ("188ah","872a63f30a39880b6a7c08fc538025b4e11dc885",16909338543,273),
 ("188aj","9e7547c157e88891974a12dd3477bf8b41cc2b78",16911293131,275),
 ("188ak","fbab887338442ce0bf2eddd77138258772c2763a",16910979746,281),
 ("188al","7d4912bbc55c55358966b01ce8a7f60a3acd0256",16914386639,287),
 ("188am","32a6a50b3476183e9697216856ef9fbf872bae44",16913838661,291),
 ("188an","e848180c883bb8dcc381a64507a8a58d46180a8d",16915505396,295),
 ("188ao","008be9ffd237529d26988befdcd6432498fda501",16914859279,301),
)
def sha(b):return hashlib.sha256(b).hexdigest()
def pinned(p,h):
    b=p.read_bytes()
    assert sha(b)==h,(str(p),"SHA-256 mismatch")
    return b
def manifest():
    pins={};stages=[]
    for name,blob,output,count in STAGES:
        prefix="verify-frontier"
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
    assert len(stages)==31 and stages[0]["inputs"].get("latest") is None
    assert all(s["inputs"]["latest"]==prev["output"] for prev,s in zip(stages,stages[1:]))
    return dict(format="gt403-post188-consolidation-v1",baseline_commit="1db8f7d1eeaa05e995044faa7f35db244e15a62d",artifacts=pins,stages=stages)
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
    assert s["elf_sha256"]==ELF_SHA and s["unique_modeled_dynamic_starts"]==30855 and s["defined_dynamic_starts"]==48120
    current=rows(pinned(p/"native-functions.tsv",INVENTORY_SHA))
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"}
    modeled={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    assert len(current)==57572 and len(defined)==48120 and len(modeled)==30855
    return current,defined,modeled
def final_ledger(inputs):
    p=artifact(inputs,FINAL);raw=pinned(p/"verified-delta.tsv",FINAL_SHA)
    s=json.loads(pinned(p/"verified-delta-summary.json",FINAL_SUMMARY_SHA))
    out=rows(raw,True)
    assert s["elf_sha256"]==ELF_SHA and s["parent_catalog_artifact"]==CATALOG and s["parent_inventory_sha256"]==INVENTORY_SHA
    assert s["full_historical_replay"] is False and s["delta_sha256"]==FINAL_SHA
    assert s["defined_dynamic_starts"]==48120 and s["parent_modeled"]==30855 and s["verified_union_count"]==31156
    assert s["verified_new_roots"]==len(out)==301 and s["verified_new_native_compiled_cases"]==9632==case_count(out)
    assert s["remaining"]==16964 and s["duplicate_roots"]==s["lost_prior_roots"]==0 and set(s["retained_excluded_roots"])==EXCLUDED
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
    # All catalog188 stage CLIs use the exact serial command from their workflows.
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
    with tempfile.TemporaryDirectory(prefix="gt403-post188-") as tmp:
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
    assert sum(r.get("supplemental_base_revalidation_cases",0) for _,r in results)==0
    assert sum(x["new_roots"] for x in summaries)==301 and sum(x["new_native_compiled_cases"] for x in summaries)==9632
    (out/"verified-delta.tsv").write_bytes(want_bytes)
    (out/"source-manifest.json").write_bytes(manifest_bytes())
    result=dict(format="gt403-post188-consolidation-preflight-v1",elf_sha256=ELF_SHA,parent_catalog_artifact=CATALOG,parent_inventory_sha256=INVENTORY_SHA,source_ledger_artifact=FINAL,source_ledger_sha256=FINAL_SHA,source_commit=os.environ.get("GITHUB_SHA","local"),manifest_sha256=sha(manifest_bytes()),pinned_artifacts=len(m["artifacts"]),independent_stages=len(summaries),defined_dynamic_starts=len(defined),parent_modeled=len(base),new_roots=len(merged),native_compiled_comparisons=case_count(merged),verified_union_count=len(base|set(merged)),remaining=len(defined-base-set(merged)),lost_prior_roots=0,duplicate_roots=0,retained_excluded_roots=sorted(EXCLUDED),full_historical_replay=False,stages=summaries,elapsed_seconds=round(time.monotonic()-start,2))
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
