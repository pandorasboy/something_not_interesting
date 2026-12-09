#!/usr/bin/env python3
"""Deterministic target partitioning, independently durable shard results and explicit missing entries."""
import collections,csv,hashlib,json,pathlib,re,shutil,sys,tarfile

SHARDS=("particle-render","particle-emitter","difficult","ordinary-0","ordinary-1","ordinary-2","ordinary-3")
BASELINE="16220482986"
ELF="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
def read(path):
    with path.open() as f:return list(csv.DictReader(f,delimiter="\t"))
def write(path,fields,rows):
    with path.open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,delimiter="\t");w.writeheader();w.writerows(rows)
def dump(path,obj):path.write_text(json.dumps(obj,indent=2)+"\n")
def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def plan(src,out):
    out.mkdir(parents=True,exist_ok=True)
    p=src/"control-flow-targets.tsv";rows=read(p);fields=list(rows[0])
    assert len(rows)==len({r["entry"] for r in rows})==711
    buckets={k:[] for k in SHARDS};ordinary=0
    for r in rows:
        k=r["entry"]
        if k=="00c9d044":name="particle-render"
        elif k=="0101f898":name="particle-emitter"
        elif "expanded_c_failed" in r["reason"] or "original_c_failure" in r["reason"]:name="difficult"
        else:name=f"ordinary-{ordinary%4}";ordinary+=1
        buckets[name].append(r)
    for name,b in buckets.items():write(out/(name+".tsv"),fields,b)
    for filename in ("control-flow-targets.tsv","verified-jump-targets.tsv","candidate-comparison.tsv","candidate-quality.json","indirect-warning-sites.tsv"):
        shutil.copyfile(src/filename,out/filename)
    identity={"baseline_artifact":BASELINE,"elf_sha256":ELF,"ghidra":"12.1.4","plan_sha256":digest(p),"shards":{n:{"targets":len(b),"sha256":digest(out/(n+".tsv"))} for n,b in buckets.items()}}
    dump(out/"identity.json",identity)
    print("Partition:",{n:len(b) for n,b in buckets.items()})
def checkpoint(root,name):
    assert name in SHARDS
    p=root/"control-flow-targets.tsv";q=root/"control-flow-recovery/attempts.tsv"
    expected=read(p) if p.is_file() else []
    actual=read(q) if q.is_file() else []
    ids={r["entry"] for r in actual}
    assert len(ids)==len(actual) and ids<={r["entry"] for r in expected}
    identity=json.loads((root/"identity.json").read_text()) if (root/"identity.json").is_file() else None
    if identity:assert digest(p)==identity["shards"][name]["sha256"]
    result={"shard":name,"identity":identity,"planned":len(expected),"attempted":len(actual),"missing":[r["entry"] for r in expected if r["entry"] not in ids],"outcomes":dict(collections.Counter(r["status"] for r in actual))}
    dump(root/"checkpoint.json",result);print(json.dumps({k:v for k,v in result.items() if k not in ("identity","missing")},indent=2))
def merge(plan_dir,artifacts,out):
    out.mkdir(parents=True,exist_ok=True)
    identity=json.loads((plan_dir/"identity.json").read_text())
    plan_rows=read(plan_dir/"control-flow-targets.tsv")
    expected={r["entry"] for r in plan_rows};actual={};reports={};missing_shards=[]
    for name in SHARDS:
        matches=list(artifacts.rglob(name+".tar.gz"))
        if not matches:missing_shards.append(name);continue
        assert len(matches)==1
        # Read only fixed, expected files; no unsafe tar extraction.
        with tarfile.open(matches[0],"r:gz") as t:
            members={m.name.removeprefix("./"):m for m in t if m.isfile()}
            def payload(k):
                m=members[k];return t.extractfile(m).read()
            checkpoint_key="checkpoint.json"
            if checkpoint_key not in members:missing_shards.append(name);continue
            cp=json.loads(payload(checkpoint_key));reports[name]={k:v for k,v in cp.items() if k!="identity"}
            if cp["identity"] is None:missing_shards.append(name);continue
            assert cp["identity"]==identity and cp["shard"]==name
            shard_expected={r["entry"] for r in read(plan_dir/(name+".tsv"))}
            p="control-flow-recovery/attempts.tsv"
            rows=list(csv.DictReader(payload(p).decode().splitlines(),delimiter="\t")) if p in members else []
            assert len(rows)==cp["attempted"]
            for row in rows:
                k=row["entry"];assert k in shard_expected and k not in actual
                actual[k]=row
                prefix=f"control-flow-recovery/{k[:-3]}/{k}/"
                for member in members:
                    if member.startswith(prefix) and pathlib.PurePosixPath(member).name in ("candidate.c","switch-evidence.tsv","verified-override-targets.txt"):
                        dest=out/"functions"/k[:-3]/k/pathlib.PurePosixPath(member).name
                        dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(payload(member))
    if actual:write(out/"attempts.tsv",list(next(iter(actual.values()))),[actual[k] for k in sorted(actual)])
    write(out/"unattempted.tsv",list(plan_rows[0]),[r for r in plan_rows if r["entry"] not in actual])
    result={"baseline_artifact":BASELINE,"planned":len(expected),"attempted":len(actual),"unattempted":len(expected-actual.keys()),"all_attempted":expected==actual.keys(),"missing_shards":missing_shards,"outcomes":dict(collections.Counter(r["status"] for r in actual.values())),"shards":reports,"verified_switch_results":[r for r in actual.values() if r["entry"] in ("00c9d044","0101f898")]}
    dump(out/"coverage.json",result);dump(out/"identity.json",identity)
    shutil.copyfile(plan_dir/"candidate-quality.json",out/"candidate-quality.json")
    print("## Control-flow recovery (experimental, not validated source)\n")
    print("| Metric | Count |\n|---|---:|")
    for k in ("planned","attempted","unattempted","all_attempted"):print(f"| {k} | {result[k]} |")
    for k,v in sorted(result["outcomes"].items()):print(f"| {k} | {v} |")
    print("\nMissing shards:",", ".join(missing_shards) or "none")
    for r in result["verified_switch_results"]:print(f"- {r['entry']}: {r['verified_targets_in_decompiler_table']}/{r['verified_distinct_targets']} verified distinct targets represented; {r['status']}")
    print("\nBaseline remains unchanged: 90,870 C exports, 1 failure. Candidate C and target sets require semantic validation.")
if __name__=="__main__":
    mode=sys.argv[1]
    if mode=="plan":plan(pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3]))
    elif mode=="checkpoint":checkpoint(pathlib.Path(sys.argv[2]),sys.argv[3])
    elif mode=="merge":merge(*map(pathlib.Path,sys.argv[2:]))
    else:raise SystemExit("unknown mode")
