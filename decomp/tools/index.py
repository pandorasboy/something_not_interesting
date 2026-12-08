#!/usr/bin/env python3
"""Classify export entries by ELF section; write searchable function metadata, not a claim of semantic correctness."""
import csv, json, pathlib, sys
from collections import Counter
root=pathlib.Path(sys.argv[1])
fn=root/"functions"
manifest=dict(line.split("=",1) for line in (fn/"manifest.txt").read_text().splitlines())
base=int(manifest["imageBase"],16)
assert manifest["sha256"]=="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
assert base==0x100000
symbols={}
with (root/"symbols.tsv").open() as f:
    for r in csv.DictReader(f,delimiter="\t"):
        if r["section"]!="UND":
            symbols.setdefault(int(r["elf_va"],16),[]).append(r["demangled"])
rows=[]
counts=Counter()
symbol_counts=Counter()
for kind in ("ok","failed"):
    for p in (fn/kind).rglob("*.jsonl"):
        r=json.loads(p.read_text())
        a=int(r["address"],16)-base
        section="text" if 0x9a5840<=a<0x17dfcd8 else "plt" if 0x924ef0<=a<0x9a5840 else "outside_executable_sections"
        code=r.get("pseudocode") or ""
        warning="WARNING:" in code
        bad="halt_baddata()" in code
        status="failed" if kind=="failed" else "bad_data" if bad else "exported"
        counts[(section,status)]+=1
        if a in symbols: symbol_counts[status]+=1
        rows.append((r["address"],f"{a:08x}",section,r["name"],r["body_address_count"],status,int(warning),int(a in symbols),r.get("method","first-pass"),str(r.get("error") or "").replace("\n"," ")))
with (root/"function-index.tsv").open("w",newline="") as f:
    w=csv.writer(f,delimiter="\t")
    w.writerow(["ghidra_address","elf_va","section","name","body_address_count","status","warning","defined_symbol","method","error"])
    w.writerows(sorted(rows))
result={"by_section":{f"{s}_{k}":v for (s,k),v in sorted(counts.items())},"defined_symbol_addresses":len(symbols),"defined_symbol_status":dict(symbol_counts),"defined_symbol_addresses_not_found":len(symbols)-sum(symbol_counts.values())}
(root/"section-coverage.json").write_text(json.dumps(result,indent=2)+"\n")
print("\n## ELF-backed coverage and placeholders\n")
print("| Section / status | Count |\n|---|---:|")
for k,v in result["by_section"].items(): print(f"| {k} | {v} |")
print("\nDefined symbol status:",dict(symbol_counts))
print("\nWarnings and inferred types require semantic review. PLT entries are linkage stubs, not independent engine implementations.")
