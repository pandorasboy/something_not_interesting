#!/usr/bin/env python3
"""Compare ELF symbol sizes with Ghidra body counts and, when available, interval-union coverage."""
import bisect
import collections
import csv
import json
import pathlib
import sys

root=pathlib.Path(sys.argv[1])
manifest=dict(line.split("=",1) for line in (root/"functions/manifest.txt").read_text().splitlines())
base=int(manifest["imageBase"],16)
text_lo,text_hi=0x9a5840,0x17dfcd8
symbols=collections.defaultdict(list)
with (root/"symbols.tsv").open() as f:
    for r in csv.DictReader(f,delimiter="\t"):
        if r["section"]!="UND":
            symbols[int(r["elf_va"],16)].append((int(r["size"]),r["demangled"]))
with (root/"function-index.tsv").open() as f:
    index={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
ranges_path=root/"function-ranges.tsv"
ranges_available=ranges_path.is_file()
intervals=[]
if ranges_available:
    with ranges_path.open() as f:
        for r in csv.DictReader(f,delimiter="\t"):
            lo=max(text_lo,int(r["start"],16)-base)
            hi=min(text_hi,int(r["end_exclusive"],16)-base)
            if lo<hi:
                intervals.append((lo,hi))
    assert intervals, "Range file contains no executable text"
merged=[]
for lo,hi in sorted(intervals):
    if merged and lo<=merged[-1][1]:
        merged[-1][1]=max(merged[-1][1],hi)
    else:
        merged.append([lo,hi])
starts=[lo for lo,hi in merged]
prefix=[0]
for lo,hi in merged:
    prefix.append(prefix[-1]+hi-lo)
def covered_before(x):
    i=bisect.bisect_left(starts,x)-1
    if i<0:return 0
    return prefix[i]+max(0,min(x,merged[i][1])-merged[i][0])
counts=collections.Counter()
rows=[]
for address,aliases in sorted(symbols.items()):
    size,name=max(aliases)
    r=index.get(address)
    body=int(r["body_address_count"]) if r else 0
    comparison="missing" if r is None else "equal" if body==size else "smaller" if body<size else "larger"
    counts[comparison]+=1
    if r and body*2<size:counts["under_half"]+=1
    union_covered=""
    if ranges_available and text_lo<=address and address+size<=text_hi:
        union_covered=covered_before(address+size)-covered_before(address)
        counts["symbol_range_fully_assigned" if union_covered==size else "symbol_range_partly_or_not_assigned"]+=1
    rows.append((f"{address:08x}",name,size,body,comparison,union_covered,r["status"] if r else "missing"))
with (root/"boundary-audit.tsv").open("w",newline="") as f:
    w=csv.writer(f,delimiter="\t")
    w.writerow(["elf_va","symbol","max_alias_size","entry_body_bytes","size_comparison","bytes_assigned_to_any_function","export_status"])
    w.writerows(rows)
result={"defined_symbol_starts":len(symbols),"body_size_comparison":dict(counts),"exact_ranges_available":ranges_available}
if ranges_available:
    result.update(text_bytes=text_hi-text_lo,text_bytes_assigned_to_functions=prefix[-1],text_bytes_not_assigned=text_hi-text_lo-prefix[-1])
(root/"boundary-audit.json").write_text(json.dumps(result,indent=2)+"\n")
print("\n## ELF symbol boundary audit\n")
print("| Entry size comparison | Count |\n|---|---:|")
for k,v in sorted(counts.items()):print(f"| {k} | {v} |")
if ranges_available:
    print(f"\n.text bytes assigned to any function range: {prefix[-1]:,} / {text_hi-text_lo:,}.")
else:
    print("\nExact ranges unavailable; byte coverage has not been measured.")
print("\nSize differences can reflect padding, aliases, shared code or split functions. Assigned bytes do not prove correct pseudocode or semantic equivalence.")
