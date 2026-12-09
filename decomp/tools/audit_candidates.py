#!/usr/bin/env python3
"""Compare actual C records and exact candidate ranges; prioritize unresolved indirect control flow."""
import collections,csv,hashlib,json,pathlib,re,struct,sys
elf,root=map(pathlib.Path,sys.argv[1:])
blob=elf.read_bytes()
assert hashlib.sha256(blob).hexdigest()=="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
base=0x100000;lo=0xaa5840;hi=0x18dfcd8
def readtsv(p):
    with p.open() as f:return list(csv.DictReader(f,delimiter="\t"))
def write(p,header,rows):
    with p.open("w",newline="") as f:
        w=csv.writer(f,delimiter="\t");w.writerow(header);w.writerows(rows)
attempts={r["entry"]:r for r in readtsv(root/"range-recovery/attempts.tsv")}
assert len(attempts)==11004
idx={r["ghidra_address"]:r for r in readtsv(root/"function-index.tsv") if r["section"]=="text"}
original=[(int(r["start"],16),int(r["end_exclusive"],16)) for r in readtsv(root/"function-ranges.tsv")]
def union(rs):
    merged=[]
    for a,b in sorted(rs):
        a,b=max(a,lo),min(b,hi)
        if a>=b:continue
        if merged and a<=merged[-1][1]:merged[-1][1]=max(b,merged[-1][1])
        else:merged.append([a,b])
    return sum(b-a for a,b in merged)
def baseline(k):
    return json.loads((root/"functions/ok"/k[:-3]/(k+".jsonl")).read_text())["pseudocode"]
targets=collections.defaultdict(set)
sites=[];codes={};audit=[];counts=collections.Counter();accepted=[];decoded=[]
for k,r in idx.items():
    if r["status"]!="exported":continue
    c=baseline(k)
    if k in attempts:codes[k]=c
    for m in re.finditer(r"WARNING:\s*(Could not recover jumptable at 0x([0-9a-fA-F]+)[^*\n]*|Could not find normalized switch variable[^*\n]*|Treating indirect jump as call)",c):
        targets[k].add("indirect_warning")
        a=int(m[2],16)-base if m[2] else None
        kind="unlocated"
        if a is not None and 0x9a5840+4<=a<0x17dfcd8:
            w,p=struct.unpack_from("<II",blob,a-4)
            # Classifications are opcode patterns, not proof of switch or tail call.
            if p&0xfffffc1f!=0xd61f0000:kind="not_br"
            elif w&0xffe0fc00==0x8b000000:kind="add_br"
            elif w&0xffc00000==0xf9400000:kind="ldr_br"
            elif w&0xff000000==0xaa000000:kind="mov_br"
            else:kind="other_br"
        sites.append((k,r["name"],m[2] or "",kind,m[1].strip()))
for k,r in attempts.items():
    directory=root/"range-recovery"/k[:-3]/k
    evidence=directory/"range-evidence.txt"
    rr=[]
    if evidence.is_file():
        line=evidence.read_text().splitlines()[2]
        rr=[(int(a,16),int(b,16)+1) for a,b in re.findall(r"\[([0-9a-f]+), ([0-9a-f]+)\]",line)]
        assert sum(b-a for a,b in rr)==int(r["candidate_body_bytes"])
        decoded.extend(rr)
    if r["status"]=="candidate_c_exported":
        code=(directory/"candidate.c").read_text()
        orig=codes[k]
        tag="identical" if code==orig else "changed"
        counts[tag]+=1
        counts["with_warning"]+=int("WARNING:" in code)
        counts["added_bytes_"+tag]+=int(r["candidate_body_bytes"])-int(r["old_body_bytes"])
        accepted.extend(rr)
        audit.append((k,idx[k]["name"],tag,len(orig),len(code),int("WARNING:" in code),r["old_body_bytes"],r["candidate_body_bytes"]))
    elif r["status"]=="candidate_c_failed":targets[k].add("expanded_c_failed")
    else:counts[r["status"]]+=1
for k in ("0101f898","00c9d044"):targets[k].add("verified_switch")
targets["01831e18"].add("original_c_failure")
fde={r["entry"]:r["end_exclusive"] for r in readtsv(root/"boundary-candidates.tsv")}
def priority(k):
    t=targets[k]
    return (0 if "verified_switch" in t else 1 if "expanded_c_failed" in t else 2 if "original_c_failure" in t else 3,k)
write(root/"candidate-comparison.tsv",["entry","name","comparison","baseline_chars","candidate_chars","warning","old_bytes","candidate_bytes"],audit)
write(root/"indirect-warning-sites.tsv",["entry","name","branch","opcode_pattern","warning"],sites)
write(root/"control-flow-targets.tsv",["entry","fde_end_exclusive","reason"],[(k,fde.get(k,"-"),",".join(sorted(targets[k]))) for k in sorted(targets,key=priority)])
result={"baseline_assigned_bytes":union(original),"with_successful_candidate_ranges":union(original+accepted),"with_all_decoded_candidate_ranges":union(original+decoded),"text_bytes":hi-lo,"comparison":dict(counts),"indirect_warning_functions":len({r[0] for r in sites}),"indirect_warning_lines":len(sites),"control_flow_targets":len(targets)}
assert result["comparison"]["identical"]==10225 and result["comparison"]["changed"]==761
assert result["with_successful_candidate_ranges"]==14567196 and result["with_all_decoded_candidate_ranges"]==14848464
(root/"candidate-quality.json").write_text(json.dumps(result,indent=2)+"\n")
print("## Candidate quality audit (not semantic validation)\n")
print(json.dumps(result,indent=2))
