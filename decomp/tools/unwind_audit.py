#!/usr/bin/env python3
"""Audit all missing .text intervals using original ELF unwind FDEs and verified jump tables."""
import bisect,csv,hashlib,json,pathlib,re,struct,subprocess,sys
from collections import Counter
elf,root=map(pathlib.Path,sys.argv[1:])
blob=elf.read_bytes()
assert hashlib.sha256(blob).hexdigest()=="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
lo,hi,base=0x9a5840,0x17dfcd8,0x100000
def merge(rs):
    out=[]
    for a,b in sorted(rs):
        if a>=b:continue
        if out and a<=out[-1][1]:out[-1][1]=max(b,out[-1][1])
        else:out.append([a,b])
    return out
def interval_counter(rs):
    starts=[a for a,b in rs];prefix=[0]
    for a,b in rs:prefix.append(prefix[-1]+b-a)
    def before(x):
        i=bisect.bisect_left(starts,x)-1
        return 0 if i<0 else prefix[i]+max(0,min(x,rs[i][1])-rs[i][0])
    return lambda a,b:before(b)-before(a)
with (root/"function-ranges.tsv").open() as f:
    rows=list(csv.DictReader(f,delimiter="\t"))
entries={int(r["entry"],16)-base for r in rows}
ranges=merge((max(lo,int(r["start"],16)-base),min(hi,int(r["end_exclusive"],16)-base)) for r in rows)
assigned=interval_counter(ranges)
gaps=[];cursor=lo
for a,b in ranges:
    if a>cursor:gaps.append((cursor,a))
    cursor=b
if cursor<hi:gaps.append((cursor,hi))
assert sum(b-a for a,b in gaps)==3007276
raw=subprocess.check_output(["readelf","-wf",str(elf)],text=True)
fdes=sorted(set((int(a,16),int(b,16)) for a,b in re.findall(r"FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\.([0-9a-f]+)",raw) if lo<=int(a,16)<int(b,16)<=hi))
assert len(fdes)==55636
fde_union=merge(fdes);fde_covered=interval_counter(fde_union)
gap_fde=sum(fde_covered(a,b) for a,b in gaps)
assert gap_fde==2939956
with (root/"unassigned-text.tsv").open("w",newline="") as f:
    w=csv.writer(f,delimiter="\t");w.writerow(["elf_start","elf_end_exclusive","bytes","bytes_in_fde","all_zero_or_nop"])
    for a,b in gaps:
        assert (b-a)%4==0
        words=struct.unpack_from("<%dI"%((b-a)//4),blob,a)
        w.writerow([f"{a:x}",f"{b:x}",b-a,fde_covered(a,b),int(set(words)<={0,0xd503201f})])
# No assumption that FDE ranges are disjoint; ambiguous overlapping FDEs are not expanded.
candidates=[]
with (root/"unwind-ranges.tsv").open("w",newline="") as f:
    w=csv.writer(f,delimiter="\t");w.writerow(["elf_start","elf_end_exclusive","bytes","unassigned_bytes","entry_discovered"])
    for a,b in fdes:
        missing=b-a-assigned(a,b)
        w.writerow([f"{a:x}",f"{b:x}",b-a,missing,int(a in entries)])
        if missing and a in entries:candidates.append((missing,a,b))
with (root/"boundary-candidates.tsv").open("w") as f:
    f.write("entry\tend_exclusive\tunassigned_bytes\n")
    for missing,a,b in sorted(candidates,reverse=True):
        f.write(f"{a+base:08x}\t{b+base:08x}\t{missing}\n")
# Both signed relative jump tables were manually verified against their ARM64 branch sequences.
tables=[("Particle::Render",0xb9d044,0xbaa0d8,0xb9d130,0x17f4f00,394),("ParticleEmitter::EmitParticle",0xf1f898,0xfb5874,0xf22cf4,0x180bbb8,1395)]
stats=[]
with (root/"verified-jump-targets.tsv").open("w") as f:
    f.write("entry\tbranch\tselector\ttarget\n")
    for name,start,end,branch,table,n in tables:
        assert (start,end) in fdes
        targets=[table+x for x in struct.unpack_from("<%di"%n,blob,table)]
        assert all(start<=x<end and x%4==0 for x in targets)
        for i,target in enumerate(targets):f.write(f"{start+base:08x}\t{branch+base:08x}\t{i+1}\t{target+base:08x}\n")
        stats.append({"name":name,"entries":n,"distinct_targets":len(set(targets)),"distinct_targets_unassigned":sum(not assigned(x,x+4) for x in set(targets))})
result={"text_gaps":len(gaps),"unassigned_bytes":sum(b-a for a,b in gaps),"unassigned_bytes_inside_fdes":gap_fde,"fde_ranges":len(fdes),"fde_entries_missing":sum(a not in entries for a,b in fdes),"boundary_candidates":len(candidates),"verified_jump_tables":stats}
(root/"unwind-audit.json").write_text(json.dumps(result,indent=2)+"\n")
print("## Original ELF unwind evidence\n")
print(json.dumps(result,indent=2))
