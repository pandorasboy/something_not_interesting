#!/usr/bin/env python3
"""DaylightDragon and DiamondDust trail-particle eligibility. Actual finite
vector length closure, null render-data and two flag predicates. Bounded
initialized receiver/data snapshots, no real emission or world state."""
import argparse,json,pathlib,struct,traceback
import scalar_state_dispose as sd
from scalar_state_dispose import mc
from ordered_tree_single_erase import pinned
from frontier185k import load,eligible,DELTA
from vector_capacity_families import asm
from hashlib import sha256
GROUP="54a612f36dbc9bd085874de13f47380772c28c8098f1d7f6fdbcfbf82dc0081f"
ROOTS={0x104550c,0x1050184}
LENGTH=0xa01494
DATA=0x1200100
CASES=32
def digest(b):return sha256(b).hexdigest()
def derive(data,current,rank,prior):
    assert digest(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP];assert {r["va"] for r in g["members"]}==ROOTS and g["size"]==100
    lr,=[r for r in rank["bounded_direct_dependencies"] if r["va"]==LENGTH]
    def exact(r):
        v=r["va"];size=r["size"];assert {s for s,_ in symbols[v]}=={size} and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);assert digest(b)==r["body_sha256"] and r["aliases"]==sorted(n for _,n in symbols[v]) and r["name"]==current[v]["name"]
        assert not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"];return b
    lb=exact(lr);assert digest(lb)=="4e7fbcf67c7e846033f31cb586370890e2f059f6392bed2f085325631712b2a1" and current[LENGTH]["semantic_model"]=="VectorGeometryModel::length"
    assert asm(lb,LENGTH)==[(a["mnemonic"],a["operands"]) for a in lr["asm"]]
    assert lr["edges"][0]["binding"]["symbol"]=="sqrtf" # unreachable in finite fixtures
    ds={};raws={LENGTH:lb}
    for r in g["members"]:
        v=r["va"];assert eligible(current,prior,v);b=exact(r);e,=r["edges"];rec=e["binding"];assert e["offset"]==32 and rec["kind"]=="defined_plt" and rec["target_va"]==LENGTH and rec==mc.STUBS[rec["branch_va"]]
        assert image.file_bytes(rec["branch_va"],16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        w,=struct.unpack_from("<I",b,32);assert w&0xfc000000==0x94000000 and v+32+4*mc.lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]
        ws=list(struct.unpack("<25I",b));ws[8]&=0xfc000000;assert digest(struct.pack("<25I",*ws))==GROUP
        ds[v]=dict(va=v,name=r["name"],body_sha256=digest(b),length_sha256=digest(lb),length=rec);raws[v]=b
    return ds,raws
def fixture(v,d,seed,raws):
    base=sd.gs.OBJ;bias=0x40000000+((seed&1)<<32);mode=seed//2
    present=mode!=0 and mode!=15
    x,y=((0.,0.),(-0.,0.),(3.,4.),(0.,-1.),(1.,0.),(2.,-2.),(0.125,0.),(-16.,32.))[mode%8]
    f1=(0,1,2,3,0xfe,0xff,0,2)[(mode//2)%8];f2=0 if mode%3 else 0x80
    obj=bytearray((i*13+seed*17)&255 for i in range(64));obj[24:32]=struct.pack("<Q",DATA if present else 0)
    buf=bytearray((i*7+seed*11)&255 for i in range(0x1c90));buf[0x1c50:0x1c58]=struct.pack("<2f",x,y);buf[0x1c3e]=f1;buf[0x1c80]=f2
    rd=sd.span(base+24,8);slots={};closure={};active=present and (x!=0 or y!=0)
    rec=d["length"]
    if present:
        rd|=sd.span(DATA+0x1c50,8)
        closure={LENGTH:raws[LENGTH],rec["branch_va"]:b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])};slots={rec["slot_va"]:LENGTH}
    if active:rd|={DATA+0x1c3e,DATA+0x1c80}
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raws[v],seed,[base],{base:bytes(obj),DATA:bytes(buf)},rd,rd,set(),set(),{},closure,slots,qargs={})
    expected=int(active and not (f1&1 or f2))
    assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==expected and not writes and not imm and not tls and fpsr in (0,16)
    assert bytes(u.mem_read(base,len(obj)))==obj and bytes(u.mem_read(DATA,len(buf)))==buf
    assert slot_reads==sorted(a+i for a in slots for i in range(8))
    assert trace.count(LENGTH)==int(present) and LENGTH+36 not in trace and trace.count(v+56)==int(active)
    vals=[v,seed,int(present),*struct.unpack("<2I",struct.pack("<2f",x,y)),f1,f2];out=[expected]
    return vals+out,dict(seed=seed,bias=bias,inputs=vals,result=out,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,fpsr=fpsr)
def generate(a):
    current,rank,prior,_,_=load(a);ds,raws=derive(a.elf.read_bytes(),current,rank,prior);a.out.mkdir();models=[];rejected=[]
    with (a.out/"avatar_trail_eligibility_fixtures.txt").open("w") as f:
        f.write("gt403-avatar-trail-eligibility-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(v,d,s,raws) for s in range(CASES)]
            except Exception:rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(dict(va=v,descriptor=d,native_cases=CASES,case_evidence=[e for _,e in batch]))
            for vals,_ in batch:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,models=models,rejected=rejected,structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"avatar_trail_eligibility_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","next-prior","latest","newest","assignment","baseline","notification","deque","vulkan","game","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
