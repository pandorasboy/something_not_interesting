#!/usr/bin/env python3
"""Named parameterized avatar constructors. Actual nine-pair map closure,
exact app global relocation and native signed ID/vector lookup. Synthetic
initialized app pointer, vector bounds, successful allocation only. No
actual item contents, rendering, object lifetime, or unwind equivalence."""
import argparse,json,pathlib,struct,traceback
import avatar_tree_construction as av
import avatar_transform as at
import game_render_state_models as gm
import http_default_construction as hd
import tracked_job_avatar_inspection as ins
import job_destructor_forwarding as jd
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from avatar_tree_construction import *
AVATAR=0xfcf5c8
GENERIC=0xff0770
GET_MANAGER=0xb33c90
LOOKUP=0xb4d2b8
ROOTS={AVATAR:1,GENERIC:2}
PRIOR_SHA="e1603577db0e0629223652dcbf53ec61da1ff16741fd86e86c2bbcaeded28b77"
def derive(elf,data,rank,prior,current,inspection,tree,tracked,previous):
    desc,raw,rows,s=av.derive(elf,data,rank,prior,current,inspection,tree)
    assert gm.canon(s)==previous["common"] and {m["va"] for m in previous["models"]}==set(desc) and not previous["rejected"]
    for m in previous["models"]:
        v=m["va"];assert gm.canon(desc[v])==m["descriptor"] and digest(raw[v])==m["body_sha256"] and words(raw[v])==m["words"]
    assert tracked["elf_sha256"]==mc.lift.SHA and tracked["coverage_credit"]==0
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    ir={r["va"]:r for r in tracked["bodies"]}
    for v in (*ROOTS,GET_MANAGER,LOOKUP):
        r=ir[v];b=p.exact(r);raw[v]=b;rows[v]=r;assert words(b)==r["words"]
    for v in ROOTS:p.new(rows[v])
    assert digest(raw[GET_MANAGER])=="9aedce4600be28838800296e22ce67f86e3d53d3679d52cf84cacaf4eb016905"
    assert digest(raw[LOOKUP])=="ac15cd00f9df84ef5c5b1f64e184389276b9039bfce7bf4064fba1685f714dba"
    assert not rows[GET_MANAGER]["edges"] and not rows[LOOKUP]["edges"] and current[GET_MANAGER]["machine_lift"] and current[LOOKUP]["machine_lift"]
    for v,active in ((AVATAR,{112:MAP,132:GET_MANAGER,140:LOOKUP}),(GENERIC,{16:AVATAR})):
        for off,target in active.items():
            rec=p.binding(rows[v],raw[v],off);assert rec["target_va"]==target and rec["symbol"] in [a for _,a in symbols[target]]
            stub=image.file_bytes(rec["branch_va"],16);assert words(stub)==rec["words"];raw[rec["branch_va"]]=stub
            s["bindings"][rec["branch_va"]]=rec;s["calls"][v+off]=rec["branch_va"]
    assert {e["offset"] for e in rows[AVATAR]["edges"]}=={112,132,140,188,192,216,224,228}
    assert {e["offset"] for e in rows[GENERIC]["edges"]}=={16}
    # Reuse exact class table proven by default constructors, verify the
    # parameterized entry's own original relocation words independently.
    for v,vp,ao,lo,ar,lr in ((AVATAR,s["vptrs"][0],28,36,22,22),(GENERIC,s["vptrs"][1],28,32,8,8)):
        aw,lw=struct.unpack_from("<I",raw[v],ao)[0],struct.unpack_from("<I",raw[v],lo)[0]
        assert aw&0x9f00001f==0x90000000|ar and lw&0xffc003ff==0xf9400000|(lr<<5)|lr
        imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21);slot=((v+ao)&~4095)+(imm<<12)+8*((lw>>10)&4095)
        assert slot==vp["slot"] and rb.exact_pointer(image,slot,p.vt)==vp["relocation"]
    aw,lw=struct.unpack_from("<II",raw[AVATAR],92)
    imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21)
    assert aw&0x9f00001f==0x90000001 and lw&0xffc003ff==0x91000021 and ((AVATAR+92)&~4095)+(imm<<12)+((lw>>10)&4095)==LITERAL
    assert struct.unpack_from("<I",raw[AVATAR],100)[0]==0x52800122
    aw,lw=struct.unpack_from("<II",raw[GET_MANAGER])
    assert aw&0x9f00001f==0x90000008 and lw&0xffc003ff==0xf9400108
    imm=mc.lift.sign_value((((aw>>5)&0x7ffff)<<2)|((aw>>29)&3),21);slot=(GET_MANAGER&~4095)+(imm<<12)+8*((lw>>10)&4095)
    rel=rb.relocation(image,slot);assert rel and rel.kind==1025 and rel.addend==0
    sym=image.symbols[rel.symbol];assert sym["name"]=="g_pApp" and sym["section"]!=0 and image.segment(sym["va"],8)
    s["app"]=dict(slot=slot,va=sym["va"],symbol=sym["name"],index=rel.symbol)
    ds={}
    for v,k in ROOTS.items():
        seen={MAP,HINT,NEW,*FDE,AVATAR,GET_MANAGER,LOOKUP}|({GENERIC} if k==2 else set())
        ds[v]=dict(kind=k,closure=sorted(seen-{v}),dead_sites=sorted(own+off for own in seen for off in av.DEAD.get(own,[]) if own not in ROOTS)+[NEW+40,*[AVATAR+o for o in (188,192,216,224,228)]],vptrs=s["vptrs"][:k],map_offset=0xa0)
    return ds,raw,rows,s
def fixture(va,d,seed,raw,s):
    kind=d["kind"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    pairs=pair_list(mode,kind,s);n=len(pairs);count=len({k for k,_ in pairs})
    nodebase=NODE0+0x1000*(seed%4);nodes=[nodebase+0x100*i for i in range(NODES)]
    obj=bytes((seed*19+i*7)&255 for i in range(SIZE))
    regions={OBJ:obj};source=bytearray((seed*7+i*19)&255 for i in range(72))
    for i,(k,v) in enumerate(pairs):struct.pack_into("<iI",source,8*i,k,v)
    for j,node in enumerate(nodes):regions[node]=bytes((seed*13+j*23+i*11)&255 for i in range(40))
    part=(0,5,8,3,7,0xffffffff,0x80000000,6)[mode%8]
    item=(0,1,7,8,0xffffffff,0x80000000,0x7fffffff,6756,3,4,0,9,65535,0xfffffffe,5,0)[mode]
    total=(0,1,8,8,8,3,6,6757,4,4,1,10,20,20,6,16)[mode]
    app=0x20000100;first=0x30000100+0x10000*(seed%4)
    manager=bytearray((seed*17+i*3)&255 for i in range(32))
    put(manager,8,first,8);put(manager,16,first+total*0x470,8);put(manager,24,first+total*0x470,8)
    regions[app+0xa18]=bytes(manager);regions[bias+s["app"]["va"]]=app.to_bytes(8,"little")
    signed=mc.lift.sign_value(item,32);itemptr=first+signed*0x470 if 0<=signed<total else 0
    # Vector storage is an address-only fixture; no element is read.
    # The selected record, when present, is mapped as an initialized item.
    if itemptr:regions[itemptr]=bytes((seed+i*3)&255 for i in range(0x470))
    header=OBJ+0xa8
    rd=set();allowed_rd=span(header,40);wr=span(header,40)
    seen=set()
    for i,(k,v) in enumerate(pairs):
        if not kind:
            rd|=span(SOURCE+8*i,4)
            if k not in seen:rd|=span(SOURCE+8*i+4,4)
        seen.add(k)
    rd|=span(bias+s["app"]["va"],8)|span(OBJ+0x24,4)
    if signed>=0:rd|=span(app+0xa20,16)
    allowed_rd|=rd
    for node in nodes[:count]:
        allowed_rd|=span(node,4)|span(node+8,28)
        wr|=span(node,4)|span(node+8,32)
    if kind:wr|=span(OBJ,14)|span(OBJ+0x8c,1)|span(OBJ+0x10,16)|span(OBJ+0x78,20)|span(OBJ+0x90,16)|span(OBJ+0x28,8)
    wr|=span(OBJ+0x20,8)
    if kind==2:wr|=span(OBJ+0xd0,0x55)
    closure={v:raw[v] for v in d["closure"]};slots={};bindings={}
    owners={va,*d["closure"]}
    for site,target in s["calls"].items():
        if target in s["bindings"] and any(v<=site<v+len(raw[v]) for v in owners):
            rec=s["bindings"][target];closure[target]=raw[target];bindings[target]=rec
            slots[rec["slot_va"]]=rec["target_va"] if rec["kind"]=="defined_plt" else 0x24000000+target
    for vp in d["vptrs"]:slots[vp["slot"]]=vp["table"]
    slots[s["app"]["slot"]]=s["app"]["va"]
    extra={bias+LITERAL:bytes(s["literal"]["bytes"])} if kind else {}
    args=[OBJ,part,item]
    malloc=s["malloc"];ep=slots[malloc["slot_va"]]
    plan=[(NEW,NEW+24,malloc["branch_va"],NEW+28,40,node) for node in nodes[:count]]
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(va,raw[va],seed,args,regions,rd,allowed_rd,wr,wr,extra,closure,slots,qargs={},heap_boundary=({ep:malloc},plan))
    assert not fpsr and tls==(list(range(0x28,0x30)) if kind else [])
    assert imm==([(LITERAL+i,b) for i,b in enumerate(s["literal"]["bytes"])] if kind else [])
    assert not set(trace)&set(d["dead_sites"])
    assert trace.count(INSERT)==trace.count(NEW)==count and trace.count(HINT)==n
    assert len(events)==count and [e["response"] for e in events]==nodes[:count]
    expected_slots={r["slot_va"]+i for at,r in bindings.items() if at in trace for i in range(8)}
    expected_slots|={vp["slot"]+i for vp in d["vptrs"] for i in range(8)}|span(s["app"]["slot"],8)
    assert slot_reads==sorted(expected_slots)
    code={v+4*i:(v,w) for v,b in {va:raw[va],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        if pc==ep:assert links and nxt+bias==links.pop();continue
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==branch(pc,w)
            if w&0x80000000:assert s["calls"][pc]==nxt;links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    assert trace.count(GET_MANAGER)==trace.count(LOOKUP)==1
    assert int.from_bytes(u.mem_read(OBJ+0x28,8),"little")==itemptr
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items() if p not in [OBJ,*nodes])
    result=[bytes(u.mem_read(v,len(regions[v]))) for v in (OBJ,*nodes)]
    # Only initialized node fields are readable; exact final full node and
    # receiver snapshots are checked independently by the compiled model.
    vps=[bias+v["point"] for v in s["vptrs"]]
    inputs=[va,seed,kind,n,OBJ,nodebase,*vps,part,item,first,total,*[x&0xffffffff for p in pairs for x in p],*obj,*[x for node in nodes for x in regions[node]]]
    out=[x for blob in result for x in blob]
    return inputs+out,dict(seed=seed,bias=bias,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,heap_events=events,inputs=inputs,result=out)


def generate(a):
    data=a.elf.read_bytes()
    rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    inspection=tc.af.load_json(a.game/"game-render-state-inspection.json",gm.INSPECT_SHA)
    tree=tc.af.load_json(a.transform/"avatar-rb-tree-inspection.json",TREE_SHA)
    tracked=tc.af.load_json(a.tracked/"tracked-job-avatar-inspection.json",jd.INS_SHA)
    previous=tc.af.load_json(a.previous/"avatar-tree-construction-evidence.json",PRIOR_SHA)
    # Original derive must use its historical baseline; new roots checked
    # separately against the latest inventory.
    historical=at.latest(a.latest)
    ds,raw,rows,s=derive(a.elf,data,rank,hd.current170(a.catalog),historical,inspection,tree,tracked,previous)
    current=jd.latest(a.current);assert all(not current[v]["machine_lift"] and not current[v]["semantic_model"] for v in ds)
    a.out.mkdir();models=[];rejected=[]
    with (a.out/"avatar-parameterized-fixtures.txt").open("w") as f:
        f.write("gt403-avatar-parameterized-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw,s) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="AvatarParameterizedModel::"+("Avatar" if d["kind"]==1 else "Generic"),descriptor=d,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=jd.CATALOG,game_inspection_artifact=16660023881,tracked_artifact=16671392390,previous_artifact=16663447888,coverage_credit=0,common=s,models=models,rejected=rejected,structural_rejections=[],native_cases=len(models)*CASES,domain=__doc__)
    (a.out/"avatar-parameterized-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],rejected=len(rejected))))
    assert len(models)==2 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","latest","current","inspection","game","transform","tracked","previous","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
