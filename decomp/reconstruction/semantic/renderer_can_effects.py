#!/usr/bin/env python3
"""Three concrete CanRenderEffects methods: original transformed predicate,
visibility flag, signed-key lower_bound traversal and bed predicate.
Bounded initialized finite tree snapshots; no animation, clock, rendering,
or object-lifetime claim."""
import argparse,json,pathlib,struct,traceback
import frontier185b as frontier
from ordered_tree_single_erase import lift,digest,span,ac
import matrix_closure as mc
import scalar_state_dispose as sd

GROUP="c6afe24af99c52888b93ed0b4ebb6e5649703dbd2b0285a593aa333a74dc9422"
TRANS=0xdedb3c
SLEEP=0x10e3cb8
BED=0xb57f38
RECEIVER=0x1100100
AVATAR=0x1200100
STATE=0x1300100
NODE=0x1400100
CASES=32
BED_IDS={0x118,0x4e8,0x1810,0x191a,0x2350,0x261c,0x2a38}

def derive(data,current,prior,rank,game):
    assert digest(data)==lift.SHA and rank["elf_sha256"]==game["elf_sha256"]==lift.SHA
    image,text,symbols=sd.setup(data)
    group,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert group["size"]==156 and group["count"]==3
    deps={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    game_rows={r["va"]:r for r in game["bodies"]}
    rows={r["va"]:r for r in group["members"]}
    rows.update({TRANS:deps[TRANS],SLEEP:deps[SLEEP],BED:game_rows[BED]})
    raw={};all_edges={}
    for v,r in rows.items():
        size=r["size"]
        assert {n for n,_ in symbols[v]}=={size} and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        assert digest(b)==r["body_sha256"] and sorted(a for _,a in symbols[v])==r["aliases"] and current[v]["name"]==r["name"]
        assert not r.get("indirect",r.get("indirect_sites")) and not r["candidate_relocated_adrp_ldr_references"]
        es={}
        for e in r["edges"]:
            off=e["offset"];rec=e["binding"];w,=struct.unpack_from("<I",b,off)
            assert rec==mc.STUBS[rec["branch_va"]] and rec["kind"]=="defined_plt"
            assert w&0x7c000000==0x14000000 and v+off+4*lift.sign_value(w&0x3ffffff,26)==rec["branch_va"]==e["target"]
            assert rec["symbol"] in rows[rec["target_va"]]["aliases"]
            stub=image.file_bytes(rec["branch_va"],16)
            assert [f"{x:08x}" for x, in struct.iter_unpack("<I",stub)]==rec["words"]
            raw[rec["branch_va"]]=stub;es[off]=rec
        all_edges[v]=es
    assert not all_edges[TRANS] and not all_edges[BED] and set(all_edges[SLEEP])=={20}
    assert all_edges[SLEEP][20]["target_va"]==BED and all_edges[SLEEP][20]["symbol"]=="_Z5IsBedi"
    assert len(raw[TRANS])==60 and len(raw[SLEEP])==32 and len(raw[BED])==128
    out={}
    for r in group["members"]:
        v=r["va"];assert frontier.eligible(current,prior,v) and r["name"].endswith("::CanRenderEffects()")
        es=all_edges[v];assert set(es)=={20,144}
        assert es[20]["target_va"]==TRANS and es[20]["symbol"]=="_ZN16AvatarRenderData13IsTransformedEv"
        assert es[144]["target_va"]==SLEEP and es[144]["symbol"]=="_ZN16AvatarRenderData16IsSleepingOnaBedEv"
        ws=list(struct.unpack("<39I",raw[v]))
        for off in es:ws[off//4]&=0xfc000000
        assert digest(struct.pack("<39I",*ws))==GROUP
        out[v]=dict(root=v,body_sha256=digest(raw[v]),name=r["name"],edges=es,bed_edge=all_edges[SLEEP][20],dependency_sha256={str(x):digest(raw[x]) for x in (TRANS,SLEEP,BED)})
    return out,raw

def replay(d,seed,raw):
    v=d["root"];mode=seed//2;bias=0x40000000+((seed&1)<<32)
    # Eight distinct transformation/visibility/bed paths and lower-bound
    # candidates on either side of key 7; both load biases.
    flags1={0:0x40,1:0x400,2:0x200000,3:0x0}.get(mode,0)
    flags0=0x80000 if mode==3 else 0
    visibility=3 if mode==4 else 0
    pose=9 if mode in (6,8,11,13,15) else 4
    item=0x118 if mode in (6,11,15) else 0x119
    # Each nonempty fixture is a valid, distinct acyclic search tree.
    specs={7:(5,2,6),8:(9,8,12),9:(7,5,9),10:(5,3,7),11:(9,7,10),
           12:(-3,-8,2),13:(8,7,11),14:(10,5,14),15:(8,6,9)}
    nodes={};root=0
    if mode in specs:
        root=NODE;k,l,r=specs[mode]
        nodes={root:(k,NODE+0x1000,NODE+0x2000),NODE+0x1000:(l,0,0),NODE+0x2000:(r,0,0)}
    def blob(n):return bytearray((seed*19+i*7)&255 for i in range(n))
    def put(b,off,x,n=8):b[off:off+n]=int(x).to_bytes(n,"little",signed=False)
    receiver=blob(64);put(receiver,0x10,STATE);put(receiver,0x18,AVATAR)
    avatar=blob(0x1e00);put(avatar,0x1c40,flags0,4);put(avatar,0x1c44,flags1,4);put(avatar,0x1c3e,visibility,1);put(avatar,0x1d38,pose,1);put(avatar,0x1c70,item,4)
    state=blob(0x190);put(state,0x168,root)
    regions={RECEIVER:bytes(receiver),AVATAR:bytes(avatar),STATE:bytes(state)}
    for p,(key,l,r) in nodes.items():
        b=blob(48);put(b,0x10,l);put(b,0x18,r);put(b,0x20,key&0xffffffff,4);regions[p]=bytes(b)
    rd=span(RECEIVER+0x18,8)|span(AVATAR+0x1c44,4)
    if not flags1&0x40:rd|=span(AVATAR+0x1c40,4)
    transformed=bool(flags1&(0x40|0x9c0c00|0x200000) or flags0&0x80000)
    sleep_called=False;bed_called=False;wanted=False
    if not transformed:
        rd|=span(AVATAR+0x1c3e,1)
        if not visibility&1:
            rd|=span(RECEIVER+0x10,8)|span(STATE+0x168,8)
            p=root;candidate=0
            while p:
                key,l,r=nodes[p];rd|=span(p+0x20,4)
                if key<7:rd|=span(p+0x18,8);p=r
                else:rd|=span(p+0x10,8);candidate=p;p=l
            if candidate:rd|=span(candidate+0x20,4)
            if not candidate or nodes[candidate][0]>7:
                sleep_called=True;rd|=span(AVATAR+0x1d38,1)
                bed_called=pose==9
                if bed_called:rd|=span(AVATAR+0x1c70,4)
                wanted=not (bed_called and item in BED_IDS)
    closure={a:raw[a] for a in (TRANS,SLEEP,BED)};slots={};bindings={};edges={}
    for own,off,rec in [(v,o,r) for o,r in d["edges"].items()]+[(SLEEP,20,d["bed_edge"])]:
        p=rec["branch_va"];closure[p]=raw[p];slots[rec["slot_va"]]=rec["target_va"];bindings[p]=rec;edges[own+off]=p
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=mc.execute(v,raw[v],seed,[RECEIVER],regions,rd,rd,set(),set(),{},closure,slots,qargs={})
    assert not imm and not tls and not writes and fpsr==0
    assert trace.count(TRANS)==1 and trace.count(SLEEP)==sleep_called and trace.count(BED)==bed_called
    assert slot_reads==sorted(x+i for p,r in bindings.items() if p in trace for x in (r["slot_va"],) for i in range(8))
    assert all(bytes(u.mem_read(p,len(b)))==b for p,b in regions.items())
    actual=u.reg_read(ac.UC_ARM64_REG_X0);assert actual==int(wanted)
    code={a+4*i:(a,w) for a,b in {v:raw[v],**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP]
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*lift.sign_value(w&0x3ffffff,26)
            if not owner<=nxt<owner+len(raw[owner]):assert edges[pc]==nxt
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=lift.decode(w)
            if op and op[0] in lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    inputs=[v,seed,flags0,flags1,visibility,pose,item,root,len(nodes),*[x for p,(k,l,r) in sorted(nodes.items()) for x in (p,k&0xffffffff,l,r)]]
    result=[actual]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=reads,writes=writes,slot_reads=slot_reads,sleep_called=sleep_called,bed_called=bed_called)

def generate(a):
    current,rank,prior,game=frontier.load(a.catalog,a.rank,a.delta,a.game)
    ds,raw=derive(a.elf.read_bytes(),current,prior,rank,game)
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"renderer_can_effects_fixtures.txt").open("w") as f:
        f.write("gt403-renderer-can-effects-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[replay(d,seed,raw) for seed in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{x:x}" for x in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=frontier.frontier.CATALOG,source_delta_artifact=frontier.DELTA,inspection_artifact=frontier.frontier.RANK,coverage_credit=0,models=models,cases=cases,structural_rejections=[],rejected=rejected,native_cases=len(cases),domain=__doc__)
    (a.out/"renderer_can_effects_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==3 and len(cases)==96 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
