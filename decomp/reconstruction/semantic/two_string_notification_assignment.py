#!/usr/bin/env python3
"""Three offline notification copy assignments and their EventData wrappers.
Original scalar, two ordered String handle assignments with shared control
objects and actual atomic nonterminal retain/exchange/release. No live
notification handling, terminal release, object lifetime or concurrency."""
import argparse,json,pathlib,struct,traceback
import smartptr_assignment_families as sa
from smartptr_assignment_families import bf,sd,mc,ac,digest,SOURCE,CTRL,CAS
from ordered_tree_single_erase import pinned
from frontier185k import load,eligible,DELTA
from vector_capacity_families import asm
from refcounted_smartptr_destructors import inspect_async
REFASSIGN=0x14062c8
STRING=0x1443c64
ASSIGN=0x151d0e4
ROOTS={0x16999d0:0x1699a38,0x169b63c:0x169b6a4,0x169c6dc:0x169c744}
GROUP="4e2b3ac104f4a954d15bfd43f5255dfb02d4c30494d89485672a07877b26f86d"
WRAPPER="248af7038c5f91a94c3f80a73abfc792c5169144166a71ef80184b2fa5f34684"
CASES=32
def derive(data,current,rank,prior,old):
    assert digest(data)==mc.lift.SHA and all(eligible(current,prior,v) for v in (*ROOTS,*ROOTS.values()))
    image,text,symbols=sd.setup(data)
    ds,raws,_=sa.derive(image,text,symbols,old)
    assert ASSIGN in ds and current[ASSIGN]["semantic_model"]=="SmartPtrAssignmentFamiliesModel::Assign"
    assert current[STRING]["semantic_model"]=="FramedDelegationModel::defined_plt" and current[REFASSIGN]["machine_lift"]
    rows={r["va"]:r for g in rank["groups"] for r in g["members"]}
    rows.update({r["va"]:r for r in rank["bounded_direct_dependencies"]})
    def body(v,size):
        assert {n for n,_ in symbols[v]}=={size} and int(current[v]["symbol_extent_bytes"])==size
        assert text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size) and not image.overlaps_reloc(v,size)
        return image.file_bytes(v,size)
    def exact(v,size):
        r=rows[v];b=body(v,size)
        assert r["size"]==size and digest(b)==r["body_sha256"] and r["aliases"]==sorted(n for _,n in symbols[v])
        assert r["name"]==current[v]["name"] and not r["indirect_sites"] and not r["candidate_relocated_adrp_ldr_references"]
        return r,b
    def edge(v,b,off,target):
        w,=struct.unpack_from("<I",b,off);assert w&0xfc000000==0x94000000
        at=v+off+4*mc.lift.sign_value(w&0x3ffffff,26);rec=mc.STUBS[at]
        assert rec["kind"]=="defined_plt" and rec["target_va"]==target and rec["symbol"] in [n for _,n in symbols[target]]
        assert image.file_bytes(at,16)==b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"])
        return rec
    sr,sb=exact(STRING,40);rr,rb=exact(REFASSIGN,24)
    assert digest(sb)=="d63ecbb304f43a56c87e66b8c4f43c797dec5021704fc695288d7d62b76ac08c"
    assert digest(rb)=="12e9714882330eef33a2557f2e0357084b9a11abcc61c684f7395a455480002a"
    assert not rr["edges"] and sr["edges"][0]["binding"]==edge(STRING,sb,24,ASSIGN)
    smart=edge(STRING,sb,24,ASSIGN);raws.update({STRING:sb,REFASSIGN:rb})
    g,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP];assert {r["va"] for r in g["members"]}==set(ROOTS)
    wg,=[g for g in rank["groups"] if g["skeleton_sha256"]==WRAPPER]
    wa=wg["representative_asm"];assert wa[11]["operands"]=="x1, [x0, #0x20]" and wa[13]["operands"]=="x1, [x0, #0x20]"
    desc={}
    for v,w in sorted(ROOTS.items()):
        r,b=exact(v,104);wb=body(w,68)
        ref=edge(v,b,24,REFASSIGN);string=edge(v,b,64,STRING);assert edge(v,b,88,STRING)==string
        assert [e["binding"] for e in r["edges"]]==[ref,string,string]
        ws=list(struct.unpack("<26I",b))
        for off in (24,64,88):ws[off//4]&=0xfc000000
        assert digest(struct.pack("<26I",*ws))==GROUP
        event=edge(w,wb,36,v)
        # Missing rank row: prove exact original instruction sequence, not
        # merely a size or name match. Scalar tail offset is +40 instead of +32.
        expected=[(x["mnemonic"],x["operands"]) for x in wa]
        expected[9]=("bl",f"#0x{event['branch_va']:x}");expected[11]=("ldr","x1, [x0, #0x28]");expected[13]=("str","x1, [x0, #0x28]")
        assert asm(wb,w)==expected
        owner=r["name"].split("::operator=")[0]
        assert current[w]["name"].startswith("ubiservices::NotificationQueue<"+owner+">::EventData::operator=")
        assert set(sd.ed.virt.demangle([n for _,n in symbols[w]]).values())=={current[w]["name"]}
        raws.update({v:b,w:wb})
        for root,direct in ((v,True),(w,False)):
            desc[root]=dict(ds[ASSIGN],root=root,nested=v,direct=direct,event=event,ref=ref,string=string,smart=smart,name=current[root]["name"],body_sha256=digest(raws[root]),nested_sha256=digest(b),aliases=sorted(n for _,n in symbols[root]))
    return image,desc,raws
def fixture(image,va,raw,d,seed,raws):
    bias=0x40000000+((seed&1)<<32);base=sd.gs.OBJ;mode=seed//2;A,B=CTRL
    direct=d["direct"];shift=0 if direct else 8;fields=(shift+16,shift+24);scalar=shift+12
    pairs=((0,0),(A,A),(0,A),(A,0),(A,B),(B,A),(B,0),(0,B))
    pairs=[pairs[mode%8],pairs[(mode*3+mode//8+3)%8]]
    self=bytearray((i*13+seed*17)&255 for i in range(48));source=bytearray((i*7+seed*11)&255 for i in range(48))
    blocks=[bytearray((i*5+seed*19+j)&255 for i in range(32)) for j in range(2)]
    for field,(old,new) in zip(fields,pairs):
        sd.put(self,field,old,8);sd.put(source,field,new,8)
    sd.put(blocks[0],8,8+mode,4);sd.put(blocks[1],8,0x7ffffff0-mode,4)
    want=bytearray(self);want[scalar:scalar+4]=source[scalar:scalar+4]
    if not direct:want[40:48]=source[40:48]
    expected=[bytearray(b) for b in blocks]
    regions={base:bytes(self),SOURCE:bytes(source),**{p:bytes(b) for p,b in zip(CTRL,blocks)}}
    rd=sd.span(SOURCE+scalar,4);wr=sd.span(base+scalar,4)
    if not direct:rd|=sd.span(SOURCE+40,8);wr|=sd.span(base+40,8)
    slots={};closure={};bindings={}
    def stub(rec):
        at=rec["branch_va"];closure[at]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=rec["target_va"];bindings[at]=rec;closure[rec["target_va"]]=raws[rec["target_va"]]
    if not direct:stub(d["event"])
    stub(d["ref"]);stub(d["string"]);stub(d["smart"])
    copies=retains=releases=0
    for field,(old,new) in zip(fields,pairs):
        rd|=sd.span(base+field,8)|sd.span(SOURCE+field,8)
        if old==new:continue
        copies+=1;stub(d["copy"]);stub(d["exchange"]);wr|=sd.span(base+field,8);sd.put(want,field,new,8)
        if new:
            retains+=1;j=CTRL.index(new);count=sd.get(expected[j],8);assert 0<count<0x7fffffff
            rd|=sd.span(new+8,4);wr|=sd.span(new+8,4);sd.put(expected[j],8,count+1);stub(d["cas"])
        if old:
            releases+=1;j=CTRL.index(old);count=sd.get(expected[j],8);assert count>=2
            rd|=sd.span(old+8,4);wr|=sd.span(old+8,4);sd.put(expected[j],8,count-1);stub(d["decref"]);stub(d["decrement"])
    result=mc.execute(va,raw,seed,[base,SOURCE],regions,rd,rd,wr,wr,{},closure,slots,qargs={})
    u,trace,fpsr,reads,writes,imm,tls,slot_reads=result
    assert fpsr==0 and not tls and not imm and slot_reads==sorted(a+i for a in slots for i in range(8))
    assert bytes(u.mem_read(base,48))==want and bytes(u.mem_read(SOURCE,48))==source and u.reg_read(ac.UC_ARM64_REG_X0)==base
    for p,b in zip(CTRL,expected):assert bytes(u.mem_read(p,32))==b
    assert trace.count(ASSIGN)==trace.count(STRING)==2 and trace.count(REFASSIGN)==trace.count(d["nested"])==1
    assert trace.count(d["copy"]["target_va"])==trace.count(d["exchange"]["target_va"])==copies
    assert trace.count(CAS)==retains
    assert trace.count(bf.DECREF)==trace.count(bf.DEC)==releases and bf.DECREF+60 not in trace
    code={v+4*i:(v,w) for v,b in {va:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    links=[mc.STOP];assert trace[0]==va
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            o=mc.lift.decode(w)
            if o and o[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*o[3])
            else:assert nxt==pc+4
    assert not links
    vals=[va,seed,base,*CTRL,*self,*source,*blocks[0],*blocks[1]]
    out=[*want,*expected[0],*expected[1],base]
    return vals+out,dict(seed=seed,bias=bias,pairs=pairs,trace=trace,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,fpsr=fpsr,inputs=vals,result=out,
        closure=[dict(va=v,size=len(b),sha256=digest(b),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])




def inspect_custom(data,current):
    image,text,symbols=sd.setup(data);todo=[(0x169bf18,0)];out={}
    while todo:
        v,depth=todo.pop(0)
        if v in out:continue
        sizes={s for s,_ in symbols[v]};assert len(sizes)==1
        size=sizes.pop()
        if not (4<=size<=1024 and size%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)):continue
        b=image.file_bytes(v,size);edges=[]
        for i,(word,) in enumerate(struct.iter_unpack("<I",b)):
            if word&0x7c000000!=0x14000000:continue
            t=v+i*4+4*mc.lift.sign_value(word&0x3ffffff,26)
            if v<=t<v+size:continue
            rec=mc.STUBS.get(t);edges.append(dict(offset=i*4,target=t,binding=rec))
            if rec and rec["kind"]=="defined_plt" and depth<2:todo.append((rec["target_va"],depth+1))
        out[v]=dict(va=v,name=current[v]["name"],size=size,body_sha256=digest(b),aliases=sorted(n for _,n in symbols[v]),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)],asm=asm(b,v),edges=edges)
    return dict(elf_sha256=mc.lift.SHA,coverage_credit=0,roots=list(out.values()))
def generate(a):
    current,rank,prior,_,_=load(a);old=json.loads(pinned(a.old_rank,sa.INSPECT_SHA));data=a.elf.read_bytes()
    a.out.mkdir()
    (a.out/"custom_notification_inspection.json").write_text(json.dumps(inspect_custom(data,current),indent=2)+"\n")
    image,ds,raws=derive(data,current,rank,prior,old)
    models=[];rejected=[]
    with (a.out/"two_string_notification_assignment_fixtures.txt").open("w") as f:
        f.write("gt403-two-string-notification-assignment-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[fixture(image,v,raws[v],d,s,raws) for s in range(CASES)]
            except Exception:rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(dict(va=v,descriptor=d,native_cases=CASES,case_evidence=[e for _,e in batch]))
            for vals,_ in batch:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,models=models,rejected=rejected,structural_rejections=[],coverage_credit_pending_compiled_comparison=True,domain=__doc__)
    (a.out/"two_string_notification_assignment_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    assert len(models)==6 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","next-prior","latest","newest","assignment","baseline","notification","deque","vulkan","game","old-rank","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
