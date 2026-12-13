#!/usr/bin/env python3
"""Numeric-key RB-tree insertion, exact original create-node closure and
non-dynamic insertion/rebalancing FDEs. Synthetic successful allocation and
explicit nontrivial copy snapshot only; no real allocator/lifetime/unwind."""
import argparse,collections,hashlib,json,pathlib,re,struct,subprocess,traceback
import tree_create_bulk as cr
import tree_clear_bulk as cl
import vector_range_erase as vr
import trivial_copy_forwarders as tc
import refcounted_base_destructors as rb
from tree_create_bulk import *
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
GROUP="02ad209c79558dc6dc2901d3b212905f1ed171e9c4b22fe6575077ef78fd8ea3"
CREATE_SHA="a6b6ec5a7e9327e9ac1f7d9c569cb1f28e0e05743e1d684bd290ae488dd7113c"
AVATAR_SHA="e1603577db0e0629223652dcbf53ec61da1ff16741fd86e86c2bbcaeded28b77"
INSERT=0x17a7620
FDE=(INSERT,0x17a7300,0x17a7360)
COMPS={0x1402ad0:(4,True,"_ZNKSt4lessIiEclERKiS2_"),0x1560dfc:(4,False,"_ZNKSt4lessIjEclERKjS2_"),0x15bc308:(8,False,"_ZNKSt4lessImEclERKmS2_")}
def canon(v):return json.loads(json.dumps(v))
def derive(elf,data,rank,current,prior,old,avatar):
    cd,rows,raw,ex=cr.derive(data,rank,old)
    assert prior["elf_sha256"]==lift.SHA and len(cd)==105 and not prior["rejected"] and not prior["structural_rejections"]
    assert {m["va"] for m in prior["models"]}==set(cd)
    for m in prior["models"]:
        v=m["va"];assert canon(cd[v])==m["descriptor"] and digest(raw[v])==m["body_sha256"] and m["native_cases"]==16
    image,text,symbols=rb.sd.setup(data);p=rb.Proof(image,text,symbols,rank,current)
    frames=subprocess.check_output(["readelf","--debug-dump=frames",str(elf)],text=True)
    records=[(int(a,16),int(b,16)) for a,b in re.findall(r"FDE[^\n]*pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)",frames)]
    dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM);direct=[];fd=[]
    for v in FDE:
        matches=[(a,b) for a,b in records if a<=v<b];assert len(matches)==1 and matches[0][0]==v
        a,e=matches[0];assert 4<=e-a<=1024 and a%4==e%4==0 and text[3]<=a<e<=text[3]+text[5]
        assert not any(a<z and q<e for q,z in records if (q,z)!=(a,e))
        assert not any(q<e and a<q+n for q,entries in symbols.items() for n,_ in entries if n)
        b=image.file_bytes(v,e-a);raw[v]=b;assert len(list(dis.disasm(b,v)))*4==len(b)
        proof,=[x for x in avatar["common"]["fde"] if x["va"]==v]
        assert proof["extent"]==[a,e] and proof["body_sha256"]==digest(b) and proof["words"]==words(b) and proof["coverage_credit"]==0
        ext={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            if w&0x7c000000==0x14000000:
                t=v+4*i+4*lift.sign_value(w&0x3ffffff,26)
                if not a<=t<e:ext[4*i]=t
        assert {str(k):t for k,t in ext.items()}==proof["direct_edges"]
        direct.extend((v,o,t) for o,t in ext.items());fd.append(proof)
    models={};rs={};excluded=[]
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=mc.NEXT_START.get(v,v+size)
        b=image.file_bytes(v,size);raw[v]=b
        if v in p.deps:assert digest(b)==p.deps[v]["body_sha256"] and sorted(a for _,a in symbols[v])==p.deps[v]["aliases"]
        return b
    def edges(v):
        es={}
        for i,(w,) in enumerate(struct.iter_unpack("<I",raw[v])):
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000)
            if w&0x7c000000!=0x14000000:continue
            t=v+4*i+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+len(raw[v]):continue
            rec=mc.STUBS.get(t);assert w&0xfc000000==0x94000000 and rec and rec["kind"]=="defined_plt"
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            stub=image.file_bytes(t,16);assert words(stub)==rec["words"];raw[t]=stub;es[4*i]=rec
        return es
    g=p.groups[GROUP];assert len(g["members"])==60
    for rr in g["members"]:
        v=rr["va"];p.new(rr);b=p.exact(rr);raw[v]=b
        assert len(b)==264 and "::_M_insert_(" in rr["name"]
        es={e["offset"]:p.binding(rr,b,e["offset"]) for e in rr["edges"] if e["binding"]}
        assert set(es)=={52,88,100,116,164,224,244} and es[244]["symbol"]=="_Unwind_Resume"
        w,=struct.unpack_from("<I",b,192);assert w&0xfc000000==0x94000000 and v+192+4*lift.sign_value(w&0x3ffffff,26)==INSERT
        ws=list(w for w, in struct.iter_unpack("<I",b))
        for o in (*es,192):ws[o//4]&=0xfc000000
        # The direct FDE call may be part of the normalized group.
        assert digest(struct.pack("<66I",*ws))==GROUP
        cmp=es[116]["target_va"];create=es[164]["target_va"]
        if cmp not in COMPS or create not in cd or cd[create]["kind"]!=0:
            excluded.append(dict(va=v,name=rr["name"],body_sha256=digest(b),compare=cmp,create=create,reason="outside_verified_primitive_key_create_domain"));continue
        width,signed,symbol=COMPS[cmp];assert es[116]["symbol"]==symbol
        assert current[create]["semantic_model"]=="TreeCreateBulkModel::CreateNode"
        inner=cd[create];assert inner["size"]>=width
        closure={create,*inner["closure"],*FDE};calls=list(inner["local_calls"]);visiting=set()
        def visit(t,depth):
            if t in closure:return
            assert depth<=8 and t not in visiting and t!=v and (current[t]["machine_lift"] or current[t]["semantic_model"])
            visiting.add(t);exact(t)
            for o,rec in edges(t).items():calls.append((t,o,rec));visit(rec["target_va"],depth+1)
            visiting.remove(t);closure.add(t)
        for o in (52,88,100,116,164,224):
            rec=es[o];stub=image.file_bytes(rec["branch_va"],16);assert words(stub)==rec["words"];raw[rec["branch_va"]]=stub
            calls.append((v,o,rec));visit(rec["target_va"],0)
        cb=raw[cmp];assert len(cb)==52
        expected=(0xb9400001,0xb9400000,0x6b00003f) if width==4 else (0xf9400001,0xf9400000,0xeb00003f)
        assert tuple(struct.unpack_from("<I",cb,o)[0] for o in (20,28,32))==expected
        assert struct.unpack_from("<I",cb,36)[0]==(0x1a9fa7e0 if signed else 0x1a9f27e0)
        models[v]=dict(inner,create=create,compare=cmp,width=width,signed=signed,closure=sorted(closure),local_calls=calls,direct_calls=[(v,192,INSERT),*direct],fde=fd)
        rs[v]=rr
    assert len(models)==24 and len(excluded)==36
    return models,rs,raw,excluded
def fixture(va,d,seed,raw):
    bias=0x40000000+((seed&1)<<32);mode=seed//2;size=d["size"];width=d["width"];signed=d["signed"]
    # Valid initialized tree shapes; mode 3 forces the left side with
    # nonnull x, modes 4-6 rotate, mode 7 recolors.
    old_count=(0,1,1,1,2,2,2,3)[mode]
    nodes=[NODE+0x1000*i for i in range(4)]
    node=nodes[old_count];dest=node+32;header=OBJ+8
    root=nodes[0] if old_count else 0
    parent=header if not old_count else nodes[1] if mode in (4,5,6) else nodes[2] if mode==7 else root
    hint=parent if mode==3 else 0
    left=mode in (0,1,3,4)
    if mode==6:left=False
    keys=[10,5 if mode in (4,6,7) else 15,15]
    key=(10,5,15,5,1,20,7,18)[mode]
    shift=-(1<<(width*8-1)) if signed and mode%2 else (1<<(width*8-1)) if not signed and mode%2 else 0
    mask=(1<<(width*8))-1
    keys=[(k+shift)&mask for k in keys];key=(key+shift)&mask
    def put(b,o,v,n=8):b[o:o+n]=v.to_bytes(n,"little")
    obj=bytearray((seed*19+i*7)&255 for i in range(64))
    put(obj,8,0,4);put(obj,16,root)
    put(obj,24,(nodes[1] if mode in (4,6,7) else root) if old_count else header)
    put(obj,32,(nodes[2] if mode==7 else nodes[1] if mode==5 else root) if old_count else header);put(obj,40,old_count)
    regions={OBJ:bytes(obj)}
    for j,p in enumerate(nodes):
        blob=bytearray((seed*11+i*17+j*23)&255 for i in range(64+size))
        if j<old_count:
            put(blob,0,1 if j==0 else 0,4);put(blob,8,header if j==0 else root)
            put(blob,16,nodes[1] if j==0 and mode in (4,6,7) else 0)
            put(blob,24,nodes[2] if j==0 and mode==7 else nodes[1] if j==0 and mode==5 else 0)
            put(blob,32,keys[j],width)
        regions[p]=bytes(blob)
    src=bytearray((seed*13+i*23)&255 for i in range(size));put(src,0,key,width);src=bytes(src);regions[SRC]=src
    initial=regions[node]
    compare=not hint and parent!=header
    rd=span(OBJ+40,8)|(span(SRC,width)|span(parent+32,width) if compare else set())
    wr=span(OBJ+40,8)|span(node,4)|span(node+8,24)
    if d["trivial"]:rd|=span(SRC,size);wr|=span(dest,size)
    allowed_rd=rd|span(OBJ+8,40)|set().union(*(span(p,4)|span(p+8,24) for p in nodes[:old_count+1]))
    allowed_wr=wr|span(OBJ+16,24)|set().union(*(span(p,4)|span(p+8,24) for p in nodes[:old_count+1]))
    target_map={x["rec"]["target_va"]:x for x in (d["allocation"],d["copy"]) if x}
    events=[[0,bias+d["allocation"]["rec"]["target_va"],OBJ,1,node]]
    if d["copy"]:events.append([1,bias+d["copy"]["rec"]["target_va"],dest,SRC,size])
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set();code={};owners={};slots={};bindings={};edges={}
    def mem(at,b):
        for p in range(at&-4096,(at+len(b)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,b)
    def addbody(p):
        if p in owners:return
        b=raw[p];mem(bias+p,b)
        for i,(w,) in enumerate(struct.iter_unpack("<I",b)):
            pc=p+4*i;assert pc not in code
            code[pc]=w;owners[pc]=p
    addbody(va)
    for p in d["closure"]:addbody(p)
    for own,off,target in d["direct_calls"]:edges[own+off]=target
    for own,off,rec in d["local_calls"]:
        p=rec["branch_va"];addbody(p);bindings[p]=rec;edges[own+off]=p
        assert slots.get(rec["slot_va"],rec["target_va"])==rec["target_va"]
        slots[rec["slot_va"]]=rec["target_va"];mem(bias+rec["slot_va"],(bias+rec["target_va"]).to_bytes(8,"little"))
    for t in target_map:
        assert t not in code
        mem(bias+t,raw[t][:4])
    for p,b in regions.items():mem(p-16,bytes([0xa5])*16+b+bytes([0x5a])*16)
    mem(STACK,bytes(0x8000));mem(STOP,b"\xc0\x03\x5f\xd6")
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    saved={i:0x1234000000000000+seed*32+i for i in range(19,30)}
    for i,r in enumerate(regs):u.reg_write(r,0x5a000000+seed*32+i)
    for i,x in saved.items():u.reg_write(regs[i],x)
    args=[OBJ,hint,parent,SRC]
    for i,x in enumerate(args):u.reg_write(regs[i],x)
    qsaved={i:0x123456789abcdef0+i+seed for i in range(8,16)}
    for i,x in qsaved.items():u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{i}"),x)
    u.reg_write(regs[30],STOP);u.reg_write(ac.UC_ARM64_REG_SP,SP)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    trace=[];actual=[];bad=[];retlinks=[STOP];stack_written=set();slot_reads=set();reads=set();writes=set();resume=[None];last=[None];create_sp=[None];compare_args=[];read_events=[]
    allowed_slots=set().union(*(span(bias+p,8) for p in slots))
    def fail(x):bad.append(x);u.emu_stop()
    def access(uc,k,at,n,value,_):
        s=span(at,n)
        if STACK<=at and at+n<=SP:
            if k==UC_MEM_WRITE:stack_written.update(s)
            elif not s<=stack_written:return fail(("uninitialized_stack",at,n))
        elif k!=UC_MEM_WRITE and s<=allowed_slots:slot_reads.update(s)
        elif s<=(allowed_wr if k==UC_MEM_WRITE else allowed_rd):
            (writes if k==UC_MEM_WRITE else reads).update(s)
            if k!=UC_MEM_WRITE:read_events.append((uc.reg_read(ac.UC_ARM64_REG_PC)-bias,at,n))
        else:return fail(("unexpected_original_access",k,at,n))
    def step(uc,at,nbytes,_):
        pc=at-bias
        if nbytes!=4 or (pc not in code and pc not in target_map):return fail(("unexpected_pc",pc))
        prev=last[0]
        if prev is not None:
            w=code[prev]
            if w&0x7c000000==0x14000000:
                destpc=prev+4*lift.sign_value(w&0x3ffffff,26)
                if pc!=destpc or (w&0x80000000 and edges.get(prev)!=destpc):return fail(("direct_branch",prev,pc))
                if w&0x80000000:retlinks.append(bias+prev+4)
            elif w==0xd65f03c0:
                if not retlinks or at!=retlinks.pop():return fail(("bad_return",prev,pc))
            elif w&0xfffffc1f==0xd61f0000:
                rec=bindings.get(owners[prev])
                if not rec or prev!=rec["branch_va"]+12 or pc!=slots[rec["slot_va"]]:return fail(("plt_branch",prev,pc))
            else:
                op=lift.decode(w)
                if op and op[0] in lift.BRANCHES:
                    if pc not in (prev+4,prev+4*op[3]):return fail(("conditional_branch",prev,pc))
                elif pc!=prev+4:return fail(("nonsequential",prev,pc))
        if pc in target_map:
            if len(actual)>=len(events):return fail(("extra_boundary",pc))
            ev=events[len(actual)];e=target_map[pc];a=e["rec"];k=int(e is d["copy"])
            args=[uc.reg_read(regs[i]) for i in range(2)]
            if ev!=[k,at,*args,size if k else node]:return fail(("boundary_args",pc,args,ev))
            if trace[-4:]!=list(range(a["branch_va"],a["branch_va"]+16,4)) or uc.reg_read(regs[16])!=bias+a["slot_va"] or uc.reg_read(regs[17])!=at:return fail(("boundary_identity",pc))
            if not retlinks or uc.reg_read(regs[30])!=retlinks[-1] or retlinks[-1]!=bias+e["owner"]+e["off"]+4:return fail(("boundary_lr",pc))
            actual.append(ev)
            if k:
                # Explicit synthetic snapshot. These are not original
                # instruction reads/writes or actual C++ copy semantics.
                assert bytes(uc.mem_read(SRC,size))==src
                uc.mem_write(dest,src)
            for i in range(19):uc.reg_write(regs[i],0x6a000000+seed*32+i)
            if not k:uc.reg_write(regs[0],node)
            resume[0]=retlinks.pop();last[0]=None;uc.emu_stop();return
        trace.append(pc);last[0]=pc
        if pc==va:assert [uc.reg_read(regs[i]) for i in range(4)]==[OBJ,hint,parent,SRC]
        if pc==d["compare"]:
            ca=[uc.reg_read(regs[i]) for i in range(3)];assert ca==[OBJ,SRC,parent+32],(hex(va),seed,ca)
            compare_args.append(ca)
        if pc==d["create"]:
            assert [uc.reg_read(regs[i]) for i in range(2)]==[OBJ,SRC]
            create_sp[0]=uc.reg_read(ac.UC_ARM64_REG_SP)
        if pc==INSERT:
            assert [uc.reg_read(regs[i]) for i in range(4)]==[int(left),node,parent,header]
        if pc==d["construct"]:
            if [uc.reg_read(regs[i]) for i in (1,2)]!=[dest,SRC]:return fail(("construct_arguments",pc))
            if uc.reg_read(regs[0])!=(create_sp[0]-16):return fail(("allocator_receiver",pc))
        if pc==PLACEMENT and [uc.reg_read(regs[i]) for i in range(2)]!=[size,dest]:return fail(("placement_arguments",pc))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    at=bias+va
    for _ in range(len(events)+1):
        resume[0]=None;u.emu_start(at,STOP,count=16384)
        assert not bad,(hex(va),seed,bad,trace[-10:])
        if resume[0] is None:break
        at=resume[0]
    assert resume[0] is None and actual==events and retlinks==[STOP] and code[last[0]]==0xd65f03c0
    assert u.reg_read(ac.UC_ARM64_REG_PC)==STOP and u.reg_read(ac.UC_ARM64_REG_SP)==SP and all(u.reg_read(regs[i])==v for i,v in saved.items())
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{i}"))&((1<<64)-1)==v for i,v in qsaved.items())
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    assert slot_reads==set().union(*(span(bias+bindings[p]["slot_va"],8) for p in trace if p in bindings))
    assert rd<=reads<=allowed_rd and wr<=writes<=allowed_wr,(hex(va),seed,'missing_reads',list(map(hex,sorted(rd-reads))),'extra_reads',list(map(hex,sorted(reads-allowed_rd))),'missing_writes',list(map(hex,sorted(wr-writes))),'extra_writes',list(map(hex,sorted(writes-allowed_wr))),'compare_args',compare_args,'root_disassembly',asm(raw[va],va),'comparator_disassembly',asm(raw[d['compare']],d['compare']),'trace',list(map(hex,trace)),'read_events',read_events)
    assert bytes(u.mem_read(SRC,size))==src
    assert all(bytes(u.mem_read(p-16,16))==bytes([0xa5])*16 and bytes(u.mem_read(p+len(b),16))==bytes([0x5a])*16 for p,b in regions.items())
    assert trace.count(d["create"])==trace.count(d["construct"])==trace.count(PLACEMENT)==trace.count(INSERT)==1
    assert trace.count(d["compare"])==int(compare)
    assert u.reg_read(regs[0])==node
    assert va+244 not in trace
    result=[bytes(u.mem_read(p,len(regions[p]))) for p in [OBJ,*nodes]]
    assert result[old_count+1][32:32+size]==src
    # Independent invariant checks before comparison with the C++ exact
    # snapshot model. No unexpected node/payload mutation is allowed.
    def get(b,o,n=8):return int.from_bytes(b[o:o+n],"little")
    h=result[0];assert get(h,40)==old_count+1
    actual_nodes={p:result[i+1] for i,p in enumerate(nodes)}
    assert get(actual_nodes[get(h,16)],0,4)==1
    seen=set()
    def check(p,par):
        if not p:return 1,[]
        assert p in nodes[:old_count+1] and p not in seen;seen.add(p)
        b=actual_nodes[p];assert get(b,8)==par
        l,r=get(b,16),get(b,24);c=get(b,0,4);assert c in (0,1)
        if not c:assert all(not q or get(actual_nodes[q],0,4)==1 for q in (l,r))
        a,ls=check(l,p);z,rs=check(r,p);assert a==z
        return a+c,ls+[p]+rs
    _,seq=check(get(h,16),header);assert len(seen)==old_count+1 and seq[0]==get(h,24) and seq[-1]==get(h,32)
    def order(k):return lift.sign_value(k,width*8) if signed else k
    kvals=[order(get(actual_nodes[p],32,width)) for p in seq];assert kvals==sorted(set(kvals))
    vals=[va,seed,size,width,int(signed),OBJ,node,hint,parent,old_count,bias+d["allocation"]["rec"]["target_va"],bias+d["copy"]["rec"]["target_va"] if d["copy"] else 0,*nodes,*src,*[v for p in [OBJ,*nodes] for v in regions[p]]]
    out=[node,*[v for b in result for v in b],len(events),*[v for e in events for v in e]]
    return vals+out,dict(seed=seed,bias=bias,trace=trace,reads=sorted(reads),writes=sorted(writes),slot_reads=sorted(slot_reads),events=actual,inputs=vals,result=out)

def generate(a):
    data=a.elf.read_bytes();rank=tc.af.load_json(a.inspection/"scale-family-evidence.json",tc.af.INSPECT_SHA)
    prior=tc.af.load_json(a.create/"tree-create-bulk-evidence.json",CREATE_SHA)
    avatar=tc.af.load_json(a.avatar/"avatar-tree-construction-evidence.json",AVATAR_SHA)
    ds,rows,raw,excluded=derive(a.elf,data,rank,cl.latest(a.catalog),prior,vr.latest(a.old),avatar);a.out.mkdir();models=[];rejected=[]
    with (a.out/"tree-insert-bulk-fixtures.txt").open("w") as f:
        f.write("gt403-tree-insert-bulk-v1\n")
        for va,d in sorted(ds.items()):
            try:cases=[fixture(va,d,seed,raw) for seed in range(16)]
            except Exception:
                rejected.append(dict(va=va,name=rows[va]["name"],diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            models.append(dict(va=va,name=rows[va]["name"],size=len(raw[va]),body_sha256=digest(raw[va]),words=words(raw[va]),model="TreeInsertBulkModel::Insert",descriptor=d,native_cases=16,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=cl.CATALOG,inspection_artifact=tc.af.INSPECTION,create_artifact=16668967391,avatar_artifact=16663447888,coverage_credit=0,models=models,rejected=rejected,structural_rejections=excluded,native_cases=len(models)*16,domain=__doc__)
    (a.out/"tree-insert-bulk-evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for x in rejected[:5]:print(x)
    print(json.dumps(dict(models=len(models),native_cases=report["native_cases"],structural_rejections=len(excluded),rejected=len(rejected))))
    assert len(models)==24 and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","create","old","avatar","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
