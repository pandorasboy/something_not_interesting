#!/usr/bin/env python3
"""Read-only HTTP header, map, iterator-range and pair equality.
Actual original AArch64 call closures and successor FDE on initialized
disjoint red-black tree/COW snapshots. Synthetic memcmp byte difference;
no mutation, allocation, arbitrary object lifetime or unwind."""
import argparse,csv,json,pathlib,struct,traceback
import identifier_ordering as prior
from identifier_ordering import sr,sd,mc,pinned,Cs,CS_ARCH_ARM64,CS_MODE_ARM,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,ac,sha,words,fde_extents
CATALOG=prior.CATALOG
INVENTORY_SHA=prior.INVENTORY_SHA
DELTA=16843709948
LEDGER_SHA="47481bb18ea0f32674a969029563f899a6fece227b61875f77179d77626f6394"
SUMMARY_SHA="4a80f427d3f992f5ef2052c82283303fadcb7c7f8f13eef812b3a5816dc921f6"
EXCLUDED=prior.EXCLUDED
HTTP=0x14b22a0;MAP=0x1544f58;TREE=0x15969a8
EQUAL=0x15e735c;AUX=0x162922c;LOOP=0x1655204;PAIR=0x1673d38
SIZE=0x1596a98;BEGIN=0x1596ab0;END=0x158d2f8
ITER_CTOR=0x15de24c;NITER=0x162920c;ITER_BASE=0x16551f0
NE=0x1516010;INC=0x1516040;DEREF=0x1673d14;VALPTR=0x156317c;ADDRESSOF=0x15b9d5c
SUCCESSOR=0x17a7420
ROOTS=({HTTP,MAP,TREE},{EQUAL,AUX,LOOP,PAIR})
CASES=32
EXPECTED={
 HTTP:{MAP},MAP:{TREE},TREE:{SIZE,BEGIN,END,EQUAL},
 SIZE:set(),BEGIN:{ITER_CTOR},END:{ITER_CTOR},ITER_CTOR:set(),
 EQUAL:{NITER,AUX},NITER:{ITER_BASE},ITER_BASE:set(),AUX:{LOOP},
 LOOP:{NE,INC,DEREF,PAIR},PAIR:{0x1446f6c},NE:set(),INC:{SUCCESSOR},
 DEREF:{VALPTR},VALPTR:{ADDRESSOF},ADDRESSOF:set(),SUCCESSOR:set(),**sr.EXPECTED
}
def read(i):
    current,defined,base,rank=sr.prior.read(i)
    raw=pinned(i/"delta"/"verified-delta.tsv",LEDGER_SHA)
    rows=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"));ledger={int(r["elf_va"],16):r for r in rows}
    s=json.loads(pinned(i/"delta"/"verified-delta-summary.json",SUMMARY_SHA))
    assert len(rows)==len(ledger)==55 and set(ledger)==sr.prior.ROOTS|set.union(*sr.ROOTS)|set.union(*prior.ROOTS) and set(ledger)<=defined-base
    assert s["elf_sha256"]==mc.lift.SHA and s["parent_catalog_artifact"]==CATALOG and s["parent_inventory_sha256"]==INVENTORY_SHA and s["delta_sha256"]==LEDGER_SHA
    assert s["verified_union_count"]==30302 and s["verified_new_roots"]==55 and s["verified_new_native_compiled_cases"]==1760
    assert s["duplicate_roots"]==s["lost_prior_roots"]==0 and set(s["retained_excluded_roots"])==EXCLUDED
    assert sum(int(r["native_compiled_cases"]) for r in rows)==1760 and not (base|set(ledger))&EXCLUDED
    assert set.union(*ROOTS)<=defined-base-set(ledger)-EXCLUDED
    return current,defined,base,ledger,rank
def derive(data,current,rank,lane):
    assert sha(data)==mc.lift.SHA
    image,text,symbols=sd.setup(data)
    saved={m["va"]:m for m in rank["bounded_direct_dependencies"]}
    saved.update({m["va"]:m for g in rank["groups"] for m in g["members"]})
    fdes,_=fde_extents(data,text,symbols)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    bodies={};stubs={};raws={};pending=list(sorted(ROOTS[lane]))
    while pending:
        v=pending.pop()
        if v in bodies:continue
        row=current[v]
        if v==SUCCESSOR:
            assert v not in symbols and row["defined_symbol"]=="0" and fdes[v]["size"]==96
            n=96;aliases=[]
        else:
            n,={n for n,_ in symbols[v]};assert row["defined_symbol"]=="1" and int(row["symbol_extent_bytes"])==n
            aliases=sorted(a for _,a in symbols[v]);assert v+n<=mc.NEXT_START.get(v,v+n)
        assert 4<=n<=400 and n%4==0 and text[3]<=v<v+n<=text[3]+text[5]
        raw=image.file_bytes(v,n)
        b=dict(va=v,name=row["name"],size=n,aliases=aliases,body_sha256=sha(raw),words=words(raw))
        if v==SUCCESSOR:b["fde"]=fdes[v];b["coverage_credit"]=0
        if v in saved:assert all(saved[v][k]==b[k] for k in ("name","size","aliases","body_sha256"))
        instr=list(cs.disasm(raw,v));assert len(instr)*4==n
        edges=[];targets=set()
        for x in instr:
            assert x.mnemonic not in ("br","blr","adr","adrp"),(hex(v),x.mnemonic)
            if x.mnemonic not in ("bl","b"):continue
            t=x.operands[0].imm
            if v<=t<v+n:
                assert x.mnemonic=="b";continue
            if v==INC and t==SUCCESSOR:
                assert x.mnemonic=="bl";rec=None;target=t
            else:
                assert t in mc.STUBS,(hex(v),hex(t))
                rec=mc.STUBS[t]
                assert words(image.file_bytes(t,16))==rec["words"] and rec["kind"] in ("defined_plt","import_plt")
                target=rec["target_va"] if rec["kind"]=="defined_plt" else rec["symbol"]
                if isinstance(target,int):assert rec["symbol"] in {a for _,a in symbols[target]}
                else:assert target=="memcmp" and rec["target_va"]==0
                stubs[t]=rec
            assert target in EXPECTED[v],(hex(v),target,EXPECTED[v])
            targets.add(target)
            if isinstance(target,int):pending.append(target)
            edges.append(dict(offset=x.address-v,target=t,kind="call" if x.mnemonic=="bl" else "tail",binding=rec,aliases=[]))
        assert targets==EXPECTED[v],(hex(v),targets,EXPECTED[v])
        if v in saved:assert edges==saved[v]["edges"],(hex(v),"rank edge identity")
        b["edges"]=edges;bodies[v]=b;raws[v]=raw
    assert SUCCESSOR in bodies and PAIR in bodies
    return image,bodies,raws,stubs
def fixture(image,bodies,raws,stubs,v,seed,lane):
    bias=0x40000000+((seed&1)<<32);mode=seed//2
    op=0 if v in ROOTS[0] else 2 if v==PAIR else 1
    counts=[(0,0),(0,1),(1,0),(1,1),(1,1),(1,1),(3,3),(3,3),(3,3),(3,3),(7,7),(7,7),(3,7),(1,3),(3,3),(3,3)]
    nl,nr=counts[mode]
    if op==1 and nl>nr:nl,nr=nr,nl
    if op==2:nl=nr=1
    def pairs(n):
        return [(b"" if mode==3 else b"k"+bytes([48+j]),[b"",b"v",b"\xff\0",b"a\0b",b"prefix"][ (mode+j)%5 ]) for j in range(n)]
    left,right=pairs(nl),pairs(nr)
    if mode in (4,7,9) and nr:
        j=min(nr-1,2 if mode==9 else 0);k,val=right[j];right[j]=(k.upper() if k else b"K",val)
    if mode in (5,8,11,15) and nr:
        j=min(nr-1,1 if mode==8 else nr-1);k,val=right[j];right[j]=(k,val+b"\x00")
    regions={};strings={};str_fields={};links_by_addr={};expected=set();plan=[]
    def span(at,n):return set(range(at,at+n))
    def put64(q,o,p):struct.pack_into("<Q",q,o,p)
    def cow(field,q,o,s,index):
        internal=0x1800100+index*0x1000;rep=0x1a00100+index*0x1000;ptr=rep+24
        inner=bytearray((seed+j*5)&255 for j in range(64));put64(inner,16,ptr);regions[internal]=bytes(inner)
        regions[rep]=struct.pack("<QQiI",len(s),len(s),-1,0)+s+b"\0"
        put64(q,o,internal);strings[ptr]=s;str_fields[field]=(internal,ptr)
    def tree(base,payload,side):
        off=8 if v==HTTP else 0
        obj=base+off;header=obj+8
        nodes=[base+0x1000*(j+1) for j in range(len(payload))]
        def build(lo,hi,parent):
            if lo>=hi:return 0
            j=(lo+hi)//2;node=nodes[j]
            l=build(lo,j,node);r=build(j+1,hi,node)
            links_by_addr[node]=(parent,l,r)
            return node
        root=build(0,len(nodes),header);first=nodes[0] if nodes else header;last=nodes[-1] if nodes else header
        links_by_addr[header]=(root,first,last)
        q=bytearray((seed+j*17)&255 for j in range(80))
        struct.pack_into("<I",q,off+8,0);put64(q,off+16,root);put64(q,off+24,first);put64(q,off+32,last);put64(q,off+40,len(nodes));regions[base]=bytes(q)
        for j,(node,(key,value)) in enumerate(zip(nodes,payload)):
            p,l,r=links_by_addr[node];q=bytearray((seed+j*11+k*7)&255 for k in range(64))
            struct.pack_into("<I",q,0,1);put64(q,8,p);put64(q,16,l);put64(q,24,r)
            cow(node+32,q,32,key,side*16+2*j);cow(node+40,q,40,value,side*16+2*j+1)
            regions[node]=bytes(q)
        return obj,header,nodes
    A=0x1100100;B=0x1200100
    at,ah,an=tree(A,left,0);bt,bh,bn=tree(B,right,1)
    def next_node(x):
        def read_field(p,off):
            expected.update(span(p+off,8))
            return links_by_addr[p][(off-8)//8]
        y=read_field(x,24)
        if y:
            while True:
                x=y;y=read_field(x,16)
                if not y:return x
        y=read_field(x,8)
        while x==read_field(y,24):
            x=y;y=read_field(x,8)
        return y if read_field(x,24)!=y else x
    def string_equal(f,g):
        a,pa=str_fields[f];b,pb=str_fields[g]
        expected.update(span(f,8)|span(g,8)|span(a+16,8)|span(b+16,8)|span(pa-24,8)|span(pb-24,8))
        sa,sb=strings[pa],strings[pb]
        plan.append(("memcmp",[pa,pb,min(len(sa),len(sb))],next((x-y for x,y in zip(sa,sb) if x!=y),0)))
        return sa==sb
    def pair_equal(x,y):
        return string_equal(x+32,y+32) and string_equal(x+40,y+40)
    if op==2:
        args=[an[0]+32,bn[0]+32];want=int(pair_equal(an[0],bn[0]))
    else:
        if op==0:
            args=[A,B];expected.update(span(at+40,8)|span(bt+40,8))
        else:args=[an[0] if an else ah,ah,bn[0] if bn else bh]
        want=0
        if op==1 or nl==nr:
            if op==0:expected.update(span(at+24,8)|span(bt+24,8))
            want=1
            for j,(x,y) in enumerate(zip(an,bn)):
                if not pair_equal(x,y):want=0;break
                assert next_node(x)==(an[j+1] if j+1<nl else ah)
                assert next_node(y)==(bn[j+1] if j+1<nr else bh)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);mapped=set()
    def put(at,blob):
        for p in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if p not in mapped:u.mem_map(p,4096);mapped.add(p)
        u.mem_write(at,blob)
    cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);cs.detail=True
    code={};slots={};bindings={};endpoints={}
    # Include only the independently proved reachable closure of this root.
    active=set();todo=[v]
    while todo:
        t=todo.pop()
        if t in active:continue
        active.add(t)
        for e in bodies[t]["edges"]:
            rec=e["binding"]
            if rec is None:todo.append(e["target"]);continue
            if rec["target_va"]:todo.append(rec["target_va"])
            bindings[rec["branch_va"]]=rec
    def addcode(at,blob):
        put(bias+at,blob)
        for x in cs.disasm(blob,at):
            assert x.address not in code;code[x.address]=(at,x)
    for t in sorted(active):addcode(t,raws[t])
    for t,rec in sorted(bindings.items()):
        addcode(t,image.file_bytes(t,16))
        q=rec["target_va"]
        if not q:
            q=0x23000000+t;assert image.segment(q,4) is None
            addcode(q,struct.pack("<I",0xd65f03c0));endpoints[q]=rec
        slots[rec["slot_va"]]=q;put(bias+rec["slot_va"],struct.pack("<Q",bias+q))
    slotbytes={bias+x+j for x in slots for j in range(8)}
    for at,s in regions.items():put(at-16,bytes([0xa5])*16+s+bytes([0x5a])*16)
    sp=0x710000;stop=0x600000;put(sp-4096,bytes([0x69])*4096)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    initial=[0x1234567800000000+seed*32+i for i in range(30)]+[stop];initial[:len(args)]=args
    for reg,val in zip(regs,initial):u.reg_write(reg,val)
    u.reg_write(ac.UC_ARM64_REG_SP,sp);u.reg_write(ac.UC_ARM64_REG_NZCV,(seed&1)*0xf0000000)
    for j in range(32):u.reg_write(getattr(ac,f"UC_ARM64_REG_Q{j}"),(j+1)*0x100000001+seed)
    reads=set();slot_reads=set();stack=set();trace=[];events=[]
    def access(uc,typ,at,n,value,_):
        p=span(at,n)
        if sp-4096<=at<at+n<=sp:
            if typ==UC_MEM_WRITE:stack.update(p)
            else:assert p<=stack,("uninitialized stack",at,n)
        elif typ!=UC_MEM_WRITE and p<=slotbytes:slot_reads.update(p)
        else:
            assert typ!=UC_MEM_WRITE and p<=expected,("unexpected data access",hex(uc.reg_read(ac.UC_ARM64_REG_PC)-bias),hex(at),n,typ)
            reads.update(p)
    def step(uc,at,n,_):
        pc=at-bias;assert n==4 and pc in code,("unexpected PC",hex(pc))
        if pc in endpoints:
            rec=endpoints[pc];t=rec["branch_va"]
            assert len(events)<len(plan)
            name,argv,ret=plan[len(events)]
            assert rec["symbol"]==name and [uc.reg_read(regs[j]) for j in range(len(argv))]==argv
            assert uc.reg_read(ac.UC_ARM64_REG_X16)==bias+rec["slot_va"] and uc.reg_read(ac.UC_ARM64_REG_X17)==at and trace[-4:]==list(range(t,t+16,4))
            lr=uc.reg_read(ac.UC_ARM64_REG_LR)-bias
            assert lr-4 in code and code[lr-4][0]==sr.TRAIT_COMPARE and code[lr-4][1].mnemonic=="bl" and code[lr-4][1].operands[0].imm==t
            assert name=="memcmp" and len(argv)==3
            pa,pb,n=argv
            a,b=strings[pa],strings[pb]
            assert n==min(len(a),len(b))
            assert bytes(uc.mem_read(pa,n))==a[:n] and bytes(uc.mem_read(pb,n))==b[:n]
            assert ret==next((x-y for x,y in zip(a,b) if x!=y),0)
            uc.reg_write(ac.UC_ARM64_REG_X0,ret&0xffffffff);events.append([name,argv,ret,lr])
        trace.append(pc)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,stop,count=50000)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==stop and u.reg_read(ac.UC_ARM64_REG_SP)==sp
    assert all(u.reg_read(regs[j])==initial[j] for j in range(19,31))
    assert all(u.reg_read(getattr(ac,f"UC_ARM64_REG_Q{j}"))&((1<<64)-1)==(j+1)*0x100000001+seed for j in range(8,16))
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    result=u.reg_read(ac.UC_ARM64_REG_X0)&0xffffffff
    assert result==want and reads==expected and len(events)==len(plan),(hex(v),seed,result,want,sorted(reads^expected),len(events),len(plan))
    links=[stop-bias]
    for pc,nxt in zip(trace,trace[1:]+[stop-bias]):
        owner,x=code[pc];m=x.mnemonic
        if m in ("b","bl"):
            assert nxt==x.operands[0].imm
            if m=="bl":links.append(pc+4)
        elif m=="ret":assert links and nxt==links.pop()
        elif m=="br":assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        elif m.startswith("b.") or m in ("cbz","cbnz","tbz","tbnz"):assert nxt in (pc+4,x.operands[-1].imm)
        else:assert nxt==pc+4
    assert not links
    visited_slots={bias+rec["slot_va"]+j for t,rec in bindings.items() if t in trace for j in range(8)}
    assert slot_reads==visited_slots
    for at,p in slots.items():assert bytes(u.mem_read(bias+at,8))==struct.pack("<Q",bias+p)
    for at,s in regions.items():
        assert bytes(u.mem_read(at-16,len(s)+32))==bytes([0xa5])*16+s+bytes([0x5a])*16
    vals=[v,seed,op,len(left),len(right)]
    for key,value in left+right:vals.extend([len(key),*key,len(value),*value])
    vals.append(result)
    return vals,dict(seed=seed,inputs=vals[:-1],result=[result],trace=trace,reads=sorted(reads),slot_reads=sorted(x-bias for x in slot_reads),events=events)
def metadata(v,lane):
    objects=["initialized_disjoint_string_cow_snapshots","original_case_sensitive_pair_comparison"]
    if v!=PAIR:objects+=["initialized_balanced_redblack_tree_snapshots","original_iterator_successor_fde","bounded_valid_iterator_range_no_mutation"]
    if v in ROOTS[0]:objects.append("exact_tree_size_short_circuit")
    return dict(elf_va=f"{v:08x}",model="StringMapEqualityModel::Equal",native_compiled_cases="32",conditional_objects=json.dumps(sorted(objects),separators=(",",":")),callbacks=json.dumps(["synthetic_memcmp_byte_difference"],separators=(",",":")))
def generate(i,out,lane):
    current,defined,base,ledger,rank=read(i);image,bodies,raws,stubs=derive((i/"libgrowtopia.so").read_bytes(),current,rank,lane)
    out.mkdir();models=[];rejected=[]
    with (out/"string_map_equality_fixtures.txt").open("w") as f:
        f.write("gt403-string-map-equality-v1\n")
        for v in sorted(ROOTS[lane]):
            try:cases=[fixture(image,bodies,raws,stubs,v,s,lane) for s in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{n:x}" for n in vals)+"\n")
            models.append(dict(va=v,model=metadata(v,lane)["model"],descriptor=bodies[v],native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=DELTA,inspection_artifact=16749673188,coverage_credit=0,lane=lane,models=models,bodies=[bodies[v] for v in sorted(bodies)],rejected=rejected,native_cases=len(models)*CASES,domain=__doc__)
    (out/"string_map_equality_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in rejected:print(e)
    print(f"models={len(models)} comparisons={CASES*len(models)} rejected={len(rejected)}",flush=True)
    assert len(models)==len(ROOTS[lane]) and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);p.add_argument("--lane",required=True,type=int,choices=(0,1));a=p.parse_args();generate(a.inputs,a.out,a.lane)
