#!/usr/bin/env python3
"""Named settings copy and emitter in-capacity assignment. Exact local
vector closures; synthetic successful malloc and disjoint 85-byte memcpy.
No allocation failure, growth allocation for assignment or terminal disposal."""
import argparse,csv,hashlib,json,pathlib,struct,traceback
import game_state as gs
import matrix_closure as mc
import particle_ownership as po
CASES=32
CATALOG=16558243864
INSPECTION=16552270995
ROOTS={0xeb2248:("CopySettings",0),0xe04074:("AssignEmitter",1)}
COPY_EVIDENCE=16557628872
ASSIGN_EVIDENCE=16557214555
SRC=0x700100
SS=(0x800100,0x900100)
DD=(0xa00100,0xb00100)
CTRLS=(0xc00100,0xd00100,0xe00100)
SETTINGS_RANGES=((0,0x14),(0x18,0x55),(0x70,0x5d),(0xd0,0x19),(0xec,0x5e),(0x14c,9),(0x158,0x33))
EMITTER_RANGES=((0,6),(8,0x39),(0x44,0x3e),(0x84,0x18),(0x260,1),(0x264,0x20))
span,put,get=gs.span,gs.put,gs.get
def fixture(image,root,raw,kind,seed,binding):
    bias=0x40000000+((seed&1)<<32);off=0xa0 if kind else 0;length=0x288 if kind else 0x1c0
    src=bytearray((i*7+seed*19)&255 for i in range(length));dst=bytearray((i*13+seed*17+11)&255 for i in range(length))
    sizes=[seed%5,(seed//3)%5];ns=[(seed//2)%5,(seed//5)%5] if kind else [0,0]
    caps=[max(1,ns[j],sizes[j]) for j in range(2)]
    if kind and seed%4==0:caps=[4,4]
    counts=[32+seed,64+seed,128+seed]
    sa=[];da=[];regions={};rd=set();wr=set()
    for j in range(2):
        v=off+0x190+j*24
        a=bytearray(64);b=bytearray(64 if kind else sizes[j]*16)
        for i in range(4):
            k=(seed+j+i*3)%4;put(a,16*i,0x1234567800+seed*17+j*4096+i*256,8);put(a,16*i+8,CTRLS[k-1] if k else 0,8)
            if kind:
                k=(seed//2+j+i)%4;put(b,16*i,0x8765432100+seed*31+j*4096+i*256,8);put(b,16*i+8,CTRLS[k-1] if k else 0,8)
        if not kind:b[:]=bytes((i*11+seed+j)&255 for i in range(len(b)))
        sa.append(bytes(a));da.append(bytes(b));regions[SS[j]]=bytes(a)
        if b:regions[DD[j]]=bytes(b)
        src[v:v+24]=struct.pack("<3Q",SS[j],SS[j]+sizes[j]*16,SS[j]+64)
        if kind:dst[v:v+24]=struct.pack("<3Q",DD[j],DD[j]+ns[j]*16,DD[j]+caps[j]*16)
    regions[gs.OBJ]=bytes(dst);regions[SRC]=bytes(src)
    for i,c in enumerate(CTRLS):
        b=bytearray((j*7+seed+i)&255 for j in range(32));put(b,8,counts[i]);put(b,12,7);regions[c]=bytes(b)
    if any(sizes) or any(ns):
        at=bias+po.GOT;regions[at]=struct.pack("<Q",bias+0x25000000 if seed&1 else 0);rd|=span(at,8)
    expected={at:bytearray(b) for at,b in regions.items()}
    def read(at,o,n):rd.update(span(at+o,n));return get(expected[at],o,n)
    def write(at,o,val,n):put(expected[at],o,val,n);wr.update(span(at+o,n))
    for start,n in [(off+o,n) for o,n in SETTINGS_RANGES]+(list(EMITTER_RANGES) if kind else []):
        rd|=span(SRC+start,n);wr|=span(gs.OBJ+start,n);expected[gs.OBJ][start:start+n]=src[start:start+n]
    def change(c,inc):
        if c:
            old=read(c,8,4);assert inc or old>1;write(c,8,old+(1 if inc else -1),4)
    for j in range(2):
        v=off+0x190+j*24;n=ns[j];size=sizes[j];d=DD[j];s=SS[j]
        rd|=span(SRC+v,16)
        if kind:
            rd|=span(gs.OBJ+v,24)
            for i in range(size):
                o=i*16
                write(d,o,read(s,o,8),8);new=read(s,o+8,8)
                if i>=n:write(d,o+8,new,8);change(new,True)
                else:
                    old=read(d,o+8,8)
                    if old!=new:change(new,True);change(old,False);write(d,o+8,new,8)
            for i in range(size,n):change(read(d,i*16+8,8),False)
            write(gs.OBJ,v+8,d+size*16,8)
        else:
            wr|=span(gs.OBJ+v,24)
            expected[gs.OBJ][v:v+24]=struct.pack("<3Q",d if size else 0,d+size*16 if size else 0,d+size*16 if size else 0)
            for i in range(size):
                o=i*16;write(d,o,read(s,o,8),8);new=read(s,o+8,8);write(d,o+8,new,8);change(new,True)
    closure={};slots={};bindings={};endpoints={};plan=[]
    def stub(plt,target,name,size,external=False):
        rec=mc.STUBS[plt]
        assert rec["kind"]==("import_plt" if external else "defined_plt") and rec["target_va"]==(0 if external else target) and rec["symbol"]==name
        closure[plt]=b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]);slots[rec["slot_va"]]=target;bindings[plt]=rec
        if external:
            assert image.segment(target,4) is None;endpoints[target]=rec
        else:
            assert {n for n,_ in mc.IMAGE_SYMBOLS[1][target]}=={size} and target+size<=mc.NEXT_START.get(target,target+size)
            closure[target]=image.file_bytes(target,size)
    site=0xe04194 if kind else 0xeb229c
    stub(0x98b4f0,0x21000000+0x98b4f0,"memcpy",0,True)
    plan.append((root,site,0x98b4f0,site+4,gs.OBJ+off+0x18,gs.OBJ+off+0x18))
    if kind:
        for plt,target,name in ((0x934640,0xe2e440,"_ZNSt6vectorISt10shared_ptrI15IAnimationCurveESaIS2_EEaSERKS4_"),(0x98b7e0,0xe2e964,"_ZNSt6vectorISt10shared_ptrI19ParticleV2AnimationESaIS2_EEaSERKS4_")):
            stub(plt,target,name,1316)
    else:
        for plt,target,name in ((0x9756a0,0xeb252c,"_ZNSt6vectorISt10shared_ptrI15IAnimationCurveESaIS2_EEC2ERKS4_"),(0x98a710,0xeb263c,"_ZNSt6vectorISt10shared_ptrI19ParticleV2AnimationESaIS2_EEC2ERKS4_")):
            stub(plt,target,name,272)
        for plt,target,name in ((0x95e720,0xeb274c,"_ZNSt16allocator_traitsISaISt10shared_ptrI15IAnimationCurveEEE9_S_selectIKS3_vEET_RS7_z"),(0x93c690,0xeb2778,"_ZNSt16allocator_traitsISaISt10shared_ptrI19ParticleV2AnimationEEE9_S_selectIKS3_vEET_RS7_z")):
            stub(plt,target,name,44)
            assert hashlib.sha256(closure[target]).hexdigest()=="7a90a79d776277c9a35ce17f435638bf81b5ae3eb9a3fc558f15358c76bb3db8"
        if any(sizes):
            stub(0x967e70,0x1778ac4,"_Znwm",112);stub(0x954260,0x21000000+0x954260,"malloc",0,True)
            assert hashlib.sha256(closure[0x1778ac4]).hexdigest()=="d1512dc07be66a997533440ae37b6f8f0726dae7f641aa244f65f7433ff32c9a"
            for j,size in enumerate(sizes):
                if size:plan.append((0x1778ac4,0x1778adc,0x954260,0x1778ae0,size*16,DD[j]))
    digests={0xeb252c:"7642b97d59217ed4cc9cc7ee7774bc6cbf8ee8222f16ebe6146366a8aa920010",0xeb263c:"54e24ab7de3d8dc1bab43b1e05fb7ffe6749d7ed5eab34a2f8e430f5bfdb06b8",0xe2e440:"72cc5e2c8d6d27084dce60f87ef26f6c6eabcca366332dca6d1af753fc0f6e4f",0xe2e964:"c48351b12c954481257149388b9ce28fae41019672adcff5d61a9b7e9ee64cd0"}
    for v,d in digests.items():
        if v in closure:assert hashlib.sha256(closure[v]).hexdigest()==d
    u,trace,fpsr,reads,writes,imm,tls,slot_reads,events=mc.execute(root,raw,seed,[gs.OBJ,SRC],regions,rd,rd,wr,wr,{},closure,slots,qargs={},heap_boundary=(endpoints,plan))
    assert fpsr==0 and not imm and tls==( [] if kind else list(range(0x28,0x30)))
    assert [e["symbol"] for e in events]==["memcpy"]+["malloc"]*(len(plan)-1)
    assert events[0]["source"]==SRC+off+0x18 and events[0]["memory_size"]==85
    if kind:assert u.reg_read(mc.ac.UC_ARM64_REG_X0)==gs.OBJ
    for at,b in expected.items():assert bytes(u.mem_read(at,len(b)))==b,(hex(root),seed,at)
    code={v+4*i:(v,w) for v,b in {root:raw,**closure}.items() for i,(w,) in enumerate(struct.iter_unpack("<I",b))}
    for ep in endpoints:code[ep]=(ep,0xd65f03c0)
    links=[mc.STOP];assert trace[0]==root and {root,*closure}<=set(trace)
    for pc,nxt in zip(trace,trace[1:]+[mc.STOP-bias]):
        owner,w=code[pc]
        if w&0x7c000000==0x14000000:
            assert nxt==pc+4*mc.lift.sign_value(w&0x3ffffff,26)
            if w&0x80000000:links.append(pc+bias+4)
        elif w==0xd65f03c0:assert links and nxt+bias==links.pop()
        elif w&0xfffffc1f==0xd61f0000:assert owner in bindings and pc==owner+12 and nxt==slots[bindings[owner]["slot_va"]]
        else:
            op=mc.lift.decode(w)
            if op and op[0] in mc.lift.BRANCHES:assert nxt in (pc+4,pc+4*op[3])
            else:assert nxt==pc+4
    assert not links
    words=lambda b:list(struct.unpack("<8Q",b.ljust(64,b"\0")))
    vals=[root,seed,kind,*ns,*sizes,*caps,*DD,*CTRLS,*counts,*src,*dst,*words(sa[0]),*words(sa[1]),*words(da[0]),*words(da[1])]
    result=[*bytes(u.mem_read(gs.OBJ,length)),*[get(bytes(u.mem_read(c+8,4)),0) for c in CTRLS]]
    for j in range(2):result+=words(bytes(u.mem_read(DD[j],len(da[j]))) if da[j] else b"")
    return vals+result,dict(seed=seed,bias=bias,trace=trace,fpsr=fpsr,reads=reads,writes=writes,immutable=imm,tls=tls,slot_reads=slot_reads,selector=po.selector_proof(image),inputs=vals,result=result,bindings=[bindings[v] for v in sorted(bindings)],heap_import_events=events,closure=[dict(va=v,size=len(b),sha256=hashlib.sha256(b).hexdigest(),words=[f"{w:08x}" for w, in struct.iter_unpack("<I",b)]) for v,b in sorted(closure.items())])
def generate(a):
    data=a.elf.read_bytes();assert hashlib.sha256(data).hexdigest()==mc.lift.SHA
    image=mc.Image(data);assert not image.textrel
    text,symbols=mc.lift.read_elf(data);mc.IMAGE_SYMBOLS=(text,symbols);mc.STUBS=mc.df.exact_stubs(image,symbols)
    starts=sorted(symbols);mc.NEXT_START=dict(zip(starts,starts[1:]))
    binding=gs.global_binding(image);assert binding["symbol"]["name"]=="g_pApp"
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==mc.lift.SHA and summary["unique_modeled_dynamic_starts"]==23682
    with (a.catalog/"native-functions.tsv").open() as f:native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    inspected=json.loads((a.inspection/"particle-state-evidence.json").read_text())
    assert inspected["elf_sha256"]==mc.lift.SHA and len(inspected["roots"])==18
    inspection={r["va"]:r for r in inspected["roots"]+inspected["first_level_local_dependencies"]}
    for folder,name,expected_roots in ((a.copy,"particle-vector-copy-evidence.json",{0xeb252c,0xeb263c}),(a.assign,"particle-vector-evidence.json",{0xe2e440,0xe2e964,0xfb7408})):
        ev=json.loads((folder/name).read_text());assert ev["elf_sha256"]==mc.lift.SHA and not ev["rejected"]
        assert {m["va"] for m in ev["models"]}==expected_roots
        for m in ev["models"]:
            assert hashlib.sha256(image.file_bytes(m["va"],m["size"])).hexdigest()==m["body_sha256"] and m["native_cases"]==32
    a.out.mkdir();accepted=[];rejected=[]
    with (a.out/"particle-settings-copy-fixtures.txt").open("w") as f:
        f.write("gt403-particle-settings-copy-v1\n")
        for root,(name,kind) in ROOTS.items():
            r=inspection[root];n=native[root];size=r["size"]
            assert n["name"]==r["name"] and n["defined_symbol"]=="1" and not n["machine_lift"] and not n["semantic_model"]
            assert {s for s,_ in symbols[root]}=={size} and root+size<=mc.NEXT_START.get(root,root+size)
            assert text[3]<=root<root+size<=text[3]+text[5]
            raw=image.file_bytes(root,size);assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
            assert [f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]==r["words"]
            try:
                cases=[fixture(image,root,raw,kind,seed,binding) for seed in range(CASES)]
            except Exception as e:
                rejected.append(dict(**r,reason=type(e).__name__,diagnostic=traceback.format_exc()));continue
            for vals,_ in cases:f.write(" ".join(f"{v:x}" for v in vals)+"\n")
            accepted.append(dict(**r,model="ParticleSettingsCopyModel::"+name,native_cases=CASES,case_evidence=[e for _,e in cases]))
    report=dict(elf_sha256=mc.lift.SHA,source_catalog_artifact=CATALOG,inspection_artifact=INSPECTION,copy_artifact=COPY_EVIDENCE,assignment_artifact=ASSIGN_EVIDENCE,
        global_binding=binding,models=accepted,rejected=rejected,
        native_cases=len(accepted)*CASES,domain="disjoint settings copy and initialized in-capacity emitter assignment, exact original vector closures, explicit synthetic successful malloc and 85-byte memcpy responses; no allocation failure, terminal disposal or growth allocation for assignment")
    (a.out/"particle-settings-copy-evidence.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(dict(models=len(accepted),native_cases=report["native_cases"],rejected=len(rejected))))
    for r in rejected:print("rejected",hex(r["va"]),r["reason"],r["diagnostic"])
    assert len(accepted)==len(ROOTS) and not rejected

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","inspection","copy","assign","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    generate(p.parse_args())
