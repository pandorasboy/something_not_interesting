#!/usr/bin/env python3
"""Frontier188y actual bounded tree lookup, concrete RTTI cast and typed tail-entry. No rendering callee execution, allocation or arbitrary RTTI. strcmp import uses exact immutable type-name bytes."""
import argparse,csv,json,pathlib,re,struct,subprocess,traceback
import refcounted_base_destructors as rb
from deleting_wrapper_bulk import mc,lift,Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE,ac,STACK,SP,STOP,span,digest,words
from ordered_tree_single_erase import pinned
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
CATALOG=16885785508
INV_SHA="18f17dd1fecd2ff8b9364beed94fd056362d394d1e61a02e2b28534d16ec9341"
SUMMARY_SHA="d44537b90be73d1a9073a824afa61d5563f479281abf405c5ba66f3efc53d60a"
TRANSITION_SHA="8eb55d8c74f39cfe000d519967ea8437732776a0693cbe1fdd4bbcd82440c429"
RANK=16749673188
RANK_SHA="a7ae1c0f0ac435bbf731195dd473b277d9e8e9b308f28d8828fc315a0c21712d"
GROUPS={
"8cd03ad22c3b8fbcdb7cf9de1d959449fd75cb85ab068da7bcf9b6642c535f01":{0xffce50,0x100b04c,0x100facc,0x100fe14,0x1015558,0x120ab84},
"ad0df9db6f9e088a34ee4e6e52b77a8de7327cb0202657b43a52935e62c90462":{0xffcf18,0xffcf68,0xffecb0,0x101578c,0x10157dc}}
ROOTS=set.union(*GROUPS.values())
PARENT=16903200446
PARENT_SHA="4ae6ed024963f243449e5b6dea7406658a8e65f5b47803156be3db4219770650"
PARENT_SUMMARY="05b569c6d5c1dc64fdc55179c1e3964b1be1a9eb0a4bc0a814c9287b8ee71754"
EXCLUDED={0x1777564,0x177758c}
BUF=0x710100;OBJ=0x720100;ARG=0x730100;MASK=(1<<64)-1
def read(i):
    raw=pinned(i/"catalog"/"native-functions.tsv",INV_SHA)
    entries=list(csv.DictReader(raw.decode().splitlines(),delimiter="\t"))
    current={int(r["elf_va"],16):r for r in entries}
    assert len(entries)==len(current)==57572
    defined={v for v,r in current.items() if r["defined_symbol"]=="1"};base={v for v in defined if current[v]["machine_lift"] or current[v]["semantic_model"]}
    s=json.loads(pinned(i/"catalog"/"catalog-summary.json",SUMMARY_SHA));t=json.loads(pinned(i/"catalog"/"catalog188-transition.json",TRANSITION_SHA))
    assert len(defined)==s["defined_dynamic_starts"]==t["defined_starts"]==48120 and len(base)==s["unique_modeled_dynamic_starts"]==t["new_modeled"]==30855
    assert s["elf_sha256"]==t["elf_sha256"]==lift.SHA and t["result_inventory_sha256"]==INV_SHA
    assert t["exact_delta"]==307 and t["new_native_compiled_cases"]==9824 and t["lost_prior_roots"]==t["duplicate_roots"]==0 and set(t["retained_excluded_roots"])==EXCLUDED and not base&EXCLUDED
    rank=json.loads(pinned(i/"rank"/"scale-family-evidence.json",RANK_SHA))
    rows=list(csv.DictReader(pinned(i/"latest"/"verified-delta.tsv",PARENT_SHA).decode().splitlines(),delimiter="\t"))
    ledger={int(r["elf_va"],16):r for r in rows}
    summary=json.loads(pinned(i/"latest"/"verified-delta-summary.json",PARENT_SUMMARY))
    assert len(rows)==len(ledger)==210 and set(ledger)<=defined-base and sum(int(r["native_compiled_cases"]) for r in rows)==6720
    assert summary["verified_union_count"]==31065 and summary["delta_sha256"]==PARENT_SHA and summary["parent_catalog_artifact"]==CATALOG and summary["parent_inventory_sha256"]==INV_SHA
    assert len(ROOTS)==11 and ROOTS<=defined-base-set(ledger) and not (base|set(ledger)|ROOTS)&EXCLUDED
    return current,defined,base,ledger,rank


import tempfile
import renderer_lookup_rtti_inspection as original
LOOKUP=original.LOOKUP;CAST=original.CAST;SI=original.SI;CLASS=original.CLASS;SOURCE=original.SOURCE
INSPECT=16900639729
INS_SHA="5be3870c4050d1784539707a5b12cbe1dd1a686c69f3b801deedf8826b1a12eb"
DATA=0x740100;NODES=(0x750100,0x751100,0x752100);LOGIC=0x760100;IMPORT=0x25000000
def derive(i):
    current,defined,base,ledger,rank=read(i)
    evidence=pinned(i/"inspection"/"renderer-lookup-rtti-inspection.json",INS_SHA)
    with tempfile.TemporaryDirectory(prefix="gt403-renderer-rtti-") as tmp:
        tmp=pathlib.Path(tmp)
        for name in ("catalog","rank","libgrowtopia.so"):
            (tmp/name).symlink_to((i/name).resolve())
        (tmp/"latest").symlink_to((i/"historical").resolve())
        original.inspect(tmp,tmp/"out")
        assert (tmp/"out"/"renderer-lookup-rtti-inspection.json").read_bytes()==evidence
    report=json.loads(evidence)
    assert report["roots"]==sorted(ROOTS) and report["coverage_credit"]==0 and report["elf_sha256"]==lift.SHA
    data=(i/"libgrowtopia.so").read_bytes();assert digest(data)==lift.SHA
    image,text,symbols=rb.sd.setup(data);proof=rb.Proof(image,text,symbols,rank,current)
    bodies={int(k):v for k,v in report["bodies"].items()}
    descs={int(k):v for k,v in report["descriptors"].items()};types=report["types"]
    assert set(descs)==ROOTS
    src=types[SOURCE];assert src["record"]["kind"]=="class" and src["abi_dyncast_slot"]["target_va"]==CLASS
    dests=sorted({d["dest"] for d in descs.values()})
    for name in dests:
        t=types[name];assert t["record"]["kind"]=="single" and t["zero_offset"] and t["header"]["symbol"]==name
        assert t["record"]["bases"][0]["typeinfo"]["symbol"]==SOURCE and len(t["record"]["bases"])==1
        assert t["abi_dyncast_slot"]["target_va"]==SI
    for name in [SOURCE,*dests]:
        rec=types[name]["record"];s=bytes.fromhex(rec["type_name_hex"])
        assert s.endswith(b"\0") and b"\0" not in s[:-1] and image.immutable(rec["type_name_va"],len(s))==s
    for v,d in descs.items():
        assert d["owner_path"]==proof.path(d["owner_rtti"],"_ZTI18AvatarRenderObject") and len(d["root_slots"])==1
        slot=d["root_slots"][0];assert image.defined_function(rb.relocation(image,slot["slot_va"]),set(symbols))[0]==v
        assert d["dest_path"]==[d["dest"],SOURCE] and d["point"]==proof.tables[d["owner"]]["address_point"]
        target=bodies[d["bindings"][2]["target_va"]];owner=target["name"].split("::")[0]
        assert d["dest"]=="_ZTI"+str(len(owner))+owner
        assert target["name"].split("::")[1].split("(")[0]==d["name"].split("::")[1].split("(")[0]
    strcmp=bodies[SI]["edges"][0]["binding"];assert strcmp["symbol"]=="strcmp" and strcmp["kind"]=="import_plt" and strcmp==mc.STUBS[strcmp["branch_va"]]
    assert all(e["binding"]==strcmp for v in (SI,CLASS) for e in bodies[v]["edges"])
    assert image.segment(IMPORT,4) is None
    return report
def signed(x):return x if x<0x80000000 else x-0x100000000
def cmp_flags(a,b,bits):
    mask=(1<<bits)-1;a&=mask;b&=mask;r=(a-b)&mask;sign=1<<(bits-1)
    return (int(bool(r&sign))<<31)|(int(r==0)<<30)|(int(a>=b)<<29)|(int(bool((a^b)&(a^r)&sign))<<28)
def replay(report,d,seed):
    v=d["root"];mode=seed//2;bias=0x40000000+((seed&1)<<32);p=d["particle"];delta=4*int(p)
    bodies=report["bodies"];types=report["types"];src=types[SOURCE];dst=types[d["dest"]]
    wrong=next(name for name in sorted({q["dest"] for q in report["descriptors"].values()}) if name!=d["dest"])
    kind=1 if mode in (9,10,11) else 2 if mode==13 else 0
    dyn=types[wrong] if kind==1 else src if kind==2 else dst
    keys=(-0x80000000,-1,0x7fffffff) if mode in (12,15) else (-7,3,17)
    key=(3,3,-8,18,4,3,-7,3,17,-7,3,17,-0x80000000,3,3,0)[mode]&0xffffffff
    live=mode not in (0,14);empty=mode==1;values=[LOGIC]*3
    if mode==5:values[1]=0
    data_ptr=DATA if live else 0;old=(0x123456780000+seed) if p else data_ptr
    regions={};expected={};mapped=set();trace=[];reads=set();writes=set();bad=[];import_events=[];import_reads=set()
    rd=set();wr=set();want_trace=[];want_import=[];want_import_reads=set()
    def read(at,n):rd.update(span(at,n))
    def write(at,n):wr.update(span(at,n))
    def packq(x):return struct.pack("<Q",x)
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    def mem(at,blob):
        for pg in range(at&-4096,(at+len(blob)+4095)&-4096,4096):
            if pg not in mapped:u.mem_map(pg,4096);mapped.add(pg)
        u.mem_write(at,blob)
    def region(at,blob):
        blob=bytes(blob);assert all(at+len(blob)<=b or b+len(x)<=at for b,x in regions.items())
        regions[at]=blob;expected[at]=bytearray(blob);mem(at,blob)
    def guarded(at,blob):region(at-16,bytes([0xa5])*16+bytes(blob)+bytes([0x5a])*16)
    def expected_store(at,value):
        for b,buf in expected.items():
            if b<=at and at+8<=b+len(buf):
                struct.pack_into("<Q",buf,at-b,value);return
        raise AssertionError("store outside region")
    def body(t,first=False):
        x=b"".join(int(w,16).to_bytes(4,"little") for w in bodies[str(t)]["words"])
        mem(bias+t,x[:4] if first else x)
    def ptr(va,value):region(bias+va,packq(bias+value))
    def plt(rec,target=None):
        mem(bias+rec["branch_va"],b"".join(int(w,16).to_bytes(4,"little") for w in rec["words"]))
        ptr(rec["slot_va"],rec["target_va"] if target is None else target)
    def tr(t,lo,hi):want_trace.extend(range(t+lo,t+hi+4,4))
    def plt_trace(rec):tr(rec["branch_va"],0,12);read(bias+rec["slot_va"],8)
    def type_data(t):
        rec=t["record"];a=rec["va"];abi=t["abi_vtable"]["va"]+16
        buf=packq(bias+abi)+packq(bias+rec["type_name_va"])
        if rec["kind"]=="single":buf+=packq(bias+src["record"]["va"])
        region(bias+a,buf);region(bias+rec["type_name_va"],bytes.fromhex(rec["type_name_hex"]))
    body(v);body(LOOKUP);body(CAST);body(SI);body(CLASS);target=d["bindings"][2]["target_va"];body(target,True)
    for rec in d["bindings"]:plt(rec)
    strcmp=bodies[str(SI)]["edges"][0]["binding"];plt(strcmp,IMPORT)
    mem(bias+IMPORT,b"\xc0\x03\x5f\xd6");mem(STOP,b"\xc0\x03\x5f\xd6")
    for t in (src,dst,dyn):
        if bias+t["record"]["va"] not in regions:type_data(t)
    for t in (src,dst):
        slot=t["abi_dyncast_slot"];ptr(slot["slot_va"],slot["target_va"])
    for ref in d["rtti_refs"]:ptr(ref["rank"]["slot"],ref["rank"]["symbol_va"])
    tv=dyn["vtable"]["va"];assert dyn["zero_offset"] and dyn["header"]["symbol"]==dyn["record"]["symbol"]
    region(bias+tv,bytes(8)+packq(bias+dyn["record"]["va"]))
    ob=bytearray((seed*19+j*7)&255 for j in range(64));struct.pack_into("<Q",ob,0,bias+d["point"]);struct.pack_into("<Q",ob,0x18,old);struct.pack_into("<I",ob,0x24,key);guarded(OBJ,ob)
    db=bytearray(0x2790);struct.pack_into("<Q",db,0x2780,0 if empty else NODES[1]);guarded(DATA,db)
    for n,at in enumerate(NODES):
        buf=bytearray(48);struct.pack_into("<QQ",buf,16,NODES[0] if n==1 else 0,NODES[2] if n==1 else 0);struct.pack_into("<I",buf,32,keys[n]&0xffffffff);struct.pack_into("<Q",buf,40,values[n]);guarded(at,buf)
    guarded(LOGIC,packq(bias+tv+16)+bytes(56))
    stack=bytes([0x91])*0x8000;mem(STACK,stack)
    regs=[getattr(ac,f"UC_ARM64_REG_X{i}") for i in range(29)]+[ac.UC_ARM64_REG_FP,ac.UC_ARM64_REG_LR]
    vectors=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    args=[(0x9e3779b97f4a7c15*(i+1)+seed*0x102030405)&MASK for i in range(31)];args[0]=OBJ;args[30]=STOP
    if p:args[1]=data_ptr
    q=[((0x123456789abcdef0+i+seed)<<64)|((0xace00000+i)<<32)|(seed*0x12345+i) for i in range(32)]
    flags=mode<<28
    for reg,x in zip(regs,args):u.reg_write(reg,x)
    for reg,x in zip(vectors,q):u.reg_write(reg,x)
    u.reg_write(ac.UC_ARM64_REG_SP,SP);u.reg_write(ac.UC_ARM64_REG_NZCV,flags);u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    rf=SP-16;cf=rf-0x60;sf=cf-0x60
    write(rf,16);read(rf,16)
    if p:write(OBJ+0x18,8);expected_store(OBJ+0x18,data_ptr);tr(v,0,12)
    else:read(OBJ+0x18,8);tr(v,0,16)
    lookup=0;selected=None;visits=0;cast=0
    if live:
        read(OBJ+0x24,4);tr(v,16 if p else 20,24+delta);plt_trace(d["bindings"][0])
        read(DATA+0x2780,8);tr(LOOKUP,0,16);sent=DATA+0x2778;n=None if empty else 1
        while n is not None:
            visits+=1;read(NODES[n]+32,4);tr(LOOKUP,20,48)
            if keys[n]<signed(key):
                read(NODES[n]+24,8);n=2 if n==1 else None
            else:
                selected=n;read(NODES[n]+16,8);n=0 if n==1 else None
        tr(LOOKUP,52,56)
        if selected is None:tr(LOOKUP,88,92);flags=cmp_flags(sent,sent,64)
        else:
            read(NODES[selected]+32,4);tr(LOOKUP,60,76)
            if keys[selected]!=signed(key):tr(LOOKUP,96,100);flags=cmp_flags(sent,sent,64)
            else:
                read(NODES[selected]+40,8);lookup=values[selected];tr(LOOKUP,80,84);flags=cmp_flags(NODES[selected],sent,64)
        tr(v,28+delta,28+delta)
        if lookup:
            tr(v,32+delta,52+delta)
            for ref in d["rtti_refs"]:read(bias+ref["rank"]["slot"],8)
            plt_trace(d["bindings"][1]);tr(CAST,0,0x74)
            read(LOGIC,8);read(bias+tv,16);read(bias+dyn["record"]["va"],8);read(bias+dyn["abi_dyncast_slot"]["slot_va"],8)
            write(cf,0x38);write(cf+0x48,24);read(cf,0x38);read(cf+0x48,8)
            def nameptr(t):return bias+t["record"]["type_name_va"]
            def typename(t):return bytes.fromhex(t["record"]["type_name_hex"])
            def strcmp_model(a,b):
                aa,bb=typename(a),typename(b);n=0
                while aa[n]==bb[n] and aa[n]!=0:n+=1
                av,bv=nameptr(a),nameptr(b);res=aa[n]-bb[n];want_import.append([av,bv,res&MASK,n+1])
                want_import_reads.update(span(av,n+1)|span(bv,n+1));plt_trace(strcmp);tr(IMPORT,0,0)
            def class_path(frame):
                write(frame,24);read(frame,24);read(src["record"]["va"]+bias+8,8)
                tr(CLASS,0,0x14);tr(CLASS,0x64,0x6c);tr(CLASS,0xd4,0xe4)
                write(cf+0x54,4)
            if kind==2:
                class_path(cf-0x40);flags=cmp_flags(nameptr(src),nameptr(src),64)
            else:
                write(sf,48);read(sf,48);read(bias+dyn["record"]["va"]+8,8);read(bias+dst["record"]["va"]+8,8)
                tr(SI,0,0x24)
                if kind==0:
                    tr(SI,0xa4,0xd4);write(cf+0x48,12);write(cf+0x58,4);cast=LOGIC
                else:
                    read(nameptr(dyn),1);write(sf+0x30,48);read(sf+0x30,48)
                    tr(SI,0x28,0x50);strcmp_model(dyn,dst);tr(SI,0x54,0x74)
                    read(bias+src["record"]["va"]+8,8);tr(SI,0xf0,0x120);strcmp_model(dyn,src);tr(SI,0x124,0x13c)
                    tr(SI,0x78,0x8c);read(bias+dyn["record"]["va"]+16,8);read(bias+src["record"]["va"],8);read(bias+src["abi_dyncast_slot"]["slot_va"],8)
                    class_path(sf-0x40);tr(SI,0x90,0xa0);flags=cmp_flags(nameptr(src),nameptr(src),64)
            tr(CAST,0x78,0x7c)
            if cast:
                read(cf+0x58,4);tr(CAST,0x80,0x8c);tr(CAST,0x118,0x12c);flags=cmp_flags(6,6,32)
            else:tr(CAST,0xcc,0xe0)
            tr(v,56+delta,56+delta)
            if cast:tr(v,60+delta,64+delta);plt_trace(d["bindings"][2])
    if not cast:tr(v,68+delta,72+delta)
    observed={"lookup":0,"cast":0,"entries":[],"visits":0}
    def fail(reason):bad.append(reason);u.emu_stop()
    def access(uc,k,at,size,val,_):
        s=span(at,size)
        if k==UC_MEM_WRITE:
            if not s<=wr:return fail(("unexpected_write",hex(at),size))
            writes.update(s)
        else:
            if not s<=rd:return fail(("unexpected_read",hex(at),size))
            reads.update(s)
    def step(uc,at,size,_):
        if size!=4:return fail(("width",at,size))
        if at==bias+target:
            if not cast or trace!=want_trace:return fail(("target_entry",trace[-10:]))
            u.emu_stop();return
        pc=at-bias
        if len(trace)>=len(want_trace) or pc!=want_trace[len(trace)]:return fail(("trace",hex(pc),hex(want_trace[len(trace)]) if len(trace)<len(want_trace) else None))
        trace.append(pc)
        if pc==LOOKUP+20:observed["visits"]+=1
        if pc in (LOOKUP,CAST,SI,CLASS):
            observed["entries"].append(pc);x=[u.reg_read(regs[i]) for i in range(8)]
            if pc==LOOKUP and x[:2]!=[DATA,key]:return fail(("lookup_args",x[:2]))
            if pc==CAST and x[:4]!=[LOGIC,bias+src["record"]["va"],bias+dst["record"]["va"],0]:return fail(("cast_args",x[:4]))
            if pc in (SI,CLASS):
                t=dyn if pc==SI else src
                if x!=[bias+t["record"]["va"],0,6,bias+dst["record"]["va"],LOGIC,bias+src["record"]["va"],LOGIC,cf+0x48]:return fail(("rtti_args",pc,x))
        if pc==v+28+delta:observed["lookup"]=u.reg_read(regs[0])
        if pc==v+56+delta:observed["cast"]=u.reg_read(regs[0])
        if pc==IMPORT:
            a,b=[u.reg_read(regs[i]) for i in (0,1)]
            if len(import_events)>=len(want_import):return fail(("extra_strcmp",a,b))
            want=want_import[len(import_events)]
            if [a,b]!=want[:2]:return fail(("strcmp_args",a,b))
            for n in range(128):
                aa=u.mem_read(a+n,1)[0];bb=u.mem_read(b+n,1)[0];import_reads.update((a+n,b+n))
                if aa!=bb or aa==0:break
            else:return fail("unterminated strcmp")
            ret=aa-bb;event=[a,b,ret&MASK,n+1]
            if event!=want:return fail(("strcmp_result",event,want))
            import_events.append(event);u.reg_write(regs[0],ret&0xffffffff)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step);u.emu_start(bias+v,STOP,count=512)
    pc=u.reg_read(ac.UC_ARM64_REG_PC);actual=[u.reg_read(r) for r in regs]
    assert not bad and trace==want_trace and pc==(bias+target if cast else STOP),(hex(v),seed,bad,trace[-10:],want_trace[len(trace):len(trace)+10])
    assert observed["lookup"]==lookup and observed["cast"]==cast and actual[0]==(OBJ if p and not live else cast) and observed["visits"]==visits,(hex(v),seed,observed,actual[0],lookup,cast)
    assert reads==rd and writes==wr,(hex(v),seed,"reads missing",sorted(rd-reads),"reads extra",sorted(reads-rd),"writes missing",sorted(wr-writes),"writes extra",sorted(writes-wr))
    assert import_events==want_import and import_reads==want_import_reads
    assert actual[19:]==args[19:] and [u.reg_read(r) for r in vectors]==q
    assert u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_NZCV)==flags,(hex(v),seed,"flags",u.reg_read(ac.UC_ARM64_REG_NZCV),flags)
    assert u.reg_read(ac.UC_ARM64_REG_FPCR)==u.reg_read(ac.UC_ARM64_REG_FPSR)==0
    for b,blob in expected.items():assert bytes(u.mem_read(b,len(blob)))==blob,(hex(v),seed,hex(b))
    after=bytes(u.mem_read(STACK,len(stack)));assert all(x==y or STACK+j in wr for j,(x,y) in enumerate(zip(stack,after)))
    stored=int.from_bytes(u.mem_read(OBJ+0x18,8),"little")
    assert bytes(u.mem_read(rf,16))==packq(args[29])+packq(args[30])
    result=[pc,actual[0],stored,observed["lookup"],observed["cast"],observed["visits"],len(import_events),sum(x[3] for x in import_events),len(reads),len(writes),flags]
    inputs=[v,seed,bias,DATA if live else 0,old,key,int(empty),kind,*[x&0xffffffff for x in keys],*values]
    return dict(va=v,seed=seed,inputs=inputs,result=result,trace=trace,reads=sorted(reads),writes=sorted(writes),strcmp=import_events,strcmp_reads=sorted(import_reads),entries=observed["entries"],gp_in=args,gp_out=actual,fp=[str(x) for x in q],type_names=[src["record"]["type_name_hex"],dst["record"]["type_name_hex"],dyn["record"]["type_name_hex"]])
def generate(i,out):
    out.mkdir()
    try:
        report=derive(i);cases=[]
        with (out/"renderer_lookup_cast_fixtures.txt").open("w") as f:
            f.write("gt403-renderer-lookup-cast-v1\n")
            for v in sorted(ROOTS):
                for seed in range(32):
                    c=replay(report,report["descriptors"][str(v)],seed);cases.append(c)
                    print(*(f"{x:x}" for x in c["inputs"]+c["result"]),*c["type_names"],file=f)
        report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_delta_artifact=PARENT,inspection_artifact=INSPECT,models=sorted(ROOTS),descriptors=report["descriptors"],cases=cases,rejected=[],domain=__doc__)
        (out/"renderer_lookup_cast_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
        print(f"{len(ROOTS)} roots / {len(cases)} native cases")
    except Exception:
        (out/"failure.txt").write_text(traceback.format_exc());raise
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--inputs",required=True,type=pathlib.Path);p.add_argument("--out",required=True,type=pathlib.Path);a=p.parse_args();generate(a.inputs,a.out)
