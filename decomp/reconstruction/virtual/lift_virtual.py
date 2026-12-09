#!/usr/bin/env python3
"""Recover conditional primary-vtable dispatch from exact ELF evidence.

Only a dynamic member symbol with an exact owner vtable, a verified primary
Itanium header, a relocation at the observed slot and a closed callee graph
can be admitted. The root must prove a straight-line register flow from its
incoming this pointer through that primary vptr to the indirect branch.
No guessed subclass hierarchy, secondary vtable, RTTI identity, class size,
or dynamic dispatch target set is asserted. The fixture explicitly binds
the primary vptr and exact relocation slot; generated C++ guards the target.
"""
import argparse,collections,csv,hashlib,json,pathlib,re,struct,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"elf_data"),str(ROOT/"leaf")]
import lift_calls as calls
import lift
import fp_lift as fp
from elf_image import Image

CALL_KINDS={"call","tail","virtual_call","virtual_tail"}

def demangle(names):
    if not names:return {}
    result=subprocess.run(["c++filt","-n"],input="\n".join(names)+"\n",text=True,capture_output=True,check=True)
    lines=result.stdout.splitlines()
    if len(lines)!=len(names):raise ValueError("demangler result count")
    return dict(zip(names,lines))

def primary_tables(image,starts):
    symbols=[s for s in image.symbols if s["name"].startswith("_ZTV") and s["info"]&15==1 and
             s["section"] not in (0,0xfff1,0xfff2) and s["size"]>=24 and s["va"]%8==0]
    names=demangle(sorted({s["name"] for s in symbols}))
    typeinfo={s["name"]:s["va"] for s in image.symbols if s["name"].startswith("_ZTI") and s["section"] not in (0,0xfff1,0xfff2)}
    tables=collections.defaultdict(list);counts=collections.Counter()
    for s in symbols:
        va=s["va"]
        name=names[s["name"]]
        if not name.startswith("vtable for "):continue
        owner=name[len("vtable for "):]
        head=image.file_bytes(va,16)
        if head is None or head[:8]!=bytes(8) or image.overlaps_reloc(va,8):
            counts["unproven_offset_to_top"]+=1;continue
        rtti_name="_ZTI"+s["name"][4:]
        rtti=image.reloc_by_offset.get(va+8,[])
        if not rtti:
            if head[8:]!=bytes(8):counts["unproven_rtti"]+=1;continue
            rtti_kind="null_rtti"
        elif len(rtti)==1:
            rel=rtti[0]
            rs=image.symbols[rel.symbol]
            exact_symbol=rel.kind in (257,1025) and rel.addend==0 and rs["name"]==rtti_name and rs["section"] not in (0,0xfff1,0xfff2)
            exact_relative=rel.kind==1027 and rel.symbol==0 and typeinfo.get(rtti_name)==rel.addend
            if not (exact_symbol or exact_relative):counts["unproven_rtti"]+=1;continue
            rtti_kind="matching_typeinfo_symbol" if exact_symbol else "matching_relative_typeinfo"
        else:counts["ambiguous_rtti"]+=1;continue
        point=va+16
        if not image.reloc_by_offset.get(point):
            counts["no_first_slot_relocation"]+=1;continue
        slots={}
        # Only the contiguous primary function-pointer run. Encountering a
        # secondary header, non-function relocation, or missing slot ends
        # this run; do not treat secondary address points as primary slots.
        for slot in range(point,va+s["size"]-7,8):
            rels=image.reloc_by_offset.get(slot,[])
            if len(rels)!=1:break
            rel=rels[0]
            rs=image.symbols[rel.symbol]
            target,binding=image.defined_function(rel,starts)
            if target is None:
                # An imported pure-virtual entry occupies a function slot but
                # is never a closed target. Its exact symbol type is evidence
                # that the primary function-pointer run continues.
                if rel.kind in (257,1025,1026) and rel.symbol and rs["info"]&15==2:
                    continue
                break
            slots[slot-point]=dict(slot_va=slot,slot_offset=slot-point,target_va=target,
                relocation_type=rel.kind,relocation_symbol_index=rel.symbol,
                relocation_symbol=rs["name"],binding=binding)
        if not slots:counts["no_defined_function_slot"]+=1;continue
        tables[owner].append(dict(owner=owner,vtable_symbol=s["name"],vtable_va=va,
            vtable_size=s["size"],address_point=point,rtti_evidence=rtti_kind,slots=slots))
    unique={}
    for owner,choices in tables.items():
        distinct={(c["vtable_va"],c["vtable_size"],c["vtable_symbol"]) for c in choices}
        if len(distinct)!=1:
            counts["ambiguous_owner_vtable"]+=1;continue
        unique[owner]=choices[0]
    return unique,dict(counts,defined_vtable_symbols=len(symbols),proven_primary_vtables=len(unique),
        defined_primary_function_slots=sum(len(t["slots"]) for t in unique.values()))

def owner_for(name,tables):
    # Match the entire demangled class prefix, not a truncated catalog scope
    # or a guessed namespace. Nested types and template owners are allowed
    # only when they have an exact vtable symbol.
    matches=[]
    for m in re.finditer(r"::",name):
        owner=name[:m.start()]
        if owner not in tables:continue
        member=name[m.end():]
        if re.match(r"(?:~?[A-Za-z_][A-Za-z_0-9]*|operator[^ (]+)\(",member):
            matches.append(owner)
    return tables[matches[0]] if len(matches)==1 else None

def decode_root(va,words,table,available):
    known={0:("this",0),31:("number",0),32:("stack",0)}
    memory_valid=True
    ops=[];slots={};targets=set();virtual_sites=0
    def load_value(base,off,width):
        if not memory_valid or width!=64 or base is None:return None
        kind,value=base
        if kind=="this" and value+off==0:return ("vptr",0)
        if kind=="vptr" and value+off in table["slots"]:return ("slot",value+off)
        return None
    def offset_value(value,delta,width):
        if value is None:return None
        kind,n=value
        if kind=="number":return kind,(n+delta)&((1<<width)-1)
        if width==64 and kind in ("this","stack","vptr"):return kind,n+delta
        return None
    def setreg(reg,value):
        if reg==31:return
        if value is None:known.pop(reg,None)
        else:known[reg]=value
    def store_safe(base,off,width):
        nonlocal memory_valid
        if base is None or base[0] not in ("stack","this"):
            memory_valid=False
        elif base[0]=="this" and base[1]+off<8 and base[1]+off+width//8>0:
            memory_valid=False
    for i,w in enumerate(words):
        pc=va+i*4
        key=w&0xfffffc1f
        if key in (0xd61f0000,0xd63f0000):
            reg=(w>>5)&31
            value=known.get(reg)
            if reg>=30 or value is None or value[0]!="slot":return None,"unproven_indirect_register"
            slot=table["slots"][value[1]]
            target=slot["target_va"]
            if target not in available:return None,"virtual_target_not_closed"
            op=("virtual_call" if key==0xd63f0000 else "virtual_tail",reg,0,target,64)
            slots[value[1]]=slot
            virtual_sites+=1;targets.add(target)
            known={31:("number",0),32:("stack",0)}
            memory_valid=False
        elif w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            if va<=target<va+len(words)*4:return None,"internal_branch_or_call"
            if target not in available:return None,"direct_target_not_closed"
            op=("call" if w&0xfc000000==0x94000000 else "tail",0,0,target,64)
            targets.add(target)
            known={31:("number",0),32:("stack",0)}
            memory_valid=False
        else:
            op=lift.decode(w)
            if op is None:op=fp.decode(w)
            if op is None:return None,"unsupported_word"
            kind,rd,rn,imm,width,*extra=op
            if kind in lift.BRANCHES:return None,"nonlinear_root"
            if kind in ("load","acquireload"):
                setreg(rd,load_value(known.get(rn),imm,extra[0] if kind=="acquireload" else width))
            elif kind=="loadpair":
                base=known.get(rn)
                a,b=load_value(base,imm,width),load_value(base,imm+width//8,width)
                setreg(rd,a);setreg(extra[0],b)
            elif kind=="loads":setreg(rd,None)
            elif kind=="store":
                store_safe(known.get(rn),imm,width)
            elif kind=="exclusive_store":
                store_safe(known.get(rn),0,width)
                setreg(rd,None)
            elif kind=="clear_exclusive":pass
            elif kind=="storepair":
                store_safe(known.get(rn),imm,width);store_safe(known.get(rn),imm+width//8,width)
            elif kind in ("writeback","pairwriteback"):
                if kind=="writeback":mode,pre=extra;rt2=None
                else:rt2,mode,pre=extra
                base=known.get(rn)
                off=imm if pre else 0
                if mode in ("store","storepair"):
                    store_safe(base,off,width)
                    if rt2 is not None:store_safe(base,off+width//8,width)
                else:
                    setreg(rd,load_value(base,off,width))
                    if rt2 is not None:setreg(rt2,load_value(base,off+width//8,width))
                setreg(rn,offset_value(base,imm,64))
            elif kind in ("add","sub","move"):
                setreg(rd,offset_value(known.get(rn),imm if kind=="add" else -imm if kind=="sub" else 0,width))
            elif kind=="const":setreg(rd,("number",imm))
            elif kind=="keep":
                old=known.get(rd)
                setreg(rd,("number",(old[1]&~(65535<<extra[0]))|imm) if old and old[0]=="number" else None)
            elif kind=="regop" and extra[0] in ("add","sub") and extra[1:]==[0,0]:
                a,b=known.get(rn),known.get(imm)
                if b and b[0]=="number":
                    setreg(rd,offset_value(a,b[1] if extra[0]=="add" else -b[1],width))
                elif a and a[0]=="number" and extra[0]=="add":setreg(rd,offset_value(b,a[1],width))
                else:setreg(rd,None)
            elif kind=="indexed":
                mode,bits,option,shift=extra
                base=known.get(rn);index=known.get(imm)
                if index and index[0]=="number":
                    off=lift.sign_value(lift.extended(index[1],option,shift),64)
                    if mode=="store":store_safe(base,off,bits)
                    elif mode=="load":setreg(rd,load_value(base,off,bits))
                    else:setreg(rd,None)
                elif mode=="store":memory_valid=False
                else:setreg(rd,None)
            elif kind=="v_mem":
                load,mode,rt2,option,shift=extra
                if not load:
                    if mode==2:memory_valid=False
                    else:
                        off=0 if mode==1 else imm
                        store_safe(known.get(rn),off,width)
                        if rt2>=0:store_safe(known.get(rn),off+width//8,width)
                if mode in (1,3):setreg(rn,offset_value(known.get(rn),imm,64))
            elif kind=="sysread":setreg(rd,None)
            elif kind in ("flagimm","flagreg"):setreg(rd,None)
            elif kind in ("nop","return","ccmp"):pass
            elif kind.startswith("v_") or kind.startswith("fp_"):
                if kind in ("v_extract","fp_to_int","fp_to_int_round"):setreg(rd,None)
            else:
                # Unsupported provenance transfer, not unsupported machine
                # instruction. Discard its destination conservatively.
                known={31:("number",0),32:known.get(32)}
        ops.append(op)
        if op[0] in ("return","tail","virtual_tail") and i!=len(words)-1:
            return None,"early_terminal_in_linear_root"
    if not virtual_sites:return None,"no_virtual_site"
    if ops[-1][0] not in ("return","tail","virtual_tail"):return None,"nonterminal_body"
    depth=1+max(available[t]["depth"] for t in targets)
    cyclic=any(available[t]["contains_internal_loop"] for t in targets)
    bound=calls.BUDGET if cyclic else len(ops)+sum(available[op[3]]["expanded_instruction_bound"] for op in ops if op[0] in CALL_KINDS)
    if depth>calls.DEPTH or bound>calls.BUDGET:return None,"expanded_depth_or_budget"
    binding={k:v for k,v in table.items() if k!="slots"}
    binding["slots"]=[slots[k] for k in sorted(slots)]
    return dict(ops=ops,targets=sorted(targets),depth=depth,expanded_instruction_bound=bound,
        contains_internal_loop=cyclic,contains_fp=any(op[0].startswith("fp_") for op in ops) or any(available[t]["contains_fp"] for t in targets),
        virtual_binding=binding,virtual_sites=virtual_sites),None

def generate(elf,leaf,previous,catalog,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("ELF SHA-256 mismatch")
    image=Image(data)
    text,symbols=lift.read_elf(data)
    available,_,base_report=calls.collect(data,leaf,previous)
    tables,table_report=primary_tables(image,set(symbols))
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r["name"] for r in csv.DictReader(f,delimiter="\t")}
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["defined_dynamic_starts"]==len(symbols)
    # Previously modeled roots must never be double-counted.
    prior={r["va"] for r in json.loads((leaf/"manifest.json").read_text())}
    prior.update(r["va"] for r in json.loads((previous/"manifest.json").read_text()))
    pending={};rejected=collections.Counter();ordered=sorted(symbols)
    indirect_roots=0;owner_roots=0
    for i,va in enumerate(ordered):
        if va in prior or va in available:continue
        sizes={size for size,name in symbols[va]}
        if len(sizes)!=1:continue
        size=next(iter(sizes))
        if not(4<=size<=calls.MAX_EXTENT and va%4==0 and size%4==0 and text[3]<=va<=va+size<=text[3]+text[5]):continue
        if i+1<len(ordered) and ordered[i+1]<va+size:continue
        off=text[4]+va-text[3]
        words=struct.unpack_from("<"+"I"*(size//4),data,off)
        if not any(w&0xfffffc1f in (0xd61f0000,0xd63f0000) for w in words):continue
        indirect_roots+=1
        table=owner_for(names.get(va,""),tables)
        if table is None:
            rejected["no_exact_primary_owner_vtable"]+=1;continue
        owner_roots+=1
        row,reason=decode_root(va,words,table,available)
        if reason:rejected[reason]+=1;continue
        row.update(va=va,size=size,words=[f"{w:08x}" for w in words],aliases=sorted({n for _,n in symbols[va]}),
            kind="text",native_symbol=names[va])
        pending[va]=row
    print(json.dumps(dict(table_report=table_report,indirect_roots=indirect_roots,exact_owner_roots=owner_roots,
        structurally_closed_roots=len(pending),rejected=dict(rejected)),indent=2),flush=True)
    # Freeze direct-only closure; no virtual root can be used as an unproved
    # dependency of another root. All selected bindings are independent.
    available.update(pending)
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];skips=collections.Counter()
    with (out/"virtual-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in sorted(pending):
            cases=[]
            for seed in (0,1):
                fixture,reason=calls.native_case(va,available,seed)
                if reason:skips[reason]+=1;break
                cases.append(fixture)
            if len(cases)!=2:continue
            for seed,fixture in enumerate(cases):calls.write_fixture(f,va,seed,fixture)
            accepted.append(va)
        f.write(f"end {2*len(accepted):x} 0\n")
    if not accepted:
        raise ValueError(f"no complete virtual roots: {dict(skips)}")
    needed=calls.write_cpp(out,available,accepted)
    rows=[available[va] for va in accepted]
    (out/"manifest.json").write_text(json.dumps(rows,indent=2)+"\n")
    (out/"native-oracle-functions.json").write_text(json.dumps([dict(va=a,native_cases_passed=2) for a in accepted])+"\n")
    report=dict(elf_sha256=lift.SHA,table_report=table_report,indirect_roots=indirect_roots,
        exact_owner_roots=owner_roots,structurally_closed_roots=len(pending),lifted=len(rows),
        lifted_instruction_bytes=sum(r["size"] for r in rows),closure_functions=needed,native_cases_passed=2*len(rows),
        guarded_fp_roots=sum(r["contains_fp"] for r in rows),loop_containing_roots=sum(r["contains_internal_loop"] for r in rows),
        virtual_branch_sites=sum(r["virtual_sites"] for r in rows),rejected=dict(rejected),skipped_candidates=dict(skips),
        classification="conditional_primary_vtable_dispatch_candidate_until_compiled_native_replay")
    (out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

def self_test():
    assert owner_for("Test::foo()",{"Test":{"owner":"Test"}})=={"owner":"Test"}
    assert owner_for("Test::Other::foo()",{"Test":{"owner":"Test"}}) is None
    table=dict(owner="Test",address_point=0x8000,slots={8:dict(slot_offset=8,slot_va=0x8008,target_va=0x2000)})
    target=dict(depth=0,expanded_instruction_bound=1,contains_internal_loop=False,contains_fp=False)
    # ldr x8,[x0]; ldr x8,[x8,#8]; br x8
    row,reason=decode_root(0x1000,[0xf9400008,0xf9400508,0xd61f0100],table,{0x2000:target})
    assert reason is None and row["ops"][-1]==("virtual_tail",8,0,0x2000,64)
    assert decode_root(0x1000,[0xf9400008,0xd61f0100],table,{0x2000:target})[1]=="unproven_indirect_register"
    # An unrelated TPIDR_EL0 read invalidates only its destination, not x8's
    # already-proven primary-vtable slot.
    row,reason=decode_root(0x1000,[0xf9400008,0xd53bd049,0xf9400508,0xd61f0100],table,{0x2000:target})
    assert reason is None and row["ops"][1]==("sysread",9,33,0,64)
    assert row["ops"][-1]==("virtual_tail",8,0,0x2000,64)

if __name__=="__main__":
    self_test()
    p=argparse.ArgumentParser()
    for arg in ("elf","leaf","previous","catalog","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    a=p.parse_args()
    generate(a.elf,a.leaf,a.previous,a.catalog,a.out)
