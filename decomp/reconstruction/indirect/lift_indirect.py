#!/usr/bin/env python3
"""Exact relocation-backed straight-line indirect call/tail candidates.

A register must be proven to originate in a PC-relative load of a unique
original ELF relocation slot resolving to a defined text entry. Unknown
dataflow clears provenance. Local symbol bindings are conditional; there is
no claim about interposition, arbitrary pointers, polymorphism, or ABI.
Native execution must actually read every bound slot, never write those
bytes, and complete both exact trace/state cases. No original ELF is exported.
"""
import argparse,collections,hashlib,json,pathlib,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"calls"),str(ROOT/"leaf"),str(ROOT/"elf_data")]
import lift_calls as calls
import lift
import fp_lift as fp
from elf_image import Image

CALLS={"call","tail","indirect_call","indirect_tail"}
TERMINALS={"return","tail","indirect_tail"}

def slots_for(image,starts):
    slots={}
    for address,rels in image.reloc_by_offset.items():
        if len(rels)!=1 or address%8 or image.file_bytes(address,8) is None:continue
        rel=rels[0]
        if rel.kind!=1027 and rel.addend!=0:continue
        target,binding=image.defined_function(rel,starts)
        if target is None:continue
        slots[address]=dict(slot_va=address,target_va=target,relocation_type=rel.kind,
                            relocation_symbol_index=rel.symbol,relocation_addend=rel.addend,binding=binding)
    return slots

# Explicit destination classes from the current reviewed decoders.
GP_WRITES={"sysread","loads","logicimm","flagimm","flagreg","select","bitfield","madd","divide",
    "varshift","extended","unary","maddlong","mulhigh","insert","extract","v_extract",
    "fp_to_int","fp_to_int_round"}
SIMD_ONLY={"v_const","v_dup_gp","v_dup_lane","v_gp","v_insert","v_lane","v_logic","v_not",
    "v_scalar","v_multiply","v_narrow","v_wide_arithmetic","v_widen",
    "fp_bin","fp_ccmp","fp_cmp","fp_convert","fp_fma","fp_indexed","fp_lane_to_int",
    "fp_lane_to_int_round","fp_lane_from_int","fp_resize","fp_round","fp_select","fp_sqrt"}

def elf_sections(data):
    shoff=struct.unpack_from("<Q",data,40)[0]
    entsize,count,names_index=struct.unpack_from("<HHH",data,58)
    if entsize!=64 or not count or names_index>=count or shoff+entsize*count>len(data):
        raise ValueError("unsupported ELF section table")
    raw=[struct.unpack_from("<IIQQQQIIQQ",data,shoff+i*entsize) for i in range(count)]
    names_section=raw[names_index]
    names=data[names_section[4]:names_section[4]+names_section[5]]
    result=[]
    for section in raw:
        end=names.index(b"\\0",section[0])
        name=names[section[0]:end].decode("utf-8",errors="replace")
        result.append(dict(name=name,type=section[1],flags=section[2],addr=section[3],
            offset=section[4],size=section[5],entsize=section[9]))
    return result

def target_context(data,text,symbols,target,sections):
    containing=[]
    for start,entries in symbols.items():
        for size,name in entries:
            if size and start<=target<start+size:
                containing.append(dict(start_va=start,size=size,offset=target-start,name=name))
    in_text=(target%4==0 and text[3]<=target and target+4<=text[3]+text[5])
    matches=[section for section in sections if section["type"]==1 and section["flags"]&4
        and target%4==0 and section["addr"]<=target and target+4<=section["addr"]+section["size"]]
    section_context=[]
    first_words=[]
    first_classes=[]
    for section in matches:
        count=min(4,(section["addr"]+section["size"]-target)//4)
        off=section["offset"]+target-section["addr"]
        words=list(struct.unpack_from("<"+"I"*count,data,off))
        classes=[]
        for word in words:
            op=lift.decode(word)
            if op is None:op=fp.decode(word)
            classes.append(op[0] if op is not None else None)
        section_context.append(dict(name=section["name"],offset=target-section["addr"],size=section["size"]))
        if not first_words:
            first_words=[f"{word:08x}" for word in words]
            first_classes=classes
    return dict(target_in_text_section=in_text,
        target_executable_sections=section_context,
        target_containing_symbols=sorted(containing,key=lambda x:(x["start_va"],x["size"],x["name"])),
        target_first_words=first_words,target_first_classes=first_classes)

def decode_root(va,words,slots,available,diagnostic=None):
    known={31:("number",0),32:("stack",0)}
    spills={}
    ops=[];used={};targets=set();sites=0
    slots_valid=True
    def fail(reason,**details):
        if diagnostic is not None:
            diagnostic.update(reason=reason,instruction_va=pc,word=f"{w:08x}",
                known_registers={str(k):v for k,v in sorted(known.items())},**details)
        return None,reason
    def setreg(reg,value):
        if reg==31:return
        if value is None:known.pop(reg,None)
        else:known[reg]=value
    def shift(value,delta,width):
        if value is None:return None
        kind,n=value
        if kind=="number":return kind,(n+delta)&((1<<width)-1)
        if width==64 and kind in ("image","stack"):return kind,n+delta
        return None
    def load(base,offset,width):
        if base is None or width!=64:return None
        kind,n=base
        address=n+offset
        if kind=="stack":return spills.get(address)
        if kind=="image" and slots_valid and address in slots:return "slot",address
        return None
    def store(base,offset,width,value=None):
        nonlocal slots_valid
        if base is None or base[0]!="stack":
            # Unknown memory may alias a spill or an image relocation.
            # Already-loaded register values are unaffected, but subsequent
            # loads cannot establish fresh relocation provenance.
            spills.clear();slots_valid=False
            return
        start=base[1]+offset;end=start+width//8
        for address in list(spills):
            if address<end and address+8>start:del spills[address]
        if width==64 and value is not None:spills[start]=value
    def memory(kind,rd,rn,offset,width,rt2=None,writeback=None):
        base=known.get(rn)
        if kind in ("store","storepair"):
            store(base,offset,width,known.get(rd))
            if rt2 is not None:store(base,offset+width//8,width,known.get(rt2))
        else:
            first=load(base,offset,width)
            second=load(base,offset+width//8,width) if rt2 is not None else None
            setreg(rd,first)
            if rt2 is not None:setreg(rt2,second)
        if writeback is not None:setreg(rn,shift(base,writeback,64))
    def after_call():
        nonlocal slots_valid
        # The callee has not been proved to preserve registers or memory.
        known.clear();known[31]=("number",0);spills.clear();slots_valid=False
    def transfer(op,instruction_pc):
        kind,rd,rn,imm,width,*extra=op
        if kind=="pcaddr":setreg(rd,("image",((instruction_pc&~4095) if extra[0] else instruction_pc)+imm))
        elif kind in ("add","sub","move"):
            value=known.get(rn)
            if kind=="move":setreg(rd,value if width==64 else shift(value,0,width))
            else:setreg(rd,shift(value,imm if kind=="add" else -imm,width))
        elif kind=="const":setreg(rd,("number",imm))
        elif kind=="keep":
            old=known.get(rd)
            setreg(rd,("number",((old[1]&~(65535<<extra[0]))|imm)&((1<<width)-1)) if old and old[0]=="number" else None)
        elif kind=="regop" and extra[0] in ("add","sub") and extra[1:]==[0,0]:
            other=known.get(imm)
            setreg(rd,shift(known.get(rn),other[1] if extra[0]=="add" else -other[1],width) if other and other[0]=="number" else None)
        elif kind=="acquireload":memory("load",rd,rn,imm,extra[0])
        elif kind in ("load","store","loadpair","storepair"):
            memory(kind,rd,rn,imm,width,extra[0] if extra else None)
        elif kind in ("writeback","pairwriteback"):
            if kind=="writeback":mode,pre=extra;rt2=None
            else:rt2,mode,pre=extra
            memory(mode,rd,rn,imm if pre else 0,width,rt2,imm)
        elif kind=="pcload":
            if not extra[1]:setreg(rd,load(("image",instruction_pc),imm,width) if not extra[0] else None)
        elif kind=="indexed":
            mode,bits,option,amount=extra
            index=known.get(imm)
            if index and index[0]=="number" and mode!="loads":
                offset=lift.sign_value(lift.extended(index[1],option,amount),64)
                memory(mode,rd,rn,offset,bits)
            elif mode=="store":store(None,0,bits)
            else:setreg(rd,None)
        elif kind=="v_mem":
            reading,mode,rt2,option,amount=extra
            base=known.get(rn)
            if not reading:
                if mode==2:store(None,0,width)
                else:
                    offset=0 if mode==1 else imm
                    store(base,offset,width)
                    if rt2>=0:store(base,offset+width//8,width)
            if mode in (1,3):setreg(rn,shift(base,imm,64))
        elif kind in GP_WRITES or kind=="regop":setreg(rd,None)
        elif kind in SIMD_ONLY or kind in ("nop","return","ccmp") or kind in lift.BRANCHES:pass
        else:
            # Unknown future decoder class: no preserved proof.
            known.clear();known[31]=("number",0);spills.clear();slots_valid=False
    for i,w in enumerate(words):
        pc=va+i*4
        key=w&0xfffffc1f
        if key in (0xd61f0000,0xd63f0000):
            reg=(w>>5)&31
            value=known.get(reg)
            if reg>=30 or value is None or value[0]!="slot":return fail("unproven_indirect_register",register=reg)
            slot=slots[value[1]];target=slot["target_va"]
            if target not in available:return fail("indirect_target_not_closed",register=reg,binding=slot)
            op=("indirect_call" if key==0xd63f0000 else "indirect_tail",reg,0,target,64)
            used[value[1]]=slot;targets.add(target);sites+=1;after_call()
        elif w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            inside=va<=target<va+len(words)*4
            if w&0xfc000000==0x14000000 and inside:
                op=lift.decode(w)
                if op is None:return fail("unsupported_word")
            else:
                if w&0xfc000000==0x94000000 and inside:return fail("internal_branch_or_call",target_va=target)
                if target not in available:
                    return fail("direct_target_not_closed",target_va=target,
                        control_flow="bl" if w&0xfc000000==0x94000000 else "b")
                op=("call" if w&0xfc000000==0x94000000 else "tail",0,0,target,64)
                targets.add(target);after_call()
        else:
            op=lift.decode(w)
            if op is None:op=fp.decode(w)
            if op is None:return fail("unsupported_word")
            kind,rd,rn,imm,width,*extra=op
            if kind in lift.BRANCHES:
                # Acyclic forward branches are safe only when every skipped
                # instruction cannot create GP, relocation, or spill provenance.
                # Sequentially applying skipped invalidations is a conservative merge.
                target_index=i+imm
                if target_index<=i or target_index>=len(words):
                    return fail("nonlinear_root",target_index=target_index)
                for j in range(i+1,target_index):
                    skipped=words[j]
                    if skipped&0xfc000000==0x94000000:
                        return fail("branch_skips_direct_call",skip_index=j,skip_word=f"{skipped:08x}")
                    if skipped&0xfffffc1f in (0xd61f0000,0xd63f0000):
                        return fail("branch_skips_indirect_call",skip_index=j,skip_word=f"{skipped:08x}")
                    if skipped&0xfc000000==0x14000000:
                        skip_target=va+j*4+4*lift.sign_value(skipped&0x3ffffff,26)
                        if not va<=skip_target<va+len(words)*4:
                            return fail("branch_skips_external_tail",skip_index=j,skip_target_va=skip_target)
                    skipped_op=lift.decode(skipped)
                    if skipped_op is None:skipped_op=fp.decode(skipped)
                    if skipped_op is None:
                        return fail("branch_skips_unsupported_instruction",skip_index=j,skip_word=f"{skipped:08x}")
                    # Simulate the fall-through block on a private copy. New
                    # register or spill facts mean the two paths would differ,
                    # so such producers remain rejected. Invalidations and
                    # unknown stores are safe to apply to both paths later.
                    saved_known,saved_spills,saved_slots_valid=known,spills,slots_valid
                    known=known.copy();spills=spills.copy()
                    before_known,before_spills=known.copy(),spills.copy()
                    produced_registers={};produced_spills={}
                    try:
                        transfer(skipped_op,va+j*4)
                        produced_registers={str(reg):value for reg,value in known.items()
                            if value is not None and before_known.get(reg)!=value}
                        produced_spills={str(address):value for address,value in spills.items()
                            if before_spills.get(address)!=value}
                    finally:
                        known,spills,slots_valid=saved_known,saved_spills,saved_slots_valid
                    if produced_registers or produced_spills:
                        return fail("branch_skips_provenance_producer",skip_index=j,skip_word=f"{skipped:08x}",
                            created_registers=produced_registers,created_spills=produced_spills)
            transfer(op,pc)
        ops.append(op)
        if op[0] in TERMINALS and i!=len(words)-1:return fail("early_terminal")
    if not sites:return fail("no_indirect_site")
    if ops[-1][0] not in TERMINALS:return fail("nonterminal_body")
    depth=1+max(available[t]["depth"] for t in targets)
    cyclic=any(available[t]["contains_internal_loop"] for t in targets)
    bound=calls.BUDGET if cyclic else len(ops)+sum(available[o[3]]["expanded_instruction_bound"] for o in ops if o[0] in CALLS)
    if depth>calls.DEPTH or bound>calls.BUDGET:return fail("expanded_depth_or_budget")
    return dict(ops=ops,targets=sorted(targets),depth=depth,expanded_instruction_bound=bound,
        contains_internal_loop=cyclic,contains_fp=any(o[0].startswith("fp_") for o in ops) or any(available[t]["contains_fp"] for t in targets),
        indirect_bindings=[used[a] for a in sorted(used)],indirect_sites=sites),None

def generate(elf,leaf,previous,virtual,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("ELF SHA-256 mismatch")
    image=Image(data)
    text,symbols=lift.read_elf(data)
    sections=elf_sections(data)
    executable_sections=[section for section in sections if section["type"]==1 and section["flags"]&4 and section["size"]]
    section_inventory=[{k:section[k] for k in ("name","type","flags","addr","offset","size","entsize")}
        for section in sections if section["flags"]&4 or section["name"] in
        (".eh_frame",".eh_frame_hdr",".ARM.exidx",".symtab",".dynsym")]
    available,_,_=calls.collect(data,leaf,previous)
    slots=slots_for(image,set(symbols))
    prior=set()
    for artifact in (leaf,previous,virtual):
        report=json.loads((artifact/"coverage.json").read_text())
        rows=json.loads((artifact/"manifest.json").read_text())
        assert report["elf_sha256"]==lift.SHA and len(rows)==report["lifted"]
        prior.update(r["va"] for r in rows)
    rejected=collections.Counter();pending={};ordered=sorted(symbols);indirect_roots=0
    diagnostics=[]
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
        diagnostic={}
        row,reason=decode_root(va,words,slots,available,diagnostic)
        if reason:
            target_va=diagnostic.get("target_va")
            binding=diagnostic.get("binding")
            if target_va is None and isinstance(binding,dict):
                target_va=binding.get("target_va")
            if target_va is not None:
                diagnostic.update(target_context(data,text,symbols,target_va,executable_sections))
                diagnostic["target_is_exact_symbol_start"]=target_va in symbols
                diagnostic["target_symbols"]=[dict(size=symbol_size,name=name)
                    for symbol_size,name in sorted(symbols.get(target_va,[]))]
            rejected[reason]+=1
            diagnostics.append(dict(va=va,size=size,aliases=sorted({n for _,n in symbols[va]}),
                original_words_sha256=hashlib.sha256(data[off:off+size]).hexdigest(),**diagnostic))
            continue
        row.update(va=va,size=size,words=[f"{w:08x}" for w in words],aliases=sorted({n for _,n in symbols[va]}),kind="text")
        pending[va]=row
    print(json.dumps(dict(exact_relocation_slots=len(slots),indirect_roots=indirect_roots,
        structurally_closed_roots=len(pending),rejected=dict(rejected)),indent=2),flush=True)
    # Frozen direct-only dependency closure. No newly bound root may be a
    # dependency of another new root during this pass.
    available.update(pending)
    out.mkdir(parents=True,exist_ok=False)
    assert len(diagnostics)==sum(rejected.values())
    (out/"rejection-sites.json").write_text(json.dumps(diagnostics,indent=2)+"\n")
    accepted=[];skips=collections.Counter()
    with (out/"indirect-fixtures.txt").open("w") as f:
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
        (out/"empty-candidate-report.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,
            exact_relocation_slots=len(slots),indirect_roots=indirect_roots,structurally_closed_roots=len(pending),
            rejected=dict(rejected),skipped=dict(skips),section_inventory=section_inventory),indent=2))
        print("No complete relocation-backed indirect roots; diagnostic artifact only.")
        return
    needed=calls.write_cpp(out,available,accepted)
    rows=[available[a] for a in accepted]
    (out/"manifest.json").write_text(json.dumps(rows,indent=2)+"\n")
    (out/"native-oracle-functions.json").write_text(json.dumps([dict(va=a,native_cases_passed=2) for a in accepted])+"\n")
    report=dict(elf_sha256=lift.SHA,exact_relocation_slots=len(slots),indirect_roots=indirect_roots,
        structurally_closed_roots=len(pending),lifted=len(rows),lifted_instruction_bytes=sum(r["size"] for r in rows),
        closure_functions=needed,native_cases_passed=2*len(rows),guarded_fp_roots=sum(r["contains_fp"] for r in rows),
        indirect_sites=sum(r["indirect_sites"] for r in rows),rejected=dict(rejected),skipped_candidates=dict(skips),
        classification="conditional_original_relocation_binding_candidate_until_compiled_native_replay")
    (out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

def self_test():
    sample=struct.pack("<II",0xd503201f,lift.RET)
    context=target_context(sample,(0,0,0,0x2000,0,8),{0x1ffc:[(12,"owner")]},0x2004,
        [dict(name=".text",type=1,flags=4,addr=0x2000,offset=0,size=8)])
    assert context["target_in_text_section"]
    assert context["target_containing_symbols"]==[dict(start_va=0x1ffc,size=12,offset=8,name="owner")]
    assert context["target_first_words"]==[f"{lift.RET:08x}"]
    assert context["target_first_classes"]==["return"]
    slots={0x1008:dict(slot_va=0x1008,target_va=0x2000)}
    target=dict(depth=0,expanded_instruction_bound=1,contains_internal_loop=False,contains_fp=False)
    # adrp x8, 0x1000; ldr x8,[x8,#8]; br x8
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # LDAXR x8,[x8] after ADD x8,x8,#8 reads the exact relocation slot.
    row,reason=decode_root(0x1000,[0x90000008,0x91002108,0xc85ffd08,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][2][0]=="acquireload"
    assert row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # An unrelated MRS destination must not destroy the relocation proof in x8.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0xd53bd049,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][2]==("sysread",9,33,0,64)
    assert row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    assert decode_root(0x1000,[0x90000008,0xf9400508,0xd2800008,0xd61f0100],slots,{0x2000:target})[1]=="unproven_indirect_register"
    assert decode_root(0x1000,[0x90000008,0xf9400508,0xd61f0100],{}, {0x2000:target})[1]=="unproven_indirect_register"
    # TBZ x0,#0,+8 skips a NOP on one input; x8's relocation proof survives.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd503201f,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][2][0]=="testbranch"
    assert row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # A skipped MOVZ can create a value on only one path, so reject it.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd2800029,0xd61f0100],slots,{0x2000:target})
    assert reason=="branch_skips_provenance_producer"
    # An ADD with unknown inputs only invalidates x9; it cannot establish provenance.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0x8b0b0149,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # Storing the proven relocation pointer to a stack spill creates path-specific provenance.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xf90003e8,0xd61f0100],slots,{0x2000:target})
    assert reason=="branch_skips_provenance_producer"

    # Exact original encoding fixtures: flag-only compare must not
    # invalidate x8, flag-setting writes to x8 must. Stack spill/reload
    # retains an exact 64-bit pointer only while its byte range is intact.
    prefix=[0x90000008,0xf9400508]
    suffix=[0xd61f0100]
    assert decode_root(0x1000,prefix+[0xf100001f,0x1e202800]+suffix,slots,{0x2000:target})[1] is None
    assert decode_root(0x1000,prefix+[0xf1000108]+suffix,slots,{0x2000:target})[1]=="unproven_indirect_register"
    assert decode_root(0x1000,prefix+[0xd10043ff,0xf90007e8,0xd2800008,0xf94007e8,0x910043ff]+suffix,slots,{0x2000:target})[1] is None
    assert decode_root(0x1000,prefix+[0xd10043ff,0xf90007e8,0xb9000fff,0xf94007e8,0x910043ff]+suffix,slots,{0x2000:target})[1]=="unproven_indirect_register"
    d={}
    assert decode_root(0x1000,prefix+suffix,slots,{},d)[1]=="indirect_target_not_closed"
    assert d["instruction_va"]==0x1008 and d["word"]=="d61f0100" and d["binding"]==slots[0x1008]

if __name__=="__main__":
    self_test()
    p=argparse.ArgumentParser()
    for arg in ("elf","leaf","previous","virtual","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    a=p.parse_args()
    generate(a.elf,a.leaf,a.previous,a.virtual,a.out)
