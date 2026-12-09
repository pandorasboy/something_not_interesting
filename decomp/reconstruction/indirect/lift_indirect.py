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

# FDE-bounded dependency roots use the same 2,048-instruction execution budget.
# Their exact unwind extent may exceed the dynamic-symbol scanner's 1,024-byte cap.
FDE_MAX_EXTENT=calls.BUDGET*4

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
        end=names.index(b"\0",section[0])
        name=names[section[0]:end].decode("utf-8",errors="replace")
        result.append(dict(name=name,type=section[1],flags=section[2],addr=section[3],
            offset=section[4],size=section[5],entsize=section[9]))
    return result

def read_uleb(data,offset,end):
    value=0;shift=0
    while offset<end and shift<=63:
        byte=data[offset];offset+=1
        value|=(byte&127)<<shift
        if not byte&128:return value,offset
        shift+=7
    return None,offset

def read_sleb(data,offset,end):
    value=0;shift=0
    while offset<end and shift<=63:
        byte=data[offset];offset+=1
        value|=(byte&127)<<shift
        shift+=7
        if not byte&128:
            if byte&64:value-=1<<shift
            return value,offset
    return None,offset

def read_eh_value(data,offset,end,encoding,section_va,relative):
    start=offset;fmt=encoding&15
    if fmt in (2,3,4,10,11,12):
        width={2:2,3:4,4:8,10:2,11:4,12:8}[fmt]
        if offset+width>end:return None,offset
        value=int.from_bytes(data[offset:offset+width],"little",signed=fmt in (10,11,12))
        offset+=width
    elif fmt==1:
        value,offset=read_uleb(data,offset,end)
    elif fmt==9:
        value,offset=read_sleb(data,offset,end)
    elif fmt==0:
        width=8
        if offset+width>end:return None,offset
        value=int.from_bytes(data[offset:offset+width],"little")
        offset+=width
    else:return None,offset
    if value is None:return None,offset
    application=encoding&0x70
    if relative and application==0x10:value+=section_va+start
    elif relative and application not in (0,0x10):return None,offset
    if encoding&0x80:return None,offset
    return value,offset

def eh_frame_ranges(data,sections):
    section=next((s for s in sections if s["name"]==".eh_frame"),None)
    stats=dict(entries=0,cie_records=0,fde_records=0,decoded_fdes=0,
        unsupported_cies=0,unsupported_fdes=0,malformed_entries=0)
    if section is None:return [],stats
    payload=data[section["offset"]:section["offset"]+section["size"]]
    cies={};ranges=[];offset=0
    while offset+4<=len(payload):
        entry_start=offset
        length=struct.unpack_from("<I",payload,offset)[0]
        if length==0:
            offset+=4
            continue
        if length==0xffffffff:
            if offset+12>len(payload):
                stats["malformed_entries"]+=1;break
            length=struct.unpack_from("<Q",payload,offset+4)[0]
            header_size=12;id_size=8
        else:
            header_size=4;id_size=4
        end=entry_start+header_size+length
        id_offset=entry_start+header_size
        if end>len(payload) or id_offset+id_size>end:
            stats["malformed_entries"]+=1;break
        stats["entries"]+=1
        identifier=int.from_bytes(payload[id_offset:id_offset+id_size],"little")
        if identifier==0:
            stats["cie_records"]+=1
            cursor=id_offset+id_size
            try:
                version=payload[cursor];cursor+=1
                aug_end=payload.index(b"\0",cursor,end)
                augmentation=payload[cursor:aug_end].decode("ascii",errors="strict")
                cursor=aug_end+1
                if version==4:
                    if cursor+2>end:raise ValueError("short version-4 CIE")
                    address_size,segment_size=payload[cursor:cursor+2]
                    cursor+=2
                    if address_size!=8 or segment_size!=0:raise ValueError("unsupported CIE address size")
                code_align,cursor=read_uleb(payload,cursor,end)
                data_align,cursor=read_sleb(payload,cursor,end)
                if code_align is None or data_align is None:raise ValueError("invalid CIE alignment")
                if version==1:
                    if cursor>=end:raise ValueError("short CIE return register")
                    cursor+=1
                else:
                    return_register,cursor=read_uleb(payload,cursor,end)
                    if return_register is None:raise ValueError("invalid CIE return register")
                encoding=0
                if augmentation.startswith("z"):
                    aug_length,cursor=read_uleb(payload,cursor,end)
                    if aug_length is None or cursor+aug_length>end:raise ValueError("invalid CIE augmentation length")
                    aug_end=cursor+aug_length
                    for marker in augmentation[1:]:
                        if marker=="R":
                            if cursor>=aug_end:raise ValueError("missing FDE pointer encoding")
                            encoding=payload[cursor];cursor+=1
                        elif marker=="L":
                            if cursor>=aug_end:raise ValueError("missing LSDA encoding")
                            cursor+=1
                        elif marker=="P":
                            if cursor>=aug_end:raise ValueError("missing personality encoding")
                            personality_encoding=payload[cursor];cursor+=1
                            personality,cursor=read_eh_value(payload,cursor,aug_end,personality_encoding,section["addr"],True)
                        elif marker=="S":
                            pass
                        else:raise ValueError("unsupported CIE augmentation")
                    cursor=aug_end
                elif augmentation.startswith("eh"):
                    cursor+=8
                elif augmentation:
                    raise ValueError("unsupported legacy CIE augmentation")
                cies[entry_start]=dict(encoding=encoding,augmentation=augmentation)
            except (IndexError,UnicodeError,ValueError,struct.error):
                stats["unsupported_cies"]+=1
        else:
            stats["fde_records"]+=1
            cie_offset=id_offset-identifier
            cie=cies.get(cie_offset)
            if cie is None:
                stats["unsupported_fdes"]+=1
            else:
                cursor=id_offset+id_size
                start,cursor=read_eh_value(payload,cursor,end,cie["encoding"],section["addr"],True)
                size,cursor=read_eh_value(payload,cursor,end,cie["encoding"]&15,section["addr"],False)
                if start is None or size is None or size<=0:
                    stats["unsupported_fdes"]+=1
                else:
                    if cie["augmentation"].startswith("z"):
                        aug_length,cursor=read_uleb(payload,cursor,end)
                        if aug_length is None or cursor+aug_length>end:
                            stats["unsupported_fdes"]+=1
                            offset=end
                            continue
                    ranges.append(dict(start_va=start,size=size,cie_offset=cie_offset,
                        pointer_encoding=cie["encoding"],augmentation=cie["augmentation"]))
                    stats["decoded_fdes"]+=1
        offset=end
    return ranges,stats

def plt_context(image,sections,target):
    for section in sections:
        if section["name"] not in (".plt",".plt.sec") or not (
            section["addr"]<=target and target+16<=section["addr"]+section["size"]):
            continue
        off=section["offset"]+target-section["addr"]
        words=list(struct.unpack_from("<IIII",image.data,off))
        result=dict(section=section["name"],entry_offset=target-section["addr"],
            words=[f"{word:08x}" for word in words],recognized_stub=False)
        if words[3]!=0xd61f0220:return result
        a,b,c=(lift.decode(word) for word in words[:3])
        if not (a and b and c and a[:3]==("pcaddr",16,0) and a[4:]==(64,True)
                and b[:3]==("load",17,16) and b[4:]==(64,)
                and c==("add",16,16,b[3],64)):
            return result
        slot=(target&~4095)+a[3]+b[3]
        relocs=image.reloc_by_offset.get(slot,[])
        result.update(recognized_stub=True,got_slot=slot,relocation_count=len(relocs),
            relocations=[])
        for rel in relocs:
            symbol=image.symbols[rel.symbol] if rel.symbol<len(image.symbols) else None
            result["relocations"].append(dict(kind=rel.kind,addend=rel.addend,encoding=rel.encoding,
                symbol_index=rel.symbol,symbol_name=symbol["name"] if symbol else None,
                symbol_info=symbol["info"] if symbol else None,
                symbol_binding=(symbol["info"]>>4) if symbol else None,
                symbol_type=(symbol["info"]&15) if symbol else None,
                symbol_section=symbol["section"] if symbol else None,
                symbol_value=symbol["va"] if symbol else None,
                symbol_size=symbol["size"] if symbol else None,
                symbol_defined=bool(symbol and symbol["section"] not in (0,0xfff1,0xfff2))))
        return result
    return None

def target_context(data,text,symbols,target,sections,image,fde_ranges):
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
    matching_fdes=[dict(start_va=fde["start_va"],size=fde["size"],offset=target-fde["start_va"],
        exact_start=target==fde["start_va"],augmentation=fde["augmentation"],
        pointer_encoding=fde["pointer_encoding"]) for fde in fde_ranges if in_text
        and fde["start_va"]<=target<fde["start_va"]+fde["size"]]
    return dict(target_in_text_section=in_text,
        target_executable_sections=section_context,
        target_containing_symbols=sorted(containing,key=lambda x:(x["start_va"],x["size"],x["name"])),
        target_eh_frame_ranges=matching_fdes,
        target_eh_frame_exact_start=any(fde["exact_start"] for fde in matching_fdes),
        target_plt_binding=plt_context(image,sections,target),
        target_first_words=first_words,target_first_classes=first_classes)

def decode_root(va,words,slots,available,diagnostic=None,allow_unclosed=False,symbol_starts=None):
    known={31:("number",0),32:("stack",0)}
    spills={}
    ops=[];used={};targets=set();sites=0;computed_indirect_targets=[]
    symbol_starts=set(symbol_starts or ())|set(available)
    slots_valid=True
    pending_merges=collections.defaultdict(list)
    def fail(reason,**details):
        if diagnostic is not None:
            first=max(0,len(ops)-10)
            history=[dict(instruction_va=va+j*4,word=f"{words[j]:08x}",op=list(ops[j]))
                for j in range(first,len(ops))]
            diagnostic.update(reason=reason,instruction_va=pc,word=f"{w:08x}",
                known_registers={str(k):v for k,v in sorted(known.items())},
                provenance_trace=history,**details)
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
        # The callee may clobber GP registers and stack spills. Exact
        # relocation slots used by this root are separately protected by
        # native_case: every bound byte must be read and no bound byte written.
        known.clear();known[31]=("number",0);spills.clear()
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
        elif kind in ("regop","flagreg"):
            name,shift_kind,amount=extra
            left=known.get(rn);right=known.get(imm)
            shifted=(lift.shift_value(right[1],width,shift_kind,amount)
                if right and right[0]=="number" else None)
            if left and left[0]=="number" and shifted is not None:
                setreg(rd,("number",lift.logic(name,left[1],shifted)&((1<<width)-1)))
            elif width==64 and name in ("add","sub") and left and left[0] in ("image","stack") and shifted is not None:
                delta=lift.sign_value(shifted,width)
                setreg(rd,shift(left,delta if name=="add" else -delta,width))
            else:setreg(rd,None)
        elif kind=="extended":
            name,flags,option,amount=extra
            base=known.get(rn);other=known.get(imm)
            if name in ("add","sub") and other and other[0]=="number":
                raw=lift.extended(other[1],option,amount)
                delta=lift.sign_value(raw,64) if option&4 else raw
                if base and base[0]=="number":
                    result=lift.logic(name,base[1],delta)&((1<<width)-1)
                    setreg(rd,("number",result))
                elif width==64 and base and base[0] in ("image","stack"):
                    setreg(rd,shift(base,delta if name=="add" else -delta,width))
                else:setreg(rd,None)
            else:setreg(rd,None)
        elif kind=="flagimm":
            name=extra[0];base=known.get(rn)
            if base and base[0]=="number":
                setreg(rd,("number",lift.logic(name,base[1],imm)&((1<<width)-1)))
            elif width==64 and name in ("add","sub") and base and base[0] in ("image","stack"):
                setreg(rd,shift(base,imm if name=="add" else -imm,width))
            else:setreg(rd,None)
        elif kind=="select":
            if extra[1]==0 and known.get(rn)==known.get(imm):
                setreg(rd,known.get(rn))
            else:setreg(rd,None)
        elif kind=="madd":
            left=known.get(rn);right=known.get(imm);acc=known.get(extra[0])
            if acc is not None and ((left and left[0]=="number" and left[1]==0)
                    or (right and right[0]=="number" and right[1]==0)):
                setreg(rd,acc)
            elif left and right and acc and left[0]==right[0]==acc[0]=="number":
                product=left[1]*right[1]
                result=acc[1]+(-product if extra[1] else product)
                setreg(rd,("number",result&((1<<width)-1)))
            else:setreg(rd,None)
        elif kind=="acquireload":memory("load",rd,rn,imm,extra[0])
        elif kind=="exclusive_store":
            store(known.get(rn),0,width,known.get(imm))
            setreg(rd,None)
        elif kind=="clear_exclusive":pass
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
        incoming=pending_merges.pop(i,[])
        if incoming:
            states=[(known,spills,slots_valid)]+incoming
            first_known,first_spills,_=states[0]
            known={reg:value for reg,value in first_known.items()
                if all(state[0].get(reg)==value for state in states[1:])}
            spills={address:value for address,value in first_spills.items()
                if all(state[1].get(address)==value for state in states[1:])}
            slots_valid=all(state[2] for state in states)
        key=w&0xfffffc1f
        if key in (0xd61f0000,0xd63f0000):
            reg=(w>>5)&31
            value=known.get(reg)
            if reg>=30 or value is None:return fail("unproven_indirect_register",register=reg)
            slot=None
            if value[0]=="slot":
                slot=slots[value[1]];target=slot["target_va"]
            elif value[0]=="image" and value[1] in symbol_starts:
                target=value[1]
                computed_indirect_targets.append(dict(instruction_va=pc,register=reg,
                    target_va=target,source="pc_relative_exact_function_entry"))
            else:return fail("unproven_indirect_register",register=reg,provenance=value)
            if target not in available and not allow_unclosed:
                return fail("indirect_target_not_closed",register=reg,target_va=target,binding=slot)
            op=("indirect_call" if key==0xd63f0000 else "indirect_tail",reg,0,target,64)
            if slot is not None:used[value[1]]=slot
            targets.add(target);sites+=1;after_call()
        elif w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            inside=va<=target<va+len(words)*4
            if w&0xfc000000==0x14000000 and inside:
                op=lift.decode(w)
                if op is None:return fail("unsupported_word")
            else:
                if w&0xfc000000==0x94000000 and inside:return fail("internal_branch_or_call",target_va=target)
                if target not in available and not allow_unclosed:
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
                # Record the taken-edge state and merge it with the linear
                # fall-through state when the target instruction is reached.
                # Only facts identical on every incoming path survive.
                target_index=i+imm
                if target_index<=i or target_index>=len(words):
                    return fail("nonlinear_root",target_index=target_index)
                pending_merges[target_index].append((known.copy(),spills.copy(),slots_valid))
            transfer(op,pc)
        ops.append(op)
        if op[0] in TERMINALS and i!=len(words)-1:return fail("early_terminal")
    if not sites:return fail("no_indirect_site")
    if ops[-1][0] not in TERMINALS:return fail("nonterminal_body")
    if any(target not in available for target in targets):
        if not allow_unclosed:return fail("target_not_closed")
        depth=0;cyclic=lift.has_back_edge(ops);bound=calls.BUDGET if cyclic else len(ops)
        contains_fp=any(o[0].startswith("fp_") for o in ops)
    else:
        depth=1+max(available[t]["depth"] for t in targets)
        cyclic=any(available[t]["contains_internal_loop"] for t in targets)
        bound=calls.BUDGET if cyclic else len(ops)+sum(
            available[o[3]]["expanded_instruction_bound"] for o in ops if o[0] in CALLS)
        if depth>calls.DEPTH or bound>calls.BUDGET:return fail("expanded_depth_or_budget")
        contains_fp=any(o[0].startswith("fp_") for o in ops) or any(
            available[t]["contains_fp"] for t in targets)
    return dict(ops=ops,targets=sorted(targets),depth=depth,expanded_instruction_bound=bound,
        contains_internal_loop=cyclic,contains_fp=contains_fp,
        indirect_bindings=[used[a] for a in sorted(used)],indirect_sites=sites,
        computed_indirect_targets=computed_indirect_targets),None

def scan_indirect_roots(data,text,symbols,slots,available,prior,executable_sections,image,fde_ranges):
    rejected=collections.Counter();pending={};diagnostics=[];indirect_roots=0
    direct_refs=collections.defaultdict(lambda:dict(references=0,control_flow={},sites=[]))
    indirect_refs=collections.defaultdict(lambda:dict(references=0,control_flow={},sites=[]))
    symbol_starts=set(symbols)|{fde["start_va"] for fde in fde_ranges}
    ordered=sorted(symbols)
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
        for index,word in enumerate(words):
            if word&0xfc000000 not in (0x94000000,0x14000000):continue
            target=va+index*4+4*lift.sign_value(word&0x3ffffff,26)
            if va<=target<va+size:continue
            flow="bl" if word&0xfc000000==0x94000000 else "b"
            item=direct_refs[target]
            item["references"]+=1
            item["control_flow"][flow]=item["control_flow"].get(flow,0)+1
            if len(item["sites"])<8:
                item["sites"].append(dict(root_va=va,instruction_va=va+index*4,
                    control_flow=flow,word=f"{word:08x}"))
        indirect_roots+=1
        diagnostic={}
        row,reason=decode_root(va,words,slots,available,diagnostic,symbol_starts=symbol_starts)
        if reason:
            target_va=diagnostic.get("target_va")
            binding=diagnostic.get("binding")
            if target_va is None and isinstance(binding,dict):
                target_va=binding.get("target_va")
            if target_va is not None:
                diagnostic["target_va"]=target_va
                diagnostic.update(target_context(data,text,symbols,target_va,executable_sections,image,fde_ranges))
                diagnostic["target_is_exact_symbol_start"]=target_va in symbols
                diagnostic["target_symbols"]=[dict(size=symbol_size,name=name)
                    for symbol_size,name in sorted(symbols.get(target_va,[]))]
                if target_va in symbol_starts and target_va not in available:
                    item=indirect_refs[target_va]
                    item["references"]+=1
                    item["control_flow"]["indirect"] = item["control_flow"].get("indirect",0)+1
                    if len(item["sites"])<8:
                        item["sites"].append(dict(root_va=va,instruction_va=diagnostic.get("instruction_va"),
                            control_flow="indirect",register=diagnostic.get("register"),
                            word=diagnostic.get("word")))
            rejected[reason]+=1
            diagnostics.append(dict(va=va,size=size,aliases=sorted({n for _,n in symbols[va]}),
                original_words_sha256=hashlib.sha256(data[off:off+size]).hexdigest(),**diagnostic))
            continue
        row.update(va=va,size=size,words=[f"{w:08x}" for w in words],
            aliases=sorted({n for _,n in symbols[va]}),kind="text")
        pending[va]=row
    direct_target_inventory=[]
    for va,item in sorted(direct_refs.items()):
        context=plt_context(image,executable_sections,va)
        if context is not None:
            for relocation in context["relocations"]:
                relocation["target_function_available"]=relocation["symbol_value"] in available
                relocation["target_function_prior"]=relocation["symbol_value"] in prior
        direct_target_inventory.append(dict(target_va=va,target_available=va in available,
            target_in_text_section=text[3]<=va<text[3]+text[5],
            plt_binding=context,**item))
    indirect_target_inventory=[]
    for va,item in sorted(indirect_refs.items()):
        context=plt_context(image,executable_sections,va)
        indirect_target_inventory.append(dict(target_va=va,target_available=va in available,
            target_in_text_section=text[3]<=va<text[3]+text[5],
            target_source="indirect_computed_or_relocation",plt_binding=context,**item))
    return dict(indirect_roots=indirect_roots,pending=pending,
        rejected=dict(rejected),diagnostics=diagnostics,direct_target_inventory=direct_target_inventory,
        indirect_target_inventory=indirect_target_inventory)

def static_image_accesses(va,row,image):
    registers={};accesses=[];immutable_loads=[];data_bindings={}
    memory_kinds=("load","loads","acquireload","loadpair","store","storepair",
        "exclusive_store","writeback","pairwriteback","indexed")
    def record(address,size,pc,mode,register=None,next_base_use=False):
        classification=image.classify(address,size)
        relocations=image.reloc_by_offset.get(address,[])
        relocs=[]
        for relocation in relocations:
            symbol=image.symbols[relocation.symbol] if relocation.symbol<len(image.symbols) else None
            relocs.append(dict(kind=relocation.kind,addend=relocation.addend,encoding=relocation.encoding,
                symbol_name=symbol["name"] if symbol else None,
                symbol_value=symbol["va"] if symbol else None,
                symbol_size=symbol["size"] if symbol else None,
                symbol_section=symbol["section"] if symbol else None,
                symbol_type=(symbol["info"]&15) if symbol else None))
        accesses.append(dict(instruction_va=pc,address=address,size=size,mode=mode,
            classification=classification,relocations=relocs))
        data=image.immutable(address,size) if mode=="read" else None
        if data is not None:
            immutable_loads.append(dict(target_va=address,size=size))
            if register is not None:
                value=int.from_bytes(data,"little")
                registers[register]=("address" if size==8 and value<1<<48 else "number",value)
            return
        if mode=="read" and register is not None and len(relocations)==1:
            relocation=relocations[0]
            symbol=image.symbols[relocation.symbol] if relocation.symbol<len(image.symbols) else None
            if relocation.kind==1027 and relocation.symbol==0:
                target_va=relocation.addend
                symbol_defined=True
                symbol_type=None
                symbol_name=None
            elif relocation.kind in (257,1025) and symbol is not None and symbol["section"] not in (0,0xfff1,0xfff2):
                target_va=symbol["va"]+relocation.addend
                symbol_defined=True
                symbol_type=symbol["info"]&15
                symbol_name=symbol["name"]
            else:
                target_va=None
                symbol_defined=False
                symbol_type=None
                symbol_name=None
            if symbol_defined and target_va and symbol_type!=2:
                data_bindings[address]=dict(slot_va=address,target_va=target_va,
                    source="exact_elf_data_relocation",symbol_name=symbol_name)
                registers[register]=("address",target_va)
                return
        if mode=="read" and register is not None and size==8:
            symbols_at=[symbol for symbol in image.symbols_by_va.get(address,[])
                if symbol["size"]==8 and symbol["section"] not in (0,0xfff1,0xfff2)
                and (symbol["info"]&15)!=2]
            names={symbol["name"] for symbol in symbols_at}
            pointer_name=any(name.startswith("g_p") or "s_instance" in name for name in names)
            if len(names)==1 and (pointer_name or next_base_use):
                synthetic_va=0x70000000+((address&0x0fffffff)*16)
                data_bindings[address]=dict(slot_va=address,target_va=synthetic_va,
                    source="controlled_synthetic_global_pointer",symbol_name=next(iter(names)))
                registers[register]=("address",synthetic_va)
                return
        if register is not None:registers.pop(register,None)
    for index,op in enumerate(row["ops"]):
        pc=va+index*4
        kind,rd,rn,imm,width,*extra=op
        next_op=row["ops"][index+1] if index+1<len(row["ops"]) else None
        next_base_use=bool(next_op and next_op[0] in memory_kinds and next_op[2]==rd)
        if kind=="pcaddr":
            registers[rd]=("address",((pc&~4095) if extra[0] else pc)+imm)
        elif kind=="const":
            registers[rd]=("number",imm)
        elif kind=="move":
            value=registers.get(rn)
            if value is None:registers.pop(rd,None)
            else:registers[rd]=value if width==64 else ("number",value[1]&((1<<width)-1))
        elif kind in ("add","sub"):
            value=registers.get(rn)
            if value is None:registers.pop(rd,None)
            elif value[0] in ("address","number"):
                registers[rd]=(value[0],(value[1]+(imm if kind=="add" else -imm))&((1<<width)-1))
            else:registers.pop(rd,None)
        elif kind=="keep":
            value=registers.get(rd)
            if value and value[0]=="number":
                registers[rd]=("number",((value[1]&~(65535<<extra[0]))|imm)&((1<<width)-1))
            else:registers.pop(rd,None)
        elif kind in ("load","loads","acquireload","pcload"):
            if kind=="pcload":
                address=pc+imm;size=width//8
            else:
                base=registers.get(rn)
                if base is None or base[0] not in ("address","number"):
                    registers.pop(rd,None);continue
                address=base[1]+imm
                size=(extra[0]//8 if kind=="acquireload" else extra[0]//8 if kind=="loads" else width//8)
            record(address,size,pc,"read",rd,next_base_use)
        elif kind=="loadpair":
            base=registers.get(rn)
            if base is None or base[0] not in ("address","number"):
                registers.pop(rd,None);registers.pop(extra[0],None);continue
            address=base[1]+imm;size=width//8
            record(address,size,pc,"read",rd,next_base_use)
            record(address+size,size,pc,"read",extra[0],False)
        elif kind in ("store","storepair","exclusive_store"):
            base=registers.get(rn)
            if base is not None and base[0] in ("address","number"):
                address=base[1]+(0 if kind=="exclusive_store" else imm);size=width//8
                record(address,size,pc,"write")
                if kind=="storepair":record(address+size,size,pc,"write")
            if kind=="exclusive_store":registers.pop(rd,None)
        elif kind in ("writeback","pairwriteback"):
            if kind=="writeback":mode,pre=extra;rt2=None
            else:rt2,mode,pre=extra
            base=registers.get(rn)
            if base is not None and base[0] in ("address","number"):
                address=base[1]+(imm if pre else 0);size=width//8
                if mode in ("load","loadpair"):
                    record(address,size,pc,"read",rd,next_base_use)
                    if rt2 is not None:record(address+size,size,pc,"read",rt2,False)
                else:
                    record(address,size,pc,"write")
                    if rt2 is not None:record(address+size,size,pc,"write")
            if base is not None and base[0] in ("address","number"):
                registers[rn]=(base[0],base[1]+imm)
        elif kind=="sysread":
            registers[rd]=None
        elif kind in GP_WRITES or kind=="regop":
            registers.pop(rd,None)
        elif kind in TERMINALS or kind in lift.BRANCHES or kind in SIMD_ONLY or kind in ("nop","clear_exclusive"):
            pass
        else:
            if rd<=30:registers.pop(rd,None)
    return accesses,immutable_loads,[data_bindings[key] for key in sorted(data_bindings)]

def discover_fde_targets(data,text,symbols,fde_ranges,direct_target_inventory,base_available,prior,image):
    targets=sorted({record["target_va"] for record in direct_target_inventory
        if text[3]<=record["target_va"]<text[3]+text[5]})
    target_references={record["target_va"]:record for record in direct_target_inventory}
    by_start=collections.defaultdict(list)
    for fde in fde_ranges:by_start[fde["start_va"]].append(fde)
    symbol_ranges=[(start,start+size,name) for start,entries in symbols.items()
        for size,name in entries if size>0]
    records=[];pending={};rejected=collections.Counter()
    for va in targets:
        record=dict(va=va,status="rejected",references=target_references[va]["references"],
            control_flow=target_references[va]["control_flow"],sites=target_references[va]["sites"])
        if va in base_available:
            record["reason"]="already_available"
            rejected[record["reason"]]+=1;records.append(record);continue
        record["was_prior_candidate"]=va in prior
        matches=by_start.get(va,[])
        extents={(fde["size"],fde["pointer_encoding"],fde["augmentation"]) for fde in matches}
        if not matches:
            record["reason"]="no_exact_fde_start"
            rejected[record["reason"]]+=1;records.append(record);continue
        if len(extents)!=1:
            record["reason"]="ambiguous_fde_extent"
            rejected[record["reason"]]+=1;records.append(record);continue
        size,encoding,augmentation=next(iter(extents))
        record.update(size=size,pointer_encoding=encoding,augmentation=augmentation,fde_records=len(matches))
        if size<=0 or size>FDE_MAX_EXTENT:
            record["reason"]="fde_extent_over_limit"
            rejected[record["reason"]]+=1;records.append(record);continue
        if va%4 or size%4 or not(text[3]<=va and va+size<=text[3]+text[5]):
            record["reason"]="invalid_fde_code_extent"
            rejected[record["reason"]]+=1;records.append(record);continue
        symbol_owners=[dict(start_va=start,size=end-start,name=name) for start,end,name in symbol_ranges
            if start<va+size and va<end]
        if symbol_owners:
            record["reason"]="fde_overlaps_dynamic_symbol"
            record["symbol_owners"]=symbol_owners
            rejected[record["reason"]]+=1;records.append(record);continue
        other_ranges={(fde["start_va"],fde["size"]) for fde in fde_ranges
            if fde["start_va"]<va+size and va<fde["start_va"]+fde["size"]
            and (fde["start_va"],fde["size"])!=(va,size)}
        if other_ranges:
            record["reason"]="overlapping_fde_range"
            record["overlapping_ranges"]=[dict(start_va=start,size=extent) for start,extent in sorted(other_ranges)]
            rejected[record["reason"]]+=1;records.append(record);continue
        off=text[4]+va-text[3]
        words=struct.unpack_from("<"+"I"*(size//4),data,off)
        decoded,reason=calls.decode_extent(va,words)
        record["words_sha256"]=hashlib.sha256(data[off:off+size]).hexdigest()
        record["words"]=[f"{word:08x}" for word in words]
        if reason:
            record["reason"]="decode_"+reason
            rejected[record["reason"]]+=1;records.append(record);continue
        ops,dependencies=decoded
        row=dict(va=va,size=size,words=record["words"],aliases=[],ops=ops,targets=sorted(dependencies),
            kind="eh_frame",contains_fp=any(op[0].startswith("fp_") for op in ops))
        _,immutable_loads,data_bindings=static_image_accesses(va,row,image)
        if data_bindings:row["data_bindings"]=data_bindings
        if immutable_loads:row["immutable_loads"]=immutable_loads
        pending[va]=row
        record.update(status="decoded",reason=None,targets=sorted(dependencies))
        records.append(record)
    closed={};order=[]
    while True:
        ready=[va for va,row in pending.items()
            if all(target in base_available or target in closed for target in row["targets"])]
        if not ready:break
        for va in sorted(ready):
            row=pending.pop(va);dependencies=row["targets"]
            if dependencies:
                graph={**base_available,**closed}
                depth=1+max(graph[target]["depth"] for target in dependencies)
                cyclic=lift.has_back_edge(row["ops"]) or any(
                    graph[target]["contains_internal_loop"] for target in dependencies)
                bound=calls.BUDGET if cyclic else len(row["ops"])+sum(
                    graph[op[3]]["expanded_instruction_bound"] for op in row["ops"]
                    if op[0] in ("call","tail","plt_jump"))
            else:
                depth=0;cyclic=lift.has_back_edge(row["ops"])
                bound=calls.BUDGET if cyclic else len(row["ops"])
            if depth>calls.DEPTH or bound>calls.BUDGET:
                rejected["expanded_depth_or_budget"]+=1
                next(record for record in records if record["va"]==va).update(
                    status="rejected",reason="expanded_depth_or_budget")
                continue
            row.update(depth=depth,contains_internal_loop=cyclic,expanded_instruction_bound=bound,
                contains_fp=row["contains_fp"] or any(
                    (base_available.get(target) or closed.get(target))["contains_fp"]
                    for target in dependencies))
            closed[va]=row;order.append(va)
            next(record for record in records if record["va"]==va).update(status="structurally_closed")
    for va,row in pending.items():
        rejected["dependency_not_closed"]+=1
        next(record for record in records if record["va"]==va).update(
            status="rejected",reason="dependency_not_closed",
            unresolved_targets=[target for target in row["targets"]
                if target not in base_available and target not in closed])
    verified={};fixtures={};native_rejected=collections.Counter()
    for va in order:
        row=closed[va]
        if any(target not in base_available and target not in verified for target in row["targets"]):
            native_rejected["dependency_native_replay_failed"]+=1
            next(record for record in records if record["va"]==va).update(
                status="rejected",reason="dependency_native_replay_failed")
            continue
        test_available=dict(base_available);test_available.update(verified);test_available[va]=row
        cases=[];failure=None
        for seed in (0,1):
            case_diagnostic={}
            fixture,reason=calls.native_case(va,test_available,seed,diagnostic=case_diagnostic)
            if reason:
                failure=reason
                next(record for record in records if record["va"]==va).update(
                    native_failure=dict(seed=seed,reason=reason,diagnostic=case_diagnostic),
                    image_data_accesses=static_image_accesses(va,row,image)[0])
                break
            cases.append(fixture)
        if failure is not None:
            native_rejected[failure]+=1
            next(record for record in records if record["va"]==va).update(
                status="rejected",reason="native_"+failure)
            continue
        verified[va]=row;fixtures[va]=cases
        next(record for record in records if record["va"]==va).update(
            status="native_verified",native_cases_passed=2)
    report=dict(direct_text_targets=len(targets),exact_fde_start_targets=sum(bool(by_start.get(va)) for va in targets),
        decoded_candidates=sum("words" in record and record["status"]!="rejected" for record in records),
        structurally_closed_roots=len(closed),native_verified_roots=len(verified),
        native_cases_passed=2*len(fixtures),rejected=dict(rejected),native_rejected=dict(native_rejected))
    return verified,fixtures,report,records

def discover_plt_symbol_dependencies(data,text,symbols,fde_ranges,first_rejections,base_available,prior,image,slots):
    focus_set={relocation["symbol_value"] for record in first_rejections
        if record.get("reason")=="direct_target_not_closed"
        for relocation in (record.get("target_plt_binding") or {}).get("relocations",[])
        if relocation.get("symbol_defined") and relocation.get("symbol_type")==2
        and relocation.get("symbol_value")}
    focus_set.update(record["target_va"] for record in first_rejections
        if record.get("reason")=="indirect_target_not_closed"
        and record.get("target_va") in symbols)
    focus_values=sorted(focus_set)
    stubs,plt_stats=calls.resolved_plt(data)
    by_start=collections.defaultdict(list)
    for fde in fde_ranges:by_start[fde["start_va"]].append(fde)
    symbol_ranges=[(start,start+size,name) for start,entries in symbols.items()
        for size,name in entries if size>0]
    candidate_rows={};records=[];rejected=collections.Counter()
    seen=set();queue=collections.deque(focus_values);needed_stubs={}
    while queue:
        va=queue.popleft()
        if va in seen:continue
        seen.add(va)
        record=dict(va=va,status="rejected",was_prior_candidate=va in prior)
        if va in base_available:
            record.update(status="already_available",reason="already_available")
            records.append(record);continue
        if len(candidate_rows)>=8192:
            record["reason"]="candidate_limit"
            rejected[record["reason"]]+=1;records.append(record);continue
        entries=symbols.get(va,[])
        sizes={size for size,name in entries}
        if len(sizes)!=1:
            record["reason"]="ambiguous_or_missing_dynamic_symbol_extent"
            rejected[record["reason"]]+=1;records.append(record);continue
        size=next(iter(sizes))
        record.update(size=size,names=sorted({name for _,name in entries}))
        if size<=0 or size>FDE_MAX_EXTENT or size%4 or va%4 or not(
            text[3]<=va and va+size<=text[3]+text[5]):
            record["reason"]="invalid_or_over_budget_symbol_extent"
            rejected[record["reason"]]+=1;records.append(record);continue
        matches={(fde["size"],fde["pointer_encoding"],fde["augmentation"]) for fde in by_start.get(va,[])}
        exact={item for item in matches if item[0]==size}
        record["fde_extents"]=[dict(size=x[0],pointer_encoding=x[1],augmentation=x[2])
            for x in sorted(matches)]
        if len(exact)!=1:
            record["reason"]="no_unique_exact_fde_symbol_extent"
            rejected[record["reason"]]+=1;records.append(record);continue
        owners=[dict(start_va=start,size=end-start,name=name) for start,end,name in symbol_ranges
            if start!=va and start<va+size and va<end]
        if owners:
            record["reason"]="overlapping_dynamic_symbol_extent"
            record["symbol_owners"]=owners
            rejected[record["reason"]]+=1;records.append(record);continue
        overlaps={(fde["start_va"],fde["size"]) for fde in fde_ranges
            if fde["start_va"]<va+size and va<fde["start_va"]+fde["size"]
            and (fde["start_va"],fde["size"])!=(va,size)}
        if overlaps:
            record["reason"]="overlapping_eh_frame_extent"
            record["overlapping_ranges"]=[dict(start_va=start,size=extent)
                for start,extent in sorted(overlaps)]
            rejected[record["reason"]]+=1;records.append(record);continue
        off=text[4]+va-text[3]
        words=struct.unpack_from("<"+"I"*(size//4),data,off)
        decoded,reason=calls.decode_extent(va,words)
        indirect_row=None
        if reason=="unsupported_word" and any(word&0xfffffc1f in (0xd61f0000,0xd63f0000) for word in words):
            indirect_diagnostic={}
            indirect_row,indirect_reason=decode_root(va,words,slots,base_available,
                indirect_diagnostic,allow_unclosed=True,
                symbol_starts=set(symbols)|{fde["start_va"] for fde in fde_ranges})
            if indirect_reason is None:
                decoded=(indirect_row["ops"],set(indirect_row["targets"]))
                reason=None
                record["indirect_decode"]="relocation_or_pc_relative_exact_entry"
                record["indirect_sites"]=indirect_row["indirect_sites"]
                record["computed_indirect_targets"]=indirect_row["computed_indirect_targets"]
            else:
                record["indirect_decode_rejection"]={**indirect_diagnostic,"reason":indirect_reason}
        record["words_sha256"]=hashlib.sha256(data[off:off+size]).hexdigest()
        record["word_count"]=len(words)
        if reason:
            record["reason"]="decode_"+reason
            if reason=="unsupported_word":
                for index,word in enumerate(words):
                    op=lift.decode(word)
                    if op is None:op=fp.decode(word)
                    if op is None:
                        record["first_unsupported"]=dict(instruction_va=va+index*4,word=f"{word:08x}")
                        break
            rejected[record["reason"]]+=1;records.append(record);continue
        ops,targets=decoded
        row=dict(va=va,size=size,words=[f"{word:08x}" for word in words],aliases=record["names"],
            ops=ops,targets=sorted(targets),kind="text",
            contains_fp=any(op[0].startswith("fp_") for op in ops))
        _,immutable_loads,data_bindings=static_image_accesses(va,row,image)
        if data_bindings:row["data_bindings"]=data_bindings
        if immutable_loads:row["immutable_loads"]=immutable_loads
        if indirect_row is not None:
            row.update(indirect_bindings=indirect_row["indirect_bindings"],
                indirect_sites=indirect_row["indirect_sites"],
                computed_indirect_targets=indirect_row["computed_indirect_targets"])
        candidate_rows[va]=row
        record.update(status="decoded",reason=None,targets=sorted(targets))
        records.append(record)
        for target in sorted(targets):
            if target in base_available:continue
            if target in stubs:
                needed_stubs[target]=stubs[target]
                dependency=stubs[target]["targets"][0]
                if dependency not in base_available:queue.append(dependency)
            elif target in symbols:
                queue.append(target)
            else:
                record.setdefault("unresolved_targets",[]).append(target)
    pending=dict(needed_stubs)
    pending.update(candidate_rows)
    closed=dict(base_available);order=[]
    while True:
        ready=[va for va,row in pending.items() if all(target in closed for target in row["targets"])]
        if not ready:break
        for va in sorted(ready):
            row=pending.pop(va);dependencies=row["targets"]
            if dependencies:
                depth=1+max(closed[target]["depth"] for target in dependencies)
                cyclic=lift.has_back_edge(row["ops"]) or any(
                    closed[target]["contains_internal_loop"] for target in dependencies)
                bound=calls.BUDGET if cyclic else len(row["ops"])+sum(
                    closed[op[3]]["expanded_instruction_bound"] for op in row["ops"]
                    if op[0] in ("call","tail","plt_jump"))
            else:
                depth=0;cyclic=lift.has_back_edge(row["ops"])
                bound=calls.BUDGET if cyclic else len(row["ops"])
            if depth>calls.DEPTH or bound>calls.BUDGET:
                rejected["expanded_depth_or_budget"]+=1
                if va in candidate_rows:
                    next(item for item in records if item["va"]==va).update(
                        status="rejected",reason="expanded_depth_or_budget")
                continue
            row.update(depth=depth,contains_internal_loop=cyclic,
                expanded_instruction_bound=bound,
                contains_fp=row["contains_fp"] or any(closed[target]["contains_fp"] for target in dependencies))
            closed[va]=row;order.append(va)
            if va in candidate_rows:
                next(item for item in records if item["va"]==va).update(status="structurally_closed")
    for va,row in candidate_rows.items():
        if va not in closed:
            rejected["dependency_not_closed"]+=1
            next(item for item in records if item["va"]==va).update(
                status="rejected",reason="dependency_not_closed",
                unresolved_targets=[target for target in row["targets"] if target not in closed])
    verified={};fixtures={};native_rejected=collections.Counter()
    def target_native_verified(target,seen_targets=None):
        if target in base_available or target in verified:return True
        if target in (seen_targets or set()):return False
        seen_targets=set(seen_targets or ());seen_targets.add(target)
        stub=needed_stubs.get(target)
        if stub is not None:return target_native_verified(stub["targets"][0],seen_targets)
        return False
    for va in order:
        if va not in candidate_rows:continue
        row=closed[va]
        if any(not target_native_verified(target) for target in row["targets"]):
            native_rejected["dependency_native_replay_failed"]+=1
            next(item for item in records if item["va"]==va).update(
                status="rejected",reason="dependency_native_replay_failed")
            continue
        test_available=dict(base_available);test_available.update(verified)
        for stub_va,stub in needed_stubs.items():
            if target_native_verified(stub["targets"][0]):test_available[stub_va]=stub
        test_available[va]=row
        cases=[];failure=None
        for seed in (0,1):
            case_diagnostic={}
            fixture,reason=calls.native_case(va,test_available,seed,diagnostic=case_diagnostic)
            if reason:
                failure=reason
                next(item for item in records if item["va"]==va).update(
                    native_failure=dict(seed=seed,reason=reason,diagnostic=case_diagnostic),
                    image_data_accesses=static_image_accesses(va,row,image)[0])
                break
            cases.append(fixture)
        if failure is not None:
            native_rejected[failure]+=1
            next(item for item in records if item["va"]==va).update(
                status="rejected",reason="native_"+failure)
            continue
        verified[va]=row;fixtures[va]=cases
        next(item for item in records if item["va"]==va).update(
            status="native_verified",native_cases_passed=2)
    available_update=dict(verified)
    for stub_va,stub in needed_stubs.items():
        if target_native_verified(stub["targets"][0]):available_update[stub_va]=stub
    report=dict(focused_plt_functions=len(focus_values),discovered_symbol_functions=len(candidate_rows),
        structurally_closed_functions=sum(va in closed for va in candidate_rows),
        native_verified_functions=len(verified),native_cases_passed=2*len(fixtures),
        prior_functions_upgraded=sum(va in prior for va in verified),
        required_plt_stubs=len(needed_stubs),resolved_plt_stubs_added=sum(va in available_update for va in needed_stubs),
        dependency_graph_nodes=len(candidate_rows)+len(needed_stubs),
        rejection_reasons=dict(rejected),native_rejection_reasons=dict(native_rejected),
        plt_resolution=plt_stats)
    return available_update,fixtures,report,records

def generate(elf,leaf,previous,virtual,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("ELF SHA-256 mismatch")
    image=Image(data)
    image.symbols_by_va=collections.defaultdict(list)
    for symbol in image.symbols:image.symbols_by_va[symbol["va"]].append(symbol)
    text,symbols=lift.read_elf(data)
    sections=elf_sections(data)
    executable_sections=[section for section in sections if section["type"]==1 and section["flags"]&4 and section["size"]]
    section_inventory=[{k:section[k] for k in ("name","type","flags","addr","offset","size","entsize")}
        for section in sections if section["flags"]&4 or section["name"] in
        (".eh_frame",".eh_frame_hdr",".ARM.exidx",".symtab",".dynsym")]
    fde_ranges,fde_stats=eh_frame_ranges(data,sections)
    available,_,call_report=calls.collect(data,leaf,previous)
    base_available=dict(available)
    slots=slots_for(image,set(symbols))
    prior=set()
    for artifact in (leaf,previous,virtual):
        report=json.loads((artifact/"coverage.json").read_text())
        rows=json.loads((artifact/"manifest.json").read_text())
        assert report["elf_sha256"]==lift.SHA and len(rows)==report["lifted"]
        prior.update(r["va"] for r in rows)
    pre=scan_indirect_roots(data,text,symbols,slots,base_available,prior,executable_sections,image,fde_ranges)
    referenced_targets=pre["direct_target_inventory"]+pre["indirect_target_inventory"]
    fde_available,fde_fixtures,fde_report,fde_records=discover_fde_targets(
        data,text,symbols,fde_ranges,referenced_targets,base_available,prior,image)
    available.update(fde_available)
    assert all(available[va]==row for va,row in base_available.items())
    plt_available,plt_fixtures,plt_symbol_report,plt_symbol_records=discover_plt_symbol_dependencies(
        data,text,symbols,fde_ranges,pre["diagnostics"],available,prior,image,slots)
    available.update(plt_available)
    assert all(available[va]==row for va,row in base_available.items())
    post=scan_indirect_roots(data,text,symbols,slots,available,prior,executable_sections,image,fde_ranges)
    rejected=collections.Counter(post["rejected"])
    pending=post["pending"];diagnostics=post["diagnostics"];indirect_roots=post["indirect_roots"]
    print(json.dumps(dict(exact_relocation_slots=len(slots),indirect_roots=indirect_roots,
        structurally_closed_roots=len(pending),unique_external_direct_targets=len(pre["direct_target_inventory"]),
        unique_external_indirect_targets=len(pre["indirect_target_inventory"]),
        fde_targets=fde_report,rejected=dict(rejected)),indent=2),flush=True)
    out.mkdir(parents=True,exist_ok=False)
    assert len(diagnostics)==sum(rejected.values())
    (out/"pre-fde-rejection-sites.json").write_text(json.dumps(pre["diagnostics"],indent=2)+"\n")
    (out/"rejection-sites.json").write_text(json.dumps(diagnostics,indent=2)+"\n")
    (out/"direct-target-inventory.json").write_text(json.dumps(pre["direct_target_inventory"],indent=2)+"\n")
    (out/"indirect-target-inventory.json").write_text(json.dumps(pre["indirect_target_inventory"],indent=2)+"\n")
    (out/"plt-symbol-fde-report.json").write_text(json.dumps(
        dict(report=plt_symbol_report,records=plt_symbol_records),indent=2)+"\n")
    (out/"fde-direct-target-report.json").write_text(json.dumps(
        dict(report=fde_report,records=fde_records),indent=2)+"\n")
    accepted_fde=sorted(fde_fixtures)
    accepted_plt=sorted(plt_fixtures)
    accepted_indirect=[];skips=collections.Counter()
    with (out/"indirect-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in accepted_fde:
            for seed,fixture in enumerate(fde_fixtures[va]):calls.write_fixture(f,va,seed,fixture)
        for va in accepted_plt:
            for seed,fixture in enumerate(plt_fixtures[va]):calls.write_fixture(f,va,seed,fixture)
        for va in sorted(pending):
            cases=[]
            for seed in (0,1):
                fixture,reason=calls.native_case(va,available,seed)
                if reason:skips[reason]+=1;break
                cases.append(fixture)
            if len(cases)!=2:continue
            for seed,fixture in enumerate(cases):calls.write_fixture(f,va,seed,fixture)
            accepted_indirect.append(va)
        accepted=sorted(accepted_fde+accepted_plt+accepted_indirect)
        f.write(f"end {2*len(accepted):x} 0\n")
    if not accepted:
        (out/"empty-candidate-report.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,
            exact_relocation_slots=len(slots),indirect_roots=indirect_roots,
            structurally_closed_roots=len(pending),lifted_fde_dependencies=0,lifted_plt_dependencies=0,
            rejected=dict(rejected),skipped=dict(skips),fde_targets=fde_report,
            pre_fde_rejected=pre["rejected"],section_inventory=section_inventory,
            eh_frame_stats=fde_stats,plt_resolution=call_report.get("plt_resolution",{}),
            call_closure=call_report,plt_symbol_fde_report=plt_symbol_report),indent=2))
        print("No native-verified FDE dependencies or complete indirect roots; diagnostic artifact only.")
        return
    needed=calls.write_cpp(out,available,accepted)
    rows=[available[a] for a in accepted]
    (out/"manifest.json").write_text(json.dumps(rows,indent=2)+"\n")
    (out/"native-oracle-functions.json").write_text(json.dumps([dict(va=a,native_cases_passed=2) for a in accepted])+"\n")
    report=dict(elf_sha256=lift.SHA,exact_relocation_slots=len(slots),indirect_roots=indirect_roots,
        structurally_closed_roots=len(pending),lifted=len(rows),lifted_fde_dependencies=len(accepted_fde),
        lifted_plt_dependencies=len(accepted_plt),lifted_indirect_roots=len(accepted_indirect),
        lifted_instruction_bytes=sum(r["size"] for r in rows),
        closure_functions=needed,native_cases_passed=2*len(rows),guarded_fp_roots=sum(r.get("contains_fp",False) for r in rows),
        plt_native_cases_passed=2*len(accepted_plt),
        indirect_sites=sum(r.get("indirect_sites",0) for r in rows),rejected=dict(rejected),skipped_candidates=dict(skips),
        fde_targets=fde_report,pre_fde_rejected=pre["rejected"],plt_resolution=call_report.get("plt_resolution",{}),
        eh_frame_stats=fde_stats,section_inventory=section_inventory,call_closure=call_report,
        plt_symbol_fde_report=plt_symbol_report,
        classification="conditional_exact_eh_frame_extent_and_original_relocation_binding_until_compiled_native_replay")
    (out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

def self_test():
    sample=struct.pack("<II",0xd503201f,lift.RET)
    test_sections=[dict(name=".text",type=1,flags=4,addr=0x2000,offset=0,size=8)]
    test_fdes=[dict(start_va=0x2000,size=8,cie_offset=0,pointer_encoding=0x1b,augmentation="zR")]
    context=target_context(sample,(0,0,0,0x2000,0,8),{0x1ffc:[(12,"owner")]},0x2004,
        test_sections,None,test_fdes)
    assert context["target_in_text_section"]
    assert context["target_containing_symbols"]==[dict(start_va=0x1ffc,size=12,offset=8,name="owner")]
    assert context["target_eh_frame_ranges"][0]["offset"]==4
    assert not context["target_eh_frame_exact_start"]
    assert context["target_first_words"]==[f"{lift.RET:08x}"]
    assert context["target_first_classes"]==["return"]
    cie_body=struct.pack("<I",0)+bytes((1,))+b"zR\0"+bytes((1,0x78,30,1,0x1b))
    cie=struct.pack("<I",len(cie_body))+cie_body
    fde_offset=len(cie);id_offset=fde_offset+4
    initial_offset=id_offset+4;section_va=0x1000
    displacement=0x2000-(section_va+initial_offset)
    fde_body=struct.pack("<IiiB",id_offset,displacement,0x20,0)
    fde=struct.pack("<I",len(fde_body))+fde_body
    eh_data=cie+fde
    eh_section=[dict(name=".eh_frame",type=1,flags=2,addr=section_va,offset=0,size=len(eh_data))]
    parsed,stats=eh_frame_ranges(eh_data,eh_section)
    assert parsed==[dict(start_va=0x2000,size=0x20,cie_offset=0,pointer_encoding=0x1b,augmentation="zR")]
    assert stats["decoded_fdes"]==1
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
    # ADRP/ADD-derived indirect targets are accepted only at exact known entries.
    computed,reason=decode_root(0x1000,[0x90000008,0x91400508,0xd63f0100,lift.RET],
        {},{0x2000:target},symbol_starts={0x2000})
    assert reason is None and computed["targets"]==[0x2000]
    assert computed["computed_indirect_targets"][0]["source"]=="pc_relative_exact_function_entry"
    assert decode_root(0x1000,[0x90000008,0x91400508,0xd63f0100,lift.RET],
        {},{},symbol_starts={0x3000})[1]=="unproven_indirect_register"
    # Affine register arithmetic and flag-setting immediate arithmetic retain
    # image provenance only when the offset is statically known.
    affine_words=[0x90000008,0xd280004a,0x8b0a0909,0xf9400129,0xd61f0120]
    row,reason=decode_root(0x1000,affine_words,slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",9,0,0x2000,64),reason
    extended_words=[0x90000008,0xd280004a,0x8b2a4909,0xf9400129,0xd61f0120]
    row,reason=decode_root(0x1000,extended_words,slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",9,0,0x2000,64),reason
    flagimm_words=[0x90000008,0xb1002109,0xf9400129,0xd61f0120]
    row,reason=decode_root(0x1000,flagimm_words,slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",9,0,0x2000,64),reason
    assert decode_root(0x1000,[0x90000008,0xf9400508,0xd61f0100],{}, {0x2000:target})[1]=="unproven_indirect_register"
    # TBZ x0,#0,+8 skips a NOP on one input; x8's relocation proof survives.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd503201f,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][2][0]=="testbranch"
    assert row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # A skipped MOVZ creates path-specific x9 state; the join drops x9 but
    # preserves x8, which is identical on both paths and remains a valid target.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd2800029,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # An ADD with unknown inputs only invalidates x9; it cannot establish provenance.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0x8b0b0149,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # A path-specific stack spill is dropped at the join without losing x8.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xf90003e8,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    # A skipped direct call is safe when its target is closed; after-call invalidation is merged.
    direct_bl=0x94000000|((0x2000-0x100c)//4)
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,direct_bl,
        0x90000008,0xf9400508,0xd61f0100],slots,{0x2000:target})
    assert reason is None, reason
    assert any(op[0]=="call" for op in row["ops"]), row["ops"]
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,direct_bl,
        0x90000008,0xf9400508,0xd61f0100],slots,{})
    assert reason=="direct_target_not_closed"
    # A skipped indirect call needs exact relocation provenance and a closed target.
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd63f0100,
        0x90000008,0xf9400508,0xd61f0100],slots,{0x2000:target})
    assert reason is None and any(op[0]=="indirect_call" for op in row["ops"])
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd63f0120,
        0x90000008,0xf9400508,0xd61f0100],slots,{0x2000:target})
    assert reason=="unproven_indirect_register"
    unclosed_slots={0x1008:dict(slot_va=0x1008,target_va=0x3000)}
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd63f0100,
        0x90000008,0xf9400508,0xd61f0100],unclosed_slots,{})
    assert reason=="indirect_target_not_closed"
    # Execute a branch-conditional indirect call and a post-call relocation reload
    # under Unicorn. The slot must be read on both paths and never written.
    native_words=[0xaa1e03f3,0xd0000008,0xf9400508,0x36000040,0xd63f0100,
        0xaa1303fe,0xd0000008,0xf9400508,0xd61f0100]
    native_slots={0x3008:dict(slot_va=0x3008,target_va=0x2000)}
    native_row,reason=decode_root(0x1000,native_words,native_slots,{0x2000:target})
    assert reason is None, reason
    ret=lift.decode(0xd65f03c0)
    native_target=dict(va=0x2000,size=4,words=["d65f03c0"],aliases=[],
        ops=[ret],targets=[],kind="text",depth=0,expanded_instruction_bound=1,
        contains_internal_loop=False,contains_fp=False)
    native_root=dict(native_row,va=0x1000,size=36,
        words=[f"{word:08x}" for word in native_words],aliases=[],kind="text")
    native_available={0x1000:native_root,0x2000:native_target}
    for seed,expected_target_calls in ((0,1),(1,2)):
        fixture,reason=calls.native_case(0x1000,native_available,seed)
        assert reason is None, reason
        native=fixture[3]
        target_pc=fixture[4]+0x1000
        assert native["trace"].count(target_pc)==expected_target_calls
        assert native["writes"]==[] and len(native["got"])==1
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0x36000040,0xd61f0100,
        0x90000008,0xf9400508,0xd61f0100],slots,{0x2000:target})
    assert reason=="early_terminal"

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
