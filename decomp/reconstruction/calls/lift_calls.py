#!/usr/bin/env python3
"""Closed, bounded direct-call reconstruction from exact ELF extents.

Internal CFGs with structural return routes, exact symbol-entry BL and
external B tail transfers, and acyclic inter-function graphs are admitted.
Loop-containing chains are bounded dynamically; no termination proof. All candidates must
complete two independent native executions before generating C++ fixtures.
Calls, return addresses, stack, vector state, memory writes and instruction
trace are compared against compiled C++. Exact PLT stubs with JUMP_SLOT
relocations to defined functions are allowed under explicit local binding;
external imports, interposition, other loader relocations and native ABI
integration are excluded.
"""
import argparse
import bisect
import collections
import functools
import hashlib
import json
import pathlib
import struct
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
import lift
import native_fixtures
import fp_lift as fp
from simd_lift import seed_vectors

BUDGET=2048
DEPTH=16
MAX_EXTENT=1024
MASK=lift.MASK
PAGE=4096
STOP=0x10000

def decode_extent(va,words):
    ops=[]
    targets=set()
    for i,w in enumerate(words):
        pc=va+i*4
        if w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            inside=va<=target<va+len(words)*4
            if w&0xfc000000==0x94000000 or not inside:
                if inside:return None,"internal_bl"
                kind="call" if w&0xfc000000==0x94000000 else "tail"
                op=(kind,0,0,target,64)
                targets.add(target)
            else:op=lift.decode(w)
        else:op=lift.decode(w)
        if op is None:op=fp.decode(w)
        if op is None:return None,"unsupported_word"
        if op[0] in lift.BRANCHES and not 0<=i+op[3]<len(words):
            return None,"external_internal_branch"
        ops.append(op)
    if not ops or ops[-1][0] not in ("return","tail"):
        return None,"no_final_return_or_tail"
    # Each reachable CFG node must have a structural route to RET or tail.
    if lift.has_back_edge(ops):
        edges={}
        reverse=collections.defaultdict(set)
        exits=set()
        for i,op in enumerate(ops):
            if op[0] in ("return","tail"):
                edges[i]=set()
                exits.add(i)
            elif op[0]=="branch":edges[i]={i+op[3]}
            elif op[0] in lift.BRANCHES:edges[i]={i+1,i+op[3]}
            else:edges[i]={i+1}
            for dst in edges[i]:reverse[dst].add(i)
        def reach(starts,graph):
            seen=set(starts); todo=list(starts)
            while todo:
                for dst in graph.get(todo.pop(),()):
                    if dst not in seen:seen.add(dst);todo.append(dst)
            return seen
        if not reach({0},edges)<=reach(exits,reverse):
            return None,"no_structural_route_to_return"
    return (ops,targets),None

def resolved_plt(data):
    # Match instruction-derived GOT slots to exact JUMP_SLOT relocations,
    # never infer a relocation from the ordinal of a PLT entry.
    shoff=struct.unpack_from("<Q",data,40)[0]
    entsize,count,names_index=struct.unpack_from("<HHH",data,58)
    assert entsize==64
    sections=[struct.unpack_from("<IIQQQQIIQQ",data,shoff+i*entsize) for i in range(count)]
    names=sections[names_index]
    names_data=data[names[4]:names[4]+names[5]]
    def string(buf,off):
        return buf[off:buf.index(b"\0",off)].decode("utf-8",errors="replace")
    names=[string(names_data,s[0]) for s in sections]
    text_index=names.index(".text")
    dyn_index=next(i for i,s in enumerate(sections) if s[1]==11)
    sym=sections[dyn_index]
    strings=sections[sym[6]]
    strings_data=data[strings[4]:strings[4]+strings[5]]
    assert sym[9]==24 and sym[5]%24==0
    slots={}
    ambiguous=set()
    stats=collections.Counter()
    for sec in sections:
        if sec[1]!=4 or sec[6]!=dyn_index:continue
        assert sec[9]==24 and sec[5]%24==0
        for off in range(sec[4],sec[4]+sec[5],24):
            slot,info,addend=struct.unpack_from("<QQq",data,off)
            if info&0xffffffff!=1026:continue
            stats["jump_slots"]+=1
            index=info>>32
            assert index<sym[5]//24
            name,st_info,other,shndx,va,size=struct.unpack_from("<IBBHQQ",data,sym[4]+index*24)
            if addend or st_info&15!=2 or shndx!=text_index or not size:
                continue
            stats["defined_text_jump_slots"]+=1
            record=(va,string(strings_data,name),index)
            if slot in slots:ambiguous.add(slot)
            slots[slot]=record
    for slot in ambiguous:slots.pop(slot,None)
    stubs={}
    for sec,name in zip(sections,names):
        if name not in (".plt",".plt.sec"):continue
        for offset in range(0,sec[5]-15,4):
            va=sec[3]+offset
            w=struct.unpack_from("<IIII",data,sec[4]+offset)
            if w[3]!=0xd61f0220:continue
            a,b,c=(lift.decode(x) for x in w[:3])
            if not (a and b and c and a[:3]==("pcaddr",16,0) and a[4:]==(64,True)
                    and b[:3]==("load",17,16) and b[4:]==(64,)
                    and c==("add",16,16,b[3],64)):
                continue
            slot=(va&~4095)+a[3]+b[3]
            if slot not in slots:continue
            target,symbol,index=slots[slot]
            stubs[va]=dict(va=va,size=16,words=[f"{x:08x}" for x in w],
                aliases=[symbol+"@plt"],ops=[a,b,c,("plt_jump",17,0,target,64)],
                targets=[target],kind="plt",got_slot=slot,relocation_symbol_index=index,contains_fp=False)
    stats["resolved_exact_plt_stubs"]=len(stubs)
    return stubs,dict(stats)

def collect(data,leaf,previous):
    report=json.loads((leaf/"coverage.json").read_text())
    if report["elf_sha256"]!=lift.SHA:
        raise ValueError("leaf provenance mismatch")
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={x["va"]:x["native_cases_passed"] for x in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    original={x["va"]:x for x in rows}
    old_report=json.loads((previous/"coverage.json").read_text())
    old_roots=json.loads((previous/"manifest.json").read_text())
    assert old_report["elf_sha256"]==lift.SHA and len(old_roots)==old_report["lifted"]
    assert (previous/"native-cpp-result.txt").read_text().strip()==f'{2*len(old_roots)} direct native/compiled C++ fixture cases passed'
    previous_roots={x["va"]:x for x in old_roots}
    assert len(previous_roots)==len(old_roots)
    text,symbols=lift.read_elf(data)
    starts=sorted(symbols)
    available={}
    pending={}
    rejected=collections.Counter()
    stubs,plt_report=resolved_plt(data)
    for i,va in enumerate(starts):
        sizes={size for size,name in symbols[va]}
        if len(sizes)!=1:continue
        size=next(iter(sizes))
        if not (4<=size<=MAX_EXTENT and size%4==0 and va%4==0 and text[3]<=va<=va+size<=text[3]+text[5]):continue
        if i+1<len(starts) and starts[i+1]<va+size:continue
        off=text[4]+va-text[3]
        words=struct.unpack_from("<"+"I"*(size//4),data,off)
        prior=original.get(va)
        if prior is not None:
            if prior["words"]!=[f"{w:08x}" for w in words] or prior["size"]!=size:
                raise ValueError(f"leaf extent mismatch at {va:x}")
        result,reason=decode_extent(va,words)
        if reason:
            if va not in original:rejected[reason]+=1
            continue
        ops,targets=result
        row=dict(va=va,size=size,words=[f"{w:08x}" for w in words],contains_fp=any(op[0].startswith("fp_") for op in ops),
                 aliases=sorted({n for _,n in symbols[va]}),ops=ops,targets=sorted(targets),kind="text")
        if prior is not None:
            if [list(o) for o in ops]!=prior["ops"]:
                raise ValueError(f"leaf decoder mismatch at {va:x}")
            cyclic=lift.has_back_edge(ops)
            row.update(expanded_instruction_bound=BUDGET if cyclic else len(ops),
                       depth=0,contains_internal_loop=cyclic,
                       leaf_native_cases=oracle[va])
            # A two-case leaf result is already independently verified.
            # A zero/one-case leaf model may still be used as a dependency:
            # the complete enclosing call chain is independently replayed
            # and compiled before any such dependency is promoted.
            available[va]=row
        elif targets:
            pending[va]=row
        else:
            # Larger standalone dependencies are admitted only for complete
            # call-chain testing, not as newly verified standalone roots.
            cyclic=lift.has_back_edge(ops)
            row.update(expanded_instruction_bound=BUDGET if cyclic else len(ops),
                       depth=0,contains_internal_loop=cyclic)
            available[va]=row
    base_count=len(available)
    initial_pending=len(pending)
    pending.update(stubs)
    symbol_starts=set(symbols)|set(stubs)
    for va,row in list(pending.items()):
        if not set(row["targets"])<=symbol_starts:
            rejected["non_dynamic_entry_target"]+=1
            del pending[va]
    # Iterative exact-target closure, with no recursion or open dependency.
    # Count every syntactic call site conservatively, not just unique targets.
    while True:
        ready=[va for va,row in pending.items() if all(t in available for t in row["targets"])]
        if not ready:break
        for va in sorted(ready):
            row=pending.pop(va)
            depth=1+max(available[t]["depth"] for t in row["targets"])
            cyclic=lift.has_back_edge(row["ops"]) or any(available[t]["contains_internal_loop"] for t in row["targets"])
            bound=BUDGET if cyclic else len(row["ops"])+sum(available[op[3]]["expanded_instruction_bound"]
                for op in row["ops"] if op[0] in ("call","tail","plt_jump"))
            if depth>DEPTH or bound>BUDGET:
                rejected["expanded_depth_or_budget"]+=1
                continue
            row.update(expanded_instruction_bound=bound,depth=depth,contains_internal_loop=cyclic,
                       contains_fp=row["contains_fp"] or any(available[t]["contains_fp"] for t in row["targets"]))
            available[va]=row
    rejected["unresolved_or_recursive_dependency"]+=len(pending)
    candidates=sorted(va for va,row in available.items() if row["kind"]=="text" and
        (row["targets"] or row["contains_fp"]) and (va not in original or oracle[va]!=2))
    # A formerly separate call-pipeline root can become a standalone leaf
    # when the leaf decoder learns its final instruction. Treat that as a
    # promotion between verified model classes, not as a lost root.
    migrated={va for va in set(previous_roots)&set(original) if oracle[va]==2}
    lost=set(previous_roots)-set(candidates)-migrated
    if lost:
        raise AssertionError(f"previous closed-call roots lost structural eligibility: {sorted(lost)[:20]}")
    for va,old in previous_roots.items():
        if va in migrated:
            leaf=original[va]
            assert not old["targets"],f"call root with dependencies migrated to leaf: {va:x}"
            assert leaf["words"]==old["words"] and leaf["ops"]==old["ops"]
            assert oracle[va]==2
        else:
            assert available[va]["words"]==old["words"] and available[va]["targets"]==old["targets"]
    return available,candidates,dict(base_leaf_dependencies=base_count,
        syntactic_call_candidates=initial_pending,closed_call_candidates=len(candidates),
        closed_plt_dependencies=sum(r["kind"]=="plt" for r in available.values()),
        plt_resolution=plt_report,rejected=dict(rejected),
        previous_roots=len(previous_roots),previous_roots_migrated_to_leaf=len(migrated),
        previous_roots_retained_in_call_pipeline=len(previous_roots)-len(migrated),
        unverified_leaf_dependencies=sum(oracle[va]!=2 for va in original),
        max_extent_bytes=MAX_EXTENT,
        execution_budget=BUDGET,depth_limit=DEPTH)

def closure(va,available):
    seen=set()
    todo=[va]
    while todo:
        a=todo.pop()
        if a in seen:continue
        seen.add(a)
        todo.extend(available[a]["targets"])
    return sorted(seen)

@functools.lru_cache(maxsize=16)
def background(low):
    return bytes((a^(a>>8)^0x5a)&255 for a in range(low,low+PAGE))

def native_case(va,available,seed,immutable_image=None,immutable_loads=(),diagnostic=None):
    from unicorn import Uc,UcError,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_INVALID,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE,UC_HOOK_CODE
    from unicorn import arm64_const as ac
    bias=lift.CODE_BIAS+(0x100000000 if seed else 0)
    root=bias+va
    rows=[available[a] for a in closure(va,available)]
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    mapped=set()
    blocked=[]
    written=set()
    trace=[]
    def block(reason,**details):
        blocked.append(reason)
        if diagnostic is not None and "reason" not in diagnostic:
            diagnostic.update(reason=reason,**details)
    words={}
    intervals=[]
    def map_page(page):
        if page not in mapped:
            u.mem_map(page,PAGE)
            u.mem_write(page,background(page&0xffff))
            mapped.add(page)
    for row in rows:
        start=bias+row["va"]
        end=start+row["size"]
        intervals.append((start,end))
        for page in range(start&-PAGE,((end-1)&-PAGE)+PAGE,PAGE):map_page(page)
        u.mem_write(start,b"".join(int(w,16).to_bytes(4,"little") for w in row["words"]))
        for i,op in enumerate(row["ops"]):words[start+i*4]=op
    intervals.sort()
    starts=[a for a,b in intervals]
    got={}
    for row in rows:
        if row["kind"]!="plt":continue
        address=bias+row["got_slot"]
        value=bias+row["targets"][0]
        if address in got and got[address]!=value:raise AssertionError("conflicting GOT binding")
        got[address]=value
    ids=[ac.UC_ARM64_REG_X0+i for i in range(29)]+[ac.UC_ARM64_REG_X29,ac.UC_ARM64_REG_X30,None,ac.UC_ARM64_REG_SP,ac.UC_ARM64_REG_TPIDR_EL0]
    initial=[0x200000+i*0x10000+(0x100000000 if seed else 0)+((i*37+seed*127)&255) for i in range(34)]
    initial[30]=STOP
    initial[31]=0
    initial[32]=0x70000000
    initial[33]=0x60000000+(0x100000000 if seed else 0)
    # Conditional primary-vtable replay uses exact original relocation slots,
    # but a synthetic object with its vptr explicitly initialized. Existing
    # direct-only roots have no such binding and retain the prior fixtures.
    virtual_bytes=set()
    binding_reads=set()
    virtual=available[va].get("virtual_binding")
    if virtual:
        bindings={initial[0]:bias+virtual["address_point"]}
        for slot in virtual["slots"]:
            address=bias+slot["slot_va"]
            value=bias+slot["target_va"]
            if address in bindings and bindings[address]!=value:raise AssertionError("conflicting virtual binding")
            bindings[address]=value
        for address,value in bindings.items():
            span=set(range(address,address+8))
            if virtual_bytes&span or any(address<a+8 and address+8>a for a in got):
                raise AssertionError("overlapping virtual and PLT bindings")
            virtual_bytes.update(span)
            got[address]=value
    # Explicit original relocation-backed indirect bindings are distinct
    # from synthetic object vptrs. Both are protected during native replay.
    indirect_slots={}
    for row in rows:
        bindings=row.get("indirect_bindings",[])+row.get("data_bindings",[])
        for slot in bindings:
            address=bias+slot["slot_va"]
            value=bias+slot["target_va"]
            if address in indirect_slots:
                if indirect_slots[address]!=value:
                    raise AssertionError("conflicting indirect or data binding")
                continue
            span=set(range(address,address+8))
            if virtual_bytes&span or any(address<a+8 and address+8>a and (address!=a or got[a]!=value) for a in got):
                raise AssertionError("overlapping or conflicting indirect/data binding")
            indirect_slots[address]=value
            virtual_bytes.update(span)
            got[address]=value
    for address,value in got.items():
        for page in range(address&-PAGE,((address+7)&-PAGE)+PAGE,PAGE):map_page(page)
        u.mem_write(address,value.to_bytes(8,"little"))
    # Optional separate actual-file-data proof. Ordinary call fixtures and
    # their schemas remain unchanged. No relocated, writable, or unknown
    # image bytes are admitted; every statically admitted byte must be read.
    image_bytes={}
    image_reads=set()
    all_reads=set()
    if immutable_image is not None:
        for load in immutable_loads:
            address=load["target_va"];size=load["size"]
            data=immutable_image.immutable(address,size)
            if data is None:raise AssertionError("unproved immutable data")
            for j,byte in enumerate(data):
                at=bias+address+j
                if any(a<=at<b for a,b in intervals) or any(a<=at<a+8 for a in got):
                    raise AssertionError("overlapping immutable data and code/binding")
                image_bytes[at]=byte
        if not image_bytes:raise AssertionError("no immutable data bytes")
        for address,byte in sorted(image_bytes.items()):
            map_page(address&-PAGE)
            u.mem_write(address,bytes([byte]))
    vectors=fp.vectors(seed) if available[va]["contains_fp"] else seed_vectors(seed)
    vids=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    flags=15 if seed else 0
    for reg,value in zip(ids,initial):
        if reg is not None:u.reg_write(reg,value)
    for reg,value in zip(vids,vectors):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_NZCV,flags<<28)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0)
    u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    expected={root}
    links=[STOP]
    last_fp=None
    def vread(reg):return u.reg_read(vids[reg])
    def fpsr():return u.reg_read(ac.UC_ARM64_REG_FPSR)
    def overlap(addr,size):
        i=bisect.bisect_left(starts,addr+size)-1
        return i>=0 and intervals[i][1]>addr
    def invalid(uc,access,addr,size,value,_):
        if addr<PAGE or addr+size>=(1<<48) or overlap(addr,size):
            block("non_modelable_address_or_code_data",pc=u.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=access,value=value)
            return False
        for page in range(addr&-PAGE,((addr+size-1)&-PAGE)+PAGE,PAGE):map_page(page)
        return True
    def access(uc,kind,addr,size,value,_):
        if immutable_image is not None:
            span=set(range(addr,addr+size))
            intersects=any(addr-bias<seg[2] and addr+size-bias>seg[0] for seg in immutable_image.loads)
            if intersects:
                if kind==UC_MEM_WRITE or not span<=image_bytes.keys():
                    block("unproved_image_data_access",pc=u.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=kind)
                    uc.emu_stop();return
                image_reads.update(span)
            if kind!=UC_MEM_WRITE:all_reads.update(span)
        if addr<PAGE or addr+size>=(1<<48) or overlap(addr,size):
            block("non_modelable_address_or_code_data",pc=u.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=kind)
            uc.emu_stop()
        elif kind==UC_MEM_WRITE:
            if virtual_bytes.intersection(range(addr,addr+size)):
                block("virtual_binding_write",pc=u.reg_read(ac.UC_ARM64_REG_PC),address=addr,size=size,access=kind)
                uc.emu_stop();return
            written.update(range(addr,addr+size))
        elif virtual_bytes:
            binding_reads.update(virtual_bytes.intersection(range(addr,addr+size)))
    def step(uc,addr,size,_):
        nonlocal expected,last_fp
        if last_fp is not None and not fp.check_output(last_fp,vread,fpsr()):
            block("outside_guarded_fp_output_domain",pc=addr)
            uc.emu_stop();return
        last_fp=None
        if size!=4 or addr not in expected or addr not in words or len(trace)>=BUDGET:
            block("outside_closed_control_flow",pc=addr,size=size,expected=sorted(expected))
            uc.emu_stop();return
        trace.append(addr)
        op=words[addr]
        kind=op[0]
        if kind.startswith("fp_"):
            if not fp.check_input(op,vread,(u.reg_read(ac.UC_ARM64_REG_NZCV)>>28)&15,lift.condition):
                block("outside_guarded_fp_input_domain",pc=addr,op=op)
                uc.emu_stop();return
            last_fp=op
        if kind in ("virtual_call","virtual_tail","indirect_call","indirect_tail"):
            if uc.reg_read(ids[op[1]])!=bias+op[3]:
                block("unexpected_virtual_binding",pc=addr,register=op[1],actual=uc.reg_read(ids[op[1]]),expected=bias+op[3])
                uc.emu_stop();return
        if kind in ("call","virtual_call","indirect_call"):
            links.append(addr+4)
            expected={bias+op[3]}
        elif kind in ("tail","plt_jump","virtual_tail","indirect_tail"):
            if kind=="plt_jump" and uc.reg_read(ac.UC_ARM64_REG_X17)!=bias+op[3]:
                block("unexpected_plt_binding",pc=addr,actual=uc.reg_read(ac.UC_ARM64_REG_X17),expected=bias+op[3])
                uc.emu_stop();return
            expected={bias+op[3]}
        elif kind=="return":
            if not links or uc.reg_read(ac.UC_ARM64_REG_X30)!=links[-1]:
                block("unexpected_return_address",pc=addr,actual=uc.reg_read(ac.UC_ARM64_REG_X30),expected=links[-1] if links else None,links=list(links))
                uc.emu_stop();return
            expected={links.pop()}
        elif kind=="branch":
            expected={addr+op[3]*4}
        elif kind in lift.BRANCHES:
            expected={addr+4,addr+op[3]*4}
        else:expected={addr+4}
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    u.hook_add(UC_HOOK_CODE,step)
    try:u.emu_start(root,STOP,count=BUDGET)
    except UcError as error:
        if not blocked:
            block("native_cpu_exception",pc=u.reg_read(ac.UC_ARM64_REG_PC),exception=str(error))
    if blocked:
        if diagnostic is not None:diagnostic.setdefault("blocked",list(blocked))
        return None,blocked[0]
    if last_fp is not None and not fp.check_output(last_fp,vread,fpsr()):return None,"outside_guarded_fp_output_domain"
    if u.reg_read(ac.UC_ARM64_REG_PC)!=STOP or links or expected!={STOP}:
        if diagnostic is not None:
            diagnostic.update(reason="no_complete_return",final_pc=u.reg_read(ac.UC_ARM64_REG_PC),
                expected=sorted(expected),links=list(links))
        return None,"no_complete_return"
    if virtual_bytes and binding_reads!=virtual_bytes:
        return None,"unobserved_virtual_binding_bytes"
    if immutable_image is not None and image_reads!=image_bytes.keys():
        return None,"unobserved_immutable_data_bytes"
    if len(trace)>available[va]["expanded_instruction_bound"]:
        raise AssertionError("exceeded static expanded instruction bound")
    if u.reg_read(ac.UC_ARM64_REG_FPCR) or fpsr()&~16 or (fpsr() and not available[va]["contains_fp"]):
        raise AssertionError("unexpected FP state modification")
    actual=[0 if reg is None else u.reg_read(reg) for reg in ids]
    native=dict(registers=actual,vectors=[u.reg_read(reg) for reg in vids],
        nzcv=(u.reg_read(ac.UC_ARM64_REG_NZCV)>>28)&15,
        writes=[(a,u.mem_read(a,1)[0]) for a in sorted(written)],
        trace=trace,got=sorted(got.items()),fpsr=fpsr(),exhausted=False)
    if immutable_image is not None:
        native["image_bytes"]=sorted(image_bytes.items())
        native["reads"]=sorted(all_reads)
    return (initial,flags,vectors,native,root),None

def emit(row):
    va=row["va"]
    ops=row["ops"]
    targets={i+op[3] for i,op in enumerate(ops) if op[0] in lift.BRANCHES}
    yield f"void fn_{va:08x}(Registers& r,Memory& m) {{"
    yield "    const auto entry_return=r.x[30];"
    yield "    const auto base=r.code_base;"
    for i,op in enumerate(ops):
        kind,rd,rn,imm,width,*extra=op
        if i in targets:yield f"L{i}:"
        yield f"    m.instruction(base+{i*4}ULL);"
        if kind=="return":
            yield '    if(r.x[30]!=entry_return)throw std::runtime_error("unexpected native return");'
            yield "    return;"
        elif kind in ("call","tail","plt_jump","virtual_call","virtual_tail","indirect_call","indirect_tail"):
            if kind in ("virtual_call","virtual_tail","indirect_call","indirect_tail"):
                yield f'    if(r.x[{rd}]!=base+{(imm-va)&MASK}ULL)throw std::runtime_error("unexpected conditional indirect target");'
            if kind in ("call","virtual_call","indirect_call"):
                yield f"    r.x[30]=base+{(i+1)*4}ULL;"
            else:
                yield '    if(r.x[30]!=entry_return)throw std::runtime_error("unexpected native tail link");'
            if kind=="plt_jump":yield f'    if(r.x[17]!=base+{(imm-va)&MASK}ULL)throw std::runtime_error("unexpected PLT target");'
            yield f"    r.code_base=base+{(imm-va)&MASK}ULL;"
            yield f"    fn_{imm:08x}(r,m);"
            yield "    r.code_base=base;"
            if kind not in ("call","virtual_call","indirect_call"):yield "    return;"
        elif kind=="branch":yield f"    goto L{i+imm};"
        elif kind=="flagbranch":yield f"    if(condition(r.nzcv,{extra[0]}))goto L{i+imm};"
        elif kind in ("comparebranch","testbranch"):
            val=f"({lift.expr_reg(rd)} & bitmask({width}))"
            if kind=="testbranch":val=f"({val} & (1ULL << {extra[1]}))"
            yield f"    if({val} {'!=' if extra[0] else '=='} 0)goto L{i+imm};"
        elif kind.startswith("fp_"):yield "    "+fp.emit(op)
        else:yield "    "+lift.emit_op(op,i)
    yield "}"

def write_fixture(f,va,seed,fixture):
    initial,flags,vectors,native,root=fixture
    def halves(values):return [part for x in values for part in (x&MASK,x>>64)]
    values=[va,seed,0,root,flags,*initial,*halves(vectors),
            native["nzcv"],native["fpsr"],*native["registers"],*halves(native["vectors"]),len(native["writes"])]
    for addr,b in native["writes"]:values.extend((addr,b))
    values.append(len(native["got"]))
    for address,value in native["got"]:values.extend((address,value))
    values.extend([len(native["trace"]),*native["trace"]])
    if "image_bytes" in native:
        values.append(len(native["image_bytes"]))
        for address,byte in native["image_bytes"]:values.extend((address,byte))
        values.extend([len(native["reads"]),*native["reads"]])
    f.write("case "+" ".join(f"{v:x}" for v in values)+"\n")

def write_cpp(out,available,accepted,immutable_evidence=False):
    all_needed=set()
    for va in accepted:all_needed.update(closure(va,available))
    all_needed=sorted(all_needed)
    header=lift.HEADER.replace("#include <map>","#include <map>\n#include <stdexcept>\n#include <cmath>\n#include <cfenv>\n#include <cstring>\n#include <limits>\n#include <type_traits>")
    header=header.replace("std::uint64_t code_base{};","std::uint64_t code_base{}; std::uint32_t fpsr{};")
    header+=fp.CPP
    header=header.replace("virtual ~Memory() = default;","virtual ~Memory() = default;\n    virtual void instruction(std::uint64_t address) = 0;")
    header+="".join(f"void fn_{a:08x}(Registers&,Memory&);\n" for a in all_needed)+"}\n"
    (out/"leaf.hpp").write_text(header)
    chunks=[]
    for start in range(0,len(all_needed),128):
        name=f"calls_{start//128:03d}.cpp"
        chunks.append(name)
        cpp=['#include "leaf.hpp"','namespace gt403::leaf {']
        for a in all_needed[start:start+128]:cpp.extend(emit(available[a]))
        (out/name).write_text("\n".join(cpp+["}"])+"\n")
    # Reuse the exact fixture parser with a separate trace-extended schema.
    cpp=native_fixtures.CPP.replace("#include <utility>","#include <utility>\n#include <vector>")
    cpp=cpp.replace("    std::map<Word,std::uint8_t> data;","    std::map<Word,std::uint8_t> data,initial;\n    std::vector<Word> trace;\n    void instruction(Word a) override {\n        if(trace.size()>=2048)throw std::runtime_error(\"trace limit exceeded\");\n        trace.push_back(a);\n    }")
    old='const auto value=it==data.end()?static_cast<std::uint8_t>(a^(a>>8)^0x5a):it->second;'
    assert old in cpp
    cpp=cpp.replace(old,'const auto init=initial.find(a); const auto value=it!=data.end()?it->second:init!=initial.end()?init->second:static_cast<std::uint8_t>(a^(a>>8)^0x5a);')
    tail=native_fixtures.TAIL.replace("gt403-native-fixtures-v5","gt403-call-fixtures-v4")
    tail=tail.replace("read(f,expected.nzcv);","read(f,expected.nzcv);read(f,expected.fpsr);")
    tail=tail.replace("state.nzcv!=expected.nzcv","state.nzcv!=expected.nzcv||state.fpsr!=expected.fpsr")
    anchor="            const auto it=std::lower_bound"
    if anchor not in tail:raise ValueError("fixture runner anchor changed")
    tail=tail.replace(anchor,'''            Word got_count=0;read(f,got_count);
            if(got_count>2048)throw std::runtime_error("invalid GOT count");
            std::map<Word,std::uint8_t> initial_memory;
            for(Word i=0;i<got_count;++i) {
                Word address=0,value=0;read(f,address);read(f,value);
                for(unsigned j=0;j<8;++j)
                    if(!initial_memory.emplace(address+j,static_cast<std::uint8_t>(value>>(j*8))).second)
                        throw std::runtime_error("overlapping GOT bindings");
            }
            Word trace_count=0;read(f,trace_count);
            if(!trace_count||trace_count>2048)throw std::runtime_error("invalid trace count");
            std::vector<Word> expected_trace(trace_count);
            for(auto& a:expected_trace)read(f,a);
'''+anchor)
    anchor="memory.data!=expected_memory"
    if anchor not in tail:raise ValueError("fixture comparison anchor changed")
    tail=tail.replace(anchor,anchor+"||memory.trace!=expected_trace")
    tail=tail.replace("            NativeMemory memory;","            NativeMemory memory; memory.initial=initial_memory;")
    if immutable_evidence:
        cpp=cpp.replace("    std::vector<Word> trace;","    std::vector<Word> trace;\n    std::set<Word> reads;")
        anchor="            const auto a=address+j;"
        if anchor not in cpp:raise ValueError("read evidence insertion anchor changed")
        cpp=cpp.replace(anchor,anchor+"\n            reads.insert(a);")
        tail=tail.replace("gt403-call-fixtures-v4","gt403-call-immutable-fixtures-v1")
        anchor="            const auto it=std::lower_bound"
        if anchor not in tail:raise ValueError("image evidence parser anchor changed")
        tail=tail.replace(anchor,'''            Word image_count=0;read(f,image_count);
            if(!image_count||image_count>65536)throw std::runtime_error("invalid image byte count");
            std::set<Word> image_addresses;
            for(Word i=0;i<image_count;++i) {
                Word address=0;unsigned byte=0;read(f,address);read(f,byte);
                if(byte>255||!initial_memory.emplace(address,static_cast<std::uint8_t>(byte)).second)
                    throw std::runtime_error("invalid immutable image byte");
                image_addresses.insert(address);
            }
            Word read_count=0;read(f,read_count);
            if(!read_count||read_count>65536)throw std::runtime_error("invalid read count");
            std::set<Word> expected_reads;
            for(Word i=0;i<read_count;++i) {
                Word address=0;read(f,address);
                if(!expected_reads.insert(address).second)throw std::runtime_error("duplicate read address");
            }
            for(auto address:image_addresses)
                if(!expected_reads.count(address)||expected_memory.count(address))
                    throw std::runtime_error("unread or written immutable byte");
'''+anchor)
        tail=tail.replace("memory.trace!=expected_trace","memory.trace!=expected_trace||memory.reads!=expected_reads")
    with (out/"call-runner.cpp").open("w") as f:
        f.write(cpp)
        for a in accepted:f.write(f"    {{0x{a:x}ULL,fn_{a:08x}}},\n")
        f.write(tail)
    (out/"CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.16)\nproject(gt403_calls LANGUAGES CXX)\nset(CMAKE_CXX_STANDARD 17)\nset(CMAKE_CXX_STANDARD_REQUIRED ON)\nadd_executable(call_tests call-runner.cpp "+" ".join(chunks)+")\ntarget_compile_options(call_tests PRIVATE -Wall -Wextra -Wpedantic -Werror -frounding-math -ffp-contract=off -fno-fast-math)\n")
    (out/"closure-manifest.json").write_text(json.dumps([available[a] for a in all_needed],indent=2)+"\n")
    return len(all_needed)

def generate(elf,leaf,previous,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("ELF SHA-256 mismatch")
    available,candidates,report=collect(data,leaf,previous)
    print(json.dumps(report,indent=2),flush=True)
    out.mkdir(parents=True,exist_ok=False)
    accepted=[]
    skipped=collections.Counter()
    with (out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v4\n")
        for va in candidates:
            fixtures=[]
            for seed in (0,1):
                fixture,reason=native_case(va,available,seed)
                if reason:
                    skipped[reason]+=1
                    break
                fixtures.append(fixture)
            if len(fixtures)!=2:continue
            for seed,fixture in enumerate(fixtures):write_fixture(f,va,seed,fixture)
            accepted.append(va)
        f.write(f"end {2*len(accepted):x} 0\n")
    if not accepted:
        print(json.dumps(dict(report,skipped_candidates=dict(skipped)),indent=2),flush=True)
        raise ValueError("no complete native direct-call candidates")
    prior={x["va"] for x in json.loads((previous/"manifest.json").read_text())}
    assert prior<=set(accepted), f"previous verified roots lost: {sorted(prior-set(accepted))[:20]}"
    needed=write_cpp(out,available,accepted)
    rows=[available[a] for a in accepted]
    (out/"manifest.json").write_text(json.dumps(rows,indent=2)+"\n")
    (out/"native-oracle-functions.json").write_text(json.dumps([dict(va=a,native_cases_passed=2) for a in accepted])+"\n")
    report.update(elf_sha256=lift.SHA,lifted=len(rows),lifted_instruction_bytes=sum(r["size"] for r in rows),
                  closure_functions=needed,native_cases_passed=2*len(rows),
                  max_depth=max(r["depth"] for r in rows),skipped_candidates=dict(skipped),
                  new_roots=len(accepted)-len(prior),guarded_fp_roots=sum(r["contains_fp"] for r in rows),
                  guarded_fp_standalone_roots=sum(r["contains_fp"] and not r["targets"] for r in rows),loop_containing_roots=sum(r["contains_internal_loop"] for r in rows),
                  roots_over_256_bytes=sum(r["size"]>256 for r in rows),
                  classification="candidate_until_compiled_native_trace_and_state_replay_pass")
    (out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

def self_test():
    assert decode_extent(0x1000,[0x94000004,lift.RET])[0][1]=={0x1010}
    assert decode_extent(0x1000,[0x14000004])[0][0][0][0]=="tail"
    assert decode_extent(0x1000,[0x94000001,lift.RET])[1]=="internal_bl"
    assert decode_extent(0x1000,[0x14000000,lift.RET])[1]=="no_structural_route_to_return"
    assert decode_extent(0x1000,[0x71000400,0x54ffffe1,lift.RET])[1] is None

if __name__=="__main__":
    self_test()
    fp.self_test()
    p=argparse.ArgumentParser()
    p.add_argument("--elf",required=True,type=pathlib.Path)
    p.add_argument("--leaf",required=True,type=pathlib.Path)
    p.add_argument("--previous",required=True,type=pathlib.Path)
    p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args()
    generate(a.elf,a.leaf,a.previous,a.out)
