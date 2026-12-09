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

def decode_root(va,words,slots,available):
    known={}
    ops=[];used={};targets=set();sites=0
    def load(rd,address):
        if rd==31:return
        if address in slots:known[rd]=("slot",address)
        else:known.pop(rd,None)
    for i,w in enumerate(words):
        pc=va+i*4
        key=w&0xfffffc1f
        if key in (0xd61f0000,0xd63f0000):
            reg=(w>>5)&31
            value=known.get(reg)
            if reg>=30 or value is None or value[0]!="slot":return None,"unproven_indirect_register"
            slot=slots[value[1]];target=slot["target_va"]
            if target not in available:return None,"indirect_target_not_closed"
            op=("indirect_call" if key==0xd63f0000 else "indirect_tail",reg,0,target,64)
            used[value[1]]=slot;targets.add(target);sites+=1;known.clear()
        elif w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            if va<=target<va+len(words)*4:return None,"internal_branch_or_call"
            if target not in available:return None,"direct_target_not_closed"
            op=("call" if w&0xfc000000==0x94000000 else "tail",0,0,target,64)
            targets.add(target);known.clear()
        else:
            op=lift.decode(w)
            if op is None:op=fp.decode(w)
            if op is None:return None,"unsupported_word"
            kind,rd,rn,imm,width,*extra=op
            if kind in lift.BRANCHES:return None,"nonlinear_root"
            if kind=="pcaddr" and rd<31:
                known[rd]=("image",((pc&~4095) if extra[0] else pc)+imm)
            elif kind in ("add","sub","move") and width==64 and rd<31:
                value=known.get(rn)
                if value and kind=="move":known[rd]=value
                elif value and value[0]=="image":known[rd]=("image",value[1]+(imm if kind=="add" else -imm))
                else:known.pop(rd,None)
            elif kind=="load" and width==64:
                base=known.get(rn)
                load(rd,base[1]+imm if base and base[0]=="image" else None)
            elif kind=="pcload" and width==64 and extra==[False,False]:
                load(rd,pc+imm)
            elif kind in ("nop","return"):
                pass
            else:
                # Any unknown register effects, memory stores or flag-setting
                # instructions erase the entire proof, never preserve stale
                # registers. This is intentionally a small accepted subset.
                known.clear()
        ops.append(op)
        if op[0] in TERMINALS and i!=len(words)-1:return None,"early_terminal"
    if not sites:return None,"no_indirect_site"
    if ops[-1][0] not in TERMINALS:return None,"nonterminal_body"
    depth=1+max(available[t]["depth"] for t in targets)
    cyclic=any(available[t]["contains_internal_loop"] for t in targets)
    bound=calls.BUDGET if cyclic else len(ops)+sum(available[o[3]]["expanded_instruction_bound"] for o in ops if o[0] in CALLS)
    if depth>calls.DEPTH or bound>calls.BUDGET:return None,"expanded_depth_or_budget"
    return dict(ops=ops,targets=sorted(targets),depth=depth,expanded_instruction_bound=bound,
        contains_internal_loop=cyclic,contains_fp=any(o[0].startswith("fp_") for o in ops) or any(available[t]["contains_fp"] for t in targets),
        indirect_bindings=[used[a] for a in sorted(used)],indirect_sites=sites),None

def generate(elf,leaf,previous,virtual,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("ELF SHA-256 mismatch")
    image=Image(data)
    text,symbols=lift.read_elf(data)
    available,_,_=calls.collect(data,leaf,previous)
    slots=slots_for(image,set(symbols))
    prior=set()
    for artifact in (leaf,previous,virtual):
        report=json.loads((artifact/"coverage.json").read_text())
        rows=json.loads((artifact/"manifest.json").read_text())
        assert report["elf_sha256"]==lift.SHA and len(rows)==report["lifted"]
        prior.update(r["va"] for r in rows)
    rejected=collections.Counter();pending={};ordered=sorted(symbols);indirect_roots=0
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
        row,reason=decode_root(va,words,slots,available)
        if reason:rejected[reason]+=1;continue
        row.update(va=va,size=size,words=[f"{w:08x}" for w in words],aliases=sorted({n for _,n in symbols[va]}),kind="text")
        pending[va]=row
    print(json.dumps(dict(exact_relocation_slots=len(slots),indirect_roots=indirect_roots,
        structurally_closed_roots=len(pending),rejected=dict(rejected)),indent=2),flush=True)
    # Frozen direct-only dependency closure. No newly bound root may be a
    # dependency of another new root during this pass.
    available.update(pending)
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];skips=collections.Counter()
    with (out/"indirect-fixtures.txt").open("w") as f:
        f.write("gt403-call-fixtures-v3\n")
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
        (out/"empty-candidate-report.json").write_text(json.dumps(dict(rejected=dict(rejected),skipped=dict(skips)),indent=2))
        raise ValueError("no complete relocation-backed indirect roots")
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
    slots={0x1008:dict(slot_va=0x1008,target_va=0x2000)}
    target=dict(depth=0,expanded_instruction_bound=1,contains_internal_loop=False,contains_fp=False)
    # adrp x8, 0x1000; ldr x8,[x8,#8]; br x8
    row,reason=decode_root(0x1000,[0x90000008,0xf9400508,0xd61f0100],slots,{0x2000:target})
    assert reason is None and row["ops"][-1]==("indirect_tail",8,0,0x2000,64)
    assert decode_root(0x1000,[0x90000008,0xf9400508,0xd2800008,0xd61f0100],slots,{0x2000:target})[1]=="unproven_indirect_register"
    assert decode_root(0x1000,[0x90000008,0xf9400508,0xd61f0100],{}, {0x2000:target})[1]=="unproven_indirect_register"

if __name__=="__main__":
    self_test()
    p=argparse.ArgumentParser()
    for arg in ("elf","leaf","previous","virtual","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    a=p.parse_args()
    generate(a.elf,a.leaf,a.previous,a.virtual,a.out)
