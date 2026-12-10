#!/usr/bin/env python3
"""Exact compact AArch64 switch tables with exhaustive index replay.

Only an unsigned compare/HI guard and a compact immutable byte/halfword
table with an explicit PC-relative code base are admitted. Each target must
be inside the same exact function extent. No arbitrary indirect targets,
synthetic table contents, or extra source/ABI coverage are claimed.
"""
import argparse
import collections
import csv
import hashlib
import inspect
import json
import pathlib
import struct
import fde_batch as fde
import provenance_batch as prov
import local_fp as local
import extra_fp
import extra_integer_simd
from local_fp import calls,lift
from elf_image import Image

CATALOG=16413902490
MAX_INDEX=64

def decode_switch(va,words,image):
    ops=[]
    sites=[]
    targets=set()
    for i,w in enumerate(words):
        pc=va+i*4
        if w&0xfffffc1f==0xd61f0000:
            sites.append(i);ops.append(None);continue
        if w&0xfc000000 in (0x94000000,0x14000000):
            target=pc+4*lift.sign_value(w&0x3ffffff,26)
            inside=va<=target<va+4*len(words)
            if w&0xfc000000==0x94000000 or not inside:
                if inside:return None,"internal_bl"
                ops.append(("call" if w&0xfc000000==0x94000000 else "tail",0,0,target,64))
                targets.add(target);continue
        op=lift.decode(w)
        if op is None:op=calls.fp.decode(w)
        if op is None:return None,"unsupported_word"
        if op[0] in lift.BRANCHES and not 0<=i+op[3]<len(words):return None,"external_branch"
        ops.append(op)
    if len(sites)!=1:return None,"not_single_indirect_jump"
    j=sites[0];reg=(words[j]>>5)&31
    if j<6 or reg>=30:return None,"short_switch_prefix"
    add=ops[j-1];load=ops[j-2]
    # add Xtarget,Xlabel,Xoffset,lsl #2; ldrb/ldrh Woffset,[Xtable,Windex,uxtw]
    if add[0]!="regop" or add[1]!=reg or add[4:]!=(64,"add",0,2):return None,"not_scaled_code_offset"
    label_reg,offset_reg=add[2:4]
    if load[0]!="indexed" or load[1]!=offset_reg or load[4]!=32 or load[5]!="load" or load[6] not in (8,16):return None,"not_compact_table_load"
    table_reg,index_reg=load[2:4]
    bits,option,shift=load[6:9]
    if option not in (2,3) or shift!=(bits//8).bit_length()-1:return None,"unsupported_table_index_extend"
    if len({table_reg,label_reg,index_reg})!=3 or index_reg not in (0,1,2,3):return None,"ambiguous_index_provenance"
    # Permit scheduling of the two independent PC-relative address chains.
    # Guard must dominate the entire dispatch sequence.
    guard=None
    for k in range(j-3,max(-1,j-11),-1):
        if ops[k][0]=="flagbranch" and ops[k][5]==8 and k>0:
            cmp=ops[k-1]
            if cmp[0]=="flagimm" and cmp[1]==31 and cmp[2]==index_reg and cmp[4:]==(32,"sub"):
                guard=k;break
    if guard is None:return None,"no_unsigned_range_guard"
    limit=ops[guard-1][3];default=guard+ops[guard][3]
    if not 0<=limit<MAX_INDEX or not j<default<len(ops):return None,"range_or_default"
    # The selector is an explicit entry GP argument. To avoid an unproved
    # prefix, require entry compare or an initial harmless PC-address op.
    if guard!=1:return None,"nonentry_range_guard"
    vals={}
    for k in range(guard+1,j-2):
        op=ops[k]
        if op[0]=="pcaddr":
            pc=va+4*k
            vals[op[1]]=((pc&~4095) if op[5] else pc)+op[3]
        elif op[0]=="add" and op[4]==64 and op[2] in vals:
            vals[op[1]]=vals[op[2]]+op[3]
        else:return None,"unproved_dispatch_prefix"
        if op[1]==index_reg:return None,"overwritten_index"
    if table_reg not in vals or label_reg not in vals:return None,"unknown_table_or_label"
    table=vals[table_reg];base=vals[label_reg];width=bits//8
    if option==3 and ops[guard-1][4]==32:
        # Native compares Windex but uses Xindex. The admitted domain is
        # zero-extended inputs; the runtime checks exact in-range target.
        index_width=64
    else:index_width=32
    raw=image.immutable(table,(limit+1)*width)
    if raw is None:return None,"not_exact_immutable_table"
    destinations=[base+4*int.from_bytes(raw[i:i+width],"little") for i in range(0,len(raw),width)]
    if not all(va+4*j<d<va+4*len(words) and d%4==0 for d in destinations):return None,"table_target_outside_extent"
    # No route back into dispatch prefix, and all reachable nodes must
    # have a path to an actual return or closed external tail.
    ops[j]=("switch",reg,index_reg,table,64,tuple(destinations),default,limit,index_width)
    edges={};reverse=collections.defaultdict(set);exits=set()
    for i,op in enumerate(ops):
        kind=op[0]
        if kind in ("return","tail"):edges[i]=set();exits.add(i)
        elif kind=="switch":edges[i]={(d-va)//4 for d in destinations}
        elif kind=="branch":edges[i]={i+op[3]}
        elif kind in lift.BRANCHES:edges[i]={i+1,i+op[3]}
        else:edges[i]={i+1}
        if any(not 0<=d<len(ops) for d in edges[i]):return None,"falls_outside_extent"
        if i>j and any(d<=j for d in edges[i]):return None,"reentry_to_dispatch"
        for d in edges[i]:reverse[d].add(i)
    def reach(start,graph):
        seen=set(start);todo=list(start)
        while todo:
            for d in graph.get(todo.pop(),()):
                if d not in seen:seen.add(d);todo.append(d)
        return seen
    reachable=reach({0},edges)
    if not reachable<=reach(exits,reverse) or j not in reachable:return None,"incomplete_cfg"
    if any(d<=i for i in reachable for d in edges[i]):return None,"cyclic_switch_body"
    return dict(ops=ops,targets=sorted(targets),switch_evidence=dict(
        instruction_index=j,index_register=index_reg,index_width=index_width,limit=limit,
        default_va=va+4*default,table_va=table,element_bytes=width,table_hex=raw.hex(),
        code_base_va=base,destinations=destinations)),None

def switch_emit():
    source=inspect.getsource(calls.emit)
    anchor="    yield f\"void fn_{va:08x}(Registers& r,Memory& m) {{\"\n"
    assert source.count(anchor)==1
    source=source.replace(anchor,"    targets.update((d-va)//4 for op in ops if op[0]=='switch' for d in op[5])\n"+anchor)
    anchor='        elif kind=="branch":yield f"    goto L{i+imm};"\n'
    assert source.count(anchor)==1
    source=source.replace(anchor,
        '        elif kind=="switch":\n'
        '            for d in sorted(set(extra[0])):\n'
        '                yield f"    if(r.x[{rd}]==base+{d-va}ULL)goto L{(d-va)//4};"\n'
        '            yield \'    throw std::runtime_error("unexpected switch target");\'\n'+anchor)
    scope=dict(vars(calls));exec(compile(source,"<switch emitter>","exec"),scope)
    return scope["emit"]

def make_replay(image,actual_bytes,profile,index,index_reg):
    native=inspect.getsource(calls.native_case)
    anchor='        if kind in ("virtual_call","virtual_tail","indirect_call","indirect_tail"):\n'
    assert native.count(anchor)==1
    native=native.replace(anchor,
        '        if kind=="switch":\n'
        '            index_value=uc.reg_read(ids[op[2]]) & ((1<<op[8])-1)\n'
        '            target=uc.reg_read(ids[op[1]])\n'
        '            if index_value>op[7] or target!=bias+op[5][index_value]:\n'
        '                block("unexpected_switch_target",pc=addr,index=index_value,target=target);uc.emu_stop();return\n'
        '            expected={target};return\n'+anchor)
    source=inspect.getsource(prov.compile_replay)
    anchor="source=inspect.getsource(calls.native_case)"
    assert source.count(anchor)==1
    source=source.replace(anchor,"source=native")
    def overlay(initial,seed,profile):
        words=prov.overlay(initial,seed,profile)
        initial[index_reg]=index
        return words
    # The provenance adapter captures the supplied overlay from its globals.
    scope=dict(vars(prov),native=native,overlay=overlay)
    exec(compile(source,"<switch provenance adapter>","exec"),scope)
    return scope["compile_replay"](image,None,profile,actual_bytes)

def discover(image,profile,va,available,seed,index,e):
    actual={e["table_va"]+i:b for i,b in enumerate(bytes.fromhex(e["table_hex"]))}
    bias=lift.CODE_BIAS+(seed<<32)
    for attempt in range(65):
        diag={}
        case,why=make_replay(image,actual,profile,index,e["index_register"])(va,available,seed,diagnostic=diag)
        if why is None:return case,None,diag,attempt
        if why!="unproved_image_access" or diag.get("access")==17:return None,why,diag,attempt
        missing=[at-bias for at in diag.get("missing",[])]
        if not missing or any(image.immutable(at,1) is None for at in missing):return None,why,diag,attempt
        before=len(actual)
        for at in missing:
            # Only requested exact bytes, with a bounded replay restart.
            actual[at]=image.immutable(at,1)[0]
        if not before<len(actual)<=65536:return None,"immutable_discovery_budget",diag,attempt
    return None,"immutable_discovery_attempt_budget",diag,65

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==17030
    rows={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,uses_global,graph=fde.collect(data,a.leaf,a.previous)
    text,symbols=lift.read_elf(data)
    ordered=sorted(symbols);candidates={};failures=collections.Counter();samples=collections.defaultdict(list)
    for i,va in enumerate(ordered):
        r=rows.get(va)
        if not r or r["defined_symbol"]!="1" or r["machine_lift"] or r["semantic_model"]:continue
        sizes={s for s,_ in symbols[va]}
        if len(sizes)!=1:continue
        n=next(iter(sizes))
        if not(4<=n<=1024 and n%4==va%4==0 and text[3]<=va<va+n<=text[3]+text[5]):continue
        if i+1<len(ordered) and ordered[i+1]<va+n:continue
        off=text[4]+va-text[3]
        words=struct.unpack_from("<"+"I"*(n//4),data,off)
        if not any(w&0xfffffc1f==0xd61f0000 for w in words):continue
        row,why=decode_switch(va,words,image)
        if why is None and any(t not in available or uses_global[t] for t in row["targets"]):why="unclosed_external_dependency"
        if why:
            failures[why]+=1
            if len(samples[why])<10:samples[why].append(dict(va=va,name=r["name"],words=[f"{w:08x}" for w in words]))
            continue
        row.update(va=va,size=n,words=[f"{w:08x}" for w in words],aliases=sorted({s for _,s in symbols[va]}),kind="text")
        depth=1+max(available[t]["depth"] for t in row["targets"]) if row["targets"] else 0
        cyclic=any(available[t]["contains_internal_loop"] for t in row["targets"])
        bound=fde.BUDGET if cyclic else len(row["ops"])+sum(available[o[3]]["expanded_instruction_bound"] for o in row["ops"] if o[0] in ("call","tail"))
        if depth>fde.DEPTH or bound>fde.BUDGET:failures["closure_budget"]+=1;continue
        row.update(depth=depth,contains_internal_loop=cyclic,expanded_instruction_bound=bound,
            contains_fp=any(o[0].startswith("fp_") for o in row["ops"]) or any(available[t]["contains_fp"] for t in row["targets"]))
        candidates[va]=row
    a.out.mkdir()
    (a.out/"structural-diagnostics.json").write_text(json.dumps(dict(counts=dict(failures),samples=samples),indent=2)+"\n")
    print(json.dumps(dict(eligible=len(candidates),structural_rejections=dict(failures)),indent=2),flush=True)
    available.update(candidates)
    accepted=[];rejected=[];evidence=[];total=0
    with (a.out/"call-fixtures.txt").open("w") as f:
        f.write("gt403-call-immutable-fixtures-v1\n")
        for va,row in sorted(candidates.items()):
            e=row["switch_evidence"];limit=e["limit"];fail={}
            for profile in ("aligned_normal","aligned_plain","wide_zero","aligned_fields"):
                cases=[];seeds=[]
                # Exhaust every in-range index and one unsigned out-of-range
                # case, at two independent image bases and input seeds.
                for index in range(limit+2):
                    for seed in (0,1):
                        case,why,diag,n=discover(image,profile,va,available,seed,index,e)
                        if why:
                            fail[profile]=dict(reason=why,index=index,seed=seed,diagnostic=diag);break
                        trace=case[3]["trace"];bias=case[4]-va
                        pc=bias+va+4*e["instruction_index"]
                        if index<=limit:
                            assert pc in trace and trace[trace.index(pc)+1]==bias+e["destinations"][index]
                            addr=bias+e["table_va"]+index*e["element_bytes"]
                            assert set(range(addr,addr+e["element_bytes"]))<=dict(case[3]["image_bytes"]).keys()
                        else:
                            assert pc not in trace and bias+e["default_va"] in trace
                        cases.append(case)
                        seeds.append(dict(index=index,seed=seed,discovery_restarts=n,
                            image_bytes=len(case[3]["image_bytes"]),read_bytes=len(case[3]["reads"])))
                    if profile in fail:break
                if len(cases)!=2*(limit+2):continue
                row["bulk_fixture_profile"]=profile
                for k,case in enumerate(cases):calls.write_fixture(f,va,k,case)
                total+=len(cases);accepted.append(va)
                evidence.append(dict(va=va,profile=profile,switch=e,cases=seeds))
                break
            else:rejected.append(dict(elf_va=f"{va:08x}",name=rows[va]["name"],reasons=json.dumps(fail,sort_keys=True)))
        f.write(f"end {total:x} 0\n")
    with (a.out/"rejected-candidates.tsv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=["elf_va","name","reasons"],delimiter="\t");w.writeheader();w.writerows(rejected)
    (a.out/"switch-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=CATALOG,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,eligible=len(candidates),considered=len(candidates),lifted=len(accepted),
        native_cases_passed=total,semantic_coverage_credit=0,structural_rejections=dict(failures),
        classification="exact_compact_switch_table_exhaustive_index_replay_candidate",
        max_extent=1024,depth_limit=fde.DEPTH,execution_budget=fde.BUDGET,
        profile_counts=dict(collections.Counter(available[v]["bulk_fixture_profile"] for v in accepted)))
    if accepted:
        calls.emit=switch_emit()
        report["closure_functions"]=prov.write_cpp(a.out,available,accepted)
        runner=a.out/"call-runner.cpp";s=runner.read_text()
        assert s.count("seed>1||")==1
        runner.write_text(s.replace("seed>1||","seed>129||"))
        (a.out/"manifest.json").write_text(json.dumps([available[v] for v in accepted],indent=2)+"\n")
        (a.out/"native-oracle-functions.json").write_text(json.dumps([dict(va=r["va"],native_cases_passed=len(r["cases"])) for r in evidence])+"\n")
    (a.out/"coverage.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2),flush=True)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=2000)
    generate(p.parse_args())
