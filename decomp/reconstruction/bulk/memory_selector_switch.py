#!/usr/bin/env python3
"""Machine-lift exact memory-derived affine selectors and original switch tables.

Only one unsigned byte/halfword/word load from an unchanged incoming
pointer may supply the compared selector. No stores, calls, guessed memory
targets or unguarded entries are admitted in the dispatch prefix. Replay
every in-range index and the first out-of-range index with two independent
object/image bases and full compiled trace/state/read-set comparison.
"""
import argparse
import inspect
import pathlib
import switch_batch as base
import scheduled_switch as scheduled

CATALOG=16500551893
MAX_INDEX=512

def zero_fp(word):
    return word in (0x1e2703e0,0x9e6703e0)

def affine(op,known):
    kind,rd,rn,imm,width,*extra=op
    mask=0xffffffff
    if width!=32 or rd>=31:return False
    if kind=="const":value=(None,imm&mask)
    elif kind=="keep" and rd in known and known[rd][0] is None:
        value=(None,(known[rd][1]&~(0xffff<<extra[0]))|imm)
    elif kind in ("move","add","sub") and rn in known:
        src,delta=known[rn]
        value=(src,(delta+(imm if kind=="add" else -imm if kind=="sub" else 0))&mask)
    elif kind=="regop" and extra[0] in ("add","sub") and extra[1:]==[0,0] and rn in known and imm in known:
        a,b=known[rn],known[imm]
        if b[0] is None:
            value=(a[0],(a[1]+(b[1] if extra[0]=="add" else -b[1]))&mask)
        elif a[0] is None and extra[0]=="add":
            value=(b[0],(a[1]+b[1])&mask)
        else:return False
    else:return False
    known[rd]=value
    return True

def decode_factory():
    source=inspect.getsource(base.decode_switch)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    replace("    add=ops[j-1];load=ops[j-2]\n",'''    add=ops[j-1]
    loads=[k for k in range(max(0,j-5),j-1) if ops[k][0]=="indexed"]
    if len(loads)!=1:return None,"not_single_scheduled_table_load"
    load_index=loads[0];load=ops[load_index]
''')
    lo=source.index("    guard=None\n");hi=source.index("    index_width=64 if option==3 else 32\n",lo)
    source=source[:lo]+'''    guards=[k for k in range(load_index) if ops[k][0]=="flagbranch" and ops[k][5]==8]
    if len(guards)!=1:return None,"not_single_dominating_hi_guard"
    guard=guards[0]
    cmps=[k for k in range(guard) if ops[k][0]=="flagimm" and ops[k][1]==31 and ops[k][4:]==(32,"sub")]
    if len(cmps)!=1:return None,"not_single_unsigned_compare"
    compare=cmps[0];cmp=ops[compare]
    limit=cmp[3];default=guard+ops[guard][3]
    if not 0<=limit<MAX_INDEX or not j<default<len(ops):return None,"range_or_default"
    if guard>8 or load_index>14:return None,"prefix_budget"
    known={r:(r,0) for r in range(4)}
    known[31]=(None,0)
    ptrs=set(range(4))
    memory_loads=0
    vals={}
    guarded=None
    for k in range(load_index):
        op=ops[k]
        if k==compare:
            guarded=known.get(cmp[2])
            if guarded is None or guarded[0] is None:return None,"no_affine_guarded_argument"
            continue
        if k==guard:continue
        if zero_fp(words[k]):continue
        rd=op[1]
        if k>guard and op[0]=="pcaddr":
            pc=va+4*k
            vals[rd]=((pc&~4095) if op[5] else pc)+op[3]
            known.pop(rd,None)
        elif k>guard and op[0]=="add" and op[4]==64 and op[2] in vals:
            vals[rd]=vals[op[2]]+op[3];known.pop(rd,None)
        elif k<compare and op[0]=="load" and op[2] in ptrs and op[4] in (8,16,32) and 0<=op[3]<=4096:
            # The source pointer must still be its original incoming value.
            # A load clobbers the destination, including if it is the base.
            memory_loads+=1
            if memory_loads!=1:return None,"multiple_memory_selector_loads"
            n=op[4]//8
            if op[3]%n or (op[3]%8)+n>8:return None,"unaligned_selector_field"
            known[rd]=((op[2],op[3],op[4],k),0);vals.pop(rd,None)
        elif affine(op,known):vals.pop(rd,None)
        else:return None,"unproved_scheduled_prefix"
        ptrs.discard(rd)
    if known.get(index_reg)!=guarded:return None,"guard_selector_mismatch"
    source,delta=guarded
    if not isinstance(source,tuple):return None,"not_memory_selector"
    entry_reg,mem_off,mem_bits,mem_index=source
    if any(((index-delta)&0xffffffff)>=(1<<mem_bits) for index in range(limit+2)):
        return None,"incomplete_representable_selector_domain"
    if table_reg not in vals or label_reg not in vals:return None,"unknown_table_or_label"
    table=vals[table_reg];base=vals[label_reg];width=bits//8
    # The load overwrites its destination. No later instruction may
    # modify either source of the final code address addition.
    for k in range(load_index+1,j-1):
        op=ops[k]
        if zero_fp(words[k]):continue
        if op[0] not in ("const","move","keep") or op[1] in (offset_reg,label_reg):return None,"unproved_scheduled_offset"
'''+source[hi:]
    replace("        label_reg=add[2];scale=4;signed=False","        offset_reg=load[1];label_reg=add[2];scale=4;signed=False")
    replace("instruction_index=j,load_index=j-2,index_register=index_reg,index_width=index_width,",
            "instruction_index=j,load_index=load_index,index_register=index_reg,index_width=index_width,guard_index=guard,compare_index=compare,")
    replace("entry_index_register=entry_reg,selector_delta=delta,limit=limit,",
            "entry_index_register=entry_reg,selector_delta=delta,limit=limit,selector_memory_offset=mem_off,selector_memory_bits=mem_bits,selector_load_index=mem_index,")
    scope=dict(vars(base),affine=affine,zero_fp=zero_fp,MAX_INDEX=MAX_INDEX)
    exec(compile(source,"<memory selector switch proof>","exec"),scope)
    return scope["decode_switch"]

def replay_factory():
    source=inspect.getsource(base.make_replay)
    old='        initial[e["entry_index_register"]]=(index-e["selector_delta"])&0xffffffff'
    new='''        addr=initial[e["entry_index_register"]]+e["selector_memory_offset"]
        n=e["selector_memory_bits"]//8
        raw=(index-e["selector_delta"])&0xffffffff
        assert 0<=raw<1<<(8*n) and addr>=0x10000
        shift=8*(addr%8);mask=((1<<(8*n))-1)<<shift
        word=addr&~7
        words[word]=(words.get(word,0)&~mask)|(raw<<shift)'''
    assert source.count(old)==1
    scope=dict(vars(base))
    exec(compile(source.replace(old,new),"<memory selector replay>","exec"),scope)
    return scope["make_replay"]

def generate(a):
    source=inspect.getsource(base.generate)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    replace('summary["unique_modeled_dynamic_starts"]==17030','summary["unique_modeled_dynamic_starts"]==23444')
    replace('classification="exact_compact_switch_table_exhaustive_index_replay_candidate"',
            'classification="exact_memory_selector_switch_table_exhaustive_index_replay_candidate"')
    replace('runner.write_text(s.replace("seed>1||","seed>129||"))',
            'runner.write_text(s.replace("seed>1||","seed>1025||"))')
    replace('    for i,va in enumerate(ordered):',
        '    inventory=local.read_tsv(a.catalog/"automation-inventory.tsv")\n'
        '    shortlist={int(r["elf_va"],16) for r in inventory if r["route"]=="small_instruction_extension_candidate" and json.loads(r["unsupported_families"])=={"indirect_jump":1}}\n'
        '    assert len(shortlist)==381\n'
        '    for i,va in enumerate(ordered):\n'
        '        if va not in shortlist:continue')
    # No old structural admission is retried.
    replace('        row,why=decode_switch(va,words,image)',
            '        row,why=decode_switch(va,words,image)\n'
            '        if why is None and (original_decode(va,words,image)[1] is None or scheduled_decode(va,words,image)[1] is None):why="previously_admitted_selector"')
    replace('                        trace=case[3]["trace"];bias=case[4]-va',
            '                        trace=case[3]["trace"];bias=case[4]-va\n'
            '                        field=case[0][e["entry_index_register"]]+e["selector_memory_offset"]\n'
            '                        assert set(range(field,field+e["selector_memory_bits"]//8))<=set(case[3]["reads"])\n'
            '                        assert bias+va+4*e["selector_load_index"] in trace')
    replace('seeds.append(dict(index=index,seed=seed,discovery_restarts=n,',
            'seeds.append(dict(index=index,seed=seed,discovery_restarts=n,selector_address=field,selector_value=(index-e["selector_delta"])&0xffffffff,')
    scope=dict(vars(base),make_replay=replay_factory())
    exec(compile(inspect.getsource(base.discover),"<memory selector discovery>","exec"),scope)
    scope.update(decode_switch=decode_factory(),original_decode=base.decode_switch,
                 scheduled_decode=scheduled.decode_factory(),CATALOG=CATALOG)
    exec(compile(source,"<memory selector switch batch>","exec"),scope)
    return scope["generate"](a)

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--limit",type=int,default=2000)
    generate(p.parse_args())
