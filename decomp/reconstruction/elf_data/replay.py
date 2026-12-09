#!/usr/bin/env python3
"""Provenance-index original ELF data and replay straight-line native models
against actual relocation-free read-only file bytes at two load biases.

All other ordinary argument memory is still a fixture. Reject any executed
image data access not backed by a proven immutable byte range. Only original
native instruction words, complete returns, exact memory read/write sets and
full register/vector/flag state can produce a verified data-backed case.
"""
import argparse,bisect,collections,csv,hashlib,json,pathlib,struct,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"leaf"))
import lift
import native_fixtures
from simd_lift import seed_vectors
from elf_image import Image,self_test
from unicorn import Uc,UcError,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_INVALID,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import arm64_const as ac
PAGE=4096
MASK=lift.MASK

def static_loads(ops,va,image,guarded_fp=False):
    # This transfer function intentionally recognizes only straight-line
    # chains; any unrecognized instruction discards known register values.
    known={31:(0,False)}; result=[]
    def record(index,base,off,size):
        if base is not None and base[1]:
            addr=base[0]+off
            result.append(dict(instruction_va=va+index*4,target_va=addr,size=size,
                               classification=image.classify(addr,size)))
    for i,op in enumerate(ops):
        kind,rd,rn,imm,width,*extra=op
        if kind in lift.BRANCHES or kind=="return":known={31:(0,False)};continue
        if kind=="pcaddr":
            if rd!=31:known[rd]=(((va+4*i)&~4095 if extra[0] else va+4*i)+imm,True)
        elif kind=="pcload":
            record(i,(va+4*i,True),imm,width//8)
            if not extra[1] and rd!=31:known.pop(rd,None)
        elif kind=="const":known[rd]=(imm,False)
        elif kind=="keep":
            old=known.get(rd)
            if old and not old[1]:
                shift=extra[0];known[rd]=((old[0]&~(65535<<shift))|imm,False)
            else:known.pop(rd,None)
        elif kind in ("add","sub","move"):
            src=known.get(rn)
            if src is None or src[1] and width!=64:known.pop(rd,None)
            else:
                value=src[0]+(imm if kind=="add" else -imm if kind=="sub" else 0)
                known[rd]=(value&((1<<width)-1),src[1])
        elif kind=="regop" and extra in (["add",0,0],["sub",0,0]) and width==64:
            a,b=known.get(rn),known.get(imm)
            if a is not None and b is not None and not(a[1] and b[1]) and (extra[0]!="sub" or not b[1]):
                known[rd]=((a[0]+(b[0] if extra[0]=="add" else -b[0]))&MASK,a[1] or b[1])
            else:known.pop(rd,None)
        elif kind in ("load","loads","loadpair"):
            bits=extra[0] if kind=="loads" else width
            record(i,known.get(rn),imm,bits//8*(2 if kind=="loadpair" else 1))
            known.pop(rd,None)
            if kind=="loadpair":known.pop(extra[0],None)
        elif kind=="indexed":
            name,bits,option,shift=extra
            index=known.get(imm)
            if name in ("load","loads") and index and not index[1]:
                record(i,known.get(rn),lift.extended(index[0],option,shift),bits//8)
            if name in ("load","loads"):known.pop(rd,None)
        elif kind=="v_mem":
            load,mode,rt2,option,shift=extra
            if load and mode==0:record(i,known.get(rn),imm,width//8*(1 if rt2<0 else 2))
            if mode:known.pop(rn,None)
        elif guarded_fp and kind.startswith("fp_"):
            # Current guarded FP decoder writes GP state only for scalar
            # FP-to-GPR conversions. Other FP ops write SIMD/NZCV/status.
            if kind in ("fp_to_int","fp_to_int_round"):known.pop(rd,None)
        elif guarded_fp and kind in ("v_const","v_scalar","v_logic","v_not","v_lane","v_multiply","v_wide_arithmetic","v_widen","v_narrow","v_dup_gp","v_dup_lane","v_gp","v_insert"):pass
        elif guarded_fp and kind=="v_extract":known.pop(rd,None)
        elif kind in ("store","storepair","nop"):pass
        else:known={31:(0,False)}
        known[31]=(0,False)
    return result

def write_tsv(path,fields,rows):
    with path.open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=fields,delimiter="\t");writer.writeheader();writer.writerows(rows)

def provenance(data,image,out):
    text,symbols=lift.read_elf(data)
    starts=set(symbols)
    reloc_counts=collections.Counter()
    reloc_rows=[]
    resolved={}
    for rel in image.relocs:
        target,binding=image.defined_function(rel,starts)
        s=image.symbols[rel.symbol]
        reloc_counts[(rel.encoding,rel.kind,binding)]+=1
        row=dict(offset=f"{rel.offset:08x}",type=rel.kind,symbol_index=rel.symbol,symbol=s["name"],
                 addend=str(rel.addend),encoding=rel.encoding,defined_function_va="" if target is None else f"{target:08x}",binding=binding)
        reloc_rows.append(row)
        if target is not None:resolved[rel.offset]=(target,binding)
    write_tsv(out/"dynamic-relocations.tsv",list(reloc_rows[0]),reloc_rows)
    # Exact vtable symbol extents, not a reconstruction of virtual indices:
    # aliases are retained, all function-pointer relocation records shown.
    vtables=[]
    slots=[]
    rel_offsets=image.relocation_offsets
    for s in image.symbols:
        if s["section"] in (0,0xfff1,0xfff2) or not s["size"] or not s["name"].startswith(("_ZTV","_ZTC")):continue
        start,end=s["va"],s["va"]+s["size"]
        vtables.append(dict(symbol=s["name"],elf_va=f"{start:08x}",size=s["size"]))
        lo,hi=bisect.bisect_left(rel_offsets,start),bisect.bisect_left(rel_offsets,end)
        for off in rel_offsets[lo:hi]:
            if off+8>end:continue
            for rel in image.reloc_by_offset[off]:
                target,binding=image.defined_function(rel,starts)
                slots.append(dict(vtable_symbol=s["name"],vtable_va=f"{start:08x}",byte_offset=off-start,
                    slot_va=f"{off:08x}",relocation_type=rel.kind,relocation_symbol=image.symbols[rel.symbol]["name"],
                    target_va="" if target is None else f"{target:08x}",binding=binding))
    write_tsv(out/"vtable-symbols.tsv",["symbol","elf_va","size"],vtables)
    write_tsv(out/"vtable-relocation-slots.tsv",["vtable_symbol","vtable_va","byte_offset","slot_va","relocation_type","relocation_symbol","target_va","binding"],slots)
    # Inventory all exact dynamic symbol extents, including unsupported
    # bodies. Independently decode each ADR/ADRP/literal reference; for
    # straight-line supported bodies also recover conservative load chains.
    adr=[];chains=[];ordered=sorted(starts)
    for i,va in enumerate(ordered):
        sizes={size for size,name in symbols[va]}
        if len(sizes)!=1:continue
        size=next(iter(sizes))
        if va%4 or size%4 or size<4 or va<text[3] or va+size>text[3]+text[5] or i+1<len(ordered) and ordered[i+1]<va+size:continue
        off=text[4]+va-text[3]
        ops=[]
        for j,(word,) in enumerate(struct.iter_unpack("<I",data[off:off+size])):
            op=lift.decode(word);ops.append(op)
            if op and op[0] in lift.PC_OPERATIONS:
                if op[0]=="pcaddr":
                    target=((va+j*4)&~4095 if op[5] else va+j*4)+op[3];kind="adrp_page" if op[5] else "adr"
                    length=1
                else:target=va+j*4+op[3];kind="literal_load";length=op[4]//8
                adr.append(dict(function_va=f"{va:08x}",instruction_va=f"{va+j*4:08x}",word=f"{word:08x}",kind=kind,
                    target_va=f"{target:08x}",size=length,classification=image.classify(target,length)))
        if any(op is None or op[0] in lift.BRANCHES for op in ops):continue
        for load in static_loads([list(o) for o in ops],va,image):
            chains.append(dict(function_va=f"{va:08x}",instruction_va=f'{load["instruction_va"]:08x}',
                target_va=f'{load["target_va"]:08x}',size=load["size"],classification=load["classification"]))
    write_tsv(out/"pc-relative-references.tsv",["function_va","instruction_va","word","kind","target_va","size","classification"],adr)
    write_tsv(out/"static-load-chains.tsv",["function_va","instruction_va","target_va","size","classification"],chains)
    return dict(load_segments=len(image.loads),dynamic_relocations=len(image.relocs),
        relocation_tables=image.relocation_tables,relocation_categories=[dict(encoding=k[0],type=k[1],binding=k[2],count=n) for k,n in sorted(reloc_counts.items())],
        exact_function_relocation_slots=len(resolved),vtable_symbols=len(vtables),
        vtable_relocation_records=len(slots),vtable_resolved_function_records=sum(bool(r["target_va"]) for r in slots),
        pc_relative_references=len(adr),static_load_chains=len(chains),
        static_load_classifications=dict(collections.Counter(r["classification"] for r in chains)),
        text_relocation_flag=image.textrel)

def native_case(row,image,loads,seed):
    bias=lift.CODE_BIAS+(0x100000000 if seed else 0);code_base=bias+row["va"]
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    code_end=code_base+len(code)
    overlay={}
    for load in loads:
        va,size=load["target_va"],load["size"]
        data=image.immutable(va,size)
        if data is None:continue
        for j,b in enumerate(data):
            addr=bias+va+j
            if code_base<=addr<code_end:return None,"immutable_bytes_overlap_code"
            overlay[addr]=b
    if not overlay:return None,"no_immutable_load"
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    mapped=set()
    blocked=[];written=set();read=set();real_reads=set()
    def map_page(page):
        if page in mapped:return
        u.mem_map(page,PAGE);u.mem_write(page,bytes((a^(a>>8)^0x5a)&255 for a in range(page,page+PAGE)));mapped.add(page)
    for page in range(code_base&-PAGE,((code_end-1)&-PAGE)+PAGE,PAGE):map_page(page)
    u.mem_write(code_base,code)
    for addr,b in sorted(overlay.items()):
        map_page(addr&-PAGE);u.mem_write(addr,bytes([b]))
    ids=[ac.UC_ARM64_REG_X0+i for i in range(29)]+[ac.UC_ARM64_REG_X29,ac.UC_ARM64_REG_X30,None,ac.UC_ARM64_REG_SP]
    initial=[0x200000+i*0x10000+(0x100000000 if seed else 0)+((i*37+seed*127)&255) for i in range(33)]
    initial[30]=code_end;initial[31]=0;initial[32]=0x70000000
    vectors=seed_vectors(seed);vids=[getattr(ac,f"UC_ARM64_REG_Q{i}") for i in range(32)]
    flags=15 if seed else 0
    for reg,value in zip(ids,initial):
        if reg is not None:u.reg_write(reg,value)
    for reg,value in zip(vids,vectors):u.reg_write(reg,value)
    u.reg_write(ac.UC_ARM64_REG_NZCV,flags<<28)
    u.reg_write(ac.UC_ARM64_REG_FPCR,0);u.reg_write(ac.UC_ARM64_REG_FPSR,0)
    def in_image(addr,size):
        lo,hi=addr-bias,addr+size-bias
        return any(lo<p[2] and hi>p[0] for p in image.loads)
    def invalid(uc,kind,addr,size,value,_):
        if addr<PAGE or addr+size>=(1<<48):
            blocked.append("inaccessible_address");return False
        for page in range(addr&-PAGE,((addr+size-1)&-PAGE)+PAGE,PAGE):map_page(page)
        return True
    def access(uc,kind,addr,size,value,_):
        if addr<code_end and addr+size>code_base:
            blocked.append("code_data_access");uc.emu_stop();return
        span=set(range(addr,addr+size))
        if in_image(addr,size):
            if kind==UC_MEM_WRITE or not span<=overlay.keys():
                blocked.append("unbacked_or_written_image_data");uc.emu_stop();return
            real_reads.update(span)
        if kind==UC_MEM_WRITE:written.update(span)
        else:read.update(span)
    u.hook_add(UC_HOOK_MEM_INVALID,invalid);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    try:u.emu_start(code_base,code_end,count=len(row["words"]))
    except UcError:
        if not blocked:raise
    if blocked:return None,blocked[0]
    if not real_reads:return None,"no_executed_immutable_read"
    if u.reg_read(ac.UC_ARM64_REG_PC)!=code_end:return None,"noncomplete_return"
    if u.reg_read(ac.UC_ARM64_REG_FPCR) or u.reg_read(ac.UC_ARM64_REG_FPSR):raise AssertionError("FP environment changed")
    native=dict(registers=[0 if reg is None else u.reg_read(reg) for reg in ids],vectors=[u.reg_read(reg) for reg in vids],
        nzcv=(u.reg_read(ac.UC_ARM64_REG_NZCV)>>28)&15,writes=[(a,u.mem_read(a,1)[0]) for a in sorted(written)],
        reads=sorted(read),initial_memory=sorted(overlay.items()),immutable_reads=sorted(real_reads))
    return (initial,flags,vectors,native,code_base),None

def write_fixture(f,va,seed,fixture):
    initial,flags,vectors,native,base=fixture
    def halves(values):return [part for x in values for part in (x&MASK,x>>64)]
    values=[va,seed,0,base,flags,*initial,*halves(vectors),native["nzcv"],*native["registers"],*halves(native["vectors"]),len(native["writes"])]
    for a,b in native["writes"]:values.extend((a,b))
    values.append(len(native["initial_memory"]))
    for a,b in native["initial_memory"]:values.extend((a,b))
    values.extend([len(native["reads"]),*native["reads"]])
    f.write("case "+" ".join(f"{v:x}" for v in values)+"\n")

def write_cpp(out,rows):
    header=lift.HEADER+"".join(f"void fn_{row['va']:08x}(Registers&,Memory&);\n" for row in rows)+"}\n"
    (out/"leaf.hpp").write_text(header)
    cpp=['#include "leaf.hpp"','namespace gt403::leaf {']
    for row in rows:
        cpp.append(f"void fn_{row['va']:08x}(Registers& r,Memory& m) {{")
        cpp.append("    (void)r;(void)m;")
        cpp.extend(lift.emit_body(row["ops"]));cpp.append("}")
    (out/"data-models.cpp").write_text("\n".join(cpp+["}"])+"\n")
    cpp=native_fixtures.CPP.replace("    std::map<Word,std::uint8_t> data;","    std::map<Word,std::uint8_t> data,initial;\n    std::set<Word> reads;")
    old="const auto value=it==data.end()?static_cast<std::uint8_t>(a^(a>>8)^0x5a):it->second;"
    assert old in cpp
    cpp=cpp.replace(old,"reads.insert(a);const auto init=initial.find(a); const auto value=it!=data.end()?it->second:init!=initial.end()?init->second:static_cast<std::uint8_t>(a^(a>>8)^0x5a);")
    tail=native_fixtures.TAIL.replace("gt403-native-fixtures-v4","gt403-immutable-data-fixtures-v1")
    anchor="            const auto it=std::lower_bound"
    assert anchor in tail
    tail=tail.replace(anchor,'''            Word count_initial=0;read(f,count_initial);
            if(count_initial>65536)throw std::runtime_error("invalid initial memory count");
            std::map<Word,std::uint8_t> initial_memory;
            for(Word i=0;i<count_initial;++i) {
                Word address=0;unsigned byte=0;read(f,address);read(f,byte);
                if(byte>255||!initial_memory.emplace(address,static_cast<std::uint8_t>(byte)).second)
                    throw std::runtime_error("invalid initial memory");
            }
            Word read_count=0;read(f,read_count);
            if(read_count>65536)throw std::runtime_error("invalid read count");
            std::set<Word> expected_reads;
            for(Word i=0;i<read_count;++i) {
                Word address=0;read(f,address);
                if(!expected_reads.insert(address).second)throw std::runtime_error("duplicate read address");
            }
'''+anchor)
    assert "NativeMemory memory;" in tail and "memory.data!=expected_memory" in tail
    tail=tail.replace("NativeMemory memory;","NativeMemory memory;memory.initial=initial_memory;")
    tail=tail.replace("memory.data!=expected_memory","memory.data!=expected_memory||memory.reads!=expected_reads")
    (out/"data-runner.cpp").write_text(cpp+"".join(f"    {{0x{r['va']:x}ULL,fn_{r['va']:08x}}},\n" for r in rows)+tail)

def generate(elf,leaf,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("original ELF hash mismatch")
    image=Image(data)
    out.mkdir(parents=True,exist_ok=False)
    report=provenance(data,image,out)
    print(json.dumps(report,indent=2),flush=True)
    leaf_report=json.loads((leaf/"coverage.json").read_text())
    rows=json.loads((leaf/"manifest.json").read_text())
    oracle={x["va"]:x["native_cases_passed"] for x in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert leaf_report["elf_sha256"]==lift.SHA and len(rows)==len(oracle)==leaf_report["lifted"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    accepted=[];details=[];skips=collections.Counter();candidate_count=0
    with (out/"data-fixtures.txt").open("w") as f:
        f.write("gt403-immutable-data-fixtures-v1\n")
        for row in sorted(rows,key=lambda x:x["va"]):
            if oracle[row["va"]]!=2 or not lift.has_pc_relative(row["ops"]) or any(op[0] in lift.BRANCHES for op in row["ops"]):continue
            ops,reason=lift.decode_body([int(w,16) for w in row["words"]])
            assert not reason and [list(o) for o in ops]==row["ops"]
            loads=static_loads(row["ops"],row["va"],image)
            if not any(r["classification"]=="immutable_file_data" for r in loads):continue
            candidate_count+=1
            cases=[]
            for seed in (0,1):
                fixture,reason=native_case(row,image,loads,seed)
                if fixture is None:skips[reason]+=1;break
                cases.append(fixture)
            if len(cases)!=2:continue
            for seed,fixture in enumerate(cases):write_fixture(f,row["va"],seed,fixture)
            accepted.append(row)
            details.append(dict(va=row["va"],loads=loads,native_cases=2,
                immutable_read_vas=sorted({a-lift.CODE_BIAS-(0x100000000 if seed else 0)
                    for seed,c in enumerate(cases) for a in c[3]["immutable_reads"]})))
        f.write(f"end {2*len(accepted):x} 0\n")
    if not accepted:raise ValueError("no complete immutable-data cases")
    write_cpp(out,accepted)
    (out/"manifest.json").write_text(json.dumps(details,indent=2)+"\n")
    report.update(elf_sha256=lift.SHA,data_candidates=candidate_count,data_backed_models=len(accepted),
        complete_native_cases=2*len(accepted),skipped_candidates=dict(skips),
        classification="candidate_until_compiled_native_data_replay_pass")
    (out/"data-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))
if __name__=="__main__":
    self_test()
    p=argparse.ArgumentParser()
    for arg in ("elf","leaf","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    a=p.parse_args();generate(a.elf,a.leaf,a.out)
