#!/usr/bin/env python3
"""Exact original word-copy and zero-initialization contracts, not lifetimes."""
import argparse,collections,csv,hashlib,json,pathlib,re,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
import lift
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_MEM_WRITE
from unicorn import arm64_const as ac
RULES=[
("job_step_copy",r"ubiservices::JobAsyncWait<.+>::saveNextStep\(ubiservices::Job::Step const&\)",
"d10043ff f90007e0 f90003e1 f94007e0 91018000 f94003e1 a9400c22 a9000c02 a9410c22 a9010c02 f9401021 f9001001 910043ff d65f03c0"),
("deque_copy",r"std::_Deque_iterator<.+>::_Deque_iterator\(std::_Deque_iterator<.+> const&\)",
"d10043ff f90007e0 f90003e1 f94003e0 f9400001 f94007e0 f9000001 f94003e0 f9400401 f94007e0 f9000401 f94003e0 f9400801 f94007e0 f9000801 f94003e0 f9400c01 f94007e0 f9000c01 910043ff d65f03c0"),
("deque_zero",r"std::_Deque_iterator<.+>::_Deque_iterator\(\)",
"d10043ff f90007e0 f94007e0 f900001f f94007e0 f900041f f94007e0 f900081f f94007e0 f9000c1f 910043ff d65f03c0")]
PREFIX="LibraryStateModel::"
SIZE=256
CASES=8
def classify(name,words):
    for rule,pattern,expected in RULES:
        if words==expected.split() and re.fullmatch(pattern,name):return rule
    return None

def capture(row,rule,seed):
    code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
    CODE=0x10000;BASE=0x200000;SP=0x70000800
    owner=32;destination=owner+(96 if rule=="job_step_copy" else 0)
    length=40 if rule=="job_step_copy" else 32
    # Test distinct, exact-alias, and partial-overlap raw memory fixtures.
    # This is not a claim that overlapping C++ object lifetimes are valid.
    source=(192,destination,destination-8,destination+8,184,destination-16,destination+16,208)[seed]
    initial=bytes(((i*97+seed*37)^(i>>3)^(seed*11))&255 for i in range(SIZE))
    expected_read=set() if rule=="deque_zero" else set(range(source,source+length))
    expected_write=set(range(destination,destination+length))
    stack_write=set(range(SP-8,SP)) if rule=="deque_zero" else set(range(SP-16,SP))
    stack_read=stack_write.copy()
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    for address in (CODE,BASE,SP&-4096):u.mem_map(address,4096)
    u.mem_write(CODE,code);u.mem_write(BASE,initial)
    for reg,value in ((ac.UC_ARM64_REG_X0,BASE+owner),(ac.UC_ARM64_REG_X1,BASE+source),(ac.UC_ARM64_REG_SP,SP),(ac.UC_ARM64_REG_X30,CODE+len(code)),(ac.UC_ARM64_REG_NZCV,(15 if seed&1 else 0)<<28)):
        u.reg_write(reg,value)
    read=set();written=set();sr=set();sw=set();bad=[];trace=[]
    def access(uc,kind,addr,size,value,_):
        writing=kind==UC_MEM_WRITE
        s=set(range(addr,addr+size))
        if BASE<=addr<addr+size<=BASE+SIZE:
            offsets={a-BASE for a in s}
            if offsets<=(expected_write if writing else expected_read):
                (written if writing else read).update(offsets);return
        elif s<=(stack_write if writing else stack_read):
            (sw if writing else sr).update(s);return
        bad.append((kind,addr,size));uc.emu_stop()
    def step(uc,addr,size,_):
        if size!=4 or addr!=CODE+len(trace)*4:
            bad.append("trace");uc.emu_stop();return
        trace.append(addr)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access);u.hook_add(UC_HOOK_CODE,step)
    u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    assert not bad and len(trace)==len(row["words"]) and read==expected_read and written==expected_write and sr==stack_read and sw==stack_write,(row["va"],seed,bad,read,written,sr,sw)
    assert u.reg_read(ac.UC_ARM64_REG_PC)==CODE+len(code) and u.reg_read(ac.UC_ARM64_REG_SP)==SP and u.reg_read(ac.UC_ARM64_REG_X30)==CODE+len(code)
    assert u.reg_read(ac.UC_ARM64_REG_X0)==BASE+destination
    assert u.reg_read(ac.UC_ARM64_REG_NZCV)==((15 if seed&1 else 0)<<28)
    expected_stack=(BASE+owner).to_bytes(8,"little")
    if rule!="deque_zero":expected_stack=(BASE+source).to_bytes(8,"little")+expected_stack
    assert bytes(u.mem_read(SP-len(expected_stack),len(expected_stack)))==expected_stack
    final=bytes(u.mem_read(BASE,SIZE))
    assert all(initial[i]==final[i] for i in range(SIZE) if i not in written)
    return owner,source,initial,final

def generate(leaf,catalog,manifest,out,verify):
    report=json.loads((leaf/"coverage.json").read_text());summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows=json.loads((leaf/"manifest.json").read_text());oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["leaf_machine_lifts"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False);accepted={};counts=collections.Counter();tests=0
    with (out/"library-state.inc").open("w") as cpp,(out/"library-state-fixtures.txt").open("w") as fixtures:
        fixtures.write("gt403-library-state-v1\n")
        for row in sorted(rows,key=lambda r:r["va"]):
            va=row["va"]
            if oracle[va]!=2 or va in existing and not existing[va].startswith(PREFIX):continue
            n=names[va];rule=classify(n["name"],row["words"])
            if rule is None:continue
            words=[int(w,16) for w in row["words"]];decoded,reason=lift.decode_body(words)
            assert n["defined_symbol"]=="1" and int(n["symbol_extent_bytes"])==row["size"]==4*len(words)
            assert not reason and [list(o) for o in decoded]==row["ops"]
            for seed in range(CASES):
                owner,source,initial,final=capture(row,rule,seed)
                fixtures.write(f"case {va:x} {seed:x} {owner:x} {source:x} {initial.hex()} {final.hex()}\n")
                tests+=1
            accepted[va]=dict(elf_va=f"{va:08x}",model=PREFIX+rule,native_symbol=n["name"],exact_words_sha256=hashlib.sha256(b"".join(w.to_bytes(4,"little") for w in words)).hexdigest(),native_cases=CASES)
            cpp.write(f"{{0x{va:x}ULL,{json.dumps(n['name'])},Rule::{rule}}},\n");counts[rule]+=1
        fixtures.write(f"end {tests:x}\n")
    assert accepted and tests==CASES*len(accepted)
    if verify:assert {va:r["model"] for va,r in accepted.items()}=={va:m for va,m in existing.items() if m.startswith(PREFIX)}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("library-state-evidence.tsv",list(next(iter(accepted.values()))))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore");w.writeheader();w.writerows(accepted.values())
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=tests,models=dict(counts),classification="candidate_until_compiled_semantic_replay_pass")
    (out/"library-state-summary.json").write_text(json.dumps(result,indent=2)+"\n");print(json.dumps(result,indent=2))
if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args();generate(a.leaf,a.catalog,a.manifest,a.out,a.verify_promoted)
