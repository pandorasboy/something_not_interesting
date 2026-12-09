#!/usr/bin/env python3
"""Independent AArch64 execution oracle for whitelisted straight-line bodies."""
import argparse
import collections
import json
import pathlib
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ARM64_REG_PC
from lift import simulate, MASK

CODE = 0x10000
PAGE = 4096
REGISTER_IDS = [UC_ARM64_REG_X0+i for i in range(18)]

def run_case(row, initial):
    code = bytes.fromhex("".join(bytes.fromhex(w)[::-1].hex() for w in row["words"]))
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(CODE,PAGE)
    u.mem_write(CODE,code)
    for reg,value in zip(REGISTER_IDS,initial):
        u.reg_write(reg,value)
    u.reg_write(UC_ARM64_REG_X30,CODE+len(code))
    written = set()
    mapped = {CODE}
    blocked = []
    def invalid(uc, access, addr, size, value, _):
        # Only successful ordinary memory accesses are modeled. Do not mask
        # semantic failures as skipped cases; skip only inaccessible addresses.
        if addr < 0 or addr+size >= (1<<48) or addr < PAGE:
            blocked.append(f"non_modelable_address:{addr:x}")
            return False
        for page in range(addr & -PAGE, ((addr+size-1)&-PAGE)+PAGE,PAGE):
            if page == CODE:
                blocked.append("code_page_access")
                return False
            if page not in mapped:
                uc.mem_map(page,PAGE)
                uc.mem_write(page,bytes((a^(a>>8)^0x5a)&255 for a in range(page,page+PAGE)))
                mapped.add(page)
        return True
    def access(uc, kind, addr, size, value, _):
        if addr < CODE+PAGE and addr+size>CODE:
            blocked.append("code_page_access")
            uc.emu_stop()
            return
        if kind == UC_MEM_WRITE:
            for j in range(size):
                written.add((addr+j)&MASK)
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    try:
        u.emu_start(CODE,CODE+len(code),count=len(row["words"]))
    except UcError:
        if blocked:
            return None,blocked[0].split(":")[0]
        raise
    if blocked:
        return None,blocked[0].split(":")[0]
    if u.reg_read(UC_ARM64_REG_PC)!=CODE+len(code):
        raise AssertionError("incorrect terminal PC")
    actual=[u.reg_read(reg) for reg in REGISTER_IDS]
    digest=14695981039346656037
    for a in sorted(written):
        b=u.mem_read(a,1)[0]
        digest=((digest^a)*1099511628211)&MASK
        digest=((digest^b)*1099511628211)&MASK
    expected=simulate(row["ops"],0,initial)
    if (actual,digest,len(written))!=expected:
        raise AssertionError(f"native/model mismatch at {row['va']:x}: {row['words']}; actual={(actual,digest,len(written))}; expected={expected}")
    return True,None

def main():
    p=argparse.ArgumentParser()
    p.add_argument("source",type=pathlib.Path)
    args=p.parse_args()
    rows=json.loads((args.source/"manifest.json").read_text())
    passed=0
    verified=0
    partial=0
    skipped=collections.Counter()
    outcomes=[]
    for row in rows:
        successes=0
        # Two deterministic inputs with different bit patterns and mapped
        # positive addresses; loads can derive other addresses and be skipped.
        for seed in (0,1):
            initial=[(0x200000+i*0x10000+(0x100000000 if seed else 0)+
                      ((i*37+seed*127)&255)) for i in range(18)]
            result,reason=run_case(row,initial)
            if result:
                successes+=1
                passed+=1
            else:
                skipped[reason]+=1
        verified+=successes==2
        partial+=successes==1
        outcomes.append({"va":row["va"],"native_cases_passed":successes})
    report={"functions":len(rows),"native_cases_passed":passed,"both_cases_passed":verified,
            "one_case_passed":partial,"no_case_passed":len(rows)-verified-partial,
            "skipped_cases":dict(skipped),"scope":"Unicorn emulation of exact symbol instruction words, successful normal memory accesses only"}
    (args.source/"native-oracle.json").write_text(json.dumps(report,indent=2)+"\n")
    (args.source/"native-oracle-functions.json").write_text(json.dumps(outcomes)+"\n")
    print(json.dumps(report,indent=2))
    if passed==0:
        raise SystemExit("no native cases were verified")
if __name__=="__main__":
    main()
