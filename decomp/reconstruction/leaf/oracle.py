#!/usr/bin/env python3
"""Independent AArch64 execution oracle for whitelisted bounded leaf bodies."""
import argparse
import collections
import json
import pathlib
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE, UC_HOOK_CODE
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X29, UC_ARM64_REG_X30, UC_ARM64_REG_SP, UC_ARM64_REG_PC, UC_ARM64_REG_NZCV
from lift import simulate, MASK, BRANCHES, has_back_edge, EXECUTION_BUDGET, ExecutionBudgetExceeded, has_pc_relative, CODE_BIAS
from native_fixtures import write_runner, FixtureWriter
from unicorn import arm64_const
from simd_lift import seed_vectors

CODE = 0x10000
PAGE = 4096
REGISTER_IDS = [UC_ARM64_REG_X0+i for i in range(29)] + [UC_ARM64_REG_X29,UC_ARM64_REG_X30,None,UC_ARM64_REG_SP,arm64_const.UC_ARM64_REG_TPIDR_EL0]

VECTOR_IDS=[getattr(arm64_const,f"UC_ARM64_REG_Q{i}") for i in range(32)]

def run_case(row, initial, nzcv, vectors, code_base):
    code = bytes.fromhex("".join(bytes.fromhex(w)[::-1].hex() for w in row["words"]))
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    code_end=code_base+len(code)
    code_pages=set(range(code_base&-PAGE,((code_end-1)&-PAGE)+PAGE,PAGE))
    relative=has_pc_relative(row["ops"])
    for page in sorted(code_pages):
        u.mem_map(page,PAGE)
        if relative:u.mem_write(page,bytes((a^(a>>8)^0x5a)&255 for a in range(page,page+PAGE)))
    u.mem_write(code_base,code)
    for reg,value in zip(REGISTER_IDS,initial):
        if reg is not None:u.reg_write(reg,value)
    u.reg_write(UC_ARM64_REG_X30,code_end)
    u.reg_write(UC_ARM64_REG_NZCV,(nzcv&15)<<28)
    u.reg_write(arm64_const.UC_ARM64_REG_FPCR,0)
    u.reg_write(arm64_const.UC_ARM64_REG_FPSR,0)
    for reg,value in zip(VECTOR_IDS,vectors):u.reg_write(reg,value)
    written = set()
    trace = []
    has_branches = any(op[0] in BRANCHES for op in row['ops'])
    cyclic=has_back_edge(row["ops"])
    budget=EXECUTION_BUDGET if cyclic else len(row["words"])
    if has_branches:
        u.hook_add(UC_HOOK_CODE,lambda uc, addr, size, _: trace.append((addr-code_base)//4))
    mapped = set(code_pages)
    blocked = []
    def invalid(uc, access, addr, size, value, _):
        # Only successful ordinary memory accesses are modeled. Do not mask
        # semantic failures as skipped cases; skip only inaccessible addresses.
        if addr < 0 or addr+size >= (1<<48) or addr < PAGE:
            blocked.append(f"non_modelable_address:{addr:x}")
            return False
        for page in range(addr & -PAGE, ((addr+size-1)&-PAGE)+PAGE,PAGE):
            if page not in mapped:
                uc.mem_map(page,PAGE)
                uc.mem_write(page,bytes((a^(a>>8)^0x5a)&255 for a in range(page,page+PAGE)))
                mapped.add(page)
        return True
    def access(uc, kind, addr, size, value, _):
        lo=code_base if relative else min(code_pages)
        hi=code_end if relative else max(code_pages)+PAGE
        if addr < hi and addr+size>lo:
            blocked.append("code_bytes_access" if relative else "code_page_access")
            uc.emu_stop()
            return
        if kind == UC_MEM_WRITE:
            for j in range(size):
                written.add((addr+j)&MASK)
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)
    try:
        u.emu_start(code_base,code_end,count=budget)
    except UcError:
        if blocked:
            return None,blocked[0].split(":")[0]
        # Some AArch64 exclusive sequences are not implemented by Unicorn's
        # execution backend. Keep those candidates diagnostic-only; never
        # promote them to the native-verified dependency set.
        return None,"native_cpu_exception"
    if blocked:
        return None,blocked[0].split(":")[0]
    pc=u.reg_read(UC_ARM64_REG_PC)
    exhausted=pc!=code_end
    if exhausted and not (cyclic and len(trace)==budget and code_base<=pc<code_end
                          and row["ops"][trace[-1]][0]!="return"):
        raise AssertionError(f"incorrect terminal PC at {row['va']:x}: {pc:x}")
    actual=[0 if reg is None else u.reg_read(reg) for reg in REGISTER_IDS]
    digest=14695981039346656037
    for a in sorted(written):
        b=u.mem_read(a,1)[0]
        digest=((digest^a)*1099511628211)&MASK
        digest=((digest^b)*1099511628211)&MASK
    model_trace=[]
    model_exhausted=False
    try:
        expected=simulate(row["ops"],0,initial,nzcv,model_trace if has_branches else None,vectors,code_base)
    except ExecutionBudgetExceeded as e:
        expected=e.state
        model_exhausted=True
    if exhausted!=model_exhausted:
        raise AssertionError(f"native/model budget status mismatch at {row['va']:x}")
    actual_flags=(u.reg_read(UC_ARM64_REG_NZCV)>>28)&15
    actual_vectors=[u.reg_read(reg) for reg in VECTOR_IDS]
    if u.reg_read(arm64_const.UC_ARM64_REG_FPCR) or u.reg_read(arm64_const.UC_ARM64_REG_FPSR):
        raise AssertionError(f"FP control/status changed at {row['va']:x}")
    observed=(actual,digest,len(written),actual_flags,actual_vectors)
    if observed!=expected or (has_branches and trace!=model_trace):
        raise AssertionError(f"native/model mismatch at {row['va']:x}: {row['words']}; actual={observed}; expected={expected}; native trace={trace}; model trace={model_trace}")
    exact_writes=[(a,u.mem_read(a,1)[0]) for a in sorted(written)]
    return True,{"trace":trace,"registers":actual,"vectors":actual_vectors,"nzcv":actual_flags,"writes":exact_writes,"exhausted":exhausted}

def verify_tpidr_read():
    """Execute one original MRS+RET pair against an explicitly seeded TPIDR_EL0."""
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(CODE,PAGE)
    u.mem_write(CODE,(0xd53bd048).to_bytes(4,"little")+(0xd65f03c0).to_bytes(4,"little"))
    value=0x60000000
    u.reg_write(UC_ARM64_REG_X0+8,0xdeadbeef)
    u.reg_write(UC_ARM64_REG_X30,CODE+8)
    u.reg_write(arm64_const.UC_ARM64_REG_TPIDR_EL0,value)
    u.emu_start(CODE,CODE+8,count=2)
    actual=u.reg_read(UC_ARM64_REG_X0+8)
    if actual!=value:
        raise AssertionError(f"MRS TPIDR_EL0 mismatch: {actual:x} != {value:x}")
    return 1

def main():
    p=argparse.ArgumentParser()
    p.add_argument("source",type=pathlib.Path)
    args=p.parse_args()
    system_register_fixtures=verify_tpidr_read()
    rows=json.loads((args.source/"manifest.json").read_text())
    passed=0
    verified=0
    partial=0
    skipped=collections.Counter()
    outcomes=[]
    branch_outcomes=[]
    prefix_cases=0
    fixture_writer=FixtureWriter(args.source/"native-fixtures.txt")
    for row in rows:
        successes=0
        prefixes=0
        seen_edges=set()
        # Two deterministic inputs with different bit patterns and mapped
        # positive addresses; loads can derive other addresses and be skipped.
        for seed in (0,1):
            initial=[(0x200000+i*0x10000+(0x100000000 if seed else 0)+
                      ((i*37+seed*127)&255)) for i in range(34)]
            # Page-aligned bias preserves the original page offset for ADRP.
            # A second bias independently checks relocation of PC-relative arithmetic.
            code_base=(CODE_BIAS+(0x100000000 if seed else 0)+row["va"]
                       if has_pc_relative(row["ops"]) else CODE)
            initial[30]=code_base+len(row["words"])*4
            initial[31]=0
            initial[32]=0x70000000
            # Deterministic fixture-only TPIDR_EL0; no Android TLS layout is assumed.
            initial[33]=0x60000000+(0x100000000 if seed else 0)
            vectors=seed_vectors(seed)
            result,reason=run_case(row,initial,15 if seed else 0,vectors,code_base)
            if result:
                if reason["exhausted"]:
                    prefixes+=1
                    prefix_cases+=1
                else:
                    successes+=1
                    passed+=1
                native_trace=reason["trace"]
                seen_edges.update(zip(native_trace,native_trace[1:]))
                fixture_writer.add(row["va"],seed,initial,15 if seed else 0,vectors,reason,code_base)
            else:
                skipped[reason]+=1
        verified+=successes==2
        partial+=successes==1
        outcomes.append({"va":row["va"],"native_cases_passed":successes,"native_budget_prefix_cases":prefixes})
        branch_sites=[(i,op) for i,op in enumerate(row["ops"]) if op[0] in BRANCHES]
        if branch_sites:
            possible={(i,i+op[3]) for i,op in branch_sites}
            possible.update((i,i+1) for i,op in branch_sites if op[0]!="branch")
            branch_outcomes.append({"va":row["va"],"branch_sites":len(branch_sites),
                                    "structural_edges":len(possible),
                                    "observed_edges":len(possible&seen_edges)})
    report={"functions":len(rows),"native_cases_passed":passed,"both_cases_passed":verified,
            "one_case_passed":partial,"no_case_passed":len(rows)-verified-partial,
            "budget_prefix_cases":prefix_cases,"execution_budget":EXECUTION_BUDGET,"system_register_fixtures":system_register_fixtures,
            "skipped_cases":dict(skipped),"scope":"Unicorn emulation of exact symbol instruction words, successful normal memory accesses only"}
    (args.source/"native-oracle.json").write_text(json.dumps(report,indent=2)+"\n")
    (args.source/"native-oracle-functions.json").write_text(json.dumps(outcomes)+"\n")
    (args.source/"native-oracle-branches.json").write_text(json.dumps(branch_outcomes)+"\n")
    fixture_writer.finish(passed,prefix_cases)
    write_runner(rows,args.source/"native-runner.cpp")
    print(json.dumps(report,indent=2))
    if passed==0:
        raise SystemExit("no native cases were verified")
if __name__=="__main__":
    main()
