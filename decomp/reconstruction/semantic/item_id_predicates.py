#!/usr/bin/env python3
"""Independent native replay of reviewed ItemInfo scalar ID predicates.

All 65,536 low-domain IDs and ten distinct 32-bit boundary/negative-bit
patterns per entry. Expected results are captured from original AArch64
words, not the C++ implementation. Existing full-state machine verification
is a separate prerequisite. No ItemInfo object layout is needed.
"""
import argparse,csv,hashlib,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"leaf"))
import lift
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import arm64_const as ac

REVIEWED=[
    (0x00b53bdc, "IsCrab", "a0245f3b008131009d070ccadaa8742aaca632b16ab5c29e8ba9283f7f215583"),
    (0x00b57234, "IsStorageBoxExtreme", "573bc71bc0c0d35363b38a1b3338095c61b089bd7d210af6519ea0bea2e5527b"),
    (0x00b57fb8, "IsPowerGauntlet", "5785ac30b3f61ca47c327dfa03375b92db4c4fc1ad5f9ff1cb4e168e457ac1c6"),
    (0x00b57fcc, "IsShoulderGauntlet", "94ae73500676f6d23a57af829cb6865478efe625d5c8484f0dca7bf3900665f8"),
    (0x00b57fe0, "IsGauntlet", "23e09f0390f7582e172487cd2a121edeb47303b3a05cb558c2dcb0cc48e55800"),
    (0x00b57ff4, "IsKnightShield", "95879a2a92d2862d0483123a90bfbc25d066eef2f62edaf3632e77e308167c69"),
    (0x00b58008, "IsElepant", "187710b35dcf0bf16d601bdd9bb7decfef5895128d52e5f4d433958da6b59d3f"),
    (0x00b5801c, "IsMaladyEffectItems", "588f826153bf03233ae5e4a9d739495e9b4d9911b61e0908bdb740019bb386bd"),
    (0x00b58040, "IsHellFireHorns", "4b8ff5b1c106c8e4f77e5e499b4f6477adbd5772f2f3100349f04ae588f62a84"),
    (0x00b58054, "IsBCapes", "9ef10f88987a0dee625cce73008de5613c4ec9f3e5489f565a03846b4bde76b6"),
    (0x00b58068, "IsScim", "dc0288cd862df3e1cf8f8be1b744b619517e7aa14bb215de75e6bd5da5e99ade"),
    (0x00b5807c, "IsSacrificialWell", "4aaf864c5d3f8ebf945f7426fa228c6c81a44903240abf061a538387c0d87770"),
    (0x00b5808c, "IsDashRegionItem", "33fe448de6b9818b6e2a53453087bb60ec6e57f0cbf9aa00ab5132bc761e1d64"),
]
EXTRA=(0x10000,0x10001,0x7ffffffe,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff,0xffff0000,0x12345678)
INPUTS=tuple(range(65536))+EXTRA
PREFIX="ItemIdPredicates::"

def capture(row,code):
    start=0x10000
    stop=start+len(code)
    stack=0x70000800
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    u.mem_map(start,4096);u.mem_write(start,code)
    u.mem_map(stack&-4096,4096)
    u.reg_write(ac.UC_ARM64_REG_X30,stop)
    u.reg_write(ac.UC_ARM64_REG_SP,stack)
    bad=[]
    def memory_hook(uc,kind,addr,size,value,_):
        bad.append((kind,addr,size));uc.emu_stop()
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory_hook)
    for i,value in enumerate(INPUTS):
        # Noise in high input bits, and alternate incoming flags. The
        # reviewed bodies use only W0 and write their predicate flags.
        u.reg_write(ac.UC_ARM64_REG_X0,value|((0xdeadbeef if i&1 else 0x12345678)<<32))
        u.reg_write(ac.UC_ARM64_REG_NZCV,(15 if i&1 else 0)<<28)
        u.emu_start(start,stop,count=len(row["words"]))
        result=u.reg_read(ac.UC_ARM64_REG_X0)
        if bad or result not in (0,1) or u.reg_read(ac.UC_ARM64_REG_PC)!=stop or u.reg_read(ac.UC_ARM64_REG_SP)!=stack or u.reg_read(ac.UC_ARM64_REG_X30)!=stop:
            raise AssertionError(f"unexpected native return/access at {row['va']:x}, {value:x}")
        yield result

def generate(leaf,catalog,manifest,out,verify):
    report=json.loads((leaf/"coverage.json").read_text())
    summary=json.loads((catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==summary["elf_sha256"]==lift.SHA
    rows={r["va"]:r for r in json.loads((leaf/"manifest.json").read_text())}
    oracle={r["va"]:r["native_cases_passed"] for r in json.loads((leaf/"native-oracle-functions.json").read_text())}
    assert len(rows)==len(oracle)==report["lifted"]==summary["leaf_machine_lifts"]
    assert (leaf/"native-cpp-result.txt").read_text().strip()==f"{sum(oracle.values())} direct native/compiled C++ fixture cases passed"
    with (catalog/"native-functions.tsv").open() as f:
        names={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    with manifest.open() as f:
        existing={int(r["elf_va"],16):r["model"] for r in csv.DictReader(f,delimiter="\t")}
    out.mkdir(parents=True,exist_ok=False)
    accepted=[];count=0
    with (out/"item-predicates.inc").open("w") as cpp,(out/"item-predicates-fixtures.txt").open("w") as fixtures:
        fixtures.write("gt403-item-predicates-v1\n")
        for va,method,digest in REVIEWED:
            assert oracle[va]==2
            name="ItemInfo::"+method+"(int)"
            model=PREFIX+method
            assert va not in existing or existing[va]==model
            row=rows[va];native=names[va]
            code=b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
            assert native["defined_symbol"]=="1" and int(native["symbol_extent_bytes"])==row["size"]==len(code) and native["name"]==name
            assert hashlib.sha256(code).hexdigest()==digest
            ops,reason=lift.decode_body([int(w,16) for w in row["words"]])
            assert not reason and [list(o) for o in ops]==row["ops"] and not lift.has_back_edge(ops)
            # Compact independent native bit string, one bit per specified
            # input in order. The C++ test checks every captured result.
            bits="".join(str(b) for b in capture(row,code))
            assert len(bits)==len(INPUTS) and "0" in bits and "1" in bits
            fixtures.write(f"{va:x} {bits}\n")
            cpp.write(f"{{0x{va:x}ULL,&ItemIdPredicates::{method}}},\n")
            accepted.append(dict(elf_va=f"{va:08x}",model=model,native_symbol=name,exact_words_sha256=digest,native_cases=len(INPUTS)))
            count+=len(bits)
        fixtures.write(f"end {count:x}\n")
    assert len({r["elf_va"] for r in accepted})==len(REVIEWED)
    if verify:assert {int(r["elf_va"],16):r["model"] for r in accepted}=={va:m for va,m in existing.items() if m.startswith(PREFIX)}
    for filename,fields in (("semantic-addresses-candidate.tsv",["elf_va","model"]),("item-predicates-evidence.tsv",list(accepted[0]))):
        with (out/filename).open("w",newline="") as f:
            w=csv.DictWriter(f,fieldnames=fields,delimiter="\t",extrasaction="ignore")
            w.writeheader();w.writerows(accepted)
    result=dict(elf_sha256=lift.SHA,accepted_addresses=len(accepted),native_cases=count,classification="candidate_until_compiled_semantic_replay_pass")
    (out/"item-predicates-summary.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("leaf","catalog","manifest","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    p.add_argument("--verify-promoted",action="store_true")
    a=p.parse_args()
    generate(a.leaf,a.catalog,a.manifest,a.out,a.verify_promoted)
