#!/usr/bin/env python3
"""Named avatar/tile field-effect models from exact original native closures.

The fixtures provide isolated synthetic storage with the observed offsets.
All code, local PLT targets and g_pApp relocation are original ELF evidence.
No inferred native class layout, live application state or ABI is claimed.
"""
import argparse
import csv
import hashlib
import inspect
import json
import pathlib
import struct
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"bulk"))
import local_fp as local
from local_fp import calls,lift
import global_batch as glob
from elf_image import Image

CATALOG=16408536186
CASES=64
A=0x35001000
LINK=0x35010000
APP=0x35020000
ITEM=0x35030000
EXTRA=0x35040000
SP=0x70000000
TARGETS={
    0xda6030:("reset_punch",108,"57aa82f8ddea56e456627be8f916520ed857aba1fa6ef31ab6bdfaa70030d265"),
    0xde73a0:("parent_facing",132,"8059d84e42d824234ccb07289fb66b14273ffe6b59b319a0c08419d949834a7c"),
    0xde5a34:("clothing_items",32,"c3934f96048ce9ecd6e50e5ef994c781b86fa52797bbf8785952398d564542ac"),
    0xdeaac0:("shoes_are_of_type",72,"ecbde7a2d0191037a18b572059c43809e61d270ccd6eb75c0a46b6aeac8dc9d0"),
    0xb6f528:("tile_breakable",76,"36ab68418bac99a600e5cda29e2e16c7e85edd432356d7835b69844ef7205d10"),
    0xb7875c:("tile_bedrock",80,"d6e3dbfc1a6b7473a31f04ad5aeff232aa967ac7d585f93b520ced4db91eb11e"),
    0xb784dc:("tile_flippable",92,"decf9615b6a8ff80adc4d5fe942a063b8fbecc9ce664ffb003971a5ed2ac86d4"),
    0xb6f624:("tile_sign",100,"9cbcbddedaa657f0bae10da5b3c9d906987c00326a23eeff871676cec1c4896e"),
    0xda2ae0:("race_start",40,"48a74068fca53fea571492ad149476507c8a28d1bd28b8e2aeb8fac0ea72c922"),
    0xe2d6a8:("starfighter_tick",52,"68a0135b87d1d4e90c67a97e926d50625e63c45049acdb97fb877ad73f7d9eee"),
    0xe2d6dc:("bumblebot_rewind",44,"cd4f5d9fe13fbed8e0ee858b83eed2d219b7f9c5eb36322acf540961c82db687"),
}
FLOATS=(0.,-0.,1.,-1.,.1,-.1,1.3,-2.7,3.5,-4.25,8.,-16.,.33333333,1.125,2.75,-.625)
TYPES=(0,13,15,86,1,2,14,0xffffffff)
TICKS=(0,1,0xffffffff,0xffffff00,0x7fffffff,0x80000000,0xdeadbeef,1000)

def pack_float(x):return int.from_bytes(struct.pack("<f",x),"little")
def inputs(op,i):
    p=[0]*16
    if op=="reset_punch":
        p[:4]=[pack_float(FLOATS[(i*(j*2+1)+j*3)%16]) for j in range(4)]
    elif op=="parent_facing":
        p[:4]=[pack_float(FLOATS[(i*(j*2+1)+j*3)%16]) for j in range(4)]
        p[4:9]=[i&1,(i>>1)&1,9 if i&4 else 8,(i>>3)&1,(i>>4)&1]
    elif op in ("clothing_items","shoes_are_of_type"):
        p[:5]=[i&1,(i>>1)&1,(i*31)&0xffff,(i*71+3)&0xffff,0]
        selected=p[3] if p[0] and p[1] else p[2]
        p[4]=[selected,(selected+1)&0xffff,0xffffffff,0x10000+selected][(i>>2)%4]
    elif op.startswith("tile_"):
        p[:8]=[TYPES[i%8],TYPES[(i*3+1)%8],(i>>1)&3,(i>>3)&3,(i>>5)&1,
               [0,2,14,5][i%4],i%3,(i+1)%3]
        if i%5==0:p[7]=p[6]  # foreground/background alias the same record
    else:
        p[:2]=[TICKS[i%8],TICKS[(i//8)%8]]
    return p

def fixture_inputs(op,p,record):
    words={}
    def write(at,value,width):
        for j in range(width):
            a=at+j;k=a&~7;s=(a-k)*8
            words[k]=(words.get(k,0)&~(255<<s))|(((value>>(8*j))&255)<<s)
    def u8(at,v):write(at,v,1)
    def u16(at,v):write(at,v,2)
    def u32(at,v):write(at,v,4)
    def u64(at,v):write(at,v,8)
    args=[A,0,0,0]
    if op=="reset_punch":
        for off,v in zip((11364,11380,11396,11412),p):u32(A+off,v)
    elif op=="parent_facing":
        for off,v in zip((7240,7244,7272,7276),p):u32(A+off,v)
        args[1:3]=p[4:6]
        u8(A+7480,p[6]);u8(A+7697,p[7]);u64(A+9464,LINK if p[8] else 0)
    elif op in ("clothing_items","shoes_are_of_type"):
        u64(A+9464,LINK if p[1] else 0)
        u16(A+10410,p[2]);u16(LINK+546,p[3])
        if op=="clothing_items":args[1]=p[0]
        else:args[1:3]=[p[4],p[0]]
    elif op.startswith("tile_"):
        u16(A+4,p[6]);u16(A+6,p[7])
        u64(A+40,EXTRA if p[4] else 0);u8(EXTRA+8,p[5])
        u64(APP+2592,ITEM)
        u32(ITEM+1136*p[6]+4,p[0]);u8(ITEM+1136*p[6]+66,p[2])
        if p[7]!=p[6]:
            u32(ITEM+1136*p[7]+4,p[1]);u8(ITEM+1136*p[7]+66,p[3])
    else:
        u32(APP+460,p[0])
        if op=="starfighter_tick":u32(A+10556,p[1])
    return args,words

def native_replay(va,available,image,record,op,p,index):
    args,fixture=fixture_inputs(op,p,record)
    source=inspect.getsource(calls.native_case)
    anchor="    for address,value in got.items():\n"
    assert source.count(anchor)==1
    source=source.replace(anchor,
        "    initial[:4]=args\n"
        "    extra=dict(fixture)\n"
        "    if record is not None:\n"
        "        extra[bias+record['slot_va']]=bias+record['target_va']\n"
        "        extra[bias+record['target_va']]=APP\n"
        "    assert not extra.keys()&got.keys()\n"
        "    got.update(extra)\n"
        "    allowed_image={a+j for a in got for j in range(8) if any(s[0]<=a+j-bias<s[2] for s in image.loads)}\n"+anchor)
    anchor="    def access(uc,kind,addr,size,value,_):\n"
    assert source.count(anchor)==1
    source=source.replace(anchor,anchor+
        "        if any(addr-bias<s[2] and addr+size-bias>s[0] for s in image.loads):\n"
        "            if kind==UC_MEM_WRITE or not set(range(addr,addr+size))<=allowed_image:\n"
        "                block('unproved_image_access',address=addr,size=size);uc.emu_stop();return\n"
        "        elif not (set(range(addr,addr+size))<=fixture_bytes or SP-64<=addr<=addr+size<=SP):\n"
        "            if kind!=UC_MEM_WRITE or not set(range(addr,addr+size))<=write_bytes:\n"
        "                block('outside_named_fixture',address=addr,size=size,access=kind);uc.emu_stop();return\n")
    # Only known semantic destination fields are writable outside stack.
    fields={
        "reset_punch": [(A+off,4) for off in (11352,11360,11368,11376,11384,11392,11400,11408)],
        "parent_facing":[(A+7294,1),(A+7668,4),(A+7672,4),(LINK+73,1)],
        "race_start":[(A+84,4)],"starfighter_tick":[(A+10548,4),(A+10552,4)],
        "bumblebot_rewind":[(A+10372,4)],
    }.get(op,[])
    write_bytes={a+j for a,n in fields for j in range(n)}
    fixture_bytes={a+j for a in fixture for j in range(8)}
    scope=dict(vars(calls),args=args,fixture=fixture,record=record,APP=APP,image=image,SP=SP,
               fixture_bytes=fixture_bytes,write_bytes=write_bytes)
    exec(compile(source,"<named native replay>","exec"),scope)
    diag={}
    result,reason=scope["native_case"](va,available,index%2,diagnostic=diag)
    assert reason is None,(hex(va),op,index,reason,diag)
    state=result[3]
    writes={a:b for a,b in state["writes"] if not SP-64<=a<SP}
    assert set(writes)<=write_bytes
    observed=[]
    for addr,n in fields:
        span=set(range(addr,addr+n))
        assert not span&writes.keys() or span<=writes.keys()
        if span<=writes.keys():
            key=addr-A if addr>=A and addr<LINK else 0x100000+addr-LINK
            observed.append((key,n,sum(writes[addr+j]<<(8*j) for j in range(n))))
    assert sum(n for _,n,_ in observed)==len(writes)
    # Pointer return is normalized to the two explicitly allocated objects.
    ret=0
    if op=="clothing_items":
        x=state["registers"][0]
        assert x in (A+10404,LINK+540)
        ret=10404 if x==A+10404 else 0x100000+540
    elif op=="shoes_are_of_type" or op.startswith("tile_"):
        ret=state["registers"][0]
        assert ret in (0,1)
    return ret,sorted(observed),state["fpsr"]

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16628
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    image=Image(data)
    available,_,_=calls.collect(data,a.leaf,a.previous)
    record=glob.binding(image,available)
    a.out.mkdir()
    evidence=[]
    with (a.out/"named-field-fixtures.tsv").open("w") as f:
        f.write("elf_va\toperation\tseed\tinputs\treturn\twrites\tfpsr\n")
        for va,(op,size,digest) in sorted(TARGETS.items()):
            row=available[va];entry=native[va]
            assert entry["defined_symbol"]=="1" and entry["machine_lift"] and not entry["semantic_model"]
            assert row["kind"]=="text" and row["size"]==size
            assert hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])).hexdigest()==digest
            closure=calls.closure(va,available)
            use_global=bool(set(closure)&glob.HELPERS.keys())
            assert use_global==(op.startswith("tile_") or op in ("race_start","starfighter_tick","bumblebot_rewind"))
            # Preserve exact closure identity separately from the typed model.
            dep=[dict(va=t,size=available[t]["size"],words_sha256=hashlib.sha256(
                b"".join(int(w,16).to_bytes(4,"little") for w in available[t]["words"])).hexdigest()) for t in closure]
            for i in range(CASES):
                p=inputs(op,i)
                ret,writes,fpsr=native_replay(va,available,image,record if use_global else None,op,p,i)
                fields=(f"{va:08x}",op,str(i),",".join(f"{x:x}" for x in p),f"{ret:x}",
                        ",".join(f"{at:x}:{n:x}:{v:x}" for at,n,v in writes) or "-",f"{fpsr:x}")
                f.write("\t".join(fields)+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=entry["name"],operation=op,
                extent_bytes=size,exact_words_sha256=digest,native_cases=CASES,semantic_model="AvatarTileFieldModel::"+op,
                conditional_global_binding="g_pApp" if use_global else "",closure=dep))
    with (a.out/"named-field-evidence.json").open("w") as f:json.dump(evidence,f,indent=2)
    with (a.out/"semantic-addresses-candidate.tsv").open("w") as f:
        f.write("elf_va\tmodel\n")
        for r in evidence:f.write(f'{r["elf_va"]}\t{r["semantic_model"]}\n')
    report=dict(elf_sha256=lift.SHA,catalog_artifact_id=CATALOG,source_leaf_artifact=16325867956,
        source_calls_artifact=16328670471,candidate_functions=len(evidence),native_cases=CASES*len(evidence),
        machine_lift_coverage_credit=0,abi_claim=False,
        fp_domain="FPCR=0; ordinary finite/signed-zero values; cumulative IXC only",
        classification="candidate_until_compiled_semantic_replay_pass",global_binding=record)
    (a.out/"named-field-summary.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps(report,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","catalog","leaf","previous","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
