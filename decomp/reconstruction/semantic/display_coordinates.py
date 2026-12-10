#!/usr/bin/env python3
"""Typed display-coordinate and scrolling models against exact native bodies.

Original immutable constants and relocation slots are checked against the
authorized ELF. Screen sizes/platform IDs and scroll objects are explicit
synthetic inputs. Hidden result storage is modeled as raw output words;
no native class layout or ABI compatibility claim.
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
from local_fp import calls,lift,fp
import extra_fp
import extra_integer_simd
import object_batch as obj
from elf_image import Image

CATALOG=16410979521
OBJECT_ARTIFACT=16412659186
CASES=64
A=0x35001000
B=0x35002000
C=0x35003000
OUT=0x35004000
SP=0x70000000
# The method name and exact bytes are independently preserved. Shared model
# names correspond to the same typed formula, not inferred native ABI.
TARGETS={
    0x9ce938:("platform",28,"44471d7e769cde2bd72e04f6c3e60def865f6527a49a5fa8d4267b4fecccd23e"),
    0x9df880:("desktop",28,"4afdff24808a0783416d3416103f63c413622d3488456fe6314082e07d7679b5"),
    0x9eda08:("screen_x",24,"33caeb1a6295681d3640daf697799eb94b89e54f5cd19eac72ba7b750777d19c"),
    0x9eda20:("screen_y",24,"81af376ad31f307193becc893d4aae11a7825da0e02e488c5f8d441820757238"),
    0xa62178:("screen_x",20,"0b6108a95f2e6ce15ce8123a54c48044c63bb0d3ecd9b3d4fa3ac6bd01f91f83"),
    0xa6218c:("screen_size",40,"e60c29bbe5f7b729fc049d04bde6bab0fb8e5302d20f969a550d9afb81f9f0f3"),
    0xa62450:("screen_y",20,"88cb9543a32e8ae5912377e44d3920685186f2747d402100f0992ce665a73071"),
    0xa62464:("screen_rect",44,"ea49edbfc016d8a44bfb22405b0ab7f85f1b3a2380ef911d4f759b01c245833c"),
    0xa63584:("phone_y",44,"e83d6aa01288eedd48a46b396d4d872e6d503aa30aa59fd14425753592cc6bf4"),
    0xa635b0:("phone_x",44,"a022eaa404002cf65361fe2d79d2b079d4c989fe75e76c1f78b903089079d4b7"),
    0xa6365c:("pad_y",44,"cb133aaa0ac695861be98859ccd70b2cbf58c36b5174109de3b05ebcf8b7c9fe"),
    0xa63688:("pad_x",44,"2c7f94b4470be625c65d66ac78898eca00232c5e38959cc007e0325883c912be"),
    0xa636b4:("pad_vec",92,"3063db7e71edd3a3c0c083f81a623339743385bc7d46e32d4442bc75e693d44c"),
    0xa63710:("pad_pair",88,"8ab5fdae85dbb537ba8b515dca78b8b738271d93a002fd509c0a4c4b4d893404"),
    0xa63768:("phone2_x",80,"05334b6c823a9c8f3d41a82495f8e573bbfcc5eaa19a2f5784c38018aeeeccfe"),
    0xa637b8:("phone2_y",80,"25101a674fe2d9ed55cc3e56ae46e80227e7b6cca36b894ea6198dcafd859f0c"),
    0xa63808:("phone2_vec",96,"4116532f5f307fce464c210b94e0c2c922b31ce098122b1e3f1655fdb2f7747a"),
    0xa63868:("phone2_pair",92,"3f0ea5b083959c908fe7112bf221136fa6774a175b6a3e1d2e7b2f76ba45c5be"),
    0xb3dbd8:("left_offset",60,"5ff6444430796dc1de9aabcf9ca0a208d3b549f0480017a1c52b87c658a26c09"),
    0xb3dc14:("right_offset",60,"601bc7b26ebddcea98b179f78ce79009ec87ae9617fb1e0b65f68575d957ce82"),
    0xa38bac:("horizontal_ratio",28,"fa2ed887f737a16652e6c57a4f8d7b9e7871430c2e45c7f87b9bd42e856272e3"),
    0xaf8de0:("vertical_ratio",64,"5c7b3f11b219a1690a5d8eed91dd3cd8a792b609f7db70e14bd3414ebf18cfd2"),
    0xaf8e20:("ratio_args",40,"1ad6a18c8df1239ede6a80d245ad138d672a64da69f27e796e52ef908ffd9ae2"),
    0xafc094:("scroll_percent",88,"963e2314420c121b8c0ccee522d64f5f738d1073336a065dd866291c9e29ce78"),
}
CONST={
    0x17e3edc:320.,0x17e3ee0:480.,0x17e3ee4:768.,0x17e3ee8:1./1024,
    0x17e3eec:960.,0x17e3ef0:649.,0x17e3ec0:480.,0x17e3ec4:320.,
    0x17e3ec8:960.,0x17e3ecc:640.,0x17e4ad4:0.05,0x17eb9ac:-0.05,
}
SIZES=((320,480),(480,480),(480,481),(481,320),(640,360),(1920,1080),(1024,768),(0,0))
VALUES=(0.,-0.,1.,-1.,.1,-.1,1.3,-2.7,3.5,-4.25,8.,-16.,.33333333,1.125,2.75,-.625)

def bits(x):return int.from_bytes(struct.pack("<f",x),"little")
def inputs(op,seed):
    w,h=SIZES[seed%8]
    p=[w,h,bits(VALUES[seed%16]),bits(VALUES[(seed*5+3)%16]),
       (0xffffffff,0,1,4,3,5,0x80000000,0x7fffffff)[(seed//8)%8],
       (seed*7)&255,seed&1,0,0,0,0,0,0,0,0,0]
    if op.endswith("ratio") or op=="ratio_args":
        a=(0.,-0.,1.,-1.,8.,16.,4.25,2.5)[seed%8]
        b=(1.,2.,-2.,0.5,7.,3.,16.,2.5)[(seed//8)%8]
        p[2:4]=[bits(a),bits(b)]
        p[6]=(seed//4)&1
    if op=="scroll_percent":
        p[2:6]=[bits(VALUES[(seed+i*3)%16]) for i in range(4)]
        p[6:8]=[bits(VALUES[(seed*3+i*5)%16]) for i in range(2)]
        if seed%4==0:p[4]=p[2]
        if seed%5==0:p[5]=p[3]
    return p

def object_slots(image):
    result={r["symbol"]:r for r in obj.objects(image).values() if r["symbol"] in
            ("g_screenSizeX","g_screenSizeY","g_emulatedPlatformID")}
    assert set(result)=={"g_screenSizeX","g_screenSizeY","g_emulatedPlatformID"}
    assert all(r["size"]==4 and r["mode"]=="synthetic_scalar" for r in result.values())
    return result

def native_replay(va,available,image,slots,op,p,index):
    words={};object_values={};args=[A,OUT,0,0,0,0,0,0,OUT]
    def put(at,value,width):
        for j in range(width):
            a=at+j;k=a&~7;s=(a-k)*8
            words[k]=(words.get(k,0)&~(255<<s))|(((value>>(j*8))&255)<<s)
    def u32(at,value):put(at,value,4)
    def u64(at,value):put(at,value,8)
    if op in ("platform","desktop"):object_values["g_emulatedPlatformID"]=p[4]
    elif op in ("screen_x","phone_x","pad_x","left_offset","right_offset"):
        object_values["g_screenSizeX"]=p[0]
    elif op in ("screen_y","phone_y","pad_y"):object_values["g_screenSizeY"]=p[1]
    elif op.startswith(("screen_","pad_","phone2_")):
        object_values.update(g_screenSizeX=p[0],g_screenSizeY=p[1])
    if op in ("pad_vec","phone2_vec"):
        u32(A,p[2]);u32(A+4,p[3])
    elif op in ("left_offset","right_offset"):
        u32(A+(4144 if op=="left_offset" else 4140),p[5])
    elif op in ("horizontal_ratio","vertical_ratio","ratio_args"):
        u64(A+224,B);u64(A+184,C);put(A+272,p[6],1)
        for off,val in ((0,0),(4,0),(8,p[2]),(12,p[2])):u32(B+off,val)
        u32(C,p[3]);u32(C+4,p[3])
    elif op=="scroll_percent":
        u64(A+192,B)
        for off,val in enumerate(p[2:6]):u32(B+4*off,val)
        u32(A+232,p[6]);u32(A+236,p[7])
    count=4 if op=="screen_rect" else 2 if op in ("screen_size","pad_vec","pad_pair","phone2_vec","phone2_pair","scroll_percent") else 1
    output=op in ("screen_rect","screen_size","pad_vec","pad_pair","phone2_vec","phone2_pair","scroll_percent")
    output_bytes=set(range(OUT,OUT+4*count)) if output else set()
    source=inspect.getsource(calls.native_case)
    def replace(old,new):
        nonlocal source
        assert source.count(old)==1,old
        source=source.replace(old,new)
    replace("    for address,value in got.items():\n",
        "    initial[:9]=args\n"
        "    extra=dict(fixture_words);scalar_bytes=set();scalar_words={}\n"
        "    for name,value in object_values.items():\n"
        "        r=slots[name];slot=bias+r['slot_va'];target=bias+r['target_va'];base=target&~7\n"
        "        assert slot not in extra and slot not in got\n"
        "        extra[slot]=target\n"
        "        scalar_words[base]=scalar_words.get(base,0)|(value<<((target-base)*8))\n"
        "        scalar_bytes.update(range(target,target+4))\n"
        "    assert not scalar_words.keys()&extra.keys()\n"
        "    extra.update(scalar_words)\n"
        "    assert not extra.keys()&got.keys()\n"
        "    got.update(extra)\n"
        "    allowed_image={a+j for a in got for j in range(8) if any(s[0]<=a+j-bias<s[2] for s in image.loads)}\n"
        "    allowed_image.difference_update(a+j for a in scalar_words for j in range(8));allowed_image.update(scalar_bytes)\n"
        "    for address,value in got.items():\n")
    replace("    all_reads=set()\n",
        "    all_reads=set()\n"
        "    for at,value in CONST.items():\n"
        "        raw=image.immutable(at,4);assert raw==struct.pack('<f',value)\n"
        "        address=bias+at\n"
        "        assert not any(address+j in allowed_image for j in range(4))\n"
        "        map_page(address&-PAGE);u.mem_write(address,raw)\n"
        "        allowed_image.update(range(address,address+4))\n")
    replace("    vids=[getattr(ac,f\"UC_ARM64_REG_Q{i}\") for i in range(32)]\n",
        "    vectors[0]=p[2];vectors[1]=p[3]\n"
        "    vids=[getattr(ac,f\"UC_ARM64_REG_Q{i}\") for i in range(32)]\n")
    replace("    def access(uc,kind,addr,size,value,_):\n",
        "    def access(uc,kind,addr,size,value,_):\n"
        "        span=set(range(addr,addr+size))\n"
        "        if any(addr-bias<s[2] and addr+size-bias>s[0] for s in image.loads):\n"
        "            if kind==UC_MEM_WRITE or not span<=allowed_image:\n"
        "                block('unproved_image_access',address=addr,size=size);uc.emu_stop();return\n"
        "        elif not SP-64<=addr<=addr+size<=SP:\n"
        "            if kind==UC_MEM_WRITE and not span<=output_bytes or kind!=UC_MEM_WRITE and not span<=fixture_bytes:\n"
        "                block('outside_named_fixture',address=addr,size=size,access=kind);uc.emu_stop();return\n"
        "        if kind!=UC_MEM_WRITE:all_reads.update(span)\n")
    replace('    return (initial,flags,vectors,native,root),None\n',
        '    native["reads"]=sorted(all_reads)\n'
        '    return (initial,flags,vectors,native,root),None\n')
    fixture_bytes={a+j for a in words for j in range(8)}
    scope=dict(vars(calls),image=image,slots=slots,object_values=object_values,fixture_words=words,args=args,
        CONST=CONST,struct=struct,SP=SP,p=p,output_bytes=output_bytes,fixture_bytes=fixture_bytes)
    exec(compile(source,"<display semantic native replay>","exec"),scope)
    diag={}
    fixture,reason=scope["native_case"](va,available,index%2,diagnostic=diag)
    assert reason is None,(hex(va),op,index,reason,diag)
    state=fixture[3]
    writes={a:b for a,b in state["writes"] if not SP-64<=a<SP}
    assert set(writes)==output_bytes,(op,index,set(writes)^output_bytes)
    if output:
        result=[sum(writes[OUT+4*i+j]<<(8*j) for j in range(4)) for i in range(count)]
    elif op in ("platform","desktop"):
        result=[state["registers"][0]&0xffffffff]
    else:result=[state["vectors"][0]&0xffffffff]
    bias=fixture[4]-va;reads=set(state["reads"])
    used=[name for name in sorted(object_values) if all(bias+slots[name]["slot_va"]+j in reads for j in range(8))]
    assert not object_values or used
    return result,state["fpsr"],used

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    summary=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert summary["elf_sha256"]==lift.SHA and summary["unique_modeled_dynamic_starts"]==16867
    native={int(r["elf_va"],16):r for r in local.read_tsv(a.catalog/"native-functions.tsv")}
    report=json.loads((a.objects/"coverage.json").read_text())
    assert report["elf_sha256"]==lift.SHA and report["lifted"]==152
    assert (a.objects/"native-cpp-result.txt").read_text().strip()=="304 direct native/compiled C++ fixture cases passed"
    object_roots={r["va"] for r in json.loads((a.objects/"manifest.json").read_text())}
    image=Image(data);slots=object_slots(image)
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    available,_,_=calls.collect(data,a.leaf,a.previous)
    for at,value in CONST.items():assert image.immutable(at,4)==struct.pack("<f",value)
    a.out.mkdir()
    evidence=[]
    with (a.out/"display-fixtures.tsv").open("w") as f:
        f.write("elf_va\toperation\tseed\tinputs\toutputs\tfpsr\tused_objects\n")
        for va,(op,size,digest) in sorted(TARGETS.items()):
            row=available[va];entry=native[va]
            assert entry["defined_symbol"]=="1" and not entry["semantic_model"] and (entry["machine_lift"] or va in object_roots)
            assert row["kind"]=="text" and row["size"]==size
            assert hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])).hexdigest()==digest
            closure=[dict(va=t,size=available[t]["size"],words_sha256=hashlib.sha256(
                b"".join(int(w,16).to_bytes(4,"little") for w in available[t]["words"])).hexdigest()) for t in calls.closure(va,available)]
            used=set()
            for seed in range(CASES):
                p=inputs(op,seed);result,status,names=native_replay(va,available,image,slots,op,p,seed)
                used.update(names)
                fmt=lambda v:",".join(f"{x:x}" for x in v)
                f.write("\t".join((f"{va:08x}",op,str(seed),fmt(p),fmt(result),f"{status:x}",",".join(names) or "-"))+"\n")
            evidence.append(dict(elf_va=f"{va:08x}",native_symbol=entry["name"],operation=op,
                extent_bytes=size,exact_words_sha256=digest,native_cases=CASES,
                semantic_model="DisplayCoordinateModel::"+op,conditional_objects=sorted(used),closure=closure))
    (a.out/"display-evidence.json").write_text(json.dumps(evidence,indent=2)+"\n")
    with (a.out/"semantic-addresses-candidate.tsv").open("w") as f:
        f.write("elf_va\tmodel\n")
        for r in evidence:f.write(f'{r["elf_va"]}\t{r["semantic_model"]}\n')
    summary=dict(elf_sha256=lift.SHA,catalog_artifact_id=CATALOG,source_object_artifact=OBJECT_ARTIFACT,
        source_leaf_artifact=16325867956,source_calls_artifact=16328670471,
        candidate_functions=len(evidence),native_cases=CASES*len(evidence),machine_lift_coverage_credit=0,abi_claim=False,
        object_slots=slots,immutable_constants=[dict(va=at,bits=bits(v)) for at,v in sorted(CONST.items())],
        fp_domain="FPCR=0; finite normal/signed-zero values; cumulative IXC only",
        classification="candidate_until_compiled_semantic_replay_pass")
    (a.out/"display-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))

if __name__=="__main__":
    p=argparse.ArgumentParser()
    for arg in ("elf","catalog","leaf","previous","objects","out"):p.add_argument("--"+arg,required=True,type=pathlib.Path)
    generate(p.parse_args())
