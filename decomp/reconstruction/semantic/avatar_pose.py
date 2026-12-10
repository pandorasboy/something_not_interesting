#!/usr/bin/env python3
"""Independent semantic replay of eight guarded avatar pose methods.

Verify the pinned machine evidence against the authorized ELF, then exercise
finite, explicitly seeded fields. No renderer, network or object ABI is inferred.
"""
import argparse
import csv
import hashlib
import itertools
import json
import pathlib
import struct
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"catalog")]
import recovery_targets as rt
import provenance_batch as prov
import extra_fp
import extra_integer_simd
from local_fp import calls,lift
from elf_image import Image
from verify_recovery import verify

# Exact root bodies; the full closure and helper bodies are checked separately.
TARGETS={
    0xde78b4:("zombie_arms","cf3fa0ee144e4eaa8056f73dbf47ffe5b3077e6d40b3f82be548dfff2c30bc1d"),
    0xde950c:("machine_gun","2f07e25924390a611714111c7a702879336fdcf2abaaee56af6323fae1022511"),
    0xe088c4:("carry_egg","6250140dcaa927ce5a65fd3872e92a47aed6f55ed4413c42054985a1cbbb194e"),
    0x1086a4c:("mekleth","cf256f6caf6c6553c6748b46df1826fd1b93c9e6f92244c4c0264dd2c15f27be"),
    0x1095044:("celestius","a94603e1cb97cce0dd5d13161006f316f75ce0004339d8067e868a806bb47dc3"),
    0x10a5b14:("mystical_lamp","5adf5ac8708bf441482b200217f91e702b66705bd19ccafa5a45cefe88382542"),
    0x1200c04:("garuda","5d490fbb6efe18fe0fd5f01a2dcd9d049cdbb328e385b42e22d109e29292ea4f"),
    0x12071cc:("arm_blades","8c2e018f74d06f80866bd7f7bd9df8017ec63d4626c6164335292ff1c7f4b6f9"),
}
RENDER=set(rt.PUNCH[:5])
NULLABLE={0x1200c04,0x12071cc}
LITERALS={0x17e158c:180.,0x17e3cec:360.,0x17e3cf0:360.,0x17e3cf8:270.,
          0x17f40c0:300.,0x17fc7bc:280.,0x17fd85c:800.,0x17feda4:5000.,
          0x17fa548:1200.,0x17f4074:-250.,0x180013c:900.,0x17ff7c0:-45.,0x17f57ec:250.}
# Paired angle inputs are deliberately not limited to [0,360).
ANGLES=((0.,0.),(10.,20.),(-10.,-20.),(179.,181.),(359.,-1.),(720.,-360.))
SOURCES=((0.,0.),(1.,-1.),(10.,20.),(-2.,3.))
STEPS=(0.,0.03125,0.125,0.5)
def bits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def digest(r):return hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in r["words"])).hexdigest()

def generate(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    report=json.loads((a.catalog/"catalog-summary.json").read_text())
    assert report["elf_sha256"]==lift.SHA and report["unique_modeled_dynamic_starts"]==17125
    with (a.catalog/"native-functions.tsv").open() as f:
        native={int(r["elf_va"],16):r for r in csv.DictReader(f,delimiter="\t")}
    assert all(native[v]["machine_lift"] and not native[v]["semantic_model"] for v in TARGETS)
    extra_integer_simd.self_test()
    extra_fp.install()
    extra_integer_simd.install()
    calls.MAX_EXTENT=calls.BUDGET=8192
    calls.DEPTH=32
    text,symbols=lift.read_elf(data)
    verified=verify(data,text,symbols,a.machine,"retry",set(rt.PUNCH+rt.FACADE),set(rt.PUNCH+rt.FACADE))
    assert set(TARGETS)<=set(verified["roots"])
    closure={r["va"]:r for r in json.loads((a.machine/"closure-manifest.json").read_text())}
    assert digest(closure[rt.ANGLE])=="7da3575d8230787109117103230fa4c1532b416ed494a4b9c23ec50f7ae89218"
    # Do not assume an adjacent unused float's value; only check actual
    # dereferenced literals against the explicitly expected bytes below.
    literals=dict(LITERALS)
    literals.pop(0x17e3cf0)
    for addr,value in literals.items():
        assert image.immutable(addr,4)==struct.pack("<f",value),(hex(addr),value)
    allowed_image={a+j for a in literals for j in range(4)}|set(range(0x17e3cf0,0x17e3cf4))
    a.out.mkdir()
    original=prov.overlay
    evidence=[]
    total=0
    try:
        with (a.out/"pose-fixtures.txt").open("w") as out:
            out.write("gt403-pose-v1\n")
            for va,(name,sha) in TARGETS.items():
                assert digest(closure[va])==sha
                deps=calls.closure(va,closure)
                assert set(deps)=={va,0x99d4c0,rt.ANGLE}
                cases=[]
                for seed,(aa,bb),(pp,qq),step in itertools.product((0,1),ANGLES,SOURCES,STEPS):
                    cases.append((seed,False,aa,bb,pp,qq,step))
                if va in NULLABLE:
                    cases.extend((seed,True,aa,bb,0.,0.,0.125) for seed,(aa,bb) in itertools.product((0,1),ANGLES))
                traces=[];observed_literals=set()
                for seed,null,aa,bb,pp,qq,step in cases:
                    flag=0x31+seed
                    ptr=0x38000000+(seed<<32)
                    def overlay(initial,s,profile):
                        assert s==seed and profile=="pose_semantic"
                        prov.aligned.initial_values(initial,s,"aligned_plain")
                        if va in RENDER:
                            initial[2]=seed
                            initial[3]=seed+1
                            if null:initial[1]=0
                        words={}
                        base=initial[1] if va in RENDER else initial[0]
                        if va in RENDER:words[initial[0]+24]=ptr
                        if not null:
                            words[base+7584]=bits(pp)
                            words[base+7592]=bits(qq)
                            words[base+7600]=bits(aa)|(bits(bb)<<32)
                            words[base+7608]=flag<<32
                            words[base+7704]=bits(step)
                        return words
                    prov.overlay=overlay
                    result,reason,diag,restarts=prov.discover(image,None,"pose_semantic",va,closure,seed)
                    assert reason is None,(hex(va),seed,null,aa,bb,pp,qq,step,reason,diag)
                    initial,_,_,state,root=result
                    bias=root-va
                    got=dict(state["got"]);writes=dict(state["writes"])
                    actual_image=dict(state["image_bytes"])
                    assert all(p-bias in allowed_image and image.immutable(p-bias,1)==bytes([b]) for p,b in actual_image.items())
                    observed_literals.update(p-bias for p in actual_image)
                    seeded={p+j for p in got for j in range(8)}
                    sp=initial[32]
                    stack=lambda p:sp-0x10000<=p<sp
                    assert all(p in seeded or p in actual_image or stack(p) for p in state["reads"])
                    base=initial[1] if va in RENDER else initial[0]
                    allowed=set()
                    if not null:
                        if va not in (0x1086a4c,0x10a5b14):allowed.update(range(base+7600,base+7604))
                        allowed.update(range(base+7604,base+7608))
                        if va in (0x1086a4c,0x12071cc):allowed.add(base+7612)
                        if va==0x12071cc:allowed.update(range(initial[0]+24,initial[0]+32))
                    assert set(p for p in writes if not stack(p))==allowed
                    before={p+j:(v>>(8*j))&255 for p,v in got.items() for j in range(8)}
                    def field(p,n):return int.from_bytes(bytes(writes.get(p+j,before.get(p+j,0)) for j in range(n)),"little")
                    actual_a=bits(aa) if null else field(base+7600,4)
                    actual_b=bits(bb) if null else field(base+7604,4)
                    actual_flag=flag if null else field(base+7612,1)
                    actual_ptr=field(initial[0]+24,8) if va in RENDER else ptr
                    returned=state["registers"][0] if va in RENDER else 0
                    assert returned==int(not null) if va in RENDER else returned==0
                    assert state["fpsr"] in (0,16)
                    out.write(" ".join(map(str,[va,seed,int(null),bits(aa),bits(bb),bits(pp),bits(qq),bits(step),flag,ptr,base,
                        actual_a,actual_b,actual_flag,actual_ptr,returned,state["fpsr"]]))+"\n")
                    traces.append(len(state["trace"]));total+=1
                evidence.append(dict(va=va,model="AvatarPoseModel::"+name,cases=len(cases),max_trace=max(traces),
                    body_sha256=sha,closure=[dict(va=t,size=closure[t]["size"],body_sha256=digest(closure[t])) for t in sorted(deps)],
                    observed_image_bytes=sorted(observed_literals)))
    finally:
        prov.overlay=original
    assert total==1560
    (a.out/"pose-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_machine_artifact=16432673233,
        source_catalog_artifact=16438816555,native_cases=total,models=evidence),indent=2)+"\n")
    print(f"{total} exact native avatar pose cases generated")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("elf","machine","catalog","out"):p.add_argument("--"+arg,type=pathlib.Path,required=True)
    generate(p.parse_args())
