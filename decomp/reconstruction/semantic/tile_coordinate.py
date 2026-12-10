#!/usr/bin/env python3
"""Independent tile position, index and ordered lookup semantics.

Execute original closed bodies over explicit synthetic worlds. Null tiles,
signed division boundaries and balanced three-node trees are distinct cases.
No production world object, map layout or renderer behavior is inferred.
"""
import argparse
import csv
import hashlib
import itertools
import json
import pathlib
import sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"catalog")]
import pose_tile_recovery as pt
import provenance_batch as prov
import global_batch as glob
import extra_fp
import extra_integer_simd
from local_fp import calls,lift
from elf_image import Image
from verify_recovery import verify
MASK=(1<<64)-1
WIDTHS=(1,11,100,255)
INDICES=(-2147483648,-256,-17,-1,0,1,17,255,2147483647)
COORDS=((0,0),(1,0),(0,1),(7,3),(19,7),(255,255))
# Empty tree, equality at each of the three nodes, before/middle/after miss.
MODES=(0,1,2,3,4,5,6)

def inputs(va):
    if va in pt.POS:
        return [(seed,width,index,0,0,0,0) for seed,width,index in itertools.product((0,1),WIDTHS,INDICES)]
    if va in pt.INDEX:
        return [(seed,width,0,x,y,0,0) for seed,width,(x,y) in itertools.product((0,1),WIDTHS,COORDS)]+[(seed,11,0,0,0,1,0) for seed in (0,1)]
    return [(seed,width,0,x,y,0,mode) for seed,width,(x,y),mode in itertools.product((0,1),WIDTHS,COORDS,MODES)]+[(seed,11,0,0,0,1,0) for seed in (0,1)]

def tree_keys(index,mode):
    return {0:(),1:(index-2,index,index+2),2:(index,index+2,index+4),
            3:(index-4,index-2,index),4:(index+1,index+3,index+5),
            5:(index-3,index-1,index+1),6:(index-5,index-3,index-1)}[mode]

def main(a):
    data=a.elf.read_bytes()
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    extra_integer_simd.self_test();extra_fp.install();extra_integer_simd.install()
    calls.MAX_EXTENT=calls.BUDGET=8192;calls.DEPTH=32
    text,symbols=lift.read_elf(data)
    verify(data,text,symbols,a.machine,"pose_tile",set(pt.ROOTS),set(pt.ROOTS))
    closure={r["va"]:r for r in json.loads((a.machine/"closure-manifest.json").read_text())}
    image=Image(data)
    record=json.loads((a.machine/"global-binding.json").read_text())
    a.out.mkdir()
    old_payload=glob.payload;old_overlay=prov.overlay
    evidence=[];total=0
    try:
        with (a.out/"tile-coordinate-fixtures.txt").open("w") as out:
            out.write("gt403-tile-coordinate-v1\n")
            for va in pt.TILE:
                deps=calls.closure(va,closure)
                assert pt.GET_TILE_MAP in deps and pt.GET_GAME_LOGIC in deps
                trace_max=0
                cases=inputs(va)
                for seed,width,index,x,y,null,mode in cases:
                    keys=tree_keys(width*y+x,mode) if va in pt.TREE else ()
                    def payload(initial,s,profile):
                        app,words=pt.payload(initial,s,profile)
                        words[0x33100080+(s<<32)]=width
                        return app,words
                    def overlay(initial,s,profile):
                        assert s==seed and profile=="tile_semantic"
                        prov.aligned.initial_values(initial,s,"aligned_plain")
                        words={}
                        if va in pt.POS:
                            initial[0 if va==pt.POS[0] else 1]=index&MASK
                            words[initial[8]]=0xfeedfacefeedface
                        else:
                            reg=0 if va==pt.INDEX[0] else 1
                            if null:
                                initial[reg]=0
                                return words
                            words[initial[reg]+8]=x<<16|y<<24
                            if va in pt.TREE:
                                header=initial[0]+(304 if va==pt.TREE[0] else 312)
                                nodes=[0x38000000+(s<<32)+i*0x1000 for i in range(3)]
                                words[header+8]=nodes[1] if keys else 0
                                if keys:
                                    for i,(node,key) in enumerate(zip(nodes,keys)):
                                        words[node+16]=nodes[0] if i==1 else 0
                                        words[node+24]=nodes[2] if i==1 else 0
                                        words[node+32]=((101+i)<<32)|(key&0xffffffff)
                        return words
                    glob.payload=payload;prov.overlay=overlay
                    fixture,why,diag,restarts=prov.discover(image,record if not null else None,"tile_semantic",va,closure,seed)
                    assert why is None,(hex(va),seed,width,index,x,y,null,mode,why,diag)
                    initial,_,_,state,root=fixture
                    assert restarts==0 and not state["image_bytes"] and state["fpsr"]==0
                    got=dict(state["got"]);writes=dict(state["writes"]);sp=initial[32]
                    stack=lambda p:sp-0x10000<=p<sp
                    seeded={p+j for p in got for j in range(8)}
                    assert all(p in seeded or stack(p) for p in state["reads"])
                    executed={p-(root-va) for p in state["trace"]}
                    assert (pt.GET_TILE_MAP in executed)==(not null)
                    assert (pt.GET_GAME_LOGIC in executed)==(not null)
                    observed={p for p in writes if not stack(p)}
                    if va in pt.POS:
                        o=initial[8]
                        assert observed==set(range(o,o+8))
                        actual=[int.from_bytes(bytes(writes[o+i+j] for j in range(4)),"little",signed=True) for i in (0,4)]
                    else:
                        assert not observed
                        actual=[state["registers"][0],0]
                        assert 0<=actual[0]<1<<32
                    out.write(" ".join(map(str,[va,seed,width,index,x,y,null,mode,*actual]))+"\n")
                    trace_max=max(trace_max,len(state["trace"]));total+=1
                evidence.append(dict(va=va,model="TileCoordinateModel::"+("position" if va in pt.POS else "index" if va in pt.INDEX else "lookup"),
                    cases=len(cases),max_trace=trace_max,closure=[dict(va=t,size=closure[t]["size"],body_sha256=hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in closure[t]["words"])).hexdigest()) for t in sorted(deps)]))
    finally:
        glob.payload=old_payload;prov.overlay=old_overlay
    assert total==1042,total
    (a.out/"tile-coordinate-evidence.json").write_text(json.dumps(dict(elf_sha256=lift.SHA,source_machine_artifact=16443805198,native_cases=total,models=evidence),indent=2)+"\n")
    print(total,"exact native tile-coordinate cases generated")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","machine","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    main(p.parse_args())
