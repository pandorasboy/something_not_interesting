"""Validate independent tile coordinate replay against the proved machine closure."""
import hashlib
import json
import pathlib
import sys
sys.path[:0]=[str(pathlib.Path(__file__).resolve().parents[1]/"bulk"),str(pathlib.Path(__file__).resolve().parents[1]/"semantic")]
import tile_coordinate as replay
from local_fp import calls,lift
pt=replay.pt

def verify(directory,machine,semantic_rows,bulk_rows,image_base):
    report=json.loads((directory/"tile-coordinate-evidence.json").read_text())
    assert (report["elf_sha256"],report["source_machine_artifact"],report["native_cases"])==(lift.SHA,16443805198,1042)
    assert (directory/"compiled-native-result.txt").read_text().strip()=="1042 direct native/compiled C++ tile coordinate cases passed"
    raw=(directory/"tile-coordinate-fixtures.txt").read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="d6cd59ffa09a86a26191c83eff7ff08c5585cef540403bf0d9657239eeeff44c"
    assert hashlib.sha256((directory/"tile-coordinate-evidence.json").read_bytes()).hexdigest()=="59d8835a74034a299dfb2bf9e7f110a1371ef3796f226741afffc7926f898fa6"
    closure={r["va"]:r for r in json.loads((machine/"closure-manifest.json").read_text())}
    evidence={r["va"]:r for r in report["models"]}
    assert len(report["models"])==len(evidence)==8 and set(evidence)==set(pt.TILE)
    lines=raw.decode().splitlines()
    assert lines[0]=="gt403-tile-coordinate-v1" and len(lines)==1043
    seen=set()
    for line in lines[1:]:
        va,seed,width,index,x,y,null,mode,a,b=map(int,line.split())
        assert va in evidence
        key=(va,seed,width,index,x,y,null,mode)
        assert key not in seen
        seen.add(key)
        if va in pt.POS:
            q=abs(index)//width*(-1 if index<0 else 1)
            assert (a,b)==(index-q*width,q)
        elif null:
            assert (a,b)==(0xffffffff,0)
        elif va in pt.INDEX:
            assert (a,b)==(width*y+x,0)
        else:
            keys=replay.tree_keys(width*y+x,mode)
            expected=next((101+i for i,k in enumerate(keys) if k==width*y+x),0xffffffff)
            assert (a,b)==(expected,0)
    assert len(seen)==1042
    verified={}
    for va,r in evidence.items():
        a=va+image_base
        model="TileCoordinateModel::"+("position" if va in pt.POS else "index" if va in pt.INDEX else "lookup")
        assert a in bulk_rows and bulk_rows[a]==closure[va] and bulk_rows[a]["conditional_global_binding"]=="g_pApp"
        assert semantic_rows[a]["model"]==r["model"]==model
        deps=calls.closure(va,closure)
        assert r["closure"]==[dict(va=t,size=closure[t]["size"],body_sha256=hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in closure[t]["words"])).hexdigest()) for t in sorted(deps)]
        assert pt.GET_TILE_MAP in deps and pt.GET_GAME_LOGIC in deps and 0<r["max_trace"]<=8192
        expected={(va,*args) for args in replay.inputs(va)}
        assert {k for k in seen if k[0]==va}==expected and len(expected)==r["cases"]
        verified[a]=dict(native_cases=r["cases"],fp_domain="")
    return verified
