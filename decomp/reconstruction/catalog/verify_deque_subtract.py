"""Validate pinned independent deque semantics against the verified machine closure."""
import hashlib
import json
import pathlib
import sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"bulk"))
import facade_deque_recovery as fd
from local_fp import calls,lift

def verify(directory,machine,semantic_rows,bulk_rows,image_base):
    report=json.loads((directory/"deque-subtract-evidence.json").read_text())
    assert (report["elf_sha256"],report["source_machine_artifact"],report["source_catalog_artifact"],report["native_cases"])==(lift.SHA,16434867307,16438816555,882)
    assert (directory/"compiled-native-result.txt").read_text().strip()=="882 direct native/compiled C++ deque subtraction cases passed"
    fixture=(directory/"deque-subtract-fixtures.txt").read_bytes()
    assert hashlib.sha256(fixture).hexdigest()=="3f0e48c94436c98e9421e9f1b5dc57ec009a1ceca8a916f9c7438c66869aab79"
    assert hashlib.sha256((directory/"deque-subtract-evidence.json").read_bytes()).hexdigest()=="403cc9e0143c1c188788fd6a7490e939d5a560d19ae26d3bffb893a09cacf679"
    targets=set(fd.DEQUE_ASSIGN+fd.DEQUE_VALUE)
    evidence={r["va"]:r for r in report["models"]}
    assert len(report["models"])==len(evidence)==21 and set(evidence)==targets
    closure={r["va"]:r for r in json.loads((machine/"closure-manifest.json").read_text())}
    specs={v:fd.deque_spec(v,closure) for v in targets}
    lines=fixture.decode().splitlines()
    assert lines[0]=="gt403-deque-subtract-v1" and len(lines)==883
    observed=set()
    for line in lines[1:]:
        va,seed,assign,size,count,delta,nodes,*rest=map(int,line.split())
        assert va in targets and seed in (0,1) and assign==int(va in fd.DEQUE_ASSIGN)
        assert len(rest)==17 and (size,count)==specs[va]
        blocks=rest[:9];current,first,last,node=rest[9:13]
        base=0x39000000+(seed<<32)
        assert nodes==base+0x1000 and node==nodes+32
        assert blocks==[base+0x2000+i*0x2000 for i in ((4,1,7,0,8,2,6,3,5) if seed==0 else (3,8,1,6,0,5,2,7,4))]
        assert first==blocks[4] and last==first+count*size and (current-first)%size==0
        index=(current-first)//size
        assert index in (0,count//2,count-1) and delta in (-2*count-1,-count,-1,0,1,count,2*count+1)
        key=(va,seed,index,delta)
        assert key not in observed
        observed.add(key)
        shift,remainder=divmod(index-delta,count)
        destination=4+shift
        assert 0<=destination<len(blocks)
        f=blocks[destination]
        assert rest[13:]==[f+remainder*size,f,f+count*size,nodes+8*destination]
    assert len(observed)==882
    verified={}
    for va,r in evidence.items():
        a=va+image_base
        model="DequeSubtractModel::subtract_assign" if va in fd.DEQUE_ASSIGN else "DequeSubtractModel::subtract"
        size,count=specs[va]
        assert a in bulk_rows and bulk_rows[a]==closure[va]
        assert semantic_rows[a]["model"]==r["model"]==model
        assert (r["element_bytes"],r["block_elements"],r["cases"])==(size,count,42)
        deps=calls.closure(va,closure)
        assert r["closure"]==[dict(va=t,size=closure[t]["size"],body_sha256=hashlib.sha256(b"".join(int(w,16).to_bytes(4,"little") for w in closure[t]["words"])).hexdigest()) for t in sorted(deps)]
        assert 0<r["max_trace"]<=8192
        assert sum(k[0]==va for k in observed)==42
        verified[a]=dict(native_cases=42,fp_domain="")
    return verified
