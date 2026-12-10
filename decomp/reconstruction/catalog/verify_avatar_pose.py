"""Validate the pinned eight-root avatar pose semantic replay."""
import hashlib
import itertools
import json
import pathlib
import sys
sys.path[:0]=[str(pathlib.Path(__file__).resolve().parents[1]/"bulk"),str(pathlib.Path(__file__).resolve().parents[1]/"semantic")]
import avatar_pose as replay
from local_fp import calls,lift
from elf_image import Image

def verify(directory,machine,data,semantic_rows,bulk_rows,image_base):
    report=json.loads((directory/"pose-evidence.json").read_text())
    assert (report["elf_sha256"],report["source_machine_artifact"],report["source_catalog_artifact"],report["native_cases"])==(lift.SHA,16432673233,16438816555,1560)
    assert (directory/"compiled-native-result.txt").read_text().strip()=="1560 direct native/compiled C++ avatar pose cases passed"
    raw=(directory/"pose-fixtures.txt").read_bytes()
    assert hashlib.sha256(raw).hexdigest()=="27032cf54bd94adfd2a0fa74483d6887e82a8b116aa3a23a34845f3519a84dff"
    assert hashlib.sha256((directory/"pose-evidence.json").read_bytes()).hexdigest()=="beadeef8bded31684cac6c989634cc0c7172203259be7abc3e4482c4a10b50e1"
    targets=replay.TARGETS
    evidence={r["va"]:r for r in report["models"]}
    assert len(report["models"])==len(evidence)==8 and set(evidence)==set(targets)
    closure={r["va"]:r for r in json.loads((machine/"closure-manifest.json").read_text())}
    image=Image(data)
    allowed=set()
    for addr,value in replay.LITERALS.items():
        if addr!=0x17e3cf0:
            assert image.immutable(addr,4)==replay.bits(value).to_bytes(4,"little")
        else:
            assert image.immutable(addr,4) is not None
        allowed.update(range(addr,addr+4))
    lines=raw.decode().splitlines()
    assert lines[0]=="gt403-pose-v1" and len(lines)==1561
    seen=set()
    for line in lines[1:]:
        va,seed,null,aa,bb,pp,qq,dt,flag,ptr,base,ea,eb,ef,ep,returned,fpsr=map(int,line.split())
        assert va in targets and seed in (0,1) and null in (0,1)
        assert flag==0x31+seed and ptr==0x38000000+(seed<<32)
        assert (aa,bb) in {tuple(map(replay.bits,p)) for p in replay.ANGLES}
        assert (pp,qq) in {tuple(map(replay.bits,p)) for p in replay.SOURCES}
        assert dt in set(map(replay.bits,replay.STEPS))
        assert base==0 if null else base!=0
        if null:
            assert va in replay.NULLABLE and pp==qq==0 and dt==replay.bits(0.125)
            assert (ea,eb,ef,ep,returned,fpsr)==(aa,bb,flag,ptr,0,0)
        else:
            assert ef==(4 if va in (0x1086a4c,0x12071cc) else flag)
            assert ep==(base if va==0x12071cc else ptr)
            assert returned==int(va in replay.RENDER)
            assert fpsr in (0,16)
            assert all(0<=v<1<<32 for v in (ea,eb))
            if va in (0x1086a4c,0x10a5b14):assert ea==aa
        k=(va,seed,null,aa,bb,pp,qq,dt)
        assert k not in seen
        seen.add(k)
    verified={}
    for va,(name,digest) in targets.items():
        a=va+image_base
        r=evidence[va]
        assert a in bulk_rows and bulk_rows[a]==closure[va]
        assert replay.digest(closure[va])==r["body_sha256"]==digest
        assert semantic_rows[a]["model"]==r["model"]=="AvatarPoseModel::"+name
        deps=calls.closure(va,closure)
        assert set(deps)=={va,0x99d4c0,replay.rt.ANGLE}
        assert r["closure"]==[dict(va=t,size=closure[t]["size"],body_sha256=replay.digest(closure[t])) for t in sorted(deps)]
        assert 0<r["max_trace"]<=8192
        actual=r["observed_image_bytes"]
        assert actual==sorted(set(actual)) and set(actual)<=allowed
        assert all(image.immutable(p,1) is not None for p in actual)
        expected={(va,seed,0,replay.bits(aa),replay.bits(bb),replay.bits(pp),replay.bits(qq),replay.bits(dt))
                  for seed,(aa,bb),(pp,qq),dt in itertools.product((0,1),replay.ANGLES,replay.SOURCES,replay.STEPS)}
        if va in replay.NULLABLE:
            expected.update((va,seed,1,replay.bits(aa),replay.bits(bb),0,0,replay.bits(0.125))
                            for seed,(aa,bb) in itertools.product((0,1),replay.ANGLES))
        assert {k for k in seen if k[0]==va}==expected and len(expected)==r["cases"]
        verified[a]=dict(native_cases=r["cases"],fp_domain="FPCR=0; finite seeded binary32; cumulative IXC; exact locally bound angle helper")
    return verified
