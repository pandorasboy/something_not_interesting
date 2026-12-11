"""Pin and independently rederive the dedicated full-state FPSR machine lift."""
import io,json,pathlib,sys,struct
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import fpsr_effect as fe
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch):
    report=json.loads(pinned(batch/"fpsr-effect-evidence.json","e853f1fe8bc6fef9aee75a19bfe58c449e33a94e4a1223d72e16c2d41dc812da"))
    assert report["elf_sha256"]==fe.mc.lift.SHA and report["source_catalog_artifact"]==fe.CATALOG and report["inspection_artifact"]==fe.INSPECTION
    assert report["native_cases"]==fe.CASES==256 and report["root"]["va"]==fe.ROOT
    assert report["root"]["name"]=="__sfp_handle_exceptions"
    assert report["model"]=="FpsrEffectModel::HandleExceptions"
    assert pinned(batch/"compiled-native-result.txt","9a21ece48eeec6c1a18ed6030e1ed6337ecc475638f17c86d855d8c21ca6a221").decode().strip()=="1 independent FPSR machine-effect lift, 256 full-state native/compiled comparisons"
    image=fe.mc.Image(data);assert not image.textrel
    raw,literals=fe.derive(image,text,symbols)
    assert json.loads(json.dumps(literals))==report["literals"]
    row=report["root"]
    assert row["size"]==len(raw) and row["body_sha256"]==fe.sha(raw)
    assert row["words"]==[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
    cases=[];out=io.StringIO();out.write("gt403-fpsr-effect-v1\n");read_count=0
    for seed in range(fe.CASES):
        vals,e=fe.fixture(raw,literals,seed);cases.append(e)
        out.write(" ".join(f"{v:x}" for v in vals)+"\n")
        read_count+=len({i for _,at,n in e["reads"] for i in range(at,at+n)})
    assert out.getvalue().encode()==pinned(batch/"fpsr-effect-fixtures.txt","3372a55d3adee4637b9a09cba8a8341e338fcfb492d0f30e4b6e063847398672")
    assert json.loads(json.dumps(cases))==report["cases"]
    return dict(va=fe.ROOT,name=row["name"],size=len(raw),model=report["model"],native_cases=fe.CASES,
                exact_literal_read_bytes=read_count,fpcr=0,classification="exact_fpsr_effect_default_fpcr")
