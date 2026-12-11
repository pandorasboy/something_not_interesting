"""Pin and replay terminal breakpoint contracts, without a normal-return claim."""
import hashlib,io,json,pathlib,sys,struct
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"semantic"),str(ROOT/"elf_data")]
import terminal_break as tb
from verify_game_clock_state import pinned

def verify(data,text,symbols,batch):
    report=json.loads(pinned(batch/"terminal-break-evidence.json","2b9db5aa255f818f9319ad2de0adfe8ac2a25bae362d171a1b477c93d25b7d90"))
    assert hashlib.sha256(data).hexdigest()==report["elf_sha256"]==tb.mc.lift.SHA
    assert report["source_catalog_artifact"]==tb.CATALOG and report["inspection_artifact"]==tb.INSPECTION
    assert report["classification"]=="terminal_breakpoint_exception_delivery_boundary"
    assert report["native_cases"]==len(tb.ROOTS)*tb.CASES==304
    assert pinned(batch/"compiled-native-result.txt","44169e22a12b4b9d2f12b8423335570bae08399333a40f65bca5ea974aefcb2b").decode().strip()=="19 terminal BRK contracts, 304 full-state native/compiled comparisons"
    records={r["va"]:r for r in report["models"]}
    assert len(records)==len(report["models"])==19 and set(records)==set(tb.ROOTS)
    image=tb.mc.Image(data);assert not image.textrel
    starts=sorted(symbols);next_start=dict(zip(starts,starts[1:]))
    out=io.StringIO();out.write("gt403-terminal-break-v1\n");rows={}
    for va in tb.ROOTS:
        r=records[va];assert r["model"]=="TerminalBreakModel::Execute" and r["native_cases"]==tb.CASES
        assert {s for s,_ in symbols[va]}=={4} and r["size"]==4 and va+4<=next_start.get(va,va+4)
        assert text[3]<=va<va+4<=text[3]+text[5]
        raw=image.file_bytes(va,4);assert raw==struct.pack("<I",tb.WORD) and hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert r["words"]==["d4200020"]
        seg=image.segment(va,4);assert seg and not image.overlaps_reloc(va,4) and seg not in image.unknown_relocation_segments
        cases=[]
        for seed in range(tb.CASES):
            vals,e=tb.fixture(va,raw,seed);cases.append(e)
            out.write(" ".join(f"{v:x}" for v in vals)+"\n")
        assert json.loads(json.dumps(cases))==r["case_evidence"]
        rows[va]=dict(va=va,name=r["name"],size=4,native_cases=tb.CASES,classification=report["classification"],model=r["model"],terminal=True)
    assert out.getvalue().encode()==pinned(batch/"terminal-break-fixtures.txt","eafbfe04c84e0126c62a9d8729cde9c4d6040a09d602ad9a4f10b5a0f6ab3983")
    return rows
