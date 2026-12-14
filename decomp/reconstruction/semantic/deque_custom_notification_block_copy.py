#!/usr/bin/env python3
"""Custom notification data deque forward and backward copy.
Only the final four previously excluded roots with an independently
verified actual assignment dependency. Original iterator/block traversal
and synthetic typed assignment snapshots; no live notification handling,
element ownership or lifetime claim."""
from deque_block_copy_frontier import *
from frontier185n import load,eligible,DELTA
def derive(data,rank,current,prior,lane,assignment):
    assert assignment['elf_va']=='0169bf18' and assignment['model']=='CustomNotificationAssignmentModel::AssignEvent' and assignment['native_compiled_cases']=='32' and 0x169bf18 in prior
    assert digest(data)==lift.SHA==rank["elf_sha256"] and rank["coverage_credit"]==0
    image=Image(data);assert not image.textrel
    text,symbols=lift.read_elf(data);stubs=df.exact_stubs(image,symbols)
    starts=sorted(symbols);nxt=dict(zip(starts,starts[1:]));dis=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
    saved={r["va"]:r for r in rank["bounded_direct_dependencies"]}
    saved.update({r["va"]:r for g in rank["groups"] for r in g["members"]})
    group,=[g for g in rank["groups"] if g["skeleton_sha256"]==GROUP]
    assert group["size"]==156 and group["count"]==14
    pairs={}
    for r in group["members"]:
        child=r["edges"][-1]["binding"]["target_va"];assert child in STRIDES
        pairs[r["va"]]=child
    assert set(pairs.values())==set(STRIDES)
    pairs={v:t for v,t in pairs.items() if v in (0x16728d0,0x1672758)}
    assert pairs=={0x16728d0:0x16595a8,0x1672758:0x16870f8}
    assert all(eligible(current,prior,v) and eligible(current,prior,t) for v,t in pairs.items())
    def exact(v):
        size,={n for n,_ in symbols[v]};assert 4<=size<=1024 and size%4==v%4==0 and text[3]<=v<v+size<=text[3]+text[5] and v+size<=nxt.get(v,v+size)
        raw=image.file_bytes(v,size);aliases=sorted(a for _,a in symbols[v]);name=current[v]["name"]
        words=[f"{w:08x}" for w, in struct.iter_unpack("<I",raw)]
        b=dict(va=v,name=name,size=size,aliases=aliases,body_sha256=digest(raw),words=words)
        if v in saved:
            r=saved[v];assert all(r[k]==b[k] for k in ("name","size","body_sha256","aliases"))
        assert len(list(dis.disasm(raw,v)))*4==size
        return b
    def edges(b):
        v=b["va"];size=b["size"];es={}
        for i,word in enumerate(b["words"]):
            w=int(word,16);off=4*i;pc=v+off
            assert w&0xfffffc1f not in (0xd61f0000,0xd63f0000) and w&0x9f000000 not in (0x90000000,0x10000000),(hex(v),off)
            if w&0x7c000000!=0x14000000:continue
            t=pc+4*lift.sign_value(w&0x3ffffff,26)
            if v<=t<v+size:continue
            rec=stubs.get(t);assert rec and rec["kind"]=="defined_plt",(hex(v),off,rec)
            assert image.file_bytes(t,16)==b"".join(int(x,16).to_bytes(4,"little") for x in rec["words"])
            assert rec["symbol"] in [a for _,a in symbols[rec["target_va"]]]
            es[off]=rec
        if v in saved:assert es=={e["offset"]:e["binding"] for e in saved[v]["edges"]}
        return es

    out={};excluded=[]
    def modeled(v):
        if v==0x169bf18:
            assert eligible(current,set(),v) and v in prior and assignment["model"]=="CustomNotificationAssignmentModel::AssignEvent"
            return
        assert current[v]["defined_symbol"]=="1" and (current[v]["machine_lift"] or current[v]["semantic_model"]),("unmodeled dependency",hex(v),current[v]["name"])
    for adapter,child in sorted(pairs.items()):
        backward=" std::copy_backward<" in current[adapter]["name"]
        if backward!=(lane=="backward"):continue
        stride=STRIDES[child];count=512//stride
        # Both adapter and block loop are independently entered/tested.
        for root in (adapter,child):
            try:
                ab=exact(adapter);ae=edges(ab);cb=exact(child);ce=edges(cb)
                assert ab["size"]==156 and set(ae)=={36,48,60,128} and ae[36]==ae[48] and ae[128]["target_va"]==child
                ws=[int(w,16) for w in ab["words"]]
                for o in ae:ws[o//4]&=0xfc000000
                assert digest(struct.pack("<39I",*ws))==GROUP
                assert element(ab["name"])==element(cb["name"])
                assert (" std::copy_backward<" if backward else " std::copy<") in cb["name"]
                assert cb["size"] in ((384,432,504) if backward else (268,300,332))
                off=cb["size"]-96 if backward else cb["size"]-96
                # 384->288,432->336,504->408; 268->172,300->204,332->236.
                copy=ce[off]["target_va"];modeled(copy)
                assert current[copy]["semantic_model"]=="OrderedDelegationModel::calls_3"
                assert (" std::copy_backward<" if backward else " std::copy<") in current[copy]["name"]
                bodies={};bindings={};calls={};boundaries={};visiting=set();copy_loops=set();bufsizes=set()
                el=element(ab["name"])
                def visit(v,depth,inside_copy=False):
                    assert depth<=16 and v not in visiting
                    if v in bodies:return
                    if v not in (root,child):modeled(v)
                    bb=exact(v);visiting.add(v)
                    loop=("::__copy_move_b<" if backward else "::__copy_m<") in bb["name"] and ("std::__copy_move_backward<false, false," if backward else "std::__copy_move<false, false,") in bb["name"]
                    if loop:
                        assert inside_copy and current[v]["semantic_model"]=="CopyLoopFamiliesModel::AssignmentLoopBoundary"
                        copy_loops.add(v)
                        asm=list(dis.disasm(bytes.fromhex("".join(int(w,16).to_bytes(4,"little").hex() for w in bb["words"])),v))
                        assert any(ins.mnemonic in ("add","sub") and ins.op_str.endswith("#"+hex(stride)) for ins in asm) or stride==16
                    for offset,rec in edges(bb).items():
                        t=rec["target_va"];site=v+offset;stub=rec["branch_va"]
                        calls[site]=stub;bindings[stub]=rec
                        if rec["symbol"]=="_ZSt16__deque_buf_sizem":
                            inst=list(dis.disasm(bytes.fromhex("".join(int(w,16).to_bytes(4,"little").hex() for w in bb["words"])),v))
                            assert offset>=4 and inst[offset//4-1].mnemonic=="mov" and inst[offset//4-1].op_str in (f"w0, #{hex(stride)}",f"x0, #{hex(stride)}")
                            bufsizes.add(v)
                        if loop:
                            target=exact(t);modeled(t)
                            assert t==0x169bf18
                            assert (el+"::operator=(") in target["name"].replace(" ",""),target["name"]
                            boundaries[site]=dict(kind=2,body=target,binding=rec,snapshot_size=stride)
                        else:visit(t,depth+1,inside_copy or t==copy)
                    visiting.remove(v);bodies[v]=bb
                visit(root,0)
                assert child in bodies and copy in bodies and len(boundaries)==1 and len(copy_loops)==1 and bufsizes
                out[root]=dict(root=root,adapter=adapter,child=child,direct=root==child,backward=backward,stride=stride,count=count,copy=copy,copy_loop=next(iter(copy_loops)),boundaries=sorted(boundaries.items()),bodies=list(bodies.values()),bindings=list(bindings.values()),calls=sorted(calls.items()),excluded_sites=[],buffer_size_helpers=sorted(bufsizes))
            except (AssertionError,KeyError,ValueError,TypeError):
                excluded.append(dict(va=root,name=current[root]["name"],diagnostic=traceback.format_exc()))
    assert len(out)+len(excluded)==2
    return out,excluded

def generate(a):
    current,rank,prior,_,ledger=load(a);ds,excluded=derive(a.elf.read_bytes(),rank,current,prior,a.lane,ledger[0x169bf18])
    a.out.mkdir();models=[];cases=[];rejected=[]
    with (a.out/"deque_custom_notification_block_copy_fixtures.txt").open("w") as f:
        f.write("gt403-deque-block-copy-frontier-v1\n")
        for v,d in sorted(ds.items()):
            try:batch=[replay(d,i) for i in range(CASES)]
            except Exception:
                rejected.append(dict(va=v,diagnostic=traceback.format_exc()));continue
            models.append(d);cases.extend(batch)
            for c in batch:print(*(f"{v:x}" for v in c["inputs"]+c["result"]),file=f)
    report=dict(elf_sha256=lift.SHA,source_catalog_artifact=16760067238,source_delta_artifact=DELTA,inspection_artifact=16749673188,lane=a.lane,models=models,cases=cases,rejected=rejected,structural_rejections=excluded,coverage_credit_pending_compiled_comparison=True,assignment_dependency=ledger[0x169bf18],domain=__doc__)
    (a.out/"deque_custom_notification_block_copy_evidence.json").write_text(json.dumps(report,separators=(",",":"))+"\n")
    for e in excluded+rejected:print(e)
    print(f"{len(models)} roots, {len(cases)} cases, {len(excluded)} structural exclusions, {len(rejected)} replay rejects")
    assert len(models)==2 and len(cases)==64 and not excluded and not rejected
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("elf","catalog","rank","delta","prior","next-prior","latest","newest","assignment","baseline","notification","deque","vulkan","two-string","two-deque","custom","game","out"):p.add_argument("--"+k,type=pathlib.Path,required=True)
    p.add_argument("--lane",choices=("forward","backward"),required=True);generate(p.parse_args())
