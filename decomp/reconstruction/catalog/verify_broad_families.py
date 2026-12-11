"""Consolidated promotion of graph extensions and independent leaf models."""
import hashlib,json,pathlib,sys,csv
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"bulk"),str(ROOT/"semantic")]
import expanded_graph_recovery as ex
import reachable_cfg_recovery as cfg
import provenance_batch as prov
import global_batch as glob
import fde_batch as fde
from local_fp import calls,lift
from elf_image import Image
import primitive_models as pm
import leaf_family as lf

PINS={
 "expanded":(12,7,13,(16384,48,16384),"316af6f88e7b6a176cfdd90e7401f35b72dfaae2009f372f392d26343e989dd2","8fc6208a8594ddf7ea4d86905b06e2772b80d070ec183f45ce608b9a88cd4341"),
 "reachable":(82,46,82,(8192,32,8192),"d5403be53383a5e4197231d87317e149d1b3bc102bb3ef90eb159db9d5adca55","1cb6562da0e0a342706e247459b3a69084009e5d8f6bb14bb23972a005303ca4"),
 "recursive":(4,4,32,(8192,32,8192),"06a587d6f9cd6ff1192b74780798baaca206bb47209f4eb3b4e232a8a3a3d04e","514d7744a8139432192a17135c308245e159881196814a35ad28655a2621bab6"),
 "memory":(3,2,2,(8192,32,8192),"995de13f351ec4c811ce1eb67c7ebf132d1bce58bdfdfdfb58865e5c9d305aee","e5e192912cb757ac9db19c86ae00fc549c0dbc2b73657e052c0d1ce7b651750b"),
}
SEM_PINS={
 "primitive":(48,16,"fdc18e4cfeed862ca682ee57733593133bc746a3e5487f02cb43ca52bddbd54b","cc0dcae096f6b106289b669ee7fc219367cd8b0b49471abb5a1896c3370a9999","primitive"),
 "leaf-family":(927,8,"70145e7263bd9af679269ddc12fd49a85c6ea9f375c1fb40c167582d8e06fb7e","f645ab3df9406fe68d9ad5ae6db7ff183ce3ff4ddd2129483d4df80547f26480","leaf family"),
}
def pinned(path,digest):
    raw=path.read_bytes();assert hashlib.sha256(raw).hexdigest()==digest
    return raw

def graph_verify(data,leaf,previous,batches):
    assert hashlib.sha256(data).hexdigest()==lift.SHA
    image=Image(data)
    old=(fde.MAX_EXTENT,fde.DEPTH,fde.BUDGET)
    old_calls=(calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET)
    original=calls.decode_extent
    original_decode,original_emit=lift.decode,lift.emit_op
    output=[]
    try:
        ex.bounds(ex.OLD)
        prior,_,_,prior_report=fde.collect(data,leaf,previous)
        for kind,batch in batches:
            if batch is None:continue
            considered_count,count,closure_count,bounds,fixture_sha,evidence_sha=PINS[kind]
            ex.bounds(bounds)
            calls.decode_extent=cfg.decode if kind in ("reachable","recursive","memory") else original
            if kind=="recursive":
                import recursive_graph_recovery as rec
                prior,_,_,prior_report=fde.collect(data,leaf,previous)
                available,_,uses_global,graph=rec.extend(data,prior)
            elif kind=="memory":
                import extended_memory as memext
                prior,_,_,prior_report=fde.collect(data,leaf,previous)
                memext.self_test();memext.install()
                available,_,uses_global,graph=fde.collect(data,leaf,previous)
            else:
                available,_,uses_global,graph=fde.collect(data,leaf,previous)
            report=json.loads((batch/"coverage.json").read_text())
            assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==(16452089847 if kind=="memory" else ex.CATALOG)
            assert (report["source_leaf_artifact"],report["source_calls_artifact"])==(16325867956,16328670471)
            assert tuple(report["old_bounds"])==ex.OLD and tuple(report["new_bounds"])==bounds
            assert report["old_graph"]==prior_report and report["new_graph"]==graph
            assert (report["eligible"],report["considered"],report["lifted"],report["closure_functions"],report["native_cases_passed"],report["semantic_coverage_credit"])==(considered_count,considered_count,count,closure_count,2*count,0)
            if kind=="memory":
                assert report["structural_extension"]=="signed_immediate_loads_and_single_thread_release_stores"
                assert report["excluded_forwarding_artifacts"]==[16491475274,16490649991,16492773403]
            if kind=="reachable":assert report["structural_extension"]=="complete_reachable_cfg_nonfinal_terminal"
            if kind=="recursive":assert report["structural_extension"]=="closed_recursive_components_bounded_nesting" and report["max_compiled_nesting"]==96 and report["roots_with_observed_recursive_reentry"]==0
            assert (batch/"native-cpp-result.txt").read_text().strip()==f"{2*count} direct native/compiled C++ fixture cases passed"
            roots_list=json.loads((batch/"manifest.json").read_text())
            roots={r["va"]:r for r in roots_list}
            closure_list=json.loads((batch/"closure-manifest.json").read_text())
            closure={r["va"]:r for r in closure_list}
            assert len(roots_list)==len(roots)==count and len(closure_list)==len(closure)==closure_count
            assert all(closure[v]==r and r["kind"]=="text" for v,r in roots.items())
            selected=json.loads((batch/"selected-roots.json").read_text())
            with (batch/"rejected-candidates.tsv").open() as f:rejected={int(r["elf_va"],16) for r in csv.DictReader(f,delimiter="\t")}
            assert len(selected)==len(set(selected))==considered_count and set(selected)==set(roots)|rejected and not set(roots)&rejected
            assert set(selected)<=available.keys()-prior.keys()
            assert set(closure)=={t for v in roots for t in calls.closure(v,available)}
            for va,r in closure.items():
                assert all(r[k]==json.loads(json.dumps(value)) for k,value in available[va].items()),hex(va)
            evidence_list=json.loads(pinned(batch/"expanded-evidence.json",evidence_sha))
            evidence={r["va"]:r for r in evidence_list}
            assert len(evidence_list)==len(evidence)==count and set(evidence)==set(roots)
            oracle=json.loads((batch/"native-oracle-functions.json").read_text())
            assert len(oracle)==count and {r["va"]:r["native_cases_passed"] for r in oracle}=={v:2 for v in roots}
            binding=glob.binding(image,available)
            assert binding==json.loads((batch/"global-binding.json").read_text())
            lines=pinned(batch/"call-fixtures.txt",fixture_sha).decode().splitlines()
            assert lines[0]=="gt403-call-immutable-fixtures-v1" and lines[-1]==f"end {2*count:x} 0" and len(lines)==2*count+2
            observed={v:{} for v in roots}
            local={};guarded={};fde_counts={};global_roots=set()
            for v,r in roots.items():
                deps=calls.closure(v,closure);e=evidence[v]
                assert e["profile"]==r["bulk_fixture_profile"] in ex.PROFILES
                assert e["new_dependency_starts"]==sorted(set(deps)-prior.keys()) and v in e["new_dependency_starts"]
                if kind=="memory":
                    assert e["new_memory_words"]==sorted({w for t in deps for w in closure[t]["words"] if memext.decode(int(w,16)) is not None}) and e["new_memory_words"]
                fdes=sorted(t for t in deps if closure[t]["kind"]=="eh_frame")
                assert e["fde_dependencies"]==fdes
                if fdes:fde_counts[v]=len(fdes)
                assert e["global_binding"]==uses_global[v]==bool(r["conditional_global_binding"])
                if uses_global[v]:global_roots.add(v)
                local[v]=uses_global[v] or any(closure[t]["kind"]=="plt" for t in deps)
                guarded[v]=r["contains_fp"]
            for line in lines[1:-1]:
                parts=line.split();assert parts[0]=="case"
                w=[int(x,16) for x in parts[1:]]
                va,seed,_,root,flags=w[:5]
                assert va in roots and seed in (0,1) and seed not in observed[va]
                bias=root-va;assert bias==lift.CODE_BIAS+(seed<<32)
                initial=w[5:39];copy=list(initial);sp=initial[32]
                i=203
                def pairs():
                    nonlocal i
                    n=w[i];i+=1
                    result=dict(zip(w[i:i+2*n:2],w[i+1:i+2*n:2]));i+=2*n
                    assert len(result)==n
                    return result
                writes=pairs();got=pairs()
                n=w[i];i+=1;trace=w[i:i+n];i+=n
                immutable=pairs()
                n=w[i];i+=1;reads=set(w[i:i+n]);i+=n
                assert i==len(w) and len(reads)==n and len(trace)>0 and trace[0]==root
                assert len(trace)<=roots[va]["expanded_instruction_bound"]<=bounds[2]
                assert all(0<=v<=255 for v in writes.values()) and immutable.keys()<=reads and not immutable.keys()&writes
                deps=calls.closure(va,closure)
                code={bias+t+4*j for t in deps for j in range(closure[t]["size"]//4)}
                assert set(trace)<=code
                if kind=="recursive":
                    high,reentry=rec.nesting(va,closure,(initial,flags,None,{"trace":trace},root))
                    assert high<=96 and not reentry
                    assert evidence[va]["nesting"][seed]==dict(seed=seed,compiled_max=high,actual_recursive_reentry=reentry)
                allowed={bias+closure[t]["got_slot"]:bias+closure[t]["targets"][0] for t in deps if closure[t]["kind"]=="plt"}
                extra={}
                if va in global_roots:
                    app,extra=glob.payload(copy,seed,"app_zero")
                    slot=bias+binding["slot_va"];target=bias+binding["target_va"]
                    assert slot not in allowed and target not in allowed
                    allowed.update({slot:target,target:app})
                    assert set(range(slot,slot+8))|set(range(target,target+8))<=reads
                overlay=prov.overlay(copy,seed,evidence[va]["profile"])
                assert copy==initial and not set(extra)&set(overlay)
                overlay.update(extra)
                assert not set(overlay)&set(allowed) and got=={**overlay,**allowed}
                seeded={a+j for a in got for j in range(8)}
                bound={a+j for a in allowed for j in range(8)}
                assert not bound&immutable.keys()
                for a,v in immutable.items():
                    raw=image.immutable(a-bias,1)
                    assert raw is not None and raw[0]==v
                for a,v in got.items():
                    if any(a-bias<s[2] and a+8-bias>s[0] for s in image.loads):assert allowed[a]==v
                for a in reads:
                    assert a in seeded or a in immutable or sp-0x10000<=a<sp+0x10000
                    if any(s[0]<=a-bias<s[2] for s in image.loads):assert a in bound or a in immutable
                assert not any(s[0]<=a-bias<s[2] for a in writes for s in image.loads)
                e=evidence[va]["seeds"][seed]
                assert (e["seed"],e["trace_steps"],e["read_bytes"],e["image_bytes"])==(seed,len(trace),len(reads),len(immutable))
                observed[va][seed]=(len(immutable),len(reads))
            assert all(set(s)=={0,1} for s in observed.values())
            output.append(dict(roots=roots,closure=set(closure),considered=set(selected),rejected=rejected,local=local,guarded=guarded,global_roots=global_roots,
                fde_counts=fde_counts,fde_dependencies={t for t,r in closure.items() if r["kind"]=="eh_frame"},
                readonly={v:sum(x[0] for x in s.values()) for v,s in observed.items() if all(x[0] for x in s.values())},
                read_counts={v:sum(x[1] for x in s.values()) for v,s in observed.items()}))
    finally:
        calls.decode_extent=original
        lift.decode,lift.emit_op=original_decode,original_emit
        ex.bounds(old)
        calls.MAX_EXTENT,calls.DEPTH,calls.BUDGET=old_calls
    return output

def semantic_verify(data,text,symbols,batch,kind,leaf_rows,oracle,names,image_base):
    if kind=="scalar-contract":
        return scalar_verify(data,text,symbols,batch,leaf_rows,oracle,names,image_base)
    if kind in ("image-reference","relational-query"):
        return address_query_verify(data,text,symbols,batch,kind,leaf_rows,oracle,names,image_base)
    count,case_count,fixture_sha,evidence_sha,label=SEM_PINS[kind]
    report=json.loads(pinned(batch/(kind+"-evidence.json"),evidence_sha))
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==pm.CATALOG
    assert report["native_cases"]==count*case_count and not report.get("rejected")
    assert (batch/"compiled-native-result.txt").read_text().strip()==f"{count*case_count} independent native/compiled {label} cases passed"
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count
    specs={};results={}
    for va,r in evidence.items():
        a=va+image_base;row=leaf_rows[a]
        assert r["name"]==names[a] and r["native_cases"]==case_count
        assert va in symbols and {s for s,_ in symbols[va]}=={row["size"]}
        off=text[4]+va-text[3];raw=data[off:off+row["size"]]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert raw==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
        decoded,why=lift.decode_body([int(w,16) for w in row["words"]])
        assert why is None and [list(o) for o in decoded]==row["ops"]
        if kind=="primitive":
            spec=pm.classify(names[a],row)
            assert spec==("dot",r["width"],r["lanes"],r["signed_first"]) and r["model"]=="PrimitiveModel::dot" and oracle[a]==2
        else:
            spec=lf.classify(names[a],row)
            assert list(spec)==r["spec"] and r["model"]==lf.PREFIX+spec[0]
            assert oracle[a]==(1 if spec[0]=="exchange" else 2)
        specs[va]=spec
        results[a]=dict(model=r["model"],native_cases=case_count,fp_domain="")
    lines=pinned(batch/(kind+"-fixtures.txt"),fixture_sha).decode().splitlines()
    assert lines[0]==("gt403-primitives-v1" if kind=="primitive" else "gt403-leaf-family-v1") and len(lines)==count*case_count+1
    seen=set()
    for line in lines[1:]:
        words=[int(x,16) for x in line.split()];va,seed=words[:2]
        assert va in specs and 0<=seed<case_count and (va,seed) not in seen
        seen.add((va,seed));spec=specs[va]
        if kind=="primitive":
            _,width,lanes,signed=spec
            assert words[2:6]==[0,width,lanes,signed] and len(words)==17
            a,b=words[6:10],words[10:14];mask=(1<<width)-1
            left=[pm.VALUES[(seed+i*3)%16]&mask for i in range(4)]
            right=[pm.VALUES[(seed*5+i*7+1)%16]&mask for i in range(4)]
            if seed==14:left=right=[mask]*4
            if seed==15:left=right=[1<<(width-1)]*4
            assert a==left and b==right
            def product(i):
                x,y=a[i],b[i]
                if width==16 and i>=lanes-2:return (x*y)&0xffff
                if width==16 and signed:
                    x-=65536 if x&32768 else 0;y-=65536 if y&32768 else 0
                return x*y
            assert words[14]==sum(product(i) for i in range(lanes))&0xffffffff and words[15]==0 and words[16]>0
        else:
            family,offset,width,frame,spills=spec
            rule={"allocator_no_object_write":0,"iterator_identity":1,"field_address":2,"field_value":3,"exchange":4}[family]
            assert len(words)==12 and words[2:7]==[rule,offset,width,frame,spills]
            owner,field,replacement,actual,stored=words[7:]
            if rule==4:
                assert owner==0x20080 and field==pm.WORDS[seed] and replacement==pm.WORDS[(seed*3)%8]
                assert (actual,stored)==(field,replacement)
            else:
                assert owner==0x20080+(seed&1)*0x100000000 and replacement==lf.WORDS[(seed+3)%8]
                expected_field=lf.WORDS[seed]&((1<<width)-1) if rule==3 else lf.WORDS[seed]
                assert field==expected_field
                assert (actual,stored)==((owner+offset if rule==2 else field if rule==3 else owner),0)
    assert len(seen)==count*case_count
    return results

def scalar_verify(data,text,symbols,batch,leaf_rows,oracle,names,image_base):
    import scalar_contract as sc
    raw=pinned(batch/"scalar-contract-evidence.json","c7b6544d04c5dea4a909c51ab483a81e6e6c3037c0aa489d233d595e513255b2")
    report=json.loads(raw)
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==sc.CATALOG
    assert report["excluded_artifacts"]==[16448340636,16450535382] and not report["rejected"] and report["native_cases"]==8144
    assert (batch/"compiled-native-result.txt").read_text().strip()=="8144 independent native/compiled scalar contract cases passed"
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==1018
    specs={};results={}
    for va,r in evidence.items():
        a=va+image_base;row=leaf_rows[a]
        assert oracle[a]==2 and names[a]==r["name"] and r["native_cases"]==8
        assert va in symbols and {s for s,_ in symbols[va]}=={row["size"]}
        off=text[4]+va-text[3];raw=data[off:off+row["size"]]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert raw==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
        decoded,why=lift.decode_body([int(w,16) for w in row["words"]])
        assert why is None and [list(o) for o in decoded]==row["ops"]
        spec=sc.classify(row)
        assert spec is not None and json.loads(json.dumps(spec))==r["spec"]
        assert r["model"]==sc.PREFIX+spec["family"]
        specs[va]=spec
        results[a]=dict(model=r["model"],native_cases=8,fp_domain="")
    lines=pinned(batch/"scalar-contract-fixtures.txt","71e2acd6c86c492294f23b6254d97538861241ebb91a9ad563a32f61ef1a5ae6").decode().splitlines()
    assert lines[0]=="gt403-scalar-contract-v1" and len(lines)==8145
    seen=set()
    for line in lines[1:]:
        words=[int(x,16) for x in line.split()]
        va,seed,kind,width,param,write,count=words[:7]
        assert va in specs and 0<=seed<8 and (va,seed) not in seen
        seen.add((va,seed));spec=specs[va]
        assert (kind,width,param)==spec["returned"] and bool(write)==spec["writes"] and write in (0,1) and count==len(spec["fields"])
        args=words[7:11];assert args==[0x20080+(seed&1)*0x100000000]+[pm.WORDS[(seed+3*i)%8] for i in (1,2,3)]
        assert len(words)==12+5*count
        read=None
        for i,(off,bits,src) in enumerate(spec["fields"]):
            at=11+5*i
            assert words[at:at+3]==[off,bits,src]
            mask=(1<<bits)-1
            before,after=words[at+3:at+5]
            assert before==pm.WORDS[(seed+2*i+1)%8]&mask
            assert after==((0 if src==31 else args[src])&mask if write else before)
            if not write:read=before
        expected=(param&((1<<width)-1) if kind==0 else args[param]&((1<<width)-1) if kind==1 else read if kind==2 else args[0]+param)
        assert words[-1]==expected
    assert len(seen)==8144
    return results


def address_query_verify(data,text,symbols,batch,kind,leaf_rows,oracle,names,image_base):
    import image_reference as ir
    import relational_query as rq
    image=Image(data)
    is_image=kind=="image-reference"
    if is_image:
        count,cases=378,4
        fixture_sha="e78012ef53c4b7638e02e0ce3f5bb94bdf5246525c46a9a11851568ff38b6c0d"
        evidence_sha="eaafd03070a32e85b779ff42e8e1de1710ff865cbfffc857c48d05db32323a01"
        excluded=[16448340636,16450535382,16452570337]
    else:
        count,cases=109,16
        fixture_sha="d27ba9c1046762729d4ad003a69ccaced781d5aaad9eb977df964bceb140a7ce"
        evidence_sha="88808cd5828f029d46474024af451fd25fa31b2212fa11ea05ac741d26e8fd2f"
        excluded=[16448340636,16450535382,16452570337,16451407198]
    report=json.loads(pinned(batch/(kind+"-evidence.json"),evidence_sha))
    assert report["elf_sha256"]==lift.SHA and report["source_catalog_artifact"]==pm.CATALOG
    assert report["excluded_artifacts"]==excluded and not report["rejected"] and report["native_cases"]==count*cases
    assert (batch/"compiled-native-result.txt").read_text().strip()==f"{count*cases} independent native/compiled {kind.replace('-',' ')} cases passed"
    evidence={r["va"]:r for r in report["models"]}
    assert len(evidence)==len(report["models"])==count
    specs={};results={}
    for va,r in evidence.items():
        a=va+image_base;row=leaf_rows[a]
        assert oracle[a]==2 and names[a]==r["name"] and r["native_cases"]==cases
        assert va in symbols and {s for s,_ in symbols[va]}=={row["size"]}
        off=text[4]+va-text[3];raw=data[off:off+row["size"]]
        assert hashlib.sha256(raw).hexdigest()==r["body_sha256"]
        assert raw==b"".join(int(w,16).to_bytes(4,"little") for w in row["words"])
        decoded,why=lift.decode_body([int(w,16) for w in row["words"]])
        assert why is None and [list(o) for o in decoded]==row["ops"]
        spec=ir.classify(image,row) if is_image else rq.classify(row)
        assert spec is not None and json.loads(json.dumps(spec))==r["spec"]
        assert r["model"]==(ir.PREFIX if is_image else rq.PREFIX)+spec["family"]
        specs[va]=spec
        binding=spec.get("binding")
        results[a]=dict(model=r["model"],native_cases=cases,fp_domain="",conditional_objects=[binding["symbol"]] if binding else [])
    lines=pinned(batch/(kind+"-fixtures.txt"),fixture_sha).decode().splitlines()
    assert lines[0]==f"gt403-{kind}-v1" and len(lines)==count*cases+1
    seen=set()
    for line in lines[1:]:
        w=[int(x,16) for x in line.split()];va,seed=w[:2]
        assert va in specs and 0<=seed<cases and (va,seed) not in seen
        seen.add((va,seed));s=specs[va]
        if is_image:
            mode=int(s["family"]=="relocated_object_address")
            assert s["family"] in ("static_data_address","relocated_object_address")
            bias=0x40000000+((seed&1)<<32);target=s["target"]
            assert w[2:]==[mode,bias,target,64,0,0,bias+target]
        else:
            nullable=s["family"]=="nullable_field"
            if nullable:
                a=0 if seed&1 else 0x20080+(((seed//2)&1)<<32)
                b=pm.WORDS[(seed//2)%8]&((1<<s["field_width"])-1)
            else:
                x,y=rq.PAIRS[seed]
                if s["right"][0]==2:
                    y=s["right"][2];mask=(1<<s["width"])-1
                    x=(0,1,y,(y-1)&mask,(y+1)&mask,mask,1<<(s["width"]-1),(1<<(s["width"]-1))-1)[seed//2]
                def value(op,v):
                    mode,_,off,width=op
                    return off if mode==2 else v&((1<<width)-1) if mode==1 else v
                a,b=value(s["left"],x),value(s["right"],y)
            flags=rq.subtract_flags(a,0 if nullable else b,s["width"])
            n,z,c,v=(bool(flags&k) for k in (8,4,2,1))
            cond=s["cond"]
            truth=(z,c,n,v,c and not z,n==v,not z and n==v)[cond//2]
            result=(b if a else s["fallback"]) if nullable else int(not (truth^bool(cond&1)))
            assert w[2:]==[int(nullable),cond,s["width"],a,b,s["field_width"],s["fallback"],result,flags]
    assert len(seen)==count*cases
    return results
