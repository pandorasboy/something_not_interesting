#!/usr/bin/env python3
"""Conservative Itanium RTTI and secondary-address-point evidence.

Read only the hash-verified original ELF. Record exact RTTI relocations,
type name bytes, base offset/flag words, and secondary header/slot ranges.
A negative offset-to-top with matching RTTI is only a header candidate;
a matching two-instruction nonvirtual adjustor thunk adds independent code
evidence. Neither category reconstructs a complete C++ object layout or
proves an arbitrary virtual call's dynamic type.
"""
import argparse,bisect,collections,hashlib,json,pathlib,re,struct,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"leaf"),str(ROOT/"calls"),str(ROOT/"virtual")]
import lift
import lift_calls as calls
from elf_image import Image
from lift_virtual import primary_tables

RTTI_VTABLES={
    "_ZTVN10__cxxabiv117__class_type_infoE":"class",
    "_ZTVN10__cxxabiv120__si_class_type_infoE":"single",
    "_ZTVN10__cxxabiv121__vmi_class_type_infoE":"multiple",
}
UNDEFINED=(0,0xfff1,0xfff2)

def unique_defined(image,prefix):
    groups=collections.defaultdict(list)
    for s in image.symbols:
        if s["name"].startswith(prefix) and s["section"] not in UNDEFINED and s["info"]&15==1:
            groups[s["name"]].append(s)
    return {n:rows[0] for n,rows in groups.items()
            if len({(s["va"],s["size"],s["section"]) for s in rows})==1}

def raw(image,va,size):
    seg=image.segment(va,size)
    if seg is None or seg in image.unknown_relocation_segments or image.overlaps_reloc(va,size):return None
    return image.file_bytes(va,size)

def relocation(image,va):
    if va%8 or image.file_bytes(va,8) is None:return None
    seg=image.segment(va,8)
    if seg is None or seg in image.unknown_relocation_segments:return None
    rels=image.reloc_by_offset.get(va,[])
    if len(rels)!=1:return None
    r=rels[0]
    if r.kind not in (257,1025,1027):return None
    # A relocation starting inside the pointer word is not a unique word
    # binding, even if a relocation at its start also exists.
    if any(va-7<=a<va+8 and a!=va for a in image.relocation_offsets[bisect.bisect_left(image.relocation_offsets,va-7):bisect.bisect_left(image.relocation_offsets,va+8)]):return None
    return r

def exact_pointer(image,va,choices,addend=0):
    """Match an explicitly named symbol, or a unique relative address."""
    r=relocation(image,va)
    if r is None:return None
    s=image.symbols[r.symbol]
    if r.kind in (257,1025) and r.symbol and r.addend==addend and s["name"] in choices and s["info"]&15 in (0,1):
        name=s["name"]
        if s["section"] not in UNDEFINED and name in choices and choices[name] is not None and choices[name]["va"]!=s["va"]:return None
        return dict(slot_va=va,symbol=name,relocation_type=r.kind,symbol_index=r.symbol,addend=r.addend,
            binding="defined_symbol" if s["section"] not in UNDEFINED else "external_symbol_identity")
    if r.kind==1027 and r.symbol==0:
        names=[n for n,s in choices.items() if s is not None and s["va"]+addend==r.addend]
        if len(names)==1:return dict(slot_va=va,symbol=names[0],relocation_type=r.kind,symbol_index=0,addend=r.addend,binding="relative_exact_address")
    return None

def typeinfo_records(image):
    types=unique_defined(image,"_ZTI");strings=unique_defined(image,"_ZTS");vtables=unique_defined(image,"_ZTV")
    choices={n:vtables.get(n) for n in RTTI_VTABLES}
    base_choices=dict(types)
    for s in image.symbols:
        if s["name"].startswith("_ZTI") and s["section"]==0 and s["name"] not in base_choices:base_choices[s["name"]]=None
    result=[];rejected=collections.Counter()
    for name,s in sorted(types.items()):
        va,size=s["va"],s["size"]
        if va%8 or size<16 or image.file_bytes(va,size) is None:
            rejected["bad_extent"]+=1;continue
        vptr=exact_pointer(image,va,choices,16)
        if vptr is None:rejected["unproved_class_typeinfo_vptr"]+=1;continue
        kind=RTTI_VTABLES[vptr["symbol"]]
        string_name="_ZTS"+name[4:]
        string_symbol=strings.get(string_name)
        name_ref=exact_pointer(image,va+8,{string_name:string_symbol})
        if name_ref is None or string_symbol is None or not string_symbol["size"]:
            rejected["unproved_type_name"]+=1;continue
        string=raw(image,string_symbol["va"],string_symbol["size"])
        if string not in (name[4:].encode()+b"\0",b"*"+name[4:].encode()+b"\0"):
            rejected["type_name_bytes_mismatch"]+=1;continue
        bases=[];flags=None;ok=True
        if kind=="class":ok=size==16
        elif kind=="single":
            base=exact_pointer(image,va+16,base_choices)
            ok=size==24 and base is not None
            if ok:bases.append(dict(typeinfo=base,inheritance="single_base_typeinfo_pointer"))
        else:
            header=raw(image,va+16,8)
            if header is None:ok=False
            else:
                flags,count=struct.unpack("<II",header)
                ok=size==24+16*count and flags&~3==0 and count<=4096
                if ok:
                    for i in range(count):
                        slot=va+24+i*16
                        base=exact_pointer(image,slot,base_choices)
                        bits=raw(image,slot+8,8)
                        if base is None or bits is None:ok=False;break
                        word=struct.unpack("<q",bits)[0]
                        offset,base_flags=decode_offset_flags(word)
                        if base_flags&~3:ok=False;break
                        bases.append(dict(typeinfo=base,offset_flags_word=f"{word&lift.MASK:016x}",flags=base_flags,
                            public=bool(base_flags&2),virtual=bool(base_flags&1),encoded_offset=offset,
                            offset_kind="vtable_offset_entry" if base_flags&1 else "nonvirtual_subobject_offset"))
        if not ok:rejected["unproved_typeinfo_layout"]+=1;continue
        result.append(dict(symbol=name,va=va,size=size,kind=kind,vptr=vptr,type_name=name_ref,
            type_name_va=string_symbol["va"],type_name_hex=string.hex(),vmi_flags=flags,bases=bases))
    return result,dict(defined_typeinfo_symbols=len(types),rejected=dict(rejected))

def decode_offset_flags(word):
    # Itanium signed offset is the arithmetic high bits. A virtual base
    # offset is a location in a vtable, NOT a direct object field offset.
    return word>>8,word&255

def function_slot(image,slot,starts):
    rels=image.reloc_by_offset.get(slot,[])
    if len(rels)!=1 or image.file_bytes(slot,8) is None:return None
    r=rels[0];s=image.symbols[r.symbol]
    if r.kind not in (257,1025,1026,1027):return None
    if r.kind!=1027 and (not r.symbol or r.addend!=0 or s["info"]&15!=2):return None
    target,binding=image.defined_function(r,starts)
    if r.kind==1027 and target is None:return None
    return dict(slot_va=slot,target_va=target,relocation_type=r.kind,relocation_symbol_index=r.symbol,
                relocation_symbol=s["name"],relocation_addend=r.addend,binding=binding)

def matching_thunk(data,text,symbols,ordered,stubs,slot,adjustment):
    va=slot["target_va"]
    if va is None:return None
    aliases=symbols[va]
    if {size for size,n in aliases}!={8}:return None
    i=bisect.bisect_right(ordered,va)
    if i<len(ordered) and ordered[i]<va+8:return None
    off=text[4]+va-text[3]
    words=struct.unpack_from("<II",data,off)
    if lift.decode(words[0])!=("sub",0,0,adjustment,64) or words[1]&0xfc000000!=0x14000000:return None
    dest=va+4+4*lift.sign_value(words[1]&0x3ffffff,26)
    names={n for size,n in symbols.get(dest,[])}
    if dest in stubs:names.update(n.removesuffix("@plt") for n in stubs[dest]["aliases"])
    for size,name in aliases:
        m=re.fullmatch(r"_ZThn([0-9]+)_(.+)",name)
        if m and int(m[1])==adjustment and "_Z"+m[2] in names:
            return dict(thunk_va=va,thunk_symbol=name,adjustment=-adjustment,branch_va=dest,
                branch_symbol="_Z"+m[2],branch_kind="plt" if dest in stubs else "text",
                words=[f"{w:08x}" for w in words],exact_words_sha256=hashlib.sha256(data[off:off+8]).hexdigest())
    return None

def secondary_records(data,image,text,symbols):
    starts=set(symbols);ordered=sorted(starts)
    primary,primary_report=primary_tables(image,starts)
    stubs,_=calls.resolved_plt(data)
    types=unique_defined(image,"_ZTI")
    rows=[];rejected=collections.Counter()
    for owner,t in sorted(primary.items()):
        va=t["vtable_va"];end=va+t["vtable_size"]
        expected="_ZTI"+t["vtable_symbol"][4:]
        primary_rtti=None
        if t["rtti_evidence"]=="null_rtti":
            if raw(image,va+8,8)!=bytes(8):continue
        else:
            primary_rtti=exact_pointer(image,va+8,{expected:types.get(expected)})
            if primary_rtti is None:continue
        start=t["address_point"]+max(t["slots"])+8
        pos=start
        while pos+24<=end:
            header=raw(image,pos,8)
            if header is None:pos+=8;continue
            offset=struct.unpack("<q",header)[0]
            if not -(1<<31)<=offset<0:pos+=8;continue
            if primary_rtti is None:
                if raw(image,pos+8,8)!=bytes(8):pos+=8;continue
                rtti=None
            else:
                rtti=exact_pointer(image,pos+8,{expected:types.get(expected)})
                if rtti is None or rtti["symbol"]!=primary_rtti["symbol"]:pos+=8;continue
            point=pos+16;slots=[]
            for addr in range(point,end-7,8):
                rec=function_slot(image,addr,starts)
                if rec is None:break
                rec["slot_offset"]=addr-point;slots.append(rec)
            if not slots or not any(s["target_va"] is not None for s in slots):
                rejected["negative_header_without_function_slots"]+=1;pos+=8;continue
            thunks=[]
            for slot in slots:
                match=matching_thunk(data,text,symbols,ordered,stubs,slot,-offset)
                if match is not None:thunks.append(dict(slot_va=slot["slot_va"],**match))
            rows.append(dict(owner=owner,vtable_symbol=t["vtable_symbol"],vtable_va=va,vtable_size=t["vtable_size"],
                header_va=pos,address_point=point,offset_to_top=offset,header_bytes=header.hex(),
                rtti=rtti,rtti_evidence=t["rtti_evidence"],slots=slots,matching_adjustor_thunks=thunks,
                classification="header_and_exact_adjustor_thunk" if thunks else "header_only_candidate"))
            pos=point+8*len(slots)
    return rows,dict(primary_report=primary_report,rejected=dict(rejected))

def generate(elf,out):
    data=elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=lift.SHA:raise ValueError("ELF SHA-256 mismatch")
    image=Image(data);text,symbols=lift.read_elf(data)
    types,type_report=typeinfo_records(image)
    secondary,secondary_report=secondary_records(data,image,text,symbols)
    assert len({r["symbol"] for r in types})==len(types)
    assert len({(r["vtable_symbol"],r["address_point"]) for r in secondary})==len(secondary)
    for row in secondary:
        assert row["address_point"]==row["header_va"]+16
        assert row["offset_to_top"]<0 and int.from_bytes(bytes.fromhex(row["header_bytes"]),"little",signed=True)==row["offset_to_top"]
        assert all(row["address_point"]+s["slot_offset"]==s["slot_va"] and s["slot_va"]+8<=row["vtable_va"]+row["vtable_size"] for s in row["slots"])
    out.mkdir(parents=True,exist_ok=False)
    (out/"typeinfo-records.json").write_text(json.dumps(types,indent=2)+"\n")
    (out/"secondary-address-points.json").write_text(json.dumps(secondary,indent=2)+"\n")
    summary=dict(elf_sha256=lift.SHA,typeinfo_report=type_report,secondary_report=secondary_report,
        verified_typeinfo_records=len(types),typeinfo_kinds=dict(collections.Counter(r["kind"] for r in types)),
        explicit_typeinfo_base_records=sum(len(r["bases"]) for r in types),
        secondary_header_candidates=len(secondary),secondary_header_and_thunk_records=sum(bool(r["matching_adjustor_thunks"]) for r in secondary),
        secondary_function_slots=sum(len(r["slots"]) for r in secondary),
        secondary_defined_function_slots=sum(s["target_va"] is not None for r in secondary for s in r["slots"]),
        exact_adjustor_thunk_slot_records=sum(len(r["matching_adjustor_thunks"]) for r in secondary),
        classification="static_original_elf_evidence_only_not_native_model_coverage")
    (out/"type-layout-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))

def self_test():
    assert decode_offset_flags((-24<<8)|2)==(-24,2)
    assert decode_offset_flags((-32<<8)|3)==(-32,3)
    assert decode_offset_flags((8<<8)|2)==(8,2)
    assert lift.decode(0xd1006000)==("sub",0,0,24,64)

if __name__=="__main__":
    self_test()
    p=argparse.ArgumentParser()
    p.add_argument("--elf",required=True,type=pathlib.Path)
    p.add_argument("--out",required=True,type=pathlib.Path)
    a=p.parse_args()
    generate(a.elf,a.out)
