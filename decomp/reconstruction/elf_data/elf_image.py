#!/usr/bin/env python3
"""Exact ELF64/AArch64 load segments, relocation evidence and immutable bytes.

No guessed addresses, imported implementations or inferred vtable layouts.
All relocation slots come from dynamic table byte ranges, including Android
APS2 and RELR. A non-writable file-backed read is eligible only when it lies
in a non-executable allocated section, no relocation can intersect the range,
and the ELF does not advertise text relocations.
"""
import bisect
import collections
import struct
from dataclasses import dataclass

@dataclass(frozen=True)
class Reloc:
    offset:int
    kind:int
    symbol:int
    addend:int
    encoding:str

class Image:
    def __init__(self,data):
        self.data=data
        if data[:6]!=b"\x7fELF\x02\x01" or struct.unpack_from("<H",data,18)[0]!=183:raise ValueError("not ELF64 AArch64")
        phoff,shoff=struct.unpack_from("<QQ",data,32)
        phentsize,phnum,shentsize,shnum,shstrndx=struct.unpack_from("<HHHHH",data,54)
        if phentsize!=56 or shentsize!=64 or not phnum or not shnum or shstrndx>=shnum:raise ValueError("unsupported ELF table")
        self.ph=[struct.unpack_from("<IIQQQQQQ",data,phoff+i*phentsize) for i in range(phnum)]
        self.sections=[struct.unpack_from("<IIQQQQIIQQ",data,shoff+i*shentsize) for i in range(shnum)]
        self.loads=sorted((p[3],p[3]+p[5],p[3]+p[6],p[2],p[1]) for p in self.ph if p[0]==1)
        if not self.loads or any(not (a<=f<=m and o+f-a<=len(data)) for a,f,m,o,_ in self.loads):raise ValueError("invalid load segments")
        self.names_data=self.section_bytes(self.sections[shstrndx])
        self.names=[self.string(self.names_data,s[0]) for s in self.sections]
        self.dyn=collections.defaultdict(list)
        for p in self.ph:
            if p[0]!=2:continue
            for off in range(p[2],p[2]+p[5],16):
                tag,value=struct.unpack_from("<qQ",data,off)
                if tag==0:break
                self.dyn[tag].append(value)
        self.textrel=22 in self.dyn or any(x&4 for x in self.dyn.get(30,[]))
        sym=next(s for s in self.sections if s[1]==11)
        if sym[9]!=24 or sym[5]%24:raise ValueError("invalid dynamic symbols")
        strings=self.section_bytes(self.sections[sym[6]])
        self.symbols=[]
        for off in range(sym[4],sym[4]+sym[5],24):
            name,info,other,shndx,va,size=struct.unpack_from("<IBBHQQ",data,off)
            self.symbols.append(dict(name=self.string(strings,name),info=info,visibility=other&3,section=shndx,va=va,size=size))
        self.relocs=self.read_relocs()
        self.relocation_offsets=sorted(set(r.offset for r in self.relocs))
        self.reloc_by_offset=collections.defaultdict(list)
        self.relocation_ranges=[]
        self.unknown_relocation_segments=set()
        for r in self.relocs:
            self.reloc_by_offset[r.offset].append(r)
            # Known ELF64 dynamic relocation widths; unknown types poison their
            # containing segment rather than assuming an eight-byte write.
            if r.kind in (0,):continue
            if r.kind in (257,260,1025,1026,1027,1028,1029,1030,1032):size=8
            elif r.kind in (258,261):size=4
            elif r.kind in (259,262):size=2
            elif r.kind==1031:size=16
            elif r.kind==1024 and r.symbol<len(self.symbols):size=self.symbols[r.symbol]["size"]
            else:
                seg=self.segment(r.offset,1)
                if seg is not None:self.unknown_relocation_segments.add(seg)
                continue
            if size:self.relocation_ranges.append((r.offset,r.offset+size))
        # Merge overlapping ranges for logarithmic overlap tests.
        merged=[]
        for a,b in sorted(self.relocation_ranges):
            if merged and a<=merged[-1][1]:merged[-1]=(merged[-1][0],max(merged[-1][1],b))
            else:merged.append((a,b))
        self.relocation_ranges=merged
        self.range_starts=[a for a,b in merged]
        self.allocated=sorted((s[3],s[3]+s[5],i) for i,s in enumerate(self.sections) if s[2]&2 and s[5])
        self.allocated_starts=[x[0] for x in self.allocated]

    @staticmethod
    def string(data,offset):
        return data[offset:data.index(b"\0",offset)].decode("utf-8",errors="replace")
    def section_bytes(self,s):
        if s[1]==8 or s[4]+s[5]>len(self.data):raise ValueError("section not file-backed")
        return self.data[s[4]:s[4]+s[5]]
    def segment(self,va,size):
        hits=[p for p in self.loads if p[0]<=va<=va+size<=p[2]]
        return hits[0] if len(hits)==1 else None
    def file_bytes(self,va,size):
        seg=self.segment(va,size)
        if seg is None or va+size>seg[1]:return None
        return self.data[seg[3]+va-seg[0]:seg[3]+va-seg[0]+size]
    def section(self,va,size):
        i=bisect.bisect_right(self.allocated_starts,va)-1
        if i<0:return None
        a,b,j=self.allocated[i]
        return j if a<=va<=va+size<=b else None
    def one(self,tag):
        vals=self.dyn.get(tag,[])
        if len(set(vals))>1:raise ValueError(f"ambiguous dynamic tag {tag:#x}")
        return vals[0] if vals else None

    def read_relocs(self):
        tables={}
        for tag,size_tag,kind in ((7,8,"rela"),(17,18,"rel"),(36,35,"relr"),
                                  (0x6000000f,0x60000010,"aps2_rel"),
                                  (0x60000011,0x60000012,"aps2_rela"),
                                  (0x6fffe000,0x6fffe001,"relr")):
            va,size=self.one(tag),self.one(size_tag)
            if va is None and size is None:continue
            if va is None or size is None:raise ValueError("incomplete dynamic relocation range")
            if size:tables[(va,size)]=kind
        if self.one(23) is not None:
            va,size,encoding=self.one(23),self.one(2),self.one(20)
            if size is None or encoding not in (7,17):raise ValueError("invalid JMPREL table")
            if size:tables[(va,size)]="rela" if encoding==7 else "rel"
        self.relocation_tables=[dict(va=va,size=size,encoding=kind) for (va,size),kind in sorted(tables.items())]
        # Verify allocated relocation sections are covered by known dynamic
        # table ranges. Unknown allocated encodings fail closed.
        relocation_types={4,9,19,0x60000001,0x60000002,0x6fffff00}
        for s in self.sections:
            if s[1] not in relocation_types or not s[2]&2 or not s[5]:continue
            if not any(a<=s[3]<=s[3]+s[5]<=a+n for a,n in tables):
                # Some ELF producers divide a dynamic range into adjacent
                # sections; coverage is still required, not name matching.
                raise ValueError(f"allocated relocation section outside dynamic tables at {s[3]:x}")
        out=[]
        for (va,size),kind in sorted(tables.items()):
            data=self.file_bytes(va,size)
            if data is None:raise ValueError("non-file-backed dynamic relocation table")
            if kind in ("rel","rela"):
                step=24 if kind=="rela" else 16
                if size%step:raise ValueError("unaligned relocation table")
                for off in range(0,size,step):
                    addr,info=struct.unpack_from("<QQ",data,off)
                    addend=struct.unpack_from("<q",data,off+16)[0] if step==24 else self.implicit_addend(addr)
                    out.append(Reloc(addr,info&0xffffffff,info>>32,addend,kind))
            elif kind=="relr":
                if size%8:raise ValueError("invalid RELR size")
                addr=None
                for (entry,) in struct.iter_unpack("<Q",data):
                    if entry&1==0:
                        if entry%8:raise ValueError("unaligned RELR address")
                        addr=entry
                        out.append(Reloc(addr,1027,0,self.implicit_addend(addr),kind));addr+=8
                    else:
                        if addr is None:raise ValueError("RELR bitmap before base")
                        for bit in range(1,64):
                            if entry&(1<<bit):
                                target=addr+(bit-1)*8
                                out.append(Reloc(target,1027,0,self.implicit_addend(target),kind))
                        addr+=63*8
            else:
                out.extend(self.aps2(data,kind))
        if any(r.symbol>=len(self.symbols) or self.segment(r.offset,1) is None for r in out if r.kind):
            raise ValueError("invalid relocation symbol or slot")
        unique=set(out)
        return sorted(unique,key=lambda r:(r.offset,r.kind,r.symbol,r.addend,r.encoding))

    def implicit_addend(self,addr):
        data=self.file_bytes(addr,8)
        return int.from_bytes(data,"little",signed=True) if data is not None else 0
    def aps2(self,data,kind):
        if data[:4]!=b"APS2":raise ValueError("invalid Android packed relocation magic")
        pos=4
        def sleb():
            nonlocal pos
            value=0;shift=0
            while True:
                if pos>=len(data) or shift>63:raise ValueError("invalid packed SLEB")
                b=data[pos];pos+=1;value|=(b&127)<<shift;shift+=7
                if not b&128:return value-(1<<shift) if b&64 else value
        count,offset=sleb(),sleb()
        if count<0 or count>10000000:raise ValueError("invalid packed relocation count")
        addend=0;out=[]
        while len(out)<count:
            group,flags=sleb(),sleb()
            if group<=0 or len(out)+group>count or flags&~15 or flags&4 and not flags&8:raise ValueError("invalid packed relocation group")
            delta=sleb() if flags&2 else None
            info=sleb() if flags&1 else None
            a_delta=sleb() if flags&8 and flags&4 else None
            for _ in range(group):
                offset+=delta if delta is not None else sleb()
                i=info if info is not None else sleb()
                if flags&8:addend+=a_delta if a_delta is not None else sleb()
                else:addend=0
                if kind=="aps2_rel" and flags&8:raise ValueError("REL group carries explicit addend")
                if offset<0 or i<0:raise ValueError("invalid packed relocation record")
                out.append(Reloc(offset,i&0xffffffff,i>>32,addend if kind=="aps2_rela" else self.implicit_addend(offset),kind))
        if pos!=len(data):raise ValueError("trailing packed relocation data")
        return out

    def overlaps_reloc(self,va,size):
        i=bisect.bisect_left(self.range_starts,va+size)-1
        return i>=0 and self.relocation_ranges[i][1]>va
    def classify(self,va,size):
        seg=self.segment(va,size)
        if seg is None:return "outside_load_segments"
        if self.overlaps_reloc(va,size):return "relocation_overlap"
        if va+size>seg[1]:return "zero_fill_or_cross_file_boundary"
        if seg[4]&2:return "writable_file_data"
        section=self.section(va,size)
        if section is None:return "unclassified_file_data"
        s=self.sections[section]
        if self.textrel or seg in self.unknown_relocation_segments:return "relocation_uncertain_file_data"
        if s[2]&5 or not seg[4]&4:return "code_or_nonreadonly_section"
        return "immutable_file_data"
    def immutable(self,va,size):
        if self.classify(va,size)!="immutable_file_data":return None
        return self.file_bytes(va,size)
    def defined_function(self,reloc,starts):
        # Distinguish an exact relative binding from a symbol binding that can
        # be interposed. IRELATIVE is a resolver, not an ordinary pointer.
        if reloc.kind==1027 and reloc.symbol==0 and reloc.addend in starts:
            return reloc.addend,"relative_exact_entry"
        if reloc.kind in (257,1025,1026) and reloc.symbol:
            s=self.symbols[reloc.symbol]
            target=s["va"]+reloc.addend
            if s["section"] not in (0,0xfff1,0xfff2) and s["info"]&15==2 and target in starts:
                return target,"defined_symbol_binding"
        return None,"unresolved_or_nonfunction"

def self_test():
    # Packed RELA: one group, grouped offset delta/info/addend, 2 records.
    class Fake:
        implicit_addend=lambda self,a:0
    stream=b"APS2"+bytes((2,0,2,15,8,1,3))
    assert [(r.offset,r.kind,r.addend) for r in Image.aps2(Fake(),stream,"aps2_rela")]==[(8,1,3),(16,1,6)]
