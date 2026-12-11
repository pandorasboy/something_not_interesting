"""Scoped proof for literal reads in executable, nonwritable ELF sections.

This does not make executable bytes globally immutable-data eligible. Only
an exact LDR literal site in a verified root can grant one disjoint data
range, with no dynamic function extent or relocation intersecting it.
"""
import hashlib,struct

def prove_word_literal(image,root,raw,site,starts):
    assert len(raw)%4==0 and root<=site<=root+len(raw)-4 and site%4==0
    assert raw==image.file_bytes(root,len(raw))
    w,=struct.unpack_from("<I",raw,site-root)
    assert w&0xff000000==0x18000000 # LDR Wt, literal (not LDRSW/PRFM).
    imm=(w>>5)&0x7ffff
    target=site+4*(imm if imm<0x40000 else imm-0x80000)
    assert target%4==0 and not(root<target+4 and target<root+len(raw))
    assert not any(start<target+4 and target<start+size for start,aliases in starts.items() for size,_ in aliases if size)
    # Zero-sized defined function starts cannot be treated as literal storage.
    assert not any(target<=start<target+4 for start in starts)
    seg=image.segment(target,4);sec=image.section(target,4)
    assert seg is not None and seg[4]&5==5 and not seg[4]&2 and target+4<=seg[1]
    assert sec is not None and image.sections[sec][2]&6==6 and not image.sections[sec][2]&1
    assert not image.textrel and seg not in image.unknown_relocation_segments and not image.overlaps_reloc(target,4)
    data=image.file_bytes(target,4);assert data is not None and len(data)==4
    return dict(root=root,root_sha256=hashlib.sha256(raw).hexdigest(),site=site,word=f"{w:08x}",va=target,size=4,
                section=image.names[sec],segment=seg,bytes=data.hex(),classification="exact_executed_root_literal")

class RootLiteralImage:
    def __init__(self,image,proof):
        self.image=image;self.proof=proof
    def __getattr__(self,key):return getattr(self.image,key)
    def immutable(self,va,size):
        if va==self.proof["va"] and size==self.proof["size"]:
            blob=self.image.file_bytes(va,size)
            assert blob==bytes.fromhex(self.proof["bytes"])
            return blob
        return self.image.immutable(va,size)
