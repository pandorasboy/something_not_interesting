#!/usr/bin/env python3
"""Read only explicitly audited constants from the authorized ELF."""
import argparse,hashlib,json,pathlib,struct
SHA="594adbdea09d2b4328a1fb7e7a4e7f4c192c88777500c1c44b3e03dc5cbd9e52"
def main():
    p=argparse.ArgumentParser()
    p.add_argument("elf",type=pathlib.Path)
    p.add_argument("out",type=pathlib.Path)
    a=p.parse_args()
    data=a.elf.read_bytes()
    if hashlib.sha256(data).hexdigest()!=SHA: raise ValueError("ELF mismatch")
    assert data[:6]==b"\x7fELF\x02\x01" and struct.unpack_from("<H",data,18)[0]==183
    phoff=struct.unpack_from("<Q",data,32)[0]
    entsize,count=struct.unpack_from("<HH",data,54)
    assert entsize==56
    loads=[struct.unpack_from("<IIQQQQQQ",data,phoff+i*entsize) for i in range(count)]
    loads=[p for p in loads if p[0]==1]
    def read(va,size):
        candidates=[p for p in loads if p[3]<=va and va+size<=p[3]+p[5]]
        assert len(candidates)==1,(hex(va),size)
        p=candidates[0];off=p[2]+va-p[3]
        return data[off:off+size]
    def string(va):
        out=bytearray()
        for i in range(256):
            c=read(va+i,1)
            if c==b"\0": return out.decode("utf-8")
            out.extend(c)
        raise ValueError("unterminated string")
    requests=[
        ("audio_replace_from",0x17e13f7,"string"),("audio_replace_to",0x17e13fc,"string"),
        ("frequency_denominator",0x17e13c4,"<f"),
        ("frequency_method",0x17e14b0,"string"),("frequency_signature",0x17e14bf,"string"),
        ("pan_method",0x17e14c5,"string"),("pan_signature",0x17e14d3,"string"),("max_zoom",0x17f6464,"<f"),
        ("range_scale",0x17e3ad0,"<f"),("tile_position_scale",0x17f3ef4,"<f"),
        ("music_note_table",0x17fe6f0,"<14B"),("music_overlay_scale",0x17fe290,"<2f"),
        ("crab_offset_248",0x1818248,"<2f"),("crab_offset_250",0x1818250,"<2f"),
        ("crab_offset_258",0x1818258,"<2f"),("crab_switch_offsets",0x1818260,"<11i"),
        ("memory_warning",0x17e48d6,"string"),("manual_rotation_log",0x17e48ba,"string")
    ]
    report={}
    for name,va,fmt in requests:
        if fmt=="string":
            v=string(va);raw=v.encode()+b"\0"
        else:
            raw=read(va,struct.calcsize(fmt));values=struct.unpack(fmt,raw)
            v=values[0] if len(values)==1 else list(values)
        report[name]={"elf_va":f"{va:08x}","bytes":raw.hex(),"value":v}
    result={"elf_sha256":SHA,"constants":report}
    a.out.write_text(json.dumps(result,indent=2,allow_nan=False)+"\n")
    print(json.dumps(result,indent=2,allow_nan=False))
if __name__=="__main__": main()
