#!/usr/bin/env python3
"""Compile/link the external original ESSL sources via Mesa EGL software GLES2."""
import argparse, ctypes as C, json, os
from pathlib import Path
from audit_shaders import scan, sha, SHADER_SHA, CONFIG_SHA

I=C.c_int; U=C.c_uint; P=C.c_void_p; S=C.c_char_p

def verify(pairs):
    os.environ.setdefault('EGL_PLATFORM','surfaceless');os.environ.setdefault('LIBGL_ALWAYS_SOFTWARE','1')
    egl=C.CDLL('libEGL.so.1')
    def ef(name,ret,*args):
        f=getattr(egl,name);f.restype=ret;f.argtypes=args;return f
    def check(ok):
        if not ok:raise RuntimeError('EGL error '+hex(egl.eglGetError()))
    get=ef('eglGetDisplay',P,P);d=get(None);major=I();minor=I();check(ef('eglInitialize',U,P,C.POINTER(I),C.POINTER(I))(d,C.byref(major),C.byref(minor)))
    check(ef('eglBindAPI',U,U)(0x30a0)); cfg=P();n=I();attrs=(I*7)(0x3033,1,0x3040,4,0x3024,8,0x3038)
    check(ef('eglChooseConfig',U,P,C.POINTER(I),C.POINTER(P),I,C.POINTER(I))(d,attrs,C.byref(cfg),1,C.byref(n)));check(n.value)
    surf=ef('eglCreatePbufferSurface',P,P,P,C.POINTER(I))(d,cfg,(I*5)(0x3057,1,0x3056,1,0x3038));check(surf)
    ctx=ef('eglCreateContext',P,P,P,P,C.POINTER(I))(d,cfg,None,(I*3)(0x3098,2,0x3038));check(ctx)
    check(ef('eglMakeCurrent',U,P,P,P,P)(d,surf,surf,ctx));proc=ef('eglGetProcAddress',P,S)
    def gl(name,ret,*args):
        addr=proc(name.encode());check(addr);return C.CFUNCTYPE(ret,*args)(addr)
    getstr=gl('glGetString',S,U); create=gl('glCreateShader',U,U);source=gl('glShaderSource',None,U,I,C.POINTER(S),C.POINTER(I));compile_=gl('glCompileShader',None,U);shaderiv=gl('glGetShaderiv',None,U,U,C.POINTER(I));shaderlog=gl('glGetShaderInfoLog',None,U,I,C.POINTER(I),P);program=gl('glCreateProgram',U);attach=gl('glAttachShader',None,U,U);link=gl('glLinkProgram',None,U);programiv=gl('glGetProgramiv',None,U,U,C.POINTER(I));programlog=gl('glGetProgramInfoLog',None,U,I,C.POINTER(I),P);delshader=gl('glDeleteShader',None,U);delprogram=gl('glDeleteProgram',None,U)
    def info(obj,status,iv,log):
        ok=I();iv(obj,status,C.byref(ok));n=I();iv(obj,0x8b84,C.byref(n));b=C.create_string_buffer(max(n.value,1));log(obj,len(b),None,b);return {'ok':bool(ok.value),'log':b.value.decode(errors='replace')}
    report={'egl':f'{major.value}.{minor.value}','version':getstr(0x1f02).decode(),'renderer':getstr(0x1f01).decode(),'shading_language':getstr(0x8b8c).decode(),'modes':{}}
    for mode in ('original','precision_preamble'):
        results=[]
        for name,pair in pairs.items():
            shaders=[];stages={}
            for stage,typ in [('vertex',0x8b31),('fragment',0x8b30)]:
                s=create(typ);shaders.append(s);text=pair[stage][1]
                if mode=='precision_preamble' and stage=='fragment':text='precision highp float;\n'+text
                buf=S(text.encode());source(s,1,C.byref(buf),None);compile_(s);stages[stage]=info(s,0x8b81,shaderiv,shaderlog)
            outcome={'ok':False,'log':'not attempted'}
            if all(x['ok'] for x in stages.values()):
                p=program()
                for s in shaders:attach(p,s)
                link(p);outcome=info(p,0x8b82,programiv,programlog);delprogram(p)
            for s in shaders:delshader(s)
            results.append({'name':name,'stages':stages,'link':outcome})
        report['modes'][mode]=results
    ef('eglMakeCurrent',U,P,P,P,P)(d,None,None,None);ef('eglDestroyContext',U,P,P)(d,ctx);ef('eglDestroySurface',U,P,P)(d,surf);ef('eglTerminate',U,P)(d)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('config',type=Path);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    if sha(a.archive.read_bytes())!=SHADER_SHA or sha(a.config.read_bytes())!=CONFIG_SHA:p.error('input differs from pinned batch 004')
    _,pairs,_=scan(a.archive,a.config);r=verify(pairs);a.report.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(r,indent=2))
if __name__=='__main__':main()
