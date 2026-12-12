#!/usr/bin/env python3
"""Compile original shader source in Chromium WebGL without changing original files."""
import argparse,json
from pathlib import Path
from audit_shaders import scan, sha, SHADER_SHA, CONFIG_SHA
from playwright.sync_api import sync_playwright

JS = '''({pairs,context,compat}) => {
 const gl=document.createElement('canvas').getContext(context);
 if(!gl) return {available:false};
 const results=[];
 for(const [name,pair] of Object.entries(pairs)) {
  const shaders=[],stages={};
  for(const stage of ['vertex','fragment']) {
   const sh=gl.createShader(stage==='vertex'?gl.VERTEX_SHADER:gl.FRAGMENT_SHADER);
   const original=pair[stage][1];
   const source=compat && stage==='fragment'?'precision highp float;\\n'+original:original;
   gl.shaderSource(sh,source); gl.compileShader(sh);
   stages[stage]={ok:gl.getShaderParameter(sh,gl.COMPILE_STATUS),log:gl.getShaderInfoLog(sh)}; shaders.push(sh);
  }
  let linked=false,link_log='';
  if(stages.vertex.ok&&stages.fragment.ok){const p=gl.createProgram(); shaders.forEach(s=>gl.attachShader(p,s));gl.linkProgram(p);linked=gl.getProgramParameter(p,gl.LINK_STATUS);link_log=gl.getProgramInfoLog(p);gl.deleteProgram(p);}
  shaders.forEach(s=>gl.deleteShader(s));results.push({name,stages,linked,link_log});
 }
 return {available:true,version:gl.getParameter(gl.VERSION),shading_language:gl.getParameter(gl.SHADING_LANGUAGE_VERSION),results};
}'''
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('config',type=Path);p.add_argument('--report',type=Path,required=True);p.add_argument('--chromium',default='/usr/bin/chromium');a=p.parse_args()
 if sha(a.archive.read_bytes())!=SHADER_SHA or sha(a.config.read_bytes())!=CONFIG_SHA:p.error('input differs from pinned batch 004')
 _,pairs,_=scan(a.archive,a.config)
 with sync_playwright() as pw:
  b=pw.chromium.launch(executable_path=a.chromium,headless=True,args=['--no-sandbox','--use-gl=angle','--use-angle=swiftshader','--enable-unsafe-swiftshader']);page=b.new_page();report={'chromium':b.version,'scope':'compile/link only; compatibility adds fragment default precision, never changes external input','contexts':{}}
  for ctx in ['webgl','webgl2']:
   report['contexts'][ctx]={mode:page.evaluate(JS,{'pairs':pairs,'context':ctx,'compat':mode=='precision_preamble'}) for mode in ['original','precision_preamble']}
  b.close()
 a.report.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':main()
