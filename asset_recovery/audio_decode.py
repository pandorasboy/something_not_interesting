#!/usr/bin/env python3
"""Decode each staged original audio file end-to-end, without retaining samples."""
import argparse, collections, concurrent.futures, json, subprocess
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    a = parser.parse_args()
    files = sorted(x for x in (a.root/'audio').rglob('*') if x.is_file() and x.suffix in ('.wav','.ogg'))
    if not files: parser.error('no audio files')
    def probe(x):
        p = subprocess.run(['ffprobe','-v','error','-select_streams','a','-show_entries','stream=codec_name,sample_rate,channels','-of','json',str(x)],capture_output=True,text=True)
        d = subprocess.run(['ffmpeg','-v','error','-xerror','-threads','1','-i',str(x),'-map','0:a:0','-f','null','-'],capture_output=True,text=True)
        streams = json.loads(p.stdout).get('streams',[]) if p.returncode == 0 else []
        return {'path':x.relative_to(a.root).as_posix(),'streams':streams,'ok':p.returncode==0 and len(streams)==1 and d.returncode==0,'errors':p.stderr+d.stderr}
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as pool:
        rows = list(pool.map(probe,files))
    report = {'files':len(rows),'passed':sum(x['ok'] for x in rows),'codecs':dict(collections.Counter(x['streams'][0]['codec_name'] for x in rows if x['streams'])),'rows':rows}
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print({k:v for k,v in report.items() if k!='rows'})
    return report['passed']!=report['files']

if __name__ == '__main__': raise SystemExit(main())
