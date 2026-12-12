#!/usr/bin/env python3
"""Optional real Chromium WebAudio decode smoke test, no network or playback."""
import argparse, base64, json
from pathlib import Path
from playwright.sync_api import sync_playwright

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('root', type=Path)
    p.add_argument('--chromium', default='/usr/bin/chromium')
    p.add_argument('--report', type=Path, required=True)
    a = p.parse_args()
    files = sorted(x for x in (a.root/'audio').rglob('*') if x.is_file() and x.suffix in ('.ogg','.wav'))
    if not files: p.error('no audio files')
    rows = []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=a.chromium,headless=True,args=['--no-sandbox'])
        page = browser.new_page()
        page.evaluate('window.decodeContext = new OfflineAudioContext(1, 1, 44100)')
        for start in range(0,len(files),8):
            batch = [{'path':x.relative_to(a.root).as_posix(),'bytes':base64.b64encode(x.read_bytes()).decode('ascii')} for x in files[start:start+8]]
            rows.extend(page.evaluate('''async batch => Promise.all(batch.map(async ({path,bytes}) => {
              try {
                const buffer = Uint8Array.from(atob(bytes), c => c.charCodeAt(0)).buffer;
                const audio=await window.decodeContext.decodeAudioData(buffer);
                return {path,ok:true,channels:audio.numberOfChannels,frames:audio.length};
              } catch(e) {return {path,ok:false,error:String(e)};}
            }))''',batch))
        version = browser.version
        browser.close()
    report = {'browser':version,'files':len(rows),'passed':sum(x['ok'] for x in rows),'failed':[x for x in rows if not x['ok']]}
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report)); return bool(report['failed'])

if __name__ == '__main__': raise SystemExit(main())
