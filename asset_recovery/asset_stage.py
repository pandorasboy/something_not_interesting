#!/usr/bin/env python3
"""Verify original asset ZIPs and stage exact bytes for GT_WEB_ASSETS_DIR."""
import argparse, hashlib, os, shutil, stat, tempfile, zipfile
from pathlib import Path

AUDIO_SHA = '4f5b51bf4c5365bb013a903d9d44b2b146854f61d0878c7e5714bb46538b7c4a'
AUDIO_MANIFEST_SHA = '8e8bdd22066d06dc0241f5f0744babfb7ea20d24ae51c72abf1f2b784db6cb2a'

def digest(data):
    return hashlib.sha256(data).hexdigest()

def safe(name):
    parts = name.split('/')
    if not name or any(p in ('', '.', '..') for p in parts) or any(c in name for c in '\\:\x00\t\r\n'):
        raise ValueError('unsafe path: ' + repr(name))
    return name

def scan(archives):
    rows, folded = {}, {}
    for archive in archives:
        with zipfile.ZipFile(archive) as z:
            seen = set()
            for info in z.infolist():
                name = info.orig_filename.rstrip('/') if info.is_dir() else info.orig_filename
                safe(name)
                if name in seen:
                    raise ValueError('duplicate ZIP member: ' + name)
                seen.add(name)
                mode = stat.S_IFMT(info.external_attr >> 16)
                if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or (mode == stat.S_IFDIR and not info.is_dir()):
                    raise ValueError('special ZIP member: ' + name)
                if info.is_dir():
                    continue
                if name.startswith('assets/'):
                    name = name[7:]
                safe(name)
                if folded.setdefault(name.casefold(), name) != name:
                    raise ValueError('case collision: ' + name)
                data = z.read(info)  # verifies ZIP CRC
                row = (name, len(data), digest(data), f'{info.CRC:08x}')
                if name in rows and rows[name] != row:
                    raise ValueError('conflicting original bytes: ' + name)
                rows[name] = row
    for name in rows:
        for parent in Path(name).parents:
            if str(parent) in rows:
                raise ValueError('file/directory collision: ' + name)
    return rows

def manifest(rows):
    return ('path\tbytes\tsha256\tcrc32\n' + ''.join('\t'.join(map(str, rows[k]))+'\n' for k in sorted(rows))).encode()

def stage(archives, rows, out, base=None):
    out = Path(out).absolute()
    if out.exists() or out.is_symlink():
        raise ValueError('output must not exist')
    if base is not None:
        base = Path(base).resolve(strict=True)
        if not base.is_dir() or out.resolve().is_relative_to(base):
            raise ValueError('output must be outside base directory')
        for p in base.rglob('*'):
            if p.is_symlink() or not (p.is_file() or p.is_dir()):
                raise ValueError('unsafe base member: ' + str(p))
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        dest = Path(temp)/'assets'
        if base is not None:
            shutil.copytree(base, dest)
        else:
            dest.mkdir()
        for archive in archives:
            with zipfile.ZipFile(archive) as z:
                for info in z.infolist():
                    if info.is_dir():
                        continue
                    name = info.orig_filename.removeprefix('assets/')
                    safe(name)
                    data = z.read(info)
                    if digest(data) != rows[name][2]:
                        raise ValueError('archive changed: ' + name)
                    p = dest / name
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(data)
        for name, _, sha, _ in rows.values():
            if digest((dest/name).read_bytes()) != sha:
                raise ValueError('staging mismatch: ' + name)
        seen = {}
        for p in dest.rglob('*'):
            name = p.relative_to(dest).as_posix()
            if seen.setdefault(name.casefold(), name) != name:
                raise ValueError('case collision in staged tree: ' + name)
        if out.exists() or out.is_symlink():
            raise ValueError('output appeared during staging')
        os.rename(dest, out)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('archives', nargs='+', type=Path)
    p.add_argument('--inventory', required=True, type=Path)
    p.add_argument('--out', type=Path)
    p.add_argument('--base', type=Path)
    p.add_argument('--verify-audio-batch', action='store_true')
    a = p.parse_args()
    if a.base and not a.out:
        p.error('--base requires --out')
    if a.verify_audio_batch and (len(a.archives)!=1 or digest(a.archives[0].read_bytes()) != AUDIO_SHA):
        p.error('archive does not match pinned audio.zip SHA-256')
    rows = scan(a.archives)
    result = manifest(rows)
    if a.verify_audio_batch and digest(result) != AUDIO_MANIFEST_SHA:
        p.error('audio manifest does not match pinned SHA-256')
    if a.out:
        stage(a.archives, rows, a.out, a.base)
    a.inventory.write_bytes(result)
    print(f'{len(rows)} files; inventory SHA-256 {digest(result)}')

if __name__ == '__main__':
    main()
