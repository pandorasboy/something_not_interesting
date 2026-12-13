#!/usr/bin/env python3
"""Audit catalog coverage transitions using pinned, local evidence archives.

This is an inventory/accounting check, not an ELF or native replay verifier.
It neither modifies the inputs nor promotes pending semantic models.
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import zipfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive(path, expected):
    path = Path(path)
    with path.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    require(actual == expected, f'{path}: archive digest mismatch')
    z = zipfile.ZipFile(path)
    require(len(z.namelist()) == len(set(z.namelist())), f'{path}: duplicate ZIP member')
    require(z.testzip() is None, f'{path}: ZIP CRC mismatch')
    return z


def catalog(spec):
    with archive(*spec) as z:
        summary_bytes = z.read('catalog-summary.json')
        summary = json.loads(summary_bytes)
        inventory = z.read('native-functions.tsv')
        defined, modeled = set(), set()
        for row in csv.DictReader(io.StringIO(inventory.decode()), delimiter='\t'):
            if row['defined_symbol'] != '1':
                continue
            va = int(row['elf_va'], 16)
            require(va not in defined, f'{spec[0]}: duplicate defined start {va:#x}')
            defined.add(va)
            if row['machine_lift'] or row['semantic_model']:
                modeled.add(va)
        require(len(defined) == summary['defined_dynamic_starts'], 'defined count mismatch')
        require(len(modeled) == summary['unique_modeled_dynamic_starts'], 'modeled count mismatch')
        return summary['elf_sha256'], defined, modeled, {
            'summary_sha256': digest(summary_bytes), 'inventory_sha256': digest(inventory)}


def evidence(spec, elf):
    path, sha, member = spec
    with archive(path, sha) as z:
        report_bytes = z.read(member)
        report = json.loads(report_bytes)
        require(report['elf_sha256'] == elf, f'{path}: ELF identity mismatch')
        require(report['coverage_credit'] == 0, f'{path}: unexpected report credit')
        require(not report['rejected'], f'{path}: replay rejections')
        roots = set()
        cases = 0
        for m in report['models']:
            va = m['va']
            require(type(va) is int and va > 0 and va not in roots, f'{path}: invalid/duplicate root')
            count = m['native_cases']
            require(type(count) is int and count > 0, f'{path}: invalid case count')
            require(len(m['case_evidence']) == count, f'{path}: case evidence count mismatch')
            require(len({c['seed'] for c in m['case_evidence']}) == count, f'{path}: duplicate seed')
            roots.add(va)
            cases += count
        require(bool(roots) and report['native_cases'] == cases, f'{path}: total case count mismatch')
        verdict = z.read('compiled-native-result.txt')
        require(verdict.decode().strip() == f'models={len(roots)} comparisons={cases}', f'{path}: compiled verdict mismatch')
        return roots, cases, {
            'archive': str(path), 'roots': len(roots), 'comparisons': cases,
            'structural_rejections': len(report['structural_rejections']),
            'evidence_sha256': digest(report_bytes), 'verdict_sha256': digest(verdict)}


def audit(baseline, result, integrated, pending):
    elf, defined, old, old_hashes = catalog(baseline)
    new_elf, new_defined, new, new_hashes = catalog(result)
    require(elf == new_elf, 'catalog ELF identity changed')
    require(defined == new_defined, 'defined-start set changed')
    require(old <= new, 'previously modeled starts lost')
    batches = []
    seen = set()
    integrated_roots = set()
    pending_roots = set()
    for specs, group, status in ((integrated, integrated_roots, 'integrated'), (pending, pending_roots, 'pending')):
        for spec in specs:
            roots, cases, detail = evidence(spec, elf)
            require(roots <= defined, f'{spec[0]}: undefined starts')
            require(not roots & old, f'{spec[0]}: overlap with baseline')
            require(not roots & seen, f'{spec[0]}: duplicate batch roots')
            seen |= roots
            group |= roots
            batches.append(dict(detail, status=status))
    require(new - old == integrated_roots, 'catalog delta differs from integrated evidence union')
    require(not pending_roots & new, 'pending roots already counted in result')
    return dict(elf_sha256=elf, defined_starts=len(defined), baseline_modeled=len(old),
                result_modeled=len(new), integrated_roots=len(integrated_roots),
                pending_roots=len(pending_roots), projected_modeled=len(new | pending_roots),
                projected_remaining=len(defined - new - pending_roots),
                baseline_hashes=old_hashes, result_hashes=new_hashes, batches=batches)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline', nargs=2, metavar=('ZIP', 'SHA256'), required=True)
    p.add_argument('--result', nargs=2, metavar=('ZIP', 'SHA256'), required=True)
    p.add_argument('--integrated', nargs=3, action='append', default=[], metavar=('ZIP', 'SHA256', 'REPORT'))
    p.add_argument('--pending', nargs=3, action='append', default=[], metavar=('ZIP', 'SHA256', 'REPORT'))
    a = p.parse_args()
    print(json.dumps(audit(a.baseline, a.result, a.integrated, a.pending), indent=2))


if __name__ == '__main__':
    main()
