#!/usr/bin/env python3
"""Classify catalog entries for bulk reconstruction; no source promotion.

With --elf, inspect exact nonoverlapping dynamic-symbol extents. Without it,
classify the preserved catalog only. Name and instruction-pattern hints are
not recovered types, proven control flow, or equivalence claims.
"""
import argparse
import bisect
import collections
import csv
import hashlib
import json
import pathlib
import struct
import sys


def name_hints(name):
    depth = 0
    end = len(name)
    last_scope = -1
    for i, char in enumerate(name):
        if char == '(' and depth == 0:
            end = i
            break
        if char == '<':
            depth += 1
        elif char == '>' and depth:
            depth -= 1
        elif char == ':' and depth == 0 and name[i:i+2] == '::':
            last_scope = i
    prefix = name[:end]
    member = prefix[last_scope+2:] if last_scope >= 0 else prefix
    owner = prefix[:last_scope].rsplit('::', 1)[-1].split('<', 1)[0].split()[-1:] if last_scope >= 0 else []
    if name.startswith('FUN_'):
        kind = 'unnamed'
    elif member.startswith('~'):
        kind = 'destructor_spelling'
    elif owner and member.split('<', 1)[0] == owner[0]:
        kind = 'constructor_spelling'
    elif 'operator' in member:
        kind = 'operator_spelling'
    elif member.startswith(('Get', 'Set', 'Is', 'Has', 'get_', 'set_', 'is_')):
        kind = 'accessor_or_predicate_spelling'
    else:
        kind = 'other'
    return kind, '<' in prefix, end != len(name)


def instruction_family(word):
    if word & 0x9f000000 in (0x10000000,0x90000000):
        return "pc_relative_address"
    if word & 0xff000000 in (0x18000000,0x58000000,0x98000000,0x1c000000,0x5c000000,0x9c000000):
        return "pc_relative_load"
    if word & 0xfc000000 == 0x94000000:
        return 'direct_call'
    if word & 0xfc000000 == 0x14000000:
        return 'direct_jump'
    if word & 0xff000010 == 0x54000000:
        return 'flag_branch'
    if word & 0x7e000000 in (0x34000000, 0x36000000):
        return 'register_branch'
    key = word & 0xfffffc1f
    if key == 0xd63f0000:
        return 'indirect_call'
    if key == 0xd61f0000:
        return 'indirect_jump'
    if key == 0xd65f0000:
        return 'return'
    major = (word >> 25) & 15
    if major in (7, 15):
        return 'fp_simd_compute'
    if major in (4, 6, 12, 14):
        return 'fp_simd_memory' if word & (1 << 26) else 'integer_memory'
    if major in (8, 9):
        return 'integer_immediate'
    if major in (5, 13):
        return 'integer_register'
    return 'other_encoding'


def size_band(n):
    if not n:
        return 'unknown'
    for limit in (16, 64, 256, 1024):
        if n <= limit:
            return f'le{limit}'
    return 'gt1024'


def extent(va, aliases, starts, text):
    if va not in aliases:
        return 'no_dynamic_extent', 0
    sizes = {size for size, _ in aliases[va]}
    if len(sizes) != 1:
        return 'alias_conflict', 0
    size = sizes.pop()
    if size < 4 or size % 4 or va % 4:
        return 'unaligned_extent', 0
    if not text[3] <= va < va + size <= text[3] + text[5]:
        return 'outside_text', 0
    i = bisect.bisect_right(starts, va)
    if i < len(starts) and starts[i] < va + size:
        return 'interior_dynamic_start', 0
    return 'exact_symbol_extent', size


def profile(body, decode, decode_body):
    words = tuple(w for (w,) in struct.iter_unpack('<I', body))
    families = collections.Counter(instruction_family(w) for w in words)
    unsupported = collections.Counter(instruction_family(w) for w in words if decode(w) is None)
    backward = 0
    for w in words:
        op = instruction_family(w)
        if op == 'direct_jump':
            bits, imm = 26, w & 0x3ffffff
        elif op == 'flag_branch' or w & 0x7e000000 == 0x34000000:
            bits, imm = 19, (w >> 5) & 0x7ffff
        elif w & 0x7e000000 == 0x36000000:
            bits, imm = 14, (w >> 5) & 0x3fff
        else:
            continue
        delta = (imm ^ (1 << (bits-1))) - (1 << (bits-1))
        backward += delta <= 0
    if len(body) > 256:
        reason = 'outside_lifter_size_limit'
    else:
        _, reason = decode_body(words)
    return families, unsupported, backward, reason or 'eligible'


def write_tsv(path, fields, rows):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields, delimiter='\t')
        w.writeheader()
        w.writerows(rows)


def run(catalog, out, elf=None):
    with (catalog / 'native-functions.tsv').open(encoding='utf-8', newline='') as f:
        rows = list(csv.DictReader(f, delimiter='\t'))
    assert len({r['elf_va'] for r in rows}) == len(rows)
    data = None
    if elf is not None:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'leaf'))
        from lift import SHA, read_elf, decode, decode_body
        data = elf.read_bytes()
        if hashlib.sha256(data).hexdigest() != SHA:
            raise ValueError('ELF SHA-256 mismatch')
        text, aliases = read_elf(data)
        starts = sorted(aliases)
        assert set(starts) == {int(r['elf_va'], 16) for r in rows if r['defined_symbol'] == '1'}
    results = []
    groups = collections.defaultdict(list)
    routes = collections.Counter()
    sizes = collections.Counter()
    hints = collections.Counter()
    unsupported_all = collections.Counter()
    eligibility = collections.Counter()
    short_blocker_words = collections.Counter()
    short_blocker_entries = collections.Counter()
    sole_blocker_words = collections.Counter()
    remaining = 0
    for r in rows:
        va = int(r['elf_va'], 16)
        size = int(r['symbol_extent_bytes'] or 0)
        kind, template, signature = name_hints(r['name'])
        status = 'not_inspected'
        families, unsupported, backward, eligible, pattern = {}, {}, '', 'not_inspected', ''
        pc_relative_words=''
        if data is not None:
            status, extent_size = extent(va, aliases, starts, text)
            if extent_size:
                off = text[4] + va - text[3]
                body = data[off:off+extent_size]
                families, unsupported, backward, eligible = profile(body, decode, decode_body)
                pc_relative_words=families.get('pc_relative_address',0)+families.get('pc_relative_load',0)
                # Identical PC-relative words at different VAs need not resolve
                # the same data. Exclude them from location-independent patterns.
                if eligible == 'eligible' and pc_relative_words==0:
                    pattern = hashlib.sha256(body).hexdigest()
        if r['semantic_model']:
            route = 'semantic_abi_review'
        elif r['machine_lift']:
            route = 'named_semantic_recovery'
        elif eligible == 'eligible':
            route = 'eligible_unverified_machine_generation'
        elif not size or (data is not None and status != 'exact_symbol_extent'):
            route = 'boundary_and_type_review'
        elif not int(r['direct_reference_sites']) and size <= 256:
            route = 'small_instruction_extension_candidate'
        elif size <= 1024:
            route = 'dependency_and_type_recovery'
        else:
            route = 'complex_manual_or_cfg_recovery'
        item = dict(elf_va=r['elf_va'], scope=r['scope'], name=r['name'],
                    defined_symbol=r['defined_symbol'], name_hint=kind,
                    template_spelling=int(template), signature_spelling=int(signature),
                    symbol_size_band=size_band(size), extent_status=status,
                    direct_native_callees=r['direct_native_callees'],
                    dependency_depth=r['dependency_depth'], scc_size=r['scc_size'],
                    baseline_status=r['baseline_status'], machine_lift=r['machine_lift'],
                    native_oracle_cases=r['native_oracle_cases'], native_budget_prefix_cases=r.get('native_budget_prefix_cases',''), closed_call_depth=r.get('closed_call_depth',''), closed_call_bound_kind=r.get('closed_call_bound_kind',''), closed_call_local_binding=r.get('closed_call_local_binding',''), guarded_fp_domain=r.get('guarded_fp_domain',''), virtual_primary_vtable=r.get('virtual_primary_vtable',''), immutable_elf_data_verified=r.get('immutable_elf_data_verified',''), semantic_model=r['semantic_model'],
                    instruction_families=json.dumps(families, sort_keys=True, separators=(',', ':')),
                    unsupported_families=json.dumps(unsupported, sort_keys=True, separators=(',', ':')),
                    backward_or_self_branches=backward, pc_relative_words=pc_relative_words, lifter_eligibility=eligible,
                    exact_supported_pattern=pattern, route=route)
        results.append(item)
        routes[route] += 1
        if pattern:
            groups[pattern].append(item)
        if not r['machine_lift'] and not r['semantic_model']:
            remaining += 1
            sizes[size_band(size)] += 1
            hints[kind] += 1
            unsupported_all.update(unsupported)
            eligibility[eligible] += 1
            if data is not None and status=="exact_symbol_extent" and extent_size<=256:
                # Exact words, not inferred opcodes. Count every unsupported
                # occurrence and each affected address once per distinct word.
                # Single-word blockers prioritize candidates requiring only
                # one additional exact decoder case, not necessarily one ISA family.
                missing=[w for (w,) in struct.iter_unpack("<I",body) if decode(w) is None]
                short_blocker_words.update(missing)
                distinct=set(missing)
                short_blocker_entries.update(distinct)
                if len(distinct)==1 and body[-4:]==bytes.fromhex("c0035fd6"):
                    sole_blocker_words.update(distinct)
    out.mkdir(parents=True, exist_ok=True)
    fields = list(results[0])
    write_tsv(out / 'automation-inventory.tsv', fields, results)
    repeated = []
    for key, group in sorted(groups.items(), key=lambda pair: (-len(pair[1]), pair[0])):
        if len(group) < 2:
            continue
        repeated.append(dict(exact_supported_pattern=key, entries=len(group),
                             unmodeled=sum(not x['machine_lift'] and not x['semantic_model'] for x in group),
                             semantic_missing=sum(not x['semantic_model'] for x in group),
                             addresses=','.join(x['elf_va'] for x in group)))
    write_tsv(out / 'bulk-patterns.tsv', ['exact_supported_pattern', 'entries', 'unmodeled', 'semantic_missing', 'addresses'], repeated)
    blockers=[dict(word=f"{word:08x}",family=instruction_family(word),
                   occurrences=count,affected_entries=short_blocker_entries[word],
                   sole_distinct_word_blocker_entries=sole_blocker_words[word])
              for word,count in short_blocker_words.items()]
    blockers.sort(key=lambda r:(-r["sole_distinct_word_blocker_entries"],-r["affected_entries"],r["word"]))
    write_tsv(out/"short-unsupported-words.tsv",["word","family","occurrences","affected_entries","sole_distinct_word_blocker_entries"],blockers)
    report = dict(native_entries=len(rows), without_either_model=remaining,
                  classification_mode='exact_elf_and_catalog' if data is not None else 'catalog_only',
                  routes=dict(routes), unmodeled_size_bands=dict(sizes), unmodeled_name_hints=dict(hints),
                  unmodeled_lifter_eligibility=dict(eligibility), unmodeled_unsupported_instruction_families=dict(unsupported_all),
                  repeated_supported_patterns=len(repeated), repeated_supported_entries=sum(x['entries'] for x in repeated),
                  short_distinct_unsupported_words=len(blockers),
                  short_entries_with_one_distinct_unsupported_word=sum(sole_blocker_words.values()),
                  caveat='Classification and matching instruction words do not establish C++ type identity, ABI, or semantic equivalence.')
    assert sum(routes.values()) == len(rows) and sum(sizes.values()) == remaining
    (out / 'automation-summary.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def self_test():
    assert instruction_family(0x10000040) == 'pc_relative_address'
    assert instruction_family(0x9c000088) == 'pc_relative_load'
    assert instruction_family(0x94000002) == 'direct_call'
    assert instruction_family(0x34000040) == 'register_branch'
    assert instruction_family(0xd63f0100) == 'indirect_call'
    assert instruction_family(0xd65f03c0) == 'return'
    assert instruction_family(0x1e222820) == 'fp_simd_compute'
    assert instruction_family(0xfd400000) == 'fp_simd_memory'
    assert name_hints('CL_Vec2<unsigned int>::CL_Vec2()')[0] == 'constructor_spelling'
    assert name_hints('CL_Vec2<unsigned int>::~CL_Vec2()')[0] == 'destructor_spelling'
    assert name_hints('CL_Vec2<unsigned int>::operator+(CL_Vec2<unsigned int> const&) const')[0] == 'operator_spelling'
    assert name_hints('Tile::GetItemID() const')[0] == 'accessor_or_predicate_spelling'
    assert extent(0x1000, {0x1000: [(8, 'a')]}, [0x1000, 0x1004], [0,0,0,0x1000,0,32])[0] == 'interior_dynamic_start'


if __name__ == '__main__':
    self_test()
    p = argparse.ArgumentParser()
    p.add_argument('--catalog', required=True, type=pathlib.Path)
    p.add_argument('--out', required=True, type=pathlib.Path)
    p.add_argument('--elf', type=pathlib.Path)
    a = p.parse_args()
    print(json.dumps(run(a.catalog, a.out, a.elf), indent=2))
