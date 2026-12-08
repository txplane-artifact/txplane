"""R11 publication tables over R00 evidence; never infer science from integrity.

The release input selects exact archived runs and exact scalar/table cells.
Experiment oracles and figure commands remain in their own frozen packages.
This exporter adds no benchmark, statistical estimator or global PASS label.
"""
import argparse
import csv
from decimal import Decimal, InvalidOperation
import io
import json
import math
from pathlib import Path

import release_index as index

CLAIMS = ('C1', 'C2', 'C3', 'C4', 'E03', 'G1', 'G2', 'G3', 'G4', 'G5', 'G6', 'G7', 'E09', 'E10')
REQUIRED_EXPERIMENTS = {f'E{i:02}' for i in range(1, 11)}
# These are case IDs from the scientific runners and R00 release entries. A
# single experiment (E07 or E10) can supply several different comparisons.
PERFORMANCE_CASES = {
    'E03': {'E03-DOMAIN'},
    'G1': {'E07-COST-CLEANUP'},
    'G2': {'E07-SHARE-IPC'},
    'G3': {'E07-SEMANTIC-PLACEMENT-SEC', 'E07-G3'},
    'G4': {'E07-SEMANTIC-PLACEMENT-FUNC', 'E07-G4'},
    'G5': {'E07-LIFETIME-DECOUPLING'},
    'G6': {'E07-COST-ARTIFACT-CACHE'},
    'G7': {'E07-EXECUTION-ORGANIZATION'},
    # Archived R09 TPS claims only. Current APP-FIT/PGO-HOLDOUT have their
    # own e09_study_report exports; this is not a new E09 sampling checklist.
    'E09': {'E09-TRANSFER', 'E09-COUNTER', 'E09-COIN-SPLIT-MERGE'},
    'E10': {'E10-SCALING', 'E10-CONTENTION'},
}
PRIMARY_CASES = set().union(*PERFORMANCE_CASES.values())
# Use the scientific runners' own positive decisions. A declared paper profile
# or a functional verification alone cannot promote a pilot to a sampled run.
FORMAL_DECISIONS = {case: {'/formal_sampling'} for case in PRIMARY_CASES}
FORMAL_DECISIONS['E03-DOMAIN'] = {'/e03_complete', '/result/measurement/e03_complete'}
FORMAL_DECISIONS['E07-COST-CLEANUP'] = {'/paper_sampling_qualified', '/result/paper_sampling_qualified'}
FORMAL_DECISIONS['E07-COST-ARTIFACT-CACHE'] = {'/formal_sampling_qualified', '/result/formal_sampling_qualified'}
FORMAL_DECISIONS['E07-EXECUTION-ORGANIZATION'] = {'/performance_accepted', '/result/measurement/performance_accepted'}
for case in PERFORMANCE_CASES['G3']:
    FORMAL_DECISIONS[case] = {'/formal_timing_eligible', '/acceptance/formal_timing_eligible'}
for case in PERFORMANCE_CASES['G4']:
    FORMAL_DECISIONS[case].add('/formal_timing_eligible')
for case in PERFORMANCE_CASES['E09']:
    FORMAL_DECISIONS[case].add(f'/cases/{case}/formal_sampling')
LIMITATIONS = {
    'full_E06': 'NOT_VERIFIED', 'full_H6_S': 'NOT_VERIFIED', 'full_event': 'NOT_VERIFIED',
    'counter_admin_set_delete': 'NOT_IMPLEMENTED',
    'opcode_alternative': 'UNMEASURED', 'native_host_abi_alternative': 'UNMEASURED',
}
require = index.require


def csv_bytes(rows, fields, delimiter=','):
    stream = io.StringIO(newline='')
    writer = csv.DictWriter(stream, fieldnames=fields, delimiter=delimiter, lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


def pointer(value, path):
    require(isinstance(path, str) and (not path or path.startswith('/')), 'invalid JSON pointer')
    for part in path.split('/')[1:]:
        part = part.replace('~1', '/').replace('~0', '~')
        if isinstance(value, list):
            require(part.isdecimal() and str(int(part)) == part, 'invalid array index')
            value = value[int(part)]
        else:
            require(isinstance(value, dict) and part in value, 'missing JSON pointer member: ' + part)
            value = value[part]
    return value


def extract(path, selector):
    """Select one retained result cell, with no hand-entered expected number."""
    if selector['kind'] == 'json':
        from report_storage import read_record
        value = pointer(read_record(path), selector['pointer'])
    else:
        require(selector['kind'] in ('csv', 'tsv'), 'unknown number source format')
        with path.open(newline='') as stream:
            rows = list(csv.DictReader(stream, delimiter='\t' if selector['kind'] == 'tsv' else ','))
        require(selector['where'], 'a table cell needs an explicit unique row selector')
        rows = [row for row in rows if all(row.get(k) == v for k, v in selector['where'].items())]
        require(len(rows) == 1, 'table selector is absent or ambiguous')
        require(selector['column'] in rows[0], 'table column missing')
        value = rows[0][selector['column']]
    require(value is None or type(value) in (str, int, float, bool), 'paper cell must be scalar')
    require(not isinstance(value, float) or math.isfinite(value), 'non-finite paper number')
    return value


def entry_files(entry):
    result = {str(Path(entry['raw']['path']) / n): h for n, h in entry['raw']['files'].items()}
    for role in entry['evidence'].values():
        for ref in role.get('files', []):
            require(ref['path'] not in result or result[ref['path']] == ref['sha256'],
                    'R00 file has conflicting hashes')
            result[ref['path']] = ref['sha256']
    return result


def numeric(value):
    require(value is None or type(value) in (str, int, float), 'paper number is not numeric')
    if value is not None:
        try:
            finite = Decimal(str(value)).is_finite()
        except InvalidOperation:
            finite = False
        require(finite, 'paper number is non-finite or nonnumeric')
    return value


def checked_file(root, entry, ref):
    require(entry_files(entry).get(ref['path']) == ref['sha256'], 'paper source is not indexed in selected run')
    index.check_reference(root, ref)
    return index.contained(root, ref['path'])


def frozen_release(root, release_id, paper_base):
    path = index.index_path(root, release_id)
    require(path.is_file() and not path.is_symlink(), 'release index is absent or is a symlink')
    document = index.read(path)
    require(document.get('paper_base') == paper_base, 'R00 release did not freeze the selected PAPER_BASE')
    # Select entries from the same bytes whose archive and evidence we verify.
    report = index.check_index(root, release_id, document)
    require(report['archive_verified'] and report['evidence_complete'], 'R00 archive or evidence is incomplete')
    return document


def run_role(entry):
    case = entry['case_id']
    if case in PRIMARY_CASES:
        local_gates = {'clean-PAPER_BASE', 'common-PAPER_BASE', 'formal-sampling'}
        if case == 'E03-DOMAIN':
            local_gates.update({'E03-formal-statistics', 'E03-local-acceptance'})
        blocked = any(g['id'] in local_gates for g in entry.get('external_gates', ()))
        return 'formal-performance' if entry['profile'] == 'paper' and not blocked else 'comparison'
    if entry['experiment_id'] == 'E06':
        return 'diagnostic'
    if case == 'E08-F':
        return 'reproduction'
    if entry['experiment_id'] in {'E03', 'E07', 'E09', 'E10'} and case != 'E10-EQUIVALENCE':
        return 'comparison'
    return 'functional'


def check_claim_sources(claim, entries):
    if claim['scope_status'] == 'NOT_VERIFIED':
        require(claim['original_full_status'] != 'PASS', 'unverified claim cannot grant full PASS')
        return
    claim_id = claim['id']
    if claim_id in PERFORMANCE_CASES:
        require(any(e['case_id'] in PERFORMANCE_CASES[claim_id] and run_role(e) == 'formal-performance'
                    for e in entries), f'{claim_id} requires its own formal performance run')
    elif claim_id in ('C1', 'C2'):
        expected = 'E02' if claim_id == 'C1' else 'E04'
        require(any(e['experiment_id'] == expected for e in entries), f'{claim_id} requires {expected} evidence')
    else:
        expected = {'E05-EVOL-FUNC', 'E05-EVOL-SEC'} if claim_id == 'C3' else {'E05-COMP'}
        require(any(e['case_id'] in expected for e in entries), f'{claim_id} requires {sorted(expected)} evidence')


def check_assertions(root, assertions, selected):
    require(assertions, 'explicit native oracle/admission assertions required')
    formal = set()
    for assertion in assertions:
        run = assertion['run']
        require(run in selected, 'unknown assertion run')
        entry = selected[run]
        ref, selector = assertion['file'], assertion['selector']
        actual = extract(checked_file(root, entry, ref), selector)
        require(type(actual) is type(assertion['equals']) and actual == assertion['equals'],
                'native oracle assertion failed: ' + assertion['id'])
        if (run_role(entry) == 'formal-performance' and actual is True and selector['kind'] == 'json'
                and selector['pointer'] in FORMAL_DECISIONS[entry['case_id']]
                and ref in entry['evidence']['acceptance']['files']):
            formal.add(run)
    require({a['run'] for a in assertions} == set(selected), 'some selected runs lack explicit oracle assertions')
    for run, entry in selected.items():
        if run_role(entry) != 'formal-performance':
            continue
        require(run in formal, f'{run} lacks an affirmative native formal sampling decision')
        require(entry['evidence']['statistics']['state'] == 'recorded' and entry['statistics_version'],
                f'{run} lacks its frozen statistical method and results')


def bind(root, spec):
    require(spec.get('schema') == 'txplane.r11.publication-input.v1', 'wrong R11 input schema')
    base = spec.get('paper_base')
    require(isinstance(base, str) and index.COMMIT.fullmatch(base), 'full PAPER_BASE SHA required')
    require(spec.get('limitations') == LIMITATIONS,
            'declared unverified scope changed; review/version the policy before expanding claims')
    selected, releases = {}, {}
    for item in spec['runs']:
        release_id = item['release_id']
        if release_id not in releases:
            releases[release_id] = frozen_release(root, release_id, base)
        candidates = [entry for entry in releases[release_id]['entries']
                      if (entry['case_id'], entry['run_id']) == (item['case_id'], item['run_id'])]
        require(len(candidates) == 1 and item['id'] not in selected, 'missing/duplicate selected R00 run')
        entry = candidates[0]
        require(entry['source'] == dict(commit=base, dirty=False) and entry['origin'] == 'current',
                'paper run is dirty, historical or from another source')
        require(entry['local_acceptance']['status'] == 'pass', 'selected run did not pass its local oracle')
        require(item.get('qualification') and item.get('replay_command'), 'run scope/replay command required')
        require('run_role' not in item or item['run_role'] == run_role(entry),
                'declared paper role differs from the R00 case and profile')
        selected[item['id']] = entry
    require({e['experiment_id'] for e in selected.values()} == REQUIRED_EXPERIMENTS,
            'E01--E10 release inventory incomplete')
    claims = spec['claims']
    require(len(claims) == len(CLAIMS) and {c['id'] for c in claims} == set(CLAIMS),
            'R11 claim/experiment rows incomplete')
    for claim in claims:
        require(claim['scope_status'] in ('SUPPORTED_WITHIN_DECLARED_SCOPE', 'NOT_VERIFIED'), 'invalid scope status')
        require(claim['original_full_status'] in ('PASS', 'NOT_VERIFIED', 'NOT_APPLICABLE'), 'invalid full status')
        require(claim['text'] and claim['limits'] and claim['runs'] and set(claim['runs']) <= set(selected),
                'claim wording, limits or selected run references missing')
        check_claim_sources(claim, [selected[run] for run in claim['runs']])
        # Full H6 is explicitly outside this release. Limited experimental
        # observations must not silently turn the original C1--C4 into PASS.
        if claim['id'] in ('C1', 'C2', 'C3', 'C4'):
            require(claim['original_full_status'] == 'NOT_VERIFIED', 'full claim requires unclosed H6 evidence')
    check_assertions(root, spec.get('assertions', []), selected)
    return selected, releases


def derive(root, spec):
    selected, releases = bind(root, spec)
    numbers = []
    for item in spec['numbers']:
        require(item['run'] in selected, 'number references unknown run')
        entry = selected[item['run']]
        value = numeric(extract(checked_file(root, entry, item['file']), item['selector']))
        require(value is not None or item.get('unavailable_reason'), 'null value needs a declared reason')
        require(item['statistical_method'] and item['unit'] and item['label'], 'number lacks interpretation')
        numbers.append(dict(id=item['id'], label=item['label'], value=value, unit=item['unit'],
            run_id=entry['run_id'], case_id=entry['case_id'], run_role=run_role(entry), source=item['file']['path'],
            source_sha256=item['file']['sha256'], selector=json.dumps(item['selector'], sort_keys=True),
            statistical_method=item['statistical_method'], unavailable_reason=item.get('unavailable_reason', '')))
    require(numbers and len({r['id'] for r in numbers}) == len(numbers), 'empty/duplicate paper numbers')
    figures = []
    for figure in spec['figures']:
        entry = selected[figure['run']]
        for ref in (figure['figure'], *figure['tables']):
            checked_file(root, entry, ref)
        require(figure['tables'] and figure['command'] and isinstance(figure['command'], list),
                'figure requires retained CSV/TSV and deterministic command')
        require(all(Path(ref['path']).suffix in ('.csv', '.tsv') for ref in figure['tables']),
                'figure source must include machine-readable tables')
        figures.append(dict(figure, run_role=run_role(entry)))
    require(figures and len({f['id'] for f in figures}) == len(figures), 'empty/duplicate figure index')
    # The R08 clean-checkout MWE is a native evidence obligation, not a README.
    mwe = spec['mwe']
    entry = selected[mwe['run']]
    require(entry['case_id'] == 'E08-F', 'MWE must bind E08-F')
    proof = index.read(checked_file(root, entry, mwe['file']))
    actual = proof['mwe']
    require(proof['case_id'] == 'E08-F' and proof['run_kind'] == 'production-real'
            and proof['source_build_reproduced'] is True and actual['status'] == 'PASS'
            and actual['source_build_reproduced'] is True and actual['final_clean_paper_source'] is True
            and actual['clean_checkout_commit'] == spec['paper_base'], 'actual final clean MWE proof differs')
    return dict(schema='txplane.r11.publication.v1', status='LINEAGE_VERIFIED',
        paper_base=spec['paper_base'], claims=spec['claims'], numbers=numbers, figures=figures,
        selected_runs=[dict(item, run_role=run_role(selected[item['id']]),
                            external_gates=selected[item['id']]['external_gates']) for item in spec['runs']],
        mwe=mwe, limitations=LIMITATIONS,
        releases={k:index.archive_identity(v) for k,v in releases.items()},
        scientific_qualification='Each frozen experiment oracle and declared scope remain authoritative; no aggregate PASS.')


def markdown(value):
    lines = ['# The scope of claims and evidence in the paper', '', 'Common origin: `'+value['paper_base']+'`.', '',
             '| project | This scope | Original complete claim | Permitted expression | restrictions | Batch reference |',
             '| --- | --- | --- | --- | --- | --- |']
    for row in value['claims']:
        cells = [row['id'], row['scope_status'], row['original_full_status'], row['text'],
                 row['limits'], ', '.join(row['runs'])]
        lines.append('| '+' | '.join(s.replace('|', '\\|').replace('\n', ' ') for s in cells)+' |')
    lines += ['', 'The complete E06, H6-S, and full-event remain unverified; limited access is allowed without modifying the original claims.',
              'The values for each artifact are located in the source file numbers.csv, using SHA-256 and selector for identification. For commands related to charts, refer to figures.json.', '']
    return '\n'.join(lines).encode()


def outputs(value):
    claims = [dict(row, runs=', '.join(row['runs'])) for row in value['claims']]
    return {'publication.json': index.encoded(value), 'claims.md': markdown(value),
            'claims.csv': csv_bytes(claims, ('id','scope_status','original_full_status','text','limits','runs')),
            'numbers.csv': csv_bytes(value['numbers'], tuple(value['numbers'][0])),
            'figures.json': index.encoded(value['figures'])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('export', 'verify'))
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    from performance_host import exclusive
    with exclusive():
        value = derive(args.root.resolve(), index.read(args.input))
        content = outputs(value)
        if args.action == 'export':
            args.output.mkdir(parents=True, exist_ok=False)
            (args.output/'publication-input.json').write_bytes(index.encoded(index.read(args.input)))
            for name, data in content.items():
                (args.output/name).write_bytes(data)
        else:
            require(index.read(args.output/'publication-input.json') == index.read(args.input), 'R11 input differs')
            require(all((args.output/name).read_bytes() == data for name,data in content.items()), 'R11 exported table changed')
    print(json.dumps(dict(status='LINEAGE_VERIFIED', paper_base=value['paper_base'],
        claims=len(value['claims']), numbers=len(value['numbers']), figures=len(value['figures']))))


if __name__ == '__main__':
    main()
