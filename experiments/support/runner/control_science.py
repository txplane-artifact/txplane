"""Frozen E04 production matrix: execute every safe vector and recheck raw bytes.

The four unsafe vectors are admitted only through the separately compiled,
three-seed source counterfactuals. A plan label never substitutes for a run.
"""
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import time

from control_build import check_build, inventory, request_artifacts, write
from control_counterfactual import artifact_identity, definitions
from control_execution import host_budget
from control_inventory import require
from control_normal import RUNNER_CONFIG, verify_cache_boundary, worker
from control_oracle import verify as verify_oracle
from control_workloads import CASES, EXTERNAL_TARGETS, MUTATIONS, draft_plan, plan, request, sha
from performance_host import exclusive

SCHEMA = 'txplane.control-science.v1'
CHUNK = 16
UNSAFE_TERMINALS = dict(zip(MUTATIONS, ('Completed', 'UserError', 'Completed', 'Completed')))


def verified_mutations(report):
    """The causal gate always requires each mutation at all three fixed seeds."""
    findings = report.get('findings', [])
    require(report.get('status') == 'PASS'
            and all(type(row.get('seed')) is int for row in findings)
            and Counter((row.get('kind'), row['seed']) for row in findings)
                == Counter({(kind, seed): 1 for kind in MUTATIONS for seed in (0, 1, 2)}),
            'counterfactual three-seed denominator changed')
    require(all(row.get('status') == 'COUNTEREXAMPLE'
                and row.get('safe_terminal') == 'UserError'
                and row.get('unsafe_terminal') == UNSAFE_TERMINALS[row['kind']]
                for row in findings),
            'unsafe source witness violated its frozen terminal prediction')


def conditions(vector):
    """Fixed controls follow the actual driver and the independent oracle."""
    steps = vector['recipe']['steps']
    if any(step.get('cache') for step in steps):
        require(len(steps) == 2 and steps[1].get('cache') in ('cold', 'warm', 'partial', 'evicted')
                and all(step.get('cache') is None for step in steps[:1]),
                'invalid frozen cache pair')
        require(len(vector['expected'].get('steps', [])) == 2, 'cache pair has no per-step oracle')
        return [('cache-replay', probe) for probe in
                (('trace',) if (any(step.get('fault') for step in steps)
                                or any(step['outcome'] not in ('commit', 'readonly')
                                       for step in vector['expected']['steps']))
                 else ('trace', 'count', 'off'))]
    if len(steps) > 1:
        require(len(vector['expected'].get('steps', [])) == len(steps),
                'history has no independent per-step oracle')
        return [('history', 'trace'), ('fresh-deploy', 'trace')]
    if steps[0].get('terminal_stage_retry'):
        require(vector.get('application_check') == 'duplicate-stage'
                and vector['expected']['outcome'] == 'commit',
                'terminal Stage retry lacks a frozen successful application oracle')
        # The real retry is selected from the successful application's VM
        # lineage. Count/off have no such lineage and the driver rejects them.
        return [('ledger-snapshot', 'trace'), ('fresh-deploy', 'trace')]
    if steps[0].get('fault') or vector['expected']['outcome'] not in ('commit', 'readonly'):
        return [('ledger-snapshot', 'trace'), ('fresh-deploy', 'trace')]
    return [('ledger-snapshot', 'trace'), ('fresh-deploy', 'trace'),
            ('ledger-snapshot', 'count'), ('ledger-snapshot', 'off')]


def unsafe_bindings(selected):
    """Only the exact four independently verified source experiments qualify."""
    actual = {row['mutation']['kind']: row for row in selected['vectors'] if row['mutation'] is not None}
    require(set(actual) == set(MUTATIONS)
            and sum(row['mutation'] is not None for row in selected['vectors']) == len(MUTATIONS),
            'unsafe vector schedule differs from four actual source controls')
    for definition in definitions():
        kind = definition['mutation_kind']
        row = actual[kind]
        require(row['workload'] == definition['workload']
                and row['binding'] == definition['binding']
                and row['recipe'] == definition['recipe']
                and row['path_targets'] == ['counterfactual/' + kind]
                and row['source_mode'] == 'controlled-unsafe-production'
                and row['expected']['outcome'] == 'bypass'
                and row['expected']['terminals'] == [UNSAFE_TERMINALS[kind]],
                'unsafe frozen vector does not match the real source counterfactual: ' + kind)
    return actual


def schedule(selected):
    unsafe_bindings(selected)
    safe = [row for row in selected['vectors'] if row['mutation'] is None]
    require(safe and len({row['id'] for row in safe}) == len(safe), 'missing safe production vectors')
    # A full matrix must contain every predeclared failure/recovery history
    # crossed with every real cache intervention and both authority bindings.
    # The engineering draft cannot silently stand in for frozen science rows.
    interaction_draft = draft_plan(selected.get('profile', 'paper'))['normal_draft']
    required_interactions = {row['id']: row for row in interaction_draft['cache_pairs']
                             if row.get('interaction')}
    require(len(required_interactions) == 20, 'E04 interaction denominator changed')
    interaction_rows = defaultdict(list)
    for row in safe:
        source_id = row.get('source_definition_id')
        if source_id in required_interactions or row.get('interaction') is not None:
            require(source_id in required_interactions, 'unregistered frozen interaction')
            interaction_rows[(source_id, row['binding'])].append(row)
    require(set(interaction_rows) == {(source_id, binding)
                                     for source_id in required_interactions
                                     for binding in ('mandatory', 'selected')},
            'frozen history/cache interaction row is missing or has wrong binding')
    for (source_id, binding), rows in interaction_rows.items():
        require(len(rows) == 1, 'duplicated frozen history/cache interaction')
        row, source = rows[0], required_interactions[source_id]
        history_id = source_id.rsplit('-cache-', 1)[0]
        expected_group = 'interaction/' + history_id + '/' + binding
        require(row['workload'] == source['workload']
                and row['family'] == source['family']
                and row['interaction'] == source['interaction']
                and row['comparison_group'] == expected_group
                and row['recipe'] == source['recipe']
                and row['expected'].get('steps') == source['expected']['steps']
                and row['expected']['outcome'] == source['expected']['steps'][-1]['outcome']
                and row['expected']['terminals'] == source['expected']['steps'][-1]['terminals'],
                'frozen history/cache interaction differs from independent draft: ' + source_id)
    cache_groups = defaultdict(list)
    for row in safe:
        if any(step.get('cache') for step in row['recipe']['steps']):
            require(isinstance(row.get('comparison_group'), str) and row['comparison_group'],
                    'cache pair has no frozen comparison group')
            cache_groups[row['comparison_group']].append(row)
    for name, group in cache_groups.items():
        require({row['recipe']['steps'][1]['cache'] for row in group}
                == {'cold', 'warm', 'partial', 'evicted'} and len(group) == 4,
                'cache comparison group omitted a real intervention: ' + name)
        anchor = group[0]
        for row in group:
            normalized = [dict(step, cache=None) for step in row['recipe']['steps']]
            reference = [dict(step, cache=None) for step in anchor['recipe']['steps']]
            require((row['workload'], row['binding'], row['case_ids'], normalized)
                    == (anchor['workload'], anchor['binding'], anchor['case_ids'], reference),
                    'cache comparison changed the measured transaction input: ' + name)
    result = []
    for seed in selected['seeds']:
        buckets = defaultdict(list)
        for row in safe:
            require(row['source_mode'] == 'production-real', 'safe vector has wrong source mode')
            for setup, probe in conditions(row):
                buckets[(row['workload'], row['binding'], setup, probe, row.get('genesis_variant', ''))].append(row['id'])
        for workload, binding, setup, probe, genesis_variant in sorted(buckets):
            ids = sorted(buckets[(workload, binding, setup, probe, genesis_variant)])
            for start in range(0, len(ids), CHUNK):
                result.append(dict(id=f'science-seed-{seed}-group-{len(result):04}',
                                   seed=seed, workload=workload, binding=binding,
                                   setup=setup, probe=probe, vector_ids=ids[start:start+CHUNK],
                                   **({'genesis_variant': genesis_variant} if genesis_variant else {})))
    require(result, 'empty scientific execution schedule')
    return result


def prepare_config(selected, build_directory, mutants):
    return dict(schema=SCHEMA, selected=selected, schedule=schedule(selected),
                build_sha256=sha(Path(build_directory)/'build.json'),
                mutant_build_sha256=sha(Path(mutants)/'build.json'),
                runner_config=RUNNER_CONFIG,
                scope='all frozen production vectors and fixed conditions; unsafe controls use real source mutations')


def _artifacts(batch, item):
    artifacts = request_artifacts(Path(batch)/'build', item['workload'], item['binding'])
    return artifacts


def execute(batch, output, jobs, selected, source_inventory, counterfactual, directed, *, resume=False):
    batch, output = Path(batch).resolve(), Path(output).resolve()
    build, mutants = batch/'build', batch/'counterfactual-build'
    check_build(build)
    configuration = prepare_config(selected, build, mutants)
    if output.exists():
        require(resume and (output/'seal.json').is_file(),
                'incomplete science attempt requires a fresh E04 batch')
        saved = json.loads((output/'config.json').read_text())
        require(all(saved.get(key) == value for key, value in configuration.items()),
                'science resume differs from frozen configuration')
        return
    output.mkdir(parents=True)
    budget = host_budget(jobs)
    configuration['worker_budget'] = budget
    write(output/'config.json', configuration)
    tasks = []
    for index, item in enumerate(configuration['schedule']):
        name = item['id']
        artifacts = _artifacts(batch, item)
        req = request(selected, item['vector_ids'], output.name, item['seed'], artifacts,
                      RUNNER_CONFIG, item['setup'], item['probe'])
        write(output/(name+'.request.json'), req)
        driver = build/'artifacts/driver'
        tasks.append((name, output, driver, budget['cpus'][index % budget['workers']]))
    started = time.monotonic()
    with exclusive():
        from domain_execution import run_lanes
        execution=run_lanes(tasks,[t[3] for t in tasks],lambda i,t,c:worker(t))
        write(output/'lane-execution.json',execution)
        require(execution['outcome']=='finished','E04 science worker failure retained')
        results=[r['value'] for r in execution['results']]
    write(output/'execution.json', results)
    require(all(row['outcome'][0] == 0 and row['outcome'][2] == 'finished' for row in results),
            'scientific production driver failed; preserve this batch')
    report = verify(batch, output, selected, source_inventory,
                    sealed=False, counterfactual=counterfactual, directed=directed)
    report['elapsed_seconds'] = time.monotonic() - started
    write(output/'report.json', report)
    write(output/'seal.json', inventory(output, 'seal.json'))


def verify(batch, output, selected, source_inventory, *, sealed=True, counterfactual=None, directed=None):
    """Offline recomputation; all paths in requests are compared by byte identity."""
    batch, output = Path(batch), Path(output)
    if not (output/'config.json').is_file():
        return dict(schema=SCHEMA, status='INCOMPLETE', cases={case: [] for case in CASES},
                    missing=['scientific production matrix has not run'])
    if sealed:
        require(json.loads((output/'seal.json').read_text()) == inventory(output, 'seal.json'),
                'scientific raw/request/result bundle changed')
    config = json.loads((output/'config.json').read_text())
    expected = prepare_config(selected, batch/'build', batch/'counterfactual-build')
    require(all(config.get(key) == value for key, value in expected.items())
            and config.get('worker_budget', {}).get('workers', 0) > 0,
            'scientific schedule/build/plan changed')
    items = expected['schedule']
    require({p.name.removesuffix('.request.json') for p in output.glob('*.request.json')}
            == {item['id'] for item in items}, 'scientific requests omitted or added')
    results = json.loads((output/'execution.json').read_text())
    require([row['name'] for row in results] == [item['id'] for item in items],
            'scientific execution result schedule changed')
    require(all(row['outcome'][0] == 0 and row['outcome'][2] == 'finished' for row in results),
            'scientific driver did not finish')
    per_case = {case: set() for case in CASES}
    per_vector = defaultdict(dict)
    misses, samples = [], 0
    if source_inventory.get('closure_status') != 'PASS':
        misses.append(dict(reason='implementation PATH inventory did not close'))
    for item in items:
        name = item['id']
        req_bytes = (output/(name+'.request.json')).read_bytes()
        req = json.loads(req_bytes)
        expected_req = request(selected, item['vector_ids'], output.name, item['seed'],
                               _artifacts(batch, item), RUNNER_CONFIG, item['setup'], item['probe'])
        require(artifact_identity(req['artifacts']) == artifact_identity(expected_req['artifacts']),
                'scientific request used a different kernel/BPA/security module')
        expected_req['artifacts'] = req['artifacts']
        require(req == expected_req, 'scientific request changed frozen inputs')
        with gzip.open(output/(name+'.jsonl.gz'), 'rb') as stream:
            raw_bytes = stream.read()
        records = [json.loads(line) for line in raw_bytes.splitlines()]
        require(records[0]['source_mode'] == 'production-real'
                and records[0]['capabilities']['mutations'] == []
                and records[0]['static_validation'] == 'full'
                and records[0]['seed_deployment']['kernel_sha256'] == req['artifacts']['kernel']['sha256']
                and records[0]['seed_deployment']['bpa_sha256'] == req['artifacts']['guest_bpa']['sha256'],
                'scientific run was not the unmutated production deployment')
        oracle = verify_oracle(records, req, selected, source_inventory,
                               raw_bytes=raw_bytes, request_bytes=req_bytes,
                               build_options=json.loads((batch/'build/artifacts/manifest.json').read_text())['options'])
        require(oracle['status'] == 'PASS' and oracle['cases']['E04-PATH']['status'] == 'PASS',
                'scientific request failed independent source and PATH verification')
        require(len(oracle['requirements']) == len(item['vector_ids']), 'oracle omitted a frozen vector')
        for row, vector_id, raw in zip(oracle['requirements'], item['vector_ids'], records[1:-1]):
            require(row['id'] == vector_id, 'oracle changed vector order')
            key = (item['seed'], vector_id)
            condition = (item['setup'], item['probe'])
            require(condition not in per_vector[key], 'duplicate scientific condition')
            if row['status'] != 'PASS' or (item['probe'] == 'trace' and row['unverified_targets']):
                misses.append(dict(seed=item['seed'], id=vector_id,
                                   condition=item['setup'] + '/' + item['probe'],
                                   reason=row.get('reason', 'unverified frozen targets: '+str(row.get('unverified_targets')))))
                continue
            per_vector[key][condition] = row['semantic_digests']
            for case in row['case_ids']:
                per_case[case].update(set(row['covered']) & set(selected['case_targets'][case]))
            if item['setup'] == 'cache-replay':
                definition = next(row for row in selected['vectors'] if row['id'] == vector_id)
                verify_cache_boundary(raw, definition)
            samples += 1
    interaction_covered = 0
    for seed in selected['seeds']:
        for vector in selected['vectors']:
            if vector['mutation'] is not None:
                continue
            observed = per_vector[(seed, vector['id'])]
            expected_conditions = conditions(vector)
            if set(observed) != set(expected_conditions):
                misses.append(dict(seed=seed, id=vector['id'], reason='missing scientific condition'))
                continue
            if len({tuple(values) for values in observed.values()}) != 1:
                misses.append(dict(seed=seed, id=vector['id'], reason='fresh/snapshot/probe semantic mismatch'))
        cache_groups = defaultdict(list)
        for vector in selected['vectors']:
            if vector['mutation'] is None and vector.get('comparison_group'):
                cache_groups[vector['comparison_group']].append(vector)
        for name, vectors in cache_groups.items():
            measured = []
            for vector in vectors:
                values = per_vector[(seed, vector['id'])].get(('cache-replay', 'trace'))
                if values:
                    measured.append(tuple(values))
            complete = len(measured) == 4 and len(set(measured)) == 1
            if not complete:
                misses.append(dict(seed=seed, group=name,
                                   reason='cold/warm/partial/evicted measured semantics differ or are missing'))
            elif name.startswith('interaction/'):
                interaction_covered += 4
    if counterfactual is not None and counterfactual['status'] == 'PASS':
        verified_mutations(counterfactual)
        for vector in unsafe_bindings(selected).values():
            for case in vector['case_ids']:
                per_case[case].update(vector['path_targets'])
    elif any(vector['mutation'] is not None for vector in selected['vectors']):
        misses.append(dict(reason='four real three-seed source mutations were not independently verified'))
    if directed is not None and directed['status'] == 'PASS':
        require(EXTERNAL_TARGETS['E04-EFFECT'] <= set(directed['targets']),
                'directed physical Effect proof target list changed')
        per_case['E04-EFFECT'].update(set(directed['targets']) & EXTERNAL_TARGETS['E04-EFFECT'])
    else:
        misses.append(dict(reason='same-source directed physical Effect tests were not independently verified'))
    for case, targets in selected['case_targets'].items():
        if case == 'E04-PATH':
            continue
        absent = sorted(set(targets) - per_case[case] - EXTERNAL_TARGETS.get(case, set()))
        if absent:
            misses.append(dict(case=case, reason='frozen coverage targets unobserved', targets=absent))
    interaction_required = 40 * len(selected['seeds'])
    require(sum(1 for row in selected['vectors'] if row.get('interaction') is not None)
            == 40, 'scientific history/cache interaction denominator changed')
    interactions = dict(status='PASS' if interaction_covered == interaction_required else 'INCOMPLETE',
                        covered=interaction_covered, required=interaction_required,
                        scope='five failure/recovery histories, four cache interventions, two bindings, every seed')
    report = dict(schema=SCHEMA, status='PASS' if not misses else 'INCOMPLETE',
                  samples=samples, groups=len(items), seeds=selected['seeds'],
                  cases={case: sorted(targets) for case, targets in per_case.items()}, missing=misses,
                  interactions=interactions,
                  scope='production vector matrix; external host and causal proofs remain separate closeout gates')
    if sealed:
        saved = json.loads((output/'report.json').read_text())
        require(all(saved.get(key) == value for key, value in report.items()),
                'saved scientific verdict differs from raw recomputation')
    return report
