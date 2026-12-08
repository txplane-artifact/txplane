#!/usr/bin/env python3
"""Compare complete quick-perf revisions, retaining each side's Kernel/Guest/Host.

Requires PASS preflights. Alternating paired fresh-process blocks, unchanged
quick-perf cold/warmup/steady semantics. Not the formal G3 100-steady protocol.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
spec = importlib.util.spec_from_file_location('quick_perf_revision', ROOT / 'scripts/quick-perf.py')
quick = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quick)
from performance_host import exclusive, snapshot, topology, check_snapshot
from runtime_manifest import (prepare_comparison_runtime, runtime_environment, validate_runtime,
                              verify_manifest, process_record)
from process_timing import run_process
from performance.quick_perf_driver import check_unobserved_sequence, check_quiet_timing_output
from workload_protocol import validate_sequence as validate_workload
from measurement import validate_sequence as validate_t6
from t6_build import source_files
from t6_scan import encoded


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')


def shared_baseline_guest(a, b):
    """Explicitly freeze Guest code while preserving B's bound Kernel.

    Verify the original requests differ only by declared artifact references,
    then verify the substituted request with no Guest difference allowance.
    A new candidate execution must still prove the complete baseline oracle.
    """
    left, right = json.loads(a), json.loads(b)
    declarations = {}
    for kind in ('bpa', 'module'):
        x = left['bpa_sha256'] if kind == 'bpa' else (left.get('module_input') or {}).get('sha256')
        y = right['bpa_sha256'] if kind == 'bpa' else (right.get('module_input') or {}).get('sha256')
        if x != y:
            declarations[kind] = [dict(baseline_sha256=x, candidate_sha256=y,
                reason='explicit baseline Guest reuse; original candidate build retained in PASS source survey')]
    assert_eng003_inputs(a, b, declarations)
    right['bpa'], right['bpa_sha256'] = left['bpa'], left['bpa_sha256']
    if isinstance(left.get('module_input'), dict):
        right['module_input']['path'] = left['module_input']['path']
        right['module_input']['sha256'] = left['module_input']['sha256']
    # The producer hashes the exact request bytes; the protocol validator
    # uses the shared canonical encoding, including whitespace and newline.
    payload = encoded(right)
    assert_eng003_inputs(a, payload)
    return payload, declarations


def validate_summaries(b, c):
    """Require measured, source-stable preflights with matching production settings."""
    assert b['status'] == c['status'] == 'PASS', 'both preflights must be measured PASS surveys'
    assert not b['source_changed_during_measurement'] and not c['source_changed_during_measurement']
    ids = [row['id'] for row in b['cases']]
    assert ids and ids == [row['id'] for row in c['cases']], 'missing or different cases'
    available = [row['id'] for row in quick.cases(include_scaling=True)]
    assert ids == [cid for cid in available if cid in ids], 'unknown, duplicate or reordered cases'
    for key in ('sampling', 'memory_backend', 'interpreter_loop', 'cpu_conditioning'):
        assert b.get(key) == c.get(key), key
    from execution_protocol import formal_loops
    backend = b['memory_backend']
    assert backend in ('software-mmu', 'host-mmu'), 'unsupported revision backend'
    assert b['interpreter_loop'] in formal_loops(backend), 'unsupported backend/loop'
    assert b['interpreter_loop'] != 'reference-with-step', 'progress loop is not a timing loop'
    assert b['timing_build']['host_build'] == c['timing_build']['host_build']
    assert b['timing_build']['resolved_features'] == c['timing_build']['resolved_features']
    return backend, len(ids), ids


def run(args):
    comparison_started = time.monotonic()
    roots = dict(A=args.baseline.resolve(), B=args.candidate.resolve())
    reports = {k: json.loads((p/'summary.json').read_text()) for k,p in roots.items()}
    b,c = reports['A'],reports['B']
    assert args.blocks >= 2 and args.blocks % 2 == 0
    validate_summaries(b, c)
    eng003 = getattr(args, 'eng003', False)
    shared_guest = getattr(args, 'shared_guest', None)
    assert not shared_guest or eng003, 'shared Guest requires ENG-003 mode'
    declaration_path = getattr(args, 'artifact_differences', None)
    declarations = json.loads(declaration_path.read_text()) if declaration_path else {}
    assert not declarations or eng003, 'artifact declarations require ENG-003 mode'
    assert set(declarations) <= {'bpa', 'module'}, 'unknown artifact difference kind'
    if eng003:
        assert args.blocks == 10, 'ENG-003 requires 10 AB/BA blocks'
        assert args.candidate_driver is None, 'ENG-003 requires the recorded clean timing binary'
        assert [v['id'] for v in c['cases']] == [v['id'] for v in quick.cases()], 'ENG-003 requires all 26 cases'
        assert b['memory_backend'] in ('software-mmu', 'host-mmu')
        # The pre-ENG-003 baseline has no generated manifest. Require a frozen
        # audited one tied to its commit, rather than silently assuming budgets.
        rule_manifests = []; configuration_manifests = {}
        spec = importlib.util.spec_from_file_location('kernel_configuration', ROOT/'scripts/acceptance/check-kernel-config.py')
        kernel_configuration = importlib.util.module_from_spec(spec); spec.loader.exec_module(kernel_configuration)
        for label, report in reports.items():
            external = getattr(args, 'baseline_config', None) if label == 'A' else None
            manifest_path = external or roots[label] / report['configuration_manifest']
            manifest = json.loads(manifest_path.read_text())
            if external:
                assert manifest['source_commit'] == report['source_commit'], 'baseline rule manifest commit differs'
            else:
                assert manifest['execution_identity'] == report['execution_config_identity']
            from txplane_config import digest
            assert digest(manifest['projections']['abi']) == manifest['execution_identity'], 'invalid execution identity'
            rule_manifests.append(manifest['projections']['abi'])
            configuration_manifests[label] = manifest
        assert rule_manifests[0] == rule_manifests[1], 'ENG-003 execution budgets/layout/formats differ'
    else:
        assert b['memory_backend'] in ('software-mmu', 'host-mmu'), 'unsupported revision backend'
    assert b['timing_build']['host_build'] == c['timing_build']['host_build']
    assert b['timing_build']['resolved_features'] == c['timing_build']['resolved_features']
    assert args.cpu in os.sched_getaffinity(0)
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    frozen_sources = source_files(ROOT)
    write(out/'source-files.json', frozen_sources)
    binaries={}; expected={};requests={}; substitutions={}; native_layout={}
    for label,report in reports.items():
        source=Path(report['timing_build']['path'])
        assert sha(source)==report['timing_build']['driver_sha256']
        if label=='B' and args.candidate_driver is not None:
            source=args.candidate_driver.resolve()
        binary=out/('binary-'+label);shutil.copy2(source,binary);binaries[label]=binary
        native_layout[label] = quick.driver_layout(binary, report['timing_build'],
            explicit_override=label == 'B' and args.candidate_driver is not None)
        for case in report['cases']:
            folder=roots[label]/'raw'/case['id']/'repeat-01'
            requests[label,case['id']]=(folder/'request.json').read_bytes()
            from txplane_config.integration import require_clean_kernel
            require_clean_kernel(json.loads(requests[label,case['id']])['kernel'])
            if eng003 and not (label == 'A' and getattr(args, 'baseline_config', None)):
                kernel_configuration.check(json.loads(requests[label,case['id']])['kernel'], configuration_manifests[label])
            expected[label,case['id']]=quick.comparable_business(case,json.loads((folder/'sequence.json').read_text()))
    # Only artifact identities and run labels may differ; workload, resource
    # limits, genesis, payload and execution configuration must remain equal.
    for case in c['cases']:
        if eng003:
            if shared_guest:
                cid = case['id']
                original = requests['B', cid]
                requests['B', cid], differences = shared_baseline_guest(requests['A', cid], original)
                substitutions[cid] = dict(original_request_sha256=hashlib.sha256(original).hexdigest(),
                    shared_request_sha256=hashlib.sha256(requests['B', cid]).hexdigest(), artifacts=differences)
                expected['B', cid] = expected['A', cid]
            assert_eng003_inputs(requests['A', case['id']], requests['B', case['id']], declarations)
            assert expected['A', case['id']] == expected['B', case['id']], (case['id'], 'business oracle differs')
        logical=[]
        for label in 'AB':
            request=json.loads(requests[label,case['id']])
            for artifact in ('bpa','kernel'):
                assert sha(request[artifact])==request[artifact+'_sha256']
            module=request.get('module_input')
            if isinstance(module,dict):
                assert sha(module['path'])==module['sha256']
                module['path']=Path(module['path']).name
                module.pop('sha256')
            for key in ('bpa','bpa_sha256','kernel','kernel_sha256','sequence_id'):
                request.pop(key,None)
            request['execution'].pop('logical_sequence_id',None)
            logical.append(request)
        assert logical[0]==logical[1],(case['id'],'logical workload differs')
    protocol=dict(A=args.baseline_label,B=args.candidate_label,
        diagnostic_host_override=None if args.candidate_driver is None else str(args.candidate_driver.resolve()),
        script_sha256=sha(__file__),cpu=args.cpu,blocks=args.blocks,order='AB even blocks / BA odd blocks, rotate cases',
        sampling=b['sampling'],backend=b['memory_backend'],loop=b['interpreter_loop'],
        inputs=('explicit shared baseline Guest, each side retains its own Kernel; new exact-oracle preflight'
                if shared_guest else 'each revision replays its own frozen preflight request; no baseline Kernel substitution'),
        input_equivalence='exact equality except Kernel/BPA/module artifact identity and sequence labels; all artifact hashes checked',
        oracle='each timed result must match its own PASS preflight business/state/Gas/instruction evidence',
        source_summaries={k:{'path':str(roots[k]/'summary.json'),'sha256':sha(roots[k]/'summary.json'),
            'commit':v['source_commit'],'build_source_identity':v['build_source_identity']} for k,v in reports.items()},
        binaries={k:sha(v) for k,v in binaries.items()},
        native_link_layout=native_layout,
        artifact_differences=declarations,
        shared_guest=shared_guest, guest_substitutions=substitutions,
        execution_rules=rule_manifests[0] if eng003 else None,
        bootstrap=dict(replicates=10000,seed=0,unit='paired process block'),
        caveat='pointwise 95% intervals, no simultaneous coverage or tail-latency claim')
    request_path=out/'request.json';result_path=out/'sequence.json';active=out/'driver'
    records=[]
    with exclusive():
        runtime_bindings, runtime_preparation = prepare_comparison_runtime(reports, roots, binaries, out,
            backend=b['memory_backend'], baseline_config=getattr(args, 'baseline_config', None),
            capability_overrides=('B',) if args.candidate_driver is not None else ())
        runtime_environments = {label: runtime_environment(binding) for label, binding in runtime_bindings.items()}
        protocol.update(runtime_configuration=runtime_bindings, runtime_preparation=runtime_preparation,
            process_timing={'metric': 'process_ms', 'clock': 'monotonic launch-to-observed-exit',
                'deadline': '180s; kill and reap on timeout',
                'preparation': 'separate per-process preparation span and once-per-run runtime preparation',
                'legacy_outer_metric': 'host.after.unix_ns - host.before.unix_ns remains an outer diagnostic span'})
        write(out/'protocol.json',protocol)
        topo=topology(args.cpu);write(out/'environment.json',dict(topology=topo,before=snapshot(args.cpu)))
        if shared_guest:
            # Untimed acceptance precedes every paired timing block. Rebuilt
            # Guest survey results cannot serve as the substituted oracle.
            for case in c['cases']:
                cid = case['id']; mode = 't6' if case['batch'] == 't6' else 'workload'
                sample = out/'shared-guest-preflight'/cid; sample.mkdir(parents=True)
                request_path = sample/'request.json'; result_path = sample/'sequence.json'
                request_path.write_bytes(requests['B', cid]); request = json.loads(requests['B', cid])
                argv = ['taskset', '--cpu-list', str(args.cpu), str(binaries['B']),
                        f'--{mode}-sequence', str(request_path), str(result_path)]
                with (sample/'stdout.log').open('w') as stdout, (sample/'stderr.log').open('w') as stderr:
                    proc = run_process(argv, cwd=ROOT, env=runtime_environments['B'],
                                       stdout=stdout, stderr=stderr, timeout=180)
                write(sample/'command.json', dict(argv=argv, exit_status=proc.returncode,
                    driver_sha256=protocol['binaries']['B'], request_sha256=sha(request_path),
                    runtime_configuration=runtime_bindings['B']))
                assert proc.returncode == 0, (cid, 'shared Guest preflight failed', proc.returncode)
                check_quiet_timing_output(sample)
                value = json.loads(result_path.read_text()); check_unobserved_sequence(value)
                validate_runtime(value, runtime_bindings['B'])
                if mode == 't6':
                    validate_t6(value, roles=['deploy']+['measure']*8,
                        driver_sha256=protocol['binaries']['B'], entry_id=request['entry_id'], request=request)
                else: validate_workload(value, request, protocol['binaries']['B'])
                assert quick.comparable_business(case, value) == expected['A', cid], (cid, 'shared Guest baseline oracle differs')
            write(out/'shared-guest-preflight'/'summary.json', dict(status='PASS', cases=len(c['cases']),
                oracle='exact baseline business/state/Gas/instructions', timing_acceptance=False))
            request_path=out/'request.json';result_path=out/'sequence.json'
        for block in range(args.blocks):
            count=len(c['cases']);offset=block%count
            for case in c['cases'][offset:]+c['cases'][:offset]:
                cid=case['id'];mode='t6' if case['batch']=='t6' else 'workload'
                for label in ('AB' if block%2==0 else 'BA'):
                    preparation_started_ns = time.monotonic_ns()
                    sample=out/'raw'/cid/f'block-{block+1:02}'/label;sample.mkdir(parents=True)
                    payload=requests[label,cid];request_path.write_bytes(payload);(sample/'request.json').write_bytes(payload)
                    request=json.loads(payload)
                    if active.is_symlink():active.unlink()
                    active.symlink_to(binaries[label])
                    before=snapshot(args.cpu);check_snapshot(topo,before)
                    argv=['taskset','--cpu-list',str(args.cpu),str(active),f'--{mode}-sequence',str(request_path),str(result_path)]
                    write(sample/'command.json',dict(argv=argv,revision=label,request_sha256=sha(request_path),driver_sha256=sha(binaries[label]),
                        runtime_configuration=runtime_bindings[label]))
                    with (sample/'stdout.log').open('w') as stdout,(sample/'stderr.log').open('w') as stderr:
                        proc=run_process(argv,cwd=ROOT,env=runtime_environments[label],stdout=stdout,stderr=stderr,timeout=180)
                    assert proc.returncode==0,(cid,block,label,proc.returncode)
                    after=snapshot(args.cpu);check_snapshot(topo,after)
                    result_path.replace(sample/'sequence.json');value=json.loads((sample/'sequence.json').read_text())
                    check_quiet_timing_output(sample)
                    check_unobserved_sequence(value)
                    validate_runtime(value, runtime_bindings[label])
                    if mode=='t6':validate_t6(value,roles=['deploy']+['measure']*8,driver_sha256=protocol['binaries'][label],entry_id=request['entry_id'],request=request)
                    else:validate_workload(value,request,protocol['binaries'][label])
                    assert quick.comparable_business(case,value)==expected[label,cid],(cid,block,label,'preflight semantic mismatch')
                    records.append(dict(case=cid,block=block,label=label,process_ms=proc.process_elapsed_ns / 1e6,
                        outer_ms=(after['unix_ns']-before['unix_ns']) / 1e6,**quick.sequence_statistics(value)))
                    write(sample/'host.json',dict(before=before,after=after,
                        process_timing=process_record(proc, preparation_started_ns=preparation_started_ns)))
                    write(out/'samples.json',records)
            print(f'block {block+1}/{args.blocks} complete',flush=True)
        write(out/'environment-after.json',snapshot(args.cpu))
        for binding in runtime_bindings.values(): verify_manifest(binding)
        for label, report in reports.items():
            assert quick.driver_layout(binaries[label], report['timing_build'],
                explicit_override=label == 'B' and args.candidate_driver is not None) == native_layout[label], 'native driver layout changed'
        assert source_files(ROOT) == frozen_sources, 'source changed during paired measurement'
    results=[]
    for case in c['cases']:
        indexed={(r['block'],r['label']):r for r in records if r['case']==case['id']}
        row=dict(case=case['id'],label=case['label'],group=case['group'],batch=case['batch'])
        metrics=['cold_ms','warm_ms','warm_tps','warm_instructions','warm_gas','process_ms','outer_ms']
        if case['batch']=='business':metrics+=['warm_transaction_ms','warm_transaction_tps']
        for metric in metrics:
            effects=[(indexed[i,'B'][metric]/indexed[i,'A'][metric]-1)*100 if indexed[i,'A'][metric] else 0.0 if indexed[i,'B'][metric]==0 else None for i in range(args.blocks)]
            if any(v is None for v in effects):
                row[metric]=dict(A_median=statistics.median(indexed[i,'A'][metric] for i in range(args.blocks)),B_median=statistics.median(indexed[i,'B'][metric] for i in range(args.blocks)),paired_percent=None,ci95_percent=None,block_percent=effects)
                continue
            rng=random.Random(0);boot=sorted(statistics.median(rng.choices(effects,k=args.blocks)) for _ in range(10000))
            row[metric]=dict(A_median=statistics.median(indexed[i,'A'][metric] for i in range(args.blocks)),
                B_median=statistics.median(indexed[i,'B'][metric] for i in range(args.blocks)),
                paired_percent=statistics.median(effects),ci95_percent=[boot[249],boot[9749]],block_percent=effects)
        results.append(row)
    regressions = [r['case'] for r in results if r['warm_ms']['paired_percent'] > 5
                   and r['warm_ms']['ci95_percent'][0] > 0] if eng003 else []
    write(out/'summary.json',dict(status='REGRESSION' if regressions else 'PASS',
        processes=len(records),results=results,protocol=protocol,blocking_regressions=regressions,
        comparison_elapsed_seconds=time.monotonic() - comparison_started))
    assert not regressions, ('ENG-003 warm service regression exceeds 5% with CI excluding zero', regressions)
    print('PASS',out/'summary.json',flush=True)


def assert_eng003_inputs(a, b, declarations=None):
    """Different Guest/module bytes require an exact, archived declaration.

    The caller additionally requires identical PASS business oracles. A declared
    hash pair never permits different workload bytes, budgets or execution options.
    """
    declarations = declarations or {}
    normalized = []
    for blob in (a, b):
        request = json.loads(blob)
        for artifact in ('bpa', 'kernel'):
            assert sha(request[artifact]) == request[artifact + '_sha256'], 'artifact bytes differ from binding'
            request.pop(artifact)
        request.pop('kernel_sha256')
        request.pop('sequence_id', None)
        request['execution'].pop('logical_sequence_id', None)
        module = request.get('module_input')
        if isinstance(module, dict):
            assert sha(module['path']) == module['sha256'], 'module bytes differ from binding'
            module.pop('path')
        normalized.append(request)
    for artifact in ('bpa', 'module'):
        pair = ([r['bpa_sha256'] for r in normalized] if artifact == 'bpa' else
                [r.get('module_input', {}).get('sha256') if r.get('module_input') else None for r in normalized])
        if pair[0] != pair[1]:
            assert all(pair), 'cannot add/remove a module through an artifact declaration'
            assert any(row.get('baseline_sha256') == pair[0] and row.get('candidate_sha256') == pair[1]
                       and isinstance(row.get('reason'), str) and row['reason'].strip()
                       for row in declarations.get(artifact, [])), 'undeclared ' + artifact + ' change'
            for request in normalized:
                if artifact == 'bpa': request['bpa_sha256'] = 'declared-pair'
                else: request['module_input']['sha256'] = 'declared-pair'
    assert normalized[0] == normalized[1], 'ENG-003 Guest artifacts, workload or execution budget differs'


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('baseline','candidate','output'):parser.add_argument(key,type=Path)
    parser.add_argument('--cpu',type=int,required=True)
    parser.add_argument('--blocks',type=int,default=12)
    parser.add_argument('--eng003',action='store_true')
    parser.add_argument('--artifact-differences',type=Path)
    parser.add_argument('--baseline-config',type=Path,
        help='ENG-003: audited baseline manifest with source_commit, schema_version, ABI and runtime projections, and effective Chain settings; ABI-only locks are insufficient')
    parser.add_argument('--shared-guest', choices=('baseline',))
    parser.add_argument('--candidate-driver',type=Path,
        help='DIAGNOSTIC ONLY: replace B Host while preserving its frozen Guest and oracle')
    parser.add_argument('--baseline-label',default='committed master complete build')
    parser.add_argument('--candidate-label',default='uncommitted workspace complete build')
    run(parser.parse_args())
