#!/usr/bin/env python3
"""Native frozen-runtime admission regression using an already accepted smoke survey.

No builds or performance claims. Both backends must come from this clean commit.
All launches hold the shared performance lease and retain commands and evidence.
"""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts'), str(ROOT / 'experiments/support/runner')]
from execution_protocol import execution_environment, probe_capabilities
from performance_host import check_snapshot, exclusive, snapshot, topology
from process_timing import run_process
from performance.quick_perf_build import build_sources
from performance.quick_perf_driver import check_unobserved_sequence
from runtime_manifest import bind_manifest, runtime_environment, select_runtime, validate_runtime, verify_manifest
from t6_build import source_files
from t6_scan import encoded, require
from workload_protocol import comparable, validate_sequence


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, value):
    Path(path).write_bytes(encoded(value))


def read(path):
    return json.loads(Path(path).read_bytes())


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def all_receipts(value):
    # Include deployment, which workload_protocol.comparable intentionally omits.
    fields = ('transaction_id', 'status', 'raw_status', 'returned_hex', 'events', 'failure',
              'changed_objects', 'created_objects', 'deleted_objects', 'gas_consumed',
              'native_instructions', 'cross_domain_calls')
    return [{key: row['receipt'][key] for key in fields} for row in value['transactions']]


def malformed_manifests(manifest):
    """Return raw native inputs; never pass these through the Python validator."""
    def changed(path, value):
        result = deepcopy(manifest)
        target = result
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return encoded(result)

    result = {
        'stale-execution-identity': (changed(('execution_identity',), '0' * 64), 'execution rules differ'),
        'malformed-json': (b'{"schema_version": 1,', 'node configuration:'),
        'invalid-schema': (changed(('schema_version',), 2), 'unsupported frozen runtime manifest schema'),
        'boolean-schema': (changed(('schema_version',), True), 'invalid type'),
        'invalid-workers': (changed(('effective', 'chain', 'scheduler', 'workers'), 0), 'invalid scheduler capacity'),
        'invalid-cache': (changed(('effective', 'chain', 'cache', 'domain_template_entries'), 129), 'invalid Chain cache capacity'),
        'unknown-runtime-field': (changed(('effective', 'chain', 'cache', 'unregistered'), 0), 'unknown field'),
    }
    missing = deepcopy(manifest)
    del missing['effective']['chain']['scheduler']['workers']
    result['missing-runtime-field'] = (encoded(missing), 'missing field')
    unversioned = deepcopy(manifest)
    del unversioned['schema_version']
    result['missing-schema'] = (encoded(unversioned), 'missing field')
    duplicate = deepcopy(manifest)
    scheduler = duplicate['effective']['chain']['scheduler']
    duplicate['effective']['chain']['scheduler'] = '__DUPLICATE_SCHEDULER__'
    scheduler_text = json.dumps(scheduler)[:-1] + ', "workers": ' + json.dumps(scheduler['workers']) + '}'
    payload = json.dumps(duplicate)
    require(payload.count('"__DUPLICATE_SCHEDULER__"') == 1, 'ambiguous duplicate-field fixture')
    result['duplicate-runtime-field'] = (payload.replace('"__DUPLICATE_SCHEDULER__"', scheduler_text).encode(), 'duplicate field')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--survey', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    require(out.is_relative_to('/work'), 'acceptance output must be under /work')
    require(not git('status', '--porcelain'), 'commit the complete clean implementation before native acceptance')
    commit = git('rev-parse', 'HEAD')
    inventory = source_files(ROOT)
    build_identity = hashlib.sha256(encoded(build_sources(ROOT))).hexdigest()
    out.mkdir(parents=True, exist_ok=False)
    write(out / 'source-files.json', inventory)
    record = dict(status='RUNNING', schema='txplane.eng003.startup-regression.v1', source_commit=commit,
                  source_files_sha256=sha(out / 'source-files.json'), script_sha256=sha(__file__),
                  scope='native admission and exact-oracle regression; no performance claim', backends={}, cases=[])
    write(out / 'summary.json', record)
    immutable = {str(ROOT / name): digest for name, digest in inventory.items()}
    try:
        with exclusive():
            for backend in ('software-mmu', 'host-mmu'):
                survey = args.survey.resolve() / backend
                report_path = survey / 'summary.json'
                report = read(report_path)
                require(report['status'] == 'PASS' and report['memory_backend'] == backend, 'survey is not PASS for ' + backend)
                require(report['source_commit'] == commit and not report['source_status']
                        and not report['source_changed_during_measurement']
                        and report['build_source_identity'] == build_identity,
                        'survey is not bound to the clean current source: ' + backend)
                cpu = report['cpu']
                require(type(cpu) is int and cpu in os.sched_getaffinity(0), 'survey CPU unavailable')
                topo = topology(cpu)
                base = out / backend
                base.mkdir()
                write(base / 'topology.json', topo)
                driver_source = Path(report['timing_build']['path'])
                require(sha(driver_source) == report['timing_build']['driver_sha256'], 'survey driver changed')
                driver = base / 'driver'
                shutil.copy2(driver_source, driver)
                driver_hash = sha(driver)
                actual_capabilities = probe_capabilities(driver, 'workload', instrumented=False, memory_backend=backend)
                require(actual_capabilities == report['timing_build']['capabilities']['workload'], 'driver capability evidence differs')
                write(base / 'capabilities.json', actual_capabilities)
                manifest_source = survey / report['configuration_manifest']
                manifest = base / 'runtime.json'
                manifest.write_bytes(manifest_source.read_bytes())
                binding = select_runtime(bind_manifest(manifest, expected_identity=report['execution_config_identity']), actual_capabilities)
                sample = survey / 'raw/minimal/repeat-01'
                request_source, expected_source = sample / 'request.json', sample / 'sequence.json'
                request_bytes = request_source.read_bytes()
                request_value, expected = json.loads(request_bytes), read(expected_source)
                require(expected['driver_sha256'] == driver_hash, 'smoke oracle is from another driver')
                validate_runtime(expected, select_runtime(bind_manifest(manifest_source), actual_capabilities))
                check_unobserved_sequence(expected)
                validate_sequence(expected, request_value, driver_hash)
                shim_dir = base / 'no-python'
                shim_dir.mkdir()
                shim_log = base / 'python-invocations.log'
                shim = shim_dir / 'python3'
                shim.write_text('#!/bin/sh\nprintf "python-called\\n" >> ' + shlex.quote(str(shim_log)) + '\nexit 97\n')
                shim.chmod(0o755)
                environment = runtime_environment(binding)
                environment['PATH'] = str(shim_dir) + os.pathsep + environment['PATH']
                inputs = [report_path, driver_source, manifest_source, request_source, expected_source, driver, manifest, shim]
                immutable.update({str(path): sha(path) for path in inputs})
                record['backends'][backend] = dict(cpu=cpu, driver_sha256=driver_hash, binding=binding,
                    inputs={str(path): sha(path) for path in inputs})

                def run(name, selected, *, success=False, rejection=None, python_control=False):
                    folder = base / name
                    folder.mkdir()
                    request = folder / 'request.json'
                    request.write_bytes(request_bytes)
                    result_path = folder / 'sequence.json'
                    command = ['taskset', '--cpu-list', str(cpu), str(driver), '--workload-sequence', str(request), str(result_path)]
                    write(folder / 'command.json', dict(argv=command, driver_sha256=driver_hash,
                        request_sha256=sha(request), environment={k: v for k, v in selected.items() if k.startswith('TXPLANE_') or k == 'PATH'}))
                    before = snapshot(cpu)
                    check_snapshot(topo, before)
                    prior_calls = shim_log.read_text().splitlines() if shim_log.exists() else []
                    with (folder / 'stdout.log').open('w') as stdout, (folder / 'stderr.log').open('w') as stderr:
                        result = run_process(command, cwd=ROOT, env=selected, stdout=stdout, stderr=stderr, timeout=30)
                    after = snapshot(cpu)
                    check_snapshot(topo, after)
                    calls = shim_log.read_text().splitlines() if shim_log.exists() else []
                    row = dict(backend=backend, case=name, exit_code=result.returncode,
                        process_elapsed_ns=result.process_elapsed_ns, wait_method=result.wait_method,
                        request_sha256=sha(request), python_calls=len(calls) - len(prior_calls),
                        stdout_sha256=sha(folder / 'stdout.log'), stderr_sha256=sha(folder / 'stderr.log'))
                    write(folder / 'host.json', dict(before=before, after=after))
                    if success:
                        require(result.returncode == 0 and result_path.is_file(), 'valid frozen run failed')
                        value = read(result_path)
                        validate_runtime(value, binding)
                        validate_sequence(value, request_value, driver_hash)
                        check_unobserved_sequence(value)
                        require(comparable(value) == comparable(expected) and all_receipts(value) == all_receipts(expected),
                                'business/state/Gas/instructions differ, including deployment')
                        row.update(oracle='PASS', receipts=len(value['transactions']), result_sha256=sha(result_path))
                    else:
                        require(result.returncode != 0, 'native unexpectedly accepted ' + name)
                        if rejection is not None:
                            require(not result_path.exists(), 'rejection published sequence output: ' + name)
                            require(rejection in (folder / 'stderr.log').read_text(), 'wrong rejection reason: ' + name)
                    require(row['python_calls'] == (1 if python_control else 0), 'unexpected Python resolver use: ' + name)
                    row['status'] = 'PASS'
                    record['cases'].append(row)
                    write(out / 'summary.json', record)
                    print(backend, name, 'PASS', flush=True)

                run('valid-frozen-no-python', environment, success=True)
                direct = dict(environment)
                direct.pop('TXPLANE_RUNTIME_MANIFEST_SHA256')
                run('path-only', direct, rejection='provided together')
                direct = dict(environment)
                direct.pop('TXPLANE_RUNTIME_MANIFEST')
                run('hash-only', direct, rejection='provided together')
                run('wrong-sha', environment | {'TXPLANE_RUNTIME_MANIFEST_SHA256': '0' * 64}, rejection='SHA256 mismatch')
                run('unrelated-override', environment | {'TXPLANE_UNREGISTERED_OVERRIDE': '1'}, rejection='unrecorded execution environment override')
                for name, (payload, rejection) in malformed_manifests(read(manifest)).items():
                    path = base / (name + '-manifest.json')
                    path.write_bytes(payload)
                    immutable[str(path)] = sha(path)
                    run(name, environment | {'TXPLANE_RUNTIME_MANIFEST': str(path), 'TXPLANE_RUNTIME_MANIFEST_SHA256': sha(path)}, rejection=rejection)
                # Positive control for the interception: the compatibility path
                # really attempts Python when no frozen input was supplied.
                legacy = dict(environment)
                legacy.pop('TXPLANE_RUNTIME_MANIFEST')
                legacy.pop('TXPLANE_RUNTIME_MANIFEST_SHA256')
                run('legacy-python-interception-control', legacy, python_control=True)
                verify_manifest(binding)
            require(git('rev-parse', 'HEAD') == commit and not git('status', '--porcelain')
                    and source_files(ROOT) == inventory, 'source changed during native acceptance')
            require(all(sha(path) == digest for path, digest in immutable.items()), 'input changed during native acceptance')
        record.update(status='PASS', total_cases=len(record['cases']), inputs_unchanged=True)
        write(out / 'summary.json', record)
        return 0
    except BaseException as error:
        record.update(status='FAIL', error=repr(error))
        write(out / 'summary.json', record)
        raise


if __name__ == '__main__':
    sys.exit(main())
