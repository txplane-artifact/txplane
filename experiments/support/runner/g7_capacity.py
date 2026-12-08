"""G7 P0 only: reuse component builds, real transaction driver and business oracle.

This gate does not grant T/F/P/H, performance or paper qualification.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile

from t6_scan import ROOT, encoded, read, require, sha
sys.path.insert(0, str(ROOT / 'scripts'))
from build_workspace import prepare_guest
from build_storage import tool_identity
from performance_host import exclusive, selected_cpu, snapshot, topology
from process_budget import run as supervised
from txplane_build_cache.components import Components, preflight, validate_environment
from e07_g7_oracle import BOUND_REQUEST, business_steps, verify_business_sequence, invocation_counts
from domain_oracle import observation, frames
from execution_protocol import execution_environment
from e07_g7_contract import CAPACITY
from e07_r06_contract import grant_calls, grant_capacity

RECIPE = 'g7-capacity-defined-writer-v4'
GUEST = 'contract-examples/txplane_execution_organization'
SELF = 'experiments/support/runner/g7_capacity.py'
ORACLES = tuple('experiments/support/runner/' + name for name in
    ('g7_capacity.py', 'e07_g7_oracle.py', 'e07_g7_contract.py', 'e07_r06_contract.py',
     'domain_oracle.py', 'e05_experiment.py', 't6_scan.py'))
FEATURES = ['software-mmu-only', 'foundation-e2e', 'workload-measurement']


def write(path, value):
    with path.open('xb') as stream:
        stream.write(encoded(value))


def digest(path):
    return sha(path.read_bytes())


def cases():
    grants = grant_capacity(CAPACITY)
    rows = [(f'scale-{n}', dict(calls=n)) for n in (1, 8, 64)]
    rows.append(('rw-max-32', dict(calls=32, semantic='rw', write_pages=1)))
    rows += [(f'object-{mode}-{size}', dict(calls=8, size=size, semantic=mode,
                write_pages=int(mode == 'rw'))) for mode in ('ro', 'rw')
             for size in (256, 4096, 65536) if (mode, size) != ('ro', 4096)]
    rows += [(f'depth-{depth}', dict(calls=3, depth=depth)) for depth in (2, 4)]
    rows += [(f'boundary-{n}', dict(calls=n)) for n in (15, 16, 63)]
    rows += [('reentry', dict(calls=2, depth=3)), ('frame-limit', dict(calls=64, scenario='frame-limit'))]
    rows += [(f'negative-{scenario}', dict(calls=1, scenario=scenario,
                semantic='rw' if scenario in ('user-fail', 'oog', 'fault') else 'ro',
                write_pages=int(scenario in ('user-fail', 'oog', 'fault'))))
             for scenario in ('user-fail', 'oog', 'fault', 'unauthorized', 'ro-write')]
    rows += [(f'grant-{n}', dict(calls=grant_calls(n), grant_boundary=n)) for n in (grants-1, grants)]
    rows += [('grant-limit', dict(calls=grant_calls(grants), grant_boundary=grants, scenario='grant-limit'))]
    rows += [('frame-reuse', dict(calls=64, scenario='frame-reuse')),
             ('grant-reuse', dict(calls=grant_calls(grants), grant_boundary=grants, scenario='grant-reuse'))]
    return rows


def build(directory, *, lease=None):
    validate_environment()
    directory.mkdir(parents=True, exist_ok=False)
    report = preflight(ROOT)
    write(directory / 'toolchains.json', report)
    context = Components(ROOT, report)
    inputs, commands = {}, []
    metadata = report['toolchains']['metadata']
    env = os.environ | dict(CARGO_NET_OFFLINE='true', RUSTUP_AUTO_INSTALL='0',
        GEN_CONTRACT_META_NO_INSTALL='1', GEN_CONTRACT_META_LOCKED='1', RISCV_TOOLCHAIN_MODE='check',
        GEN_CONTRACT_META_RUSTC=metadata['rustc']['path'], GEN_CONTRACT_META_CARGO=metadata['cargo']['path'],
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(ROOT / 'target/g7-capacity-compiler/metadata'),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(ROOT / 'target/g7-capacity-compiler/packer'))

    def command(argv, cwd=ROOT, overrides=None):
        from txplane_config.integration import build_environment
        argv = list(map(str, argv))
        log = directory / f'build-{len(commands):02}.log'
        with log.open('x') as stream:
            code, seconds, outcome = supervised(argv, cwd=cwd, env=build_environment(argv, env | (overrides or {}), prepare=True, cwd=cwd),
                stdout=stream, stderr=subprocess.STDOUT, timeout=1800)
        commands.append(dict(argv=argv, cwd=str(cwd), exit=code, outcome=outcome, seconds=seconds,
                             log=log.name))
        (directory / 'commands.json').write_bytes(encoded(commands))
        require(code == 0 and outcome == 'finished', f'build failed: {log}')

    def component(kind, manifests, options, outputs, producer, extra=()):
        extra = (*extra, SELF, "experiments/support/runner/build_workspace.py", "scripts/txplane_build_cache/",
                 "experiments/support/runner/build_storage.py", "experiments/support/runner/process_budget.py",
                 "experiments/support/runner/performance_host.py", "scripts/build_tools/check-build-toolchains.py")
        identity = context.identity(kind, manifests, options, extra)
        context.acquire(kind, manifests, options, outputs, producer, extra)
        inputs[kind] = dict(build_key=identity[0], inputs=identity[1])
        require(context.identity(kind, manifests, options, extra) == identity, 'build inputs changed')

    with exclusive(lease=lease):
        component('kernel-g7-capacity', ['kernel/Cargo.toml'], dict(suite=7, release=1),
            {'kernel.elf': directory / 'kernel.elf'},
            lambda: command(['make', '-C', ROOT / 'kernel', 'ABI_SUITE=7', 'FEATURES=',
                f'KERNEL_ELF={directory / "kernel.elf"}', 'all']),
            extra=('kernel/Makefile', 'kernel/scripts/', 'kernel/linker/'))

        def guest():
            workspace = prepare_guest(ROOT, ROOT / GUEST, directory / 'work')
            template = ROOT / 'contract-examples/txplane_foundation_acceptance/module_artifacts.mk'
            for member in ('g7_a', 'g7_b', 'g7_c'):
                module = workspace / 'modules' / member
                command(['make', '-f', template, f'PROJECT_NAME={member}', f'SDK_ROOT={ROOT}/sdk-and-tools',
                         f'MAKEFILE_DIR={module}/', 'CARGO_FLAGS=--offline --locked', 'artifacts'], cwd=module)
            pack = ROOT / 'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'
            command(['sh', pack, 'pack', *[x for m in ('g7_a', 'g7_b', 'g7_c')
                for x in ('--module', workspace / 'modules' / m)], '-o', directory / 'guest.bpa'])
            command(['sh', pack, 'verify', '-i', directory / 'guest.bpa'])
        component('g7-guest', [GUEST + '/Cargo.toml',
            'sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml',
            'sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml'],
            dict(suite=7, locked=True, offline=True, tools=tool_identity(report)),
            {'guest.bpa': directory / 'guest.bpa'}, guest,
            extra=(GUEST, 'contract-examples/txplane_foundation_acceptance/',
                   'sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh'))

        def host():
            from txplane_config.integration import build_environment
            messages = directory / 'cargo-messages.jsonl'
            argv = ['cargo', 'build', '--offline', '--locked', '--release', '-p', 'txplane-chain',
                    '--no-default-features', '--features', ','.join(FEATURES), '--bin',
                    'txplane-contract-runner', '--message-format=json-render-diagnostics']
            # The shared build lease protects Cargo's output until copied.
            log = directory / 'host-build.log'
            with messages.open('x') as out, log.open('x') as err:
                code, _, outcome = supervised(argv, cwd=ROOT, env=build_environment(argv, env | dict(
                    CARGO_PROFILE_RELEASE_LTO='true', CARGO_PROFILE_RELEASE_CODEGEN_UNITS='1'), prepare=True),
                    stdout=out, stderr=err, timeout=1800)
            require(code == 0 and outcome == 'finished', f'host build failed: {log}')
            executable = None
            for line in messages.read_text().splitlines():
                item = json.loads(line)
                if item.get('reason') == 'compiler-artifact' and item['target']['name'] == 'txplane-contract-runner':
                    executable = item.get('executable') or executable
            require(executable, 'missing Cargo executable evidence')
            shutil.copy2(executable, directory / 'driver')
        component('chain-g7-capacity-diagnostic', ['chain/txplane-chain/Cargo.toml'],
            dict(features=FEATURES, default_features=False, profile='release', lto=True, codegen_units=1),
            {name: directory / name for name in ('driver', 'cargo-messages.jsonl')}, host)
        for kind, entry in inputs.items():
            require(all(digest(ROOT / name) == value for name, value in entry['inputs']['files'].items()),
                    'source changed during build: ' + kind)
    source_files = {name: value for entry in inputs.values() for name, value in entry['inputs']['files'].items()}
    source_files.update({name: digest(ROOT / name) for name in ORACLES})
    source_files['txplane.toml'] = digest(ROOT / 'txplane.toml')
    with tarfile.open(directory / 'source.tar.gz', 'w:gz') as archive:
        for name, value in sorted(source_files.items()):
            require(digest(ROOT / name) == value, 'source changed before archival: ' + name)
            archive.add(ROOT / name, arcname=name, recursive=False)
    write(directory / 'source.json', inputs)
    (directory / 'source.patch').write_bytes(subprocess.check_output(['git', 'diff', '--binary', 'HEAD'], cwd=ROOT))
    write(directory / 'build.json', dict(schema=RECIPE, commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(), capacity=CAPACITY,
        artifacts={name: digest(directory / name) for name in
                   ('driver', 'kernel.elf', 'guest.bpa', 'source.json', 'source.patch', 'source.tar.gz', 'toolchains.json', 'cargo-messages.jsonl')},
        components=context.records, oracle_sources={name: source_files[name] for name in ORACLES}, qualification='diagnostic-only'))
    check_build(directory)


def check_build(directory):
    record = read(directory / 'build.json')
    require(record['schema'] == RECIPE and record['capacity'] == CAPACITY and
            record['qualification'] == 'diagnostic-only', 'wrong capacity build')
    require(all(digest(directory / n) == h for n, h in record['artifacts'].items()), 'build artifact changed')
    require(record['oracle_sources'] == {name: digest(ROOT / name) for name in ORACLES},
            'oracle source changed; replay with the archived source, do not reinterpret historical raw')
    resolved = {}
    for line in (directory / 'cargo-messages.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') == 'compiler-artifact' and item['target']['name'] in ('txplane_chain', 'riscv32_vm'):
            resolved[item['target']['name']] = set(item['features'])
    require(resolved.get('txplane_chain') == set(FEATURES) | {'software-mmu', 'riscv32-vm'} and
            resolved.get('riscv32_vm') == {'software-mmu-only', 'software-mmu', 'workload-measurement', 'test-support'},
            'unexpected resolved diagnostic features')
    return record


def request(name, params, build):
    return dict(schema=BOUND_REQUEST, sequence_id=name,
        bpa=dict(path=str(build / 'guest.bpa'), sha256=digest(build / 'guest.bpa')),
        kernel=dict(path=str(build / 'kernel.elf'), sha256=digest(build / 'kernel.elf')),
        semantic='ro', size=4096, calls=1, depth=2, write_pages=0, scenario='normal',
        warmup_transactions=0, measured_transactions=1, diagnostics=True, grant_boundary=0) | params


def verify_case(raw, req, build_record):
    verify_business_sequence(raw, req)
    require(raw['public_capacity'] == CAPACITY and raw['diagnostics_enabled'], 'missing capacity evidence')
    require(raw['request_sha256'] == sha(encoded(req)), 'request identity differs')
    for key, artifact in (('driver', 'driver'), ('kernel', 'kernel.elf'), ('bpa', 'guest.bpa')):
        require(raw[key + '_sha256'] == build_record['artifacts'][artifact], 'mixed build: ' + key)
    for row in raw['transactions'][1:]:
        if row['role'] == 'failure':
            if req['scenario'] == 'grant-limit':
                observed = observation(row['receipt'])
                history = frames(observed, physical_trap=True)
                catalog = observed['contract_artifact_ids']
                a = catalog.index(raw['member_artifact_ids']['g7_a'])
                b = catalog.index(raw['member_artifact_ids']['g7_b'])
                completed = grant_calls(req['grant_boundary'])
                require(history == [(0xffffffff, a, 4, 0)] + [(0, b, 2, 1)]*completed + [(0, b, 0, 2)],
                        'Grant overflow frame history or failure attribution differs')
                require(row['receipt']['failure']['source_contract_handle'] == b and
                        observed['formal_loop'] == 'reference-with-step-quiet' and
                        len(observed['user_execution']['views']) == completed + 1 and
                        len(observed['instruction_mix']['user_steps_by_view']) == completed + 1,
                        'Grant overflow reached target USER execution')
            continue
        diagnostic = row['diagnostics']
        calls, grants = invocation_counts(req, row['role'])
        require(diagnostic['frames'] == {'Ok': calls + 1} and
                diagnostic['grants'] == {'Ok': grants}, 'missing/extra frame or Grant')
        observed = observation(row['receipt'])
        require(observed['formal_loop'] == 'reference-with-step-quiet', 'wrong formal execution loop')
        history = frames(observed)
        catalog = observed['contract_artifact_ids']
        handles = {name: catalog.index(artifact) for name, artifact in raw['member_artifact_ids'].items()}
        entry = 2 if req['grant_boundary'] else int(req['semantic'] == 'rw')
        root_entry = 5 if req['grant_boundary'] and grants == 16 else 3 if req['grant_boundary'] == CAPACITY['grants'] - 1 else entry
        expected = [(0xffffffff, handles['g7_a'], root_entry, 1)]
        steps = business_steps(req, row['role'])
        for index in range(1, steps + 1):
            if req['depth'] == 2:
                parent = 0
                name = 'g7_c' if steps == 3 and index == 2 else 'g7_b'
            else:
                parent = index - 1
                name = 'g7_a' if req['depth'] == 3 and index == 2 else ('g7_b' if index % 2 else 'g7_c')
            child_entry = 3 if req['grant_boundary'] == CAPACITY['grants'] - 1 and index == calls else entry
            expected.append((parent, handles[name], child_entry, 1))
            if req['schema'] == BOUND_REQUEST and req['semantic'] == 'rw':
                expected.append((len(expected) - 1, handles['g7_a'], 6, 1))
        require(history == expected, 'frame ancestry, target, entry or retained history differs')
        # Cumulative sealed epochs for this one-object workload, not a generic peak metric.
        require(diagnostic['sealed_write_epochs'] == (2 * req['calls'] + 1 if req['semantic'] == 'rw' else 0),
                'write epoch history differs')


def run(build_dir, output, *, lease=None):
    record = check_build(build_dir)
    output.mkdir(parents=True, exist_ok=False)
    cpu = selected_cpu()
    write(output / 'plan.json', dict(schema=RECIPE, build=str(build_dir),
        build_sha256=digest(build_dir / 'build.json'), cases=cases(), cpu=cpu,
        topology=topology(cpu), memory_bytes=4*1024**3, qualification='semantic-diagnostic-only'))
    attempts = []
    with exclusive(lease=lease):
        for name, params in cases():
            req = request(name, params, build_dir)
            source, raw, log = (output / (name + suffix) for suffix in ('-request.json', '-result.json', '.log'))
            write(source, req)
            before = snapshot(cpu)
            with log.open('x') as stream:
                code, seconds, outcome = supervised(['taskset', '-c', str(cpu), 'prlimit', '--as=4294967296',
                    build_dir / 'driver', '--execution-organization-sequence', source, raw],
                    cwd=ROOT, env=execution_environment(), stdout=stream, stderr=subprocess.STDOUT, timeout=300)
            error = None
            try:
                require(code == 0 and outcome == 'finished', f'process {outcome}/{code}')
                verify_case(read(raw), req, record)
            except (ValueError, KeyError, OSError, TypeError) as exc:
                error = str(exc)
            attempt = dict(case=name, code=code, outcome=outcome, seconds=seconds, error=error,
                host_before=before, host_after=snapshot(cpu), request_sha256=digest(source),
                raw_sha256=digest(raw) if raw.is_file() else None, log_sha256=digest(log))
            write(output / (name + '-check.json'), attempt)
            attempts.append(attempt)
            print(name, 'PASS' if error is None else 'FAIL: ' + error, flush=True)
    write(output / 'checks.json', attempts)
    verify(output)


def verify(output):
    plan = read(output / 'plan.json')
    require(plan['schema'] == RECIPE and plan['cases'] == json.loads(json.dumps(cases())), 'case inventory differs')
    build_dir = Path(plan['build'])
    require(digest(build_dir / 'build.json') == plan['build_sha256'], 'build manifest changed')
    build_record = check_build(build_dir)
    attempts = read(output / 'checks.json')
    require([r['case'] for r in attempts] == [n for n, _ in cases()], 'missing/duplicate attempt')
    for (name, params), attempt in zip(cases(), attempts):
        req = read(output / (name + '-request.json'))
        require(req == request(name, params, build_dir), 'case input changed')
        require(attempt == read(output / (name + '-check.json')) and attempt['error'] is None and
                attempt['code'] == 0 and attempt['outcome'] == 'finished', 'failed/incomplete attempt: ' + name)
        for key, suffix in (('request', '-request.json'), ('raw', '-result.json'), ('log', '.log')):
            require(digest(output / (name + suffix)) == attempt[key + '_sha256'], 'changed evidence: ' + name)
        verify_case(read(output / (name + '-result.json')), req, build_record)
    print(f'PASS: {len(attempts)} P0 semantic cases; performance and four-path acceptance remain separate')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('build', 'run', 'verify'))
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--build', type=Path)
    args = parser.parse_args()
    directory = args.directory.resolve()
    if args.action == 'build':
        build(directory)
    elif args.action == 'run':
        require(args.build is not None, '--build is required')
        run(args.build.resolve(), directory)
    else:
        verify(directory)


if __name__ == '__main__':
    main()
