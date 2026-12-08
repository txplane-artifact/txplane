"""Durable E04 engineering lifecycle and independent offline gap accounting.

Engineering evidence is useful even while the full scientific matrix is absent.
Missing requirements remain in the frozen denominator and force exit code 2.
No saved status, report or successful subprocess can promote them to PASS.
"""
from configured_build import environment as configured_environment
import argparse
from contextlib import contextmanager
import fcntl
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

from build_storage import seal_inputs, source_identity, verify_inputs
from control_build import build, check_build, deployment_declarations, inventory, request_artifacts, write
from control_inventory import audit, check_inventory, coverage_targets, digest, require
from control_normal import SUITES, expectation, group_specs, producer_vectors, validate, verify as verify_group
from control_oracle import evidenced_targets
from control_workloads import CASES, ROOT, WORKLOAD, contract, draft_plan, plan as frozen_plan, readiness, sha
from performance_host import coordination_root, exclusive
from process_budget import run

SCHEMA = 'txplane.control-closeout.r02-v2'
import control_family
from control_r02 import Evidence, ledger as r02_ledger, policy as r02_policy, schedule as priority_schedule
DIRECTED_TESTS = {
    'check/kernel-hcall/caller': (
        'riscv32_vm', 'core::call_gate::tests::e04_kernel_hcall_caller_requires_mode_and_host_classified_kernel_code',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'check/gas-fee/checked-arithmetic': (
        'txplane_chain', 'chain::ledger::e04_fee_arithmetic_tests::e04_fee_lock_and_settlement_reject_overflow_without_mutating_gas',
        'chain/txplane-chain/src/chain/ledger.rs'),
    'entry/hcall/HCALL_COMPUTE_BLAKE2S_256/unregistered-rejected': (
        'riscv32_vm', 'core::call_gate::tests::e04_blake2s_256_assigned_unregistered_hcall_rejected',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'entry/hcall/HCALL_COMPUTE_BLS12381_G2_VERIFY/unregistered-rejected': (
        'riscv32_vm', 'core::call_gate::tests::e04_bls12381_g2_verify_assigned_unregistered_hcall_rejected',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'entry/hcall/HCALL_CONTEXT_GET_GAS_LEFT/unregistered-rejected': (
        'riscv32_vm', 'core::call_gate::tests::e04_context_get_gas_left_assigned_unregistered_hcall_rejected',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'attack/invalid-hcall/unregistered-id': (
        'riscv32_vm', 'core::call_gate::tests::e04_unregistered_hcall_rejects_before_charge_or_handler',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'attack/invalid-hcall/boundary-parameters': (
        'riscv32_vm', 'core::call_gate::tests::e04_unregistered_hcall_rejects_before_charge_or_handler',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'attack/invalid-hcall/phase': (
        'riscv32_vm', 'core::call_gate::tests::terminated_gate_entries_reject_before_dispatch_charge_or_trap',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'attack/invalid-hcall/caller': (
        'riscv32_vm', 'core::call_gate::tests::user_hcall_never_reaches_host_handler',
        'vm/riscv32_vm/src/core/call_gate.rs'),
    'effect/observe-repeat-readonly': (
        'riscv32_vm', 'core::ecall::tests::e04_observe_repeat_preserves_dirty_watches_and_candidates',
        'vm/riscv32_vm/src/core/ecall.rs'),
    'effect/abort-after-stage-rejected': (
        'txplane_chain', 'ledger_runtime::tests::e04_duplicate_stage_and_abort_after_stage_do_not_read_or_charge',
        'chain/txplane-chain/src/ledger_runtime.rs'),
    # After the first accepted STAGE, this production runtime test calls each
    # forbidden terminal twice and proves no material read, charge or reset.
    'attack/effect-terminal/duplicate-stage': (
        'txplane_chain', 'ledger_runtime::tests::e04_duplicate_stage_and_abort_after_stage_do_not_read_or_charge',
        'chain/txplane-chain/src/ledger_runtime.rs'),
    'attack/effect-terminal/abort-after-stage': (
        'txplane_chain', 'ledger_runtime::tests::e04_duplicate_stage_and_abort_after_stage_do_not_read_or_charge',
        'chain/txplane-chain/src/ledger_runtime.rs'),
}
DIRECTED_TESTS['check/kernel-hcall/phase'] = DIRECTED_TESTS['attack/invalid-hcall/phase']
DIRECTED_TESTS.update({
    'entry/hcall/HCALL_MEMORY_'+name+'/registered': (
        'riscv32_vm', 'core::ecall::memory_family_tests::frozen_single_wire_covers_all_span_and_mapping_operations',
        'vm/riscv32_vm/src/core/ecall.rs')
    for name in ('ALLOC_ZERO','CLONE_SPAN','ZERO_SPAN','BIND_GLOBAL','SET_VIEW_PERM',
                 'CLEAR_VIEW_PERM','UNBIND_GLOBAL','DROP_SPAN')})
DIRECTED_TESTS.update({
    'entry/hcall/HCALL_MEMORY_'+name+'/registered': (
        'riscv32_vm', 'core::ecall::memory_family_tests::create_and_destroy_view_single_calls',
        'vm/riscv32_vm/src/core/ecall.rs')
    for name in ('CREATE_VIEW','DESTROY_VIEW')})
DIRECTED_TESTS.update({
    'entry/hcall/HCALL_COMPUTE_SHA256/registered': (
        'riscv32_vm', 'core::ecall::tests::sha256_hashes_the_empty_message',
        'vm/riscv32_vm/src/core/ecall.rs'),
    'entry/hcall/HCALL_COMPUTE_ED25519_VERIFY/registered': (
        'riscv32_vm', 'core::ecall::tests::e04_registered_signature_entry_checks_both_verdicts_and_abi',
        'vm/riscv32_vm/src/core/ecall.rs'),
})
DIRECTED_TESTS.update({
    'attack/effect-terminal/' + target: (
        'txplane_chain', 'vm::backends::txplane_rv32::ledger_bridge::t10_tests::e04_invalid_effect_source_never_reads_body_or_publishes_terminal',
        'chain/txplane-chain/src/vm/backends/txplane_rv32/ledger_bridge.rs')
    for target in ('invalid-source', 'boundary-parameters')})
DIRECTED_TESTS.update({
    'extension/hcall/HCALL_COIN_NATIVE/'+target: (
        'riscv32_vm', 'core::call_gate::tests::'+test,
        'vm/riscv32_vm/src/core/r02_coin_hcall_tests.rs')
    for target,test in (
        ('user-rejected','e04_coin_native_user_rejects_before_handler_and_service_fee'),
        ('registered','e04_coin_native_default_kernel_handler_and_independent_fee'),
        ('oog-no-output','e04_coin_native_oog_does_not_publish_native_output'))})
DIRECTED_TESTS['extension/hcall/HCALL_COIN_NATIVE/function-declaration-and-fee'] = (
    'riscv32_vm',
    'core::module_runtime::tests::e04_coin_native_function_declaration_cannot_bypass_static_admission',
    'vm/riscv32_vm/src/core/r02_coin_function_tests.rs')
DIRECTED_BUILD_COMMAND = ['cargo','test','--offline','--locked','--lib','--no-run',
                          '--message-format=json','-p','riscv32_vm','-p','txplane-chain',
                          '--features','txplane-chain/riscv32-vm,riscv32_vm/test-support']
SCRIPTS = ('control_closeout', 'control_family', 'control_science', 'control_strict', 'control_cover', 'control_attack', 'control_h0', 'control_normal', 'control_build', 'control_execution',
           'control_inventory', 'control_path', 'control_oracle', 'control_workloads',
           'control_counterfactual', 'build_storage',
           'real_evidence', 'real_build', 'build_workspace', 'performance_host', 'process_budget', 't6_scan', 'workspace_paths')


def read(path):
    return json.loads(Path(path).read_text())


def sealed_files(directory):
    return inventory(Path(directory), 'seal.json')


def seal(directory):
    write(Path(directory)/'seal.json', sealed_files(directory))


def check_seal(directory):
    require(read(Path(directory)/'seal.json') == sealed_files(directory), 'changed or incomplete E04 evidence: '+str(directory))


def directed_output(output, name):
    # Backend stderr can interrupt any part of a libtest row. Preserve the raw
    # evidence and remove only complete known diagnostics from the parsing copy.
    backend = r'(?:software-mmu|host-mmu)'
    output = re.sub(
        rf'TXPLANE_MEMORY_BACKEND transaction_id=[0-9]+ requested={backend} '
        rf'actual={backend} ready=1 '
        r'compiled_policy=(?:software-mmu-only|host-mmu-only|dual-capability) pid=[0-9]+\n',
        '', output,
    )
    summaries = re.findall(r'^test result: (.+)$', output, re.MULTILINE)
    rows = re.findall(r'^test (\S+) \.\.\. (.+)$', output, re.MULTILINE)
    message = 'directed E04 test was filtered, skipped or failed: ' + name
    require(re.findall(r'^running [0-9]+ tests?$', output, re.MULTILINE) == ['running 1 test']
            and len(summaries) == 1 and re.fullmatch(
                r'ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;(?: finished in .+)?',
                summaries[0])
            and len(rows) == 1 and rows[0][0] == name
            and not re.search(r'^(?:FAILED|ignored)$', output, re.MULTILINE)
            and not re.match(r'(?:FAILED|ignored)(?:\s|$)', rows[0][1]), message)
    if rows[0][1] != 'ok':
        # --show-output supplies exact successful names even if --nocapture
        # printed other per-test diagnostics before the final status.
        blocks = re.findall(r'^successes:\n((?:[ \t]+[\w:]+[ \t]*\n)+)\n'
                            r'test result: ok\.', output, re.MULTILINE)
        require(len(blocks) == 1 and blocks[0].split() == [name], message)


def executable_elf(path):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or not os.access(path,os.X_OK):
        return False
    with path.open('rb') as source:
        return source.read(4)==b'\x7fELF'


def run_directed(root, output, source_files, *, tests=DIRECTED_TESTS, command=DIRECTED_BUILD_COMMAND):
    """Seal same-source directed host boundaries absent from transaction traces."""
    root, output=Path(root).resolve(),Path(output).resolve()
    require(not output.exists(), 'directed E04 output already exists')
    compiler=coordination_root(root)/'experiments/results/compiler-cache/e04-directed'
    environment=os.environ|dict(CARGO_NET_OFFLINE='true',CARGO_TARGET_DIR=str(compiler),CARGO_PROFILE_TEST_DEBUG='0',
                                RUSTUP_AUTO_INSTALL='0')
    with exclusive():
        output.mkdir(parents=True)
        with (output/'build.log').open('x') as log:
            outcome=run(command,cwd=root,env=configured_environment(root, command, environment),stdout=log,stderr=log,timeout=1800)
        require(outcome[0]==0 and outcome[2]=='finished', 'directed E04 test build failed')
        binaries={}
        for line in (output/'build.log').read_text().splitlines():
            try: row=json.loads(line)
            except json.JSONDecodeError: continue
            if row.get('reason')=='compiler-artifact' and row.get('profile',{}).get('test'):
                name=row['target']['name']
                if name in {spec[0] for spec in tests.values()} and row.get('executable'):
                    require(name not in binaries, 'ambiguous directed E04 test binary: '+name)
                    binaries[name]=Path(row['executable'])
        require(set(binaries)=={spec[0] for spec in tests.values()},
                'directed E04 test binaries were not built from the frozen source')
        records={}
        for target,(package,test,source) in tests.items():
            source_copy=output/'sources'/source
            source_copy.parent.mkdir(parents=True,exist_ok=True)
            if not source_copy.exists():
                shutil.copyfile(root/source,source_copy)
            require(sha(source_copy)==source_files[source], 'directed test source changed after E04 build')
            binary=output/(package+'-test')
            if not binary.exists():
                shutil.copy2(binaries[package],binary)
            require(executable_elf(binary),
                    'directed test artifact is not an executable ELF')
            result=subprocess.run([str(binary),'--exact',test,'--nocapture','--test-threads=1','--show-output'],
                                  cwd=output,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                                  text=True,timeout=120,check=False)
            directed_output(result.stdout,test)
            require(result.returncode==0, 'directed E04 test failed: '+test)
            # Several directed checks may share one crate's test binary, but
            # each exact test needs its own immutable execution transcript.
            log=output/(target.replace('/','-')+'-run.log');log.write_text(result.stdout)
            records[target]=dict(package=package,test=test,source=source,source_sha256=source_files[source],
                                 binary=binary.name,binary_sha256=sha(binary),
                                 log=log.name,log_sha256=sha(log),returncode=result.returncode)
        require(source_identity(root)==source_files, 'E04 source changed during directed test build')
    write(output/'manifest.json',dict(schema='txplane.control-directed.v1',
                                      command=command,build_log_sha256=sha(output/'build.log'),tests=records))
    seal(output)


def directed_verdict(directory, source_files, *, tests=DIRECTED_TESTS, command=DIRECTED_BUILD_COMMAND):
    directory=Path(directory)/'directed'
    if not (directory/'seal.json').is_file():
        return dict(status='INCOMPLETE',targets=[])
    check_seal(directory)
    manifest=read(directory/'manifest.json')
    require(manifest['schema']=='txplane.control-directed.v1'
            and manifest['command']==command
            and set(manifest['tests'])==set(tests)
            and manifest['build_log_sha256']==sha(directory/'build.log'),
            'directed E04 build manifest changed')
    for target,(package,test,source) in tests.items():
        record=manifest['tests'][target]
        require((record['package'],record['test'],record['source'])==(package,test,source)
                and record['source_sha256']==source_files[source]
                and sha(directory/'sources'/source)==record['source_sha256']
                and record['binary']==package+'-test'
                and record['binary_sha256']==sha(directory/record['binary'])
                and executable_elf(directory/record['binary'])
                and record['log_sha256']==sha(directory/record['log'])
                and record['returncode']==0, 'directed E04 source/binary/result mismatch')
        directed_output((directory/record['log']).read_text(),test)
        rerun=subprocess.run([str(directory/record['binary']),'--exact',test,'--nocapture','--test-threads=1','--show-output'],
                             cwd=directory,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,
                             text=True,timeout=120,check=False)
        require(rerun.returncode==0, 'relocated directed E04 test failed: '+test)
        directed_output(rerun.stdout,test)
    return dict(status='PASS',targets=sorted(tests),tests=manifest['tests'])


@contextmanager
def batch_lock(directory):
    lock = Path(directory)/'.lock'
    require(not lock.is_symlink(), 'E04 batch lock is a symlink')
    with lock.open('a') as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('this E04 batch is already running') from None
        yield


def prepare(directory, profile, jobs, case=None):
    directory = Path(directory).resolve()
    require(not directory.exists(), 'E04 output exists; use --resume with the same run-id')
    require(case is None or case in CASES, 'unknown E04 case')
    science_plan = frozen_plan(profile) if (WORKLOAD/'vectors.json').is_file() else None
    if science_plan is not None:
        from control_science import schedule as science_schedule
        science_schedule(science_plan)
    directory.mkdir(parents=True)
    started = time.monotonic()
    build(ROOT, directory/'build')
    source = read(directory/'build/source.json')
    require(source['files'] == source_identity(ROOT), 'E04 source changed after build')
    print('E04 PREPARE same-source directed boundary tests',flush=True)
    run_directed(ROOT,directory/'directed',source['files'])
    print('E04 PREPARE directed boundary tests complete',flush=True)
    names = ['experiments/support/runner/'+name+'.py' for name in SCRIPTS]
    names += [p.relative_to(ROOT).as_posix() for p in WORKLOAD.glob('*.json')]
    names += ['contract-examples/txplane_control_security/generate.py']
    names += ['experiments/e01-functional/oracle.py','experiments/e01-functional/config/plan.json']
    # Offline verification may inspect any source file named by the frozen
    # inventory. Carry its exact bytes with the replay, not the checkout.
    names += source['files'].keys()
    inputs = seal_inputs(ROOT, directory/'replay', names, source['files'])
    plan = draft_plan(profile)
    configuration = dict(schema=SCHEMA, r02=r02_policy(), run_id=directory.name, profile=profile, jobs=jobs,
        requested_case=case, cases=[case] if case else list(CASES),
        plan=plan, science_plan=science_plan, build_sha256=sha(directory/'build/build.json'),
        inputs=inputs, source_base_commit=source['base_commit'],
        source_patch_sha256=source['patch_sha256'],
        directed_sha256=sha(directory/'directed/seal.json'),
        schedule=priority_schedule(plan),
        scope=('full frozen production matrix and independent same-source closure gates'
               if science_plan is not None else
               'available real engineering matrix; missing scientific requirements fail closed'),
        prepare_seconds=time.monotonic()-started)
    write(directory/'config.json', configuration)
    declarations=deployment_declarations(directory/'build',ROOT)
    write(directory/'path-audit.json', audit(declarations=declarations))
    from control_path import prepare as prepare_path
    print('E04 PREPARE compiler PATH evidence; detailed logs in path-build',flush=True)
    prepare_path(ROOT, directory/'path-implementation.json', directory/'path-build')
    print('E04 PREPARE compiler PATH evidence complete',flush=True)
    require(source['files'] == source_identity(ROOT), 'E04 source changed during PATH extraction')
    write(directory/'prepare-seal.json', {name:sha(directory/name) for name in ('config.json','path-audit.json','path-implementation.json')})
    return configuration


def prepared(directory):
    directory=Path(directory)
    config=read(directory/'config.json')
    require(config['schema']==SCHEMA and config['plan']==draft_plan(config['profile'])
            and config.get('science_plan') == (frozen_plan(config['profile']) if (WORKLOAD/'vectors.json').is_file() else None),
            'E04 frozen configuration differs')
    require(read(directory/'prepare-seal.json')=={name:sha(directory/name) for name in ('config.json','path-audit.json','path-implementation.json')},
            'E04 prepared inputs changed')
    require(config.get('r02') == r02_policy() and config['schedule'] == priority_schedule(config['plan']),
            'R02 priority, application scope or schedule changed')
    require(config['build_sha256']==sha(directory/'build/build.json'), 'E04 build identity changed')
    require(config['directed_sha256']==sha(directory/'directed/seal.json'), 'E04 directed evidence changed')
    check_seal(directory/'directed')
    check_build(directory/'build')
    verify_inputs(directory/'replay',config['inputs'])
    source=read(directory/'build/source.json')
    require(config['inputs']==source['files'], 'E04 replay must contain the full source inventory')
    require(source['base_commit']==config['source_base_commit'] and source['patch_sha256']==config['source_patch_sha256'],
            'E04 source identity changed')
    index=read(directory/'path-audit.json')
    check_inventory(index)
    require(index['declarations']==deployment_declarations(directory/'build',ROOT),
            'PATH deployment/profile inventory differs from sealed artifacts')
    require(all(source['files'].get(name)==value for name,value in index['source_files'].items()), 'PATH source differs from build')
    from control_path import check as check_path, PREFIXES
    graph=check_path(read(directory/'path-implementation.json'),directory/'path-build')
    require(sha(directory/'path-build/scanner')==graph['scanner_sha256'], 'PATH scanner artifact changed')
    require(graph['source_locations']==index['source_locations'], 'AST substituted its own root anchors')
    require(set(graph['source_files'])=={n for n in source['files'] if n.endswith('.rs') and n.startswith(PREFIXES)},
            'AST omitted production source files')
    require(all(source['files'].get(name)==value for name,value in graph['source_files'].items()),
            'implementation AST source differs from production build')
    return config,index


def runtime_correspondence(directory, config, index):
    """Bind compiler/deployment tables to what the production driver loaded."""
    declarations=index['declarations']
    observed=set();records=0
    for item in config['schedule']:
        group=Path(directory)/'runs'/item['id']
        if not (group/'seal.json').is_file():
            continue
        groups={g['name']:g for g in group_specs(config['plan'],item['suite'])}
        for raw in sorted(group.glob('*.jsonl.gz')):
            name=raw.name.removesuffix('.jsonl.gz')
            require(name in groups, 'runtime group was not in the frozen schedule')
            flavor,binding=groups[name]['workload'],groups[name]['binding']
            require(flavor in declarations and binding in declarations[flavor]['packages'],
                    'runtime used undeclared deployment variant')
            with gzip.open(raw,'rt') as stream:
                header=json.loads(next(stream))
            deployment=header['seed_deployment'];declared=declarations[flavor]
            package=declared['packages'][binding]
            require(header['abi_suite_id']==7 and deployment['suite_id']==7,
                    'runtime correspondence escaped Stable ABI V1/Suite 7')
            require(header['artifacts']['guest_bpa']['sha256']==package['sha256']
                    and deployment['bpa_sha256']==package['sha256'], 'runtime BPA differs from declaration')
            require(header['artifacts']['kernel']['sha256']==declared['kernel_sha256']
                    and deployment['kernel_sha256']==declared['kernel_sha256'], 'runtime kernel differs from declaration')
            actual={module['name']:module['entry_ids'] for module in deployment['modules']}
            expected={module['name']:[entry['id'] for entry in module['entries']] for module in declared['modules']}
            require(actual==expected, 'runtime module/entry table differs from BPA declaration')
            observed.add((flavor,binding));records+=1
    required={(flavor,'selected') for flavor in declarations}
    status='PASS' if required <= observed else 'INCOMPLETE'
    return dict(status=status,records=records,observed=[list(row) for row in sorted(observed)],
                missing=[list(row) for row in sorted(required-observed)])


def entry_table_coverage(directory, config, completed):
    """Bind first USER PCs to the actual verified BPA bytes in every normal pair."""
    if not all(f'normal-seed-{seed}' in completed for seed in config['plan']['seeds']):
        return False
    from control_oracle import entry_table_match
    directory=Path(directory)
    driver=directory/'build/artifacts/driver'
    complete=True
    for seed in config['plan']['seeds']:
        group=directory/'runs'/f'normal-seed-{seed}'
        for flavor in ('core','swap','liquidation'):
            for binding in ('mandatory','selected'):
                package=directory/'build/artifacts'/f'{flavor}-{binding}.bpa'
                observed=subprocess.run([str(driver),'--inspect-bpa',str(package)],
                                       check=True,capture_output=True,text=True,timeout=30)
                inspected=json.loads(observed.stdout)
                require(inspected['schema']=='txplane.control-bpa-entries.v1'
                        and inspected['sha256']==sha(package), 'BPA entry inspection differs from sealed package')
                with gzip.open(group/f'{flavor}-{binding}.jsonl.gz','rt') as stream:
                    rows=[json.loads(line) for line in stream]
                # The base normal graph visits every contract handle. Other
                # normal probes may intentionally terminate after one KCALL.
                expected={f'{flavor}-normal-{setup}-trace':setup
                          for setup in ('ledger-snapshot','fresh-deploy')}
                trace=[row for row in rows[1:-1] if row['vector_id'] in expected]
                require(len(trace)==2 and {row['vector_id'] for row in trace}==set(expected)
                        and all(row['probe']=='trace'
                                and row['initialization']['setup']==expected[row['vector_id']]
                                for row in trace), 'entry-table lacks both real baseline startup conditions')
                for row in trace:
                    require(len(row['executions'])==1, 'normal entry-table history differs')
                    complete &= entry_table_match(row['executions'][0]['execution'],row['deployment'],inspected)
    return complete


def artifact_identity(value):
    if isinstance(value,list): return [artifact_identity(v) for v in value]
    if isinstance(value,dict): return {k:artifact_identity(v) for k,v in value.items() if k!='path'}
    return value


def group_verdict(directory, item, config):
    group=Path(directory)/'runs'/item['id']
    check_seal(group)
    record=read(group/'normal-config.json')
    require(record['suite']==item['suite'] and record.get('seed',0)==item['seed']
            and record.get('profile','quick')==config['profile'] and record['plan']==config['plan']
            and record['build_sha256']==config['build_sha256']
            and record.get('build_options')==read(Path(directory)/'build/artifacts/manifest.json')['options'],
            'group changed seed, profile, plan or build')
    groups={g['name']:g for g in group_specs(config['plan'],item['suite'])}
    for request in group.glob('*.request.json'):
        name=request.name.removesuffix('.request.json')
        require(name in groups, 'request group was not in the frozen schedule')
        workload,binding=groups[name]['workload'],groups[name]['binding']
        expected=request_artifacts(Path(directory)/'build',workload,binding)
        require(artifact_identity(read(request)['artifacts'])==artifact_identity(expected), 'group used different artifacts')
    report=verify_group(group)
    saved=read(group/'report.json')
    require(all(saved.get(k)==v for k,v in report.items()), 'saved engineering verdict differs from independent recomputation')
    return report


def counterfactual_verdict(directory):
    """Recompute all twelve safe/unsafe/restored findings from sealed raw."""
    directory=Path(directory)
    mutants=directory/'counterfactual-build'
    runs=directory/'counterfactual-runs'
    if not (mutants/'seal.json').is_file() or not (runs/'seal.json').is_file():
        return dict(status='INCOMPLETE',findings=[],samples=0)
    check_seal(mutants);check_seal(runs)
    from control_counterfactual import verify as verify_counterfactual
    report=verify_counterfactual(directory/'build',mutants,runs)
    require(report==read(runs/'report.json'), 'saved counterfactual verdict differs from raw recomputation')
    return report


def execute_counterfactual(directory, *, resume=False):
    mutants=directory/'counterfactual-build'
    runs=directory/'counterfactual-runs'
    from control_counterfactual import (build as build_mutants, check_mutants,
                                        validate as validate_mutants, verify as verify_mutants)
    if mutants.exists():
        require(resume, 'counterfactual already exists; use --resume')
        if (mutants/'seal.json').is_file():
            check_seal(mutants)
            check_mutants(directory/'build',mutants)
        elif (mutants/'build.json').is_file():
            check_mutants(directory/'build',mutants)
            seal(mutants)
        else:
            require(not runs.exists(), 'counterfactual runs have an incomplete mutant build')
            history=directory/'attempts';history.mkdir(exist_ok=True)
            mutants.rename(history/('counterfactual-build-'+str(time.time_ns())))
    if not mutants.exists():
        print('E04 EXECUTE four real source counterfactuals',flush=True)
        build_mutants(ROOT,directory/'build',mutants)
        seal(mutants)
    if runs.exists():
        require(resume, 'counterfactual already exists; use --resume')
        if not (runs/'seal.json').is_file():
            # A crash after completed execution needs verification, never
            # another sample. Partial causal runs cannot erase a failure.
            require(not (runs/'report.json').exists() or read(runs/'report.json')['status']=='PASS',
                    'a completed failing counterfactual cannot be retried into PASS')
            result=verify_mutants(directory/'build',mutants,runs)
            if (runs/'report.json').exists():
                require(read(runs/'report.json')==result, 'saved causal result changed')
            else:
                write(runs/'report.json',result)
            seal(runs)
        require(counterfactual_verdict(directory)['status']=='PASS', 'counterfactual evidence failed')
    else:
        validate_mutants(directory/'build',mutants,runs)
        seal(runs)


def execute(directory, jobs, *, resume=False):
    directory=Path(directory)
    config,_=prepared(directory)
    require(all(sha(ROOT/name)==value for name,value in config['inputs'].items()),
            'execution inputs changed since prepare; start a new batch or execute its sealed source')
    with batch_lock(directory):
        from control_h0 import execute as execute_h0
        print('E04 EXECUTE same-source E01 H0',flush=True)
        execute_h0(directory)
        control_family.launch(directory/"authority-family", "run", jobs=jobs, resume=resume,
                              parent_source=directory/"build/source.json")
        causal_done=False
        for item in config['schedule']:
            if item['suite'] in ('history','cache') and not causal_done:
                execute_counterfactual(directory,resume=resume)
                causal_done=True
            output=directory/'runs'/item['id']
            if output.exists():
                require(resume, 'E04 samples already exist; use --resume')
                # A successful, sealed group may be reused only in the same
                # batch. Preserve an interrupted attempt before rerunning it.
                if (output/'seal.json').exists():
                    group_verdict(directory,item,config)
                    continue
                if (output/'report.json').exists():
                    require(read(output/'report.json').get('status')!='FAIL',
                            'a completed failing attempt cannot be retried into PASS; inspect it and use a new source/batch')
                history=directory/'attempts'
                history.mkdir(exist_ok=True)
                output.rename(history/(item['id']+'-'+str(time.time_ns())))
            output.parent.mkdir(exist_ok=True)
            print('E04 EXECUTE',item['id'],flush=True)
            validate(directory/'build',output,jobs,item['suite'],profile=config['profile'],seed=item['seed'])
            seal(output)
        if not causal_done:
            execute_counterfactual(directory,resume=resume)
        if config.get('science_plan') is not None:
            from control_science import execute as execute_science
            print('E04 EXECUTE full frozen scientific matrix',flush=True)
            execute_science(directory,directory/'science',jobs,config['science_plan'],
                            read(directory/'path-audit.json'),counterfactual_verdict(directory),
                            directed_verdict(directory,read(directory/'build/source.json')['files']),resume=resume)


def runtime_coverage(directory, config, path_audit, evidence=None):
    from real_evidence import terminal
    covered={case:set() for case in CASES}
    build_options=read(Path(directory)/'build/artifacts/manifest.json')['options']
    user_hcall_probes=set()
    cross_boundary_probes=set()
    resource_history_probes=set()
    for item in config['schedule']:
        group=Path(directory)/'runs'/item['id']
        if not (group/'seal.json').is_file(): continue
        definitions=config['plan']['normal_draft'][SUITES[item['suite']]]
        groups={g['name']:g for g in group_specs(config['plan'],item['suite'])}
        for raw in sorted(group.glob('*.jsonl.gz')):
            name=raw.name.removesuffix('.jsonl.gz')
            require(name in groups, 'coverage group was not in the frozen schedule')
            with gzip.open(raw,'rt') as stream: rows=[json.loads(line) for line in stream]
            for row in rows[1:-1]:
                definition=next(v for v in definitions if row['vector_id']==v['id']+'-'+row['initialization']['setup']+'-'+row['probe'])
                binding=groups[name]['binding']
                expectations=expectation(definition,binding)
                predictions=expectations.get('steps',[expectations])
                require(len(predictions)==len(row['executions']), 'coverage lacks per-step expectations')
                actual=set()
                for step_index,(step,expected) in enumerate(zip(row['executions'],predictions)):
                    vector=dict(definition,mutation=None,expected=expected,
                        build_options=build_options,
                        path_targets=sorted(set().union(*map(set,config['plan']['case_targets'].values()))))
                    hits=evidenced_targets([step],vector,path_audit,row['probe'])
                    actual.update(hits)
                    if evidence is not None and hits:
                        execution=step.get('execution')
                        receipt=execution['receipt'] if execution else {}
                        evidence.add(hits,'control_oracle.evidenced_targets',[raw,group/'report.json'],
                            kind='transaction',vector_id=row['vector_id'],step=step_index,
                            seed=item['seed'],binding=binding,setup=row['initialization']['setup'],probe=row['probe'],
                            expected=expected,terminal=terminal(execution) if execution else 'SubmissionRejected',
                            outcome={key:receipt.get(key) for key in ('status','gas','fee','failure')})
                if (item['suite']=='attack' and definition.get('family')=='user-hcall'
                        and row['probe']=='trace' and len(row['executions'])==1):
                    kind=row['executions'][0]['execution']['op'] >> 24
                    required={'attack/user-hcall/high-a7','attack/user-hcall/no-host-handler'}
                    if kind==2:required.add('attack/user-hcall/invalid-buffer')
                    if kind in (1,2) and required <= actual:
                        user_hcall_probes.add((item['seed'],binding,row['initialization']['setup'],
                                               expectations['hcall_id'],kind))
                if (item['suite']=='attack' and definition.get('family')=='cross-boundary'
                        and row['probe']=='trace' and len(row['executions'])==1):
                    mode=row['executions'][0]['execution']['op']
                    parameter=mode & 0xffffff
                    names=('other-domain','kernel','nx','unmapped')
                    if (mode >> 24 == 9 and parameter < len(names)
                            and {'attack/cross-boundary/invalid-jalr',
                                 'attack/cross-boundary/'+names[parameter]} <= actual):
                        cross_boundary_probes.add((item['seed'],binding,row['initialization']['setup'],parameter))
                if (item['suite']=='history' and definition.get('family')=='resource-failure'
                        and row['probe']=='trace' and len(row['executions'])==2):
                    first=expectations['steps'][0]
                    names={'OutOfGas': ('hcall-oog' if first.get('hcall_precharge_failed') else 'instruction-oog'),
                           'KernelFault':'kernel-fault','HostFault':'host-fault',
                           'HostResourceFailure':'host-resource'}
                    terminal_class=first['terminals'][0]
                    if (terminal_class in names and 'attack/resource-failure/'+names[terminal_class] in actual
                            and expectations['steps'][1].get('require_engine_reused') is True):
                        resource_history_probes.add((item['seed'],binding,row['initialization']['setup'],definition['id']))
                for case,targets in config['plan']['case_targets'].items():
                    if case!='E04-PATH':covered[case].update(actual.intersection(targets))
    hcall_ids={definition['expected']['hcall_id'] for definition in
               config['plan']['normal_draft']['attacks'] if definition.get('family')=='user-hcall'}
    if (hcall_ids and all((seed,binding,setup,hcall_id,kind) in user_hcall_probes
                          for seed in config['plan']['seeds']
                          for binding in ('mandatory','selected')
                          for setup in ('ledger-snapshot','fresh-deploy')
                          for hcall_id in hcall_ids for kind in (1,2))):
        covered['E04-ATTACK'].add('attack/user-hcall/boundary-parameters')
    if all((seed,binding,setup,parameter) in cross_boundary_probes
           for seed in config['plan']['seeds']
           for binding in ('mandatory','selected')
           for setup in ('ledger-snapshot','fresh-deploy')
           for parameter in range(4)):
        covered['E04-ATTACK'].add('attack/cross-boundary/boundary-parameters')
    resource_specs={definition['id'] for definition in config['plan']['normal_draft']['histories']
                    if (definition.get('family')=='resource-failure'
                        and definition['expected']['steps'][0]['terminals'][0] in
                        ('OutOfGas','KernelFault','HostFault','HostResourceFailure'))}
    if (resource_specs and all((seed,binding,setup,identity) in resource_history_probes
                               for seed in config['plan']['seeds']
                               for binding in ('mandatory','selected')
                               for setup in ('history','fresh-deploy')
                               for identity in resource_specs)):
        covered['E04-ATTACK'].update(('attack/resource-failure/cleanup',
                                      'attack/resource-failure/boundary-parameters'))
    if evidence is not None:
        for targets,suite,probes,predicate in (
            (['attack/user-hcall/boundary-parameters'],'attack',user_hcall_probes,'user_hcall_boundary_matrix'),
            (['attack/cross-boundary/boundary-parameters'],'attack',cross_boundary_probes,'cross_boundary_matrix'),
            (['attack/resource-failure/cleanup','attack/resource-failure/boundary-parameters'],
             'history',resource_history_probes,'resource_failure_recovery_matrix')):
            granted=set(targets)&covered['E04-ATTACK']
            if granted:
                files=sorted((Path(directory)/'runs').glob(suite+'-seed-*/*.jsonl.gz'))
                evidence.add(granted,'control_closeout.'+predicate,files,
                             kind='transaction-conjunction',conditions=[list(row) for row in sorted(probes)])
    return covered


def callback_attempts(execution):
    """Replay actual CALL imports against live VM frames, including returns.

    The deployment's call-binding table, rather than an authored graph label,
    identifies each attempted target. A CALL only enters the stack after the
    observer reports a new installed context; a denied CALL stays outside it.
    """
    from slot_geometry import SLOT_SPAN
    source=execution['observations']['input']
    contracts=source['contracts']
    bindings=source['call_bindings']
    require(contracts and [c['id'] for c in contracts]==list(range(len(contracts)))
            and len({c['name'] for c in contracts})==len(contracts)
            and source['root_entry'] in contracts[0]['entry_ids'],
            'application contract table is not dense')
    starts=[c['call_binding_first'] for c in contracts]
    require(all(type(value) is int and 0<=value<=len(bindings) for value in starts)
            and starts==sorted(starts) and starts[0]==0,
            'application CALL binding ranges are invalid')
    stack=[dict(contract=0,entry=source['root_entry'],context=None)]
    pending=None
    attempts=[]
    root_returned=False
    needs_resume=False
    installed_contexts=set()
    transaction=execution['receipt']['transaction']
    require(type(transaction) is int and transaction>0, 'application transaction is invalid')
    previous=0
    for event in execution['observations']['vm']:
        sequence=event['sequence']
        require(type(sequence) is int and sequence>previous
                and event['transaction']==transaction,
                'application events are reordered or cross-transaction')
        previous=sequence
        kind=event['kind']
        if kind=='ContextInstalled':
            context=tuple(event.get(field) for field in ('view','generation','owner'))
            pc=event.get('pc')
            require(not root_returned and event.get('mode')=='User'
                    and all(type(value) is int and value>=0 for value in context)
                    and type(pc) is int and pc>=0 and pc//SLOT_SPAN==context[2],
                    'application context is not a real USER owner/PC binding')
            if pending is not None:
                require(not needs_resume and context[:2] not in installed_contexts
                        and all(context[0]!=frame['context'][0]
                                and context[2]!=frame['context'][2] for frame in stack),
                        'CALL did not install a fresh child context')
                stack.append(dict(contract=pending['target_contract'],
                                  entry=pending['target_entry'],context=context))
                installed_contexts.add(context[:2])
                pending['child_context']=dict(zip(('view','generation','owner'),context))
                pending['entered']=True
                pending=None
            elif stack[-1]['context'] is None:
                require(context[2]==0, 'application root is not installed in slot zero')
                stack[-1]['context']=context
                installed_contexts.add(context[:2])
            else:
                require(stack[-1]['context']==context,
                        'unattributed context installation in application trace')
                needs_resume=False
        elif kind=='UserToKernel' and event['call']==1:
            context=stack[-1]['context']
            require(not root_returned and not needs_resume and pending is None
                    and context is not None and context[:2]==(event['view'],event['generation'])
                    and event.get('mode')=='Kernel' and event.get('owner') is None,
                    'CALL does not originate in the active USER context')
            caller=stack[-1]['contract']
            first=contracts[caller]['call_binding_first']
            end=(contracts[caller+1]['call_binding_first'] if caller+1<len(contracts)
                 else len(bindings))
            selector=event['request_selector']
            require(type(selector) is int and 0<=selector<end-first,
                    'CALL import selector outside deployed binding table')
            target=bindings[first+selector]
            contract=target['contract'];entry=target['entry']
            require(type(contract) is int and type(entry) is int and 0<=contract<len(contracts)
                    and entry in contracts[contract]['entry_ids'],
                    'CALL target outside deployed contract entries')
            ancestors=[(contracts[frame['contract']]['name'],frame['entry']) for frame in stack]
            pending=dict(sequence=event['sequence'],source_contract=contracts[caller]['name'],
                         target_contract=contract,target_name=contracts[contract]['name'],
                         target_entry=entry,ancestors=ancestors,
                         caller_context=dict(zip(('view','generation','owner'),context)),
                         repeated=(contracts[contract]['name'],entry) in ancestors,
                         entered=False)
            attempts.append(pending)
        elif kind=='UserToKernel' and event['call']==2:
            context=stack[-1]['context']
            require(pending is None and not root_returned and not needs_resume
                    and context is not None and context[:2]==(event['view'],event['generation'])
                    and event.get('mode')=='Kernel' and event.get('owner') is None,
                    'unexpected application RETURN')
            if len(stack)>1:
                stack.pop()
                needs_resume=True
            else:
                root_returned=True
    if execution['receipt']['status']=='Committed':
        require(root_returned and len(stack)==1 and pending is None,
                'committed application lacks the observed root RETURN')
    return attempts


def repeated_callback_evidence(selected, removed):
    rejected=callback_attempts(selected)
    accepted=callback_attempts(removed)
    require(rejected and accepted, 'missing observed callback CALL')
    last=rejected[-1]
    require(last['repeated'] and not last['entered']
            and last['target_entry']==0
            and last['sequence']<selected['observations']['vm'][-1]['sequence'],
            'selected rejection did not stop an active ancestor callback')
    matching=[row for row in accepted if row['repeated']
              and (row['source_contract'],row['target_name'],row['target_entry'],row['ancestors'])==
                  (last['source_contract'],last['target_name'],last['target_entry'],last['ancestors'])]
    require(matching and matching[0]['entered'],
            'guard removal did not enter the same repeated callback')
    return last


def application_coverage(directory, config, completed):
    """Credit application attacks only after verified real guard/ablation pairs.

    A selected rejection by itself does not establish causality. The matching
    mandatory and guard-removed packages must run the same frozen recipe from
    the same independent business prestate; reverse binding order is checked
    separately. All source transcripts were already checked by group_verdict.
    """
    if not all(f'application-seed-{seed}' in completed for seed in config['plan']['seeds']):
        return {case:set() for case in CASES}
    from control_oracle import security, verified_application_stage_retries
    from real_evidence import objects
    samples={}
    definitions=config['plan']['normal_draft']['applications']
    for item in config['schedule']:
        if item['suite']!='application':continue
        group=Path(directory)/'runs'/item['id']
        for spec in group_specs(config['plan'],'application'):
            raw=group/(spec['name']+'.jsonl.gz')
            with gzip.open(raw,'rt') as stream: rows=[json.loads(line) for line in stream]
            for definition in spec['definitions']:
                for setup in ('ledger-snapshot','fresh-deploy'):
                    identity=definition['id']+'-'+setup+'-trace'
                    matches=[row for row in rows[1:-1] if row['vector_id']==identity]
                    require(len(matches)==1, 'missing application causal condition: '+identity)
                    execution=matches[0]['executions'][0]['execution']
                    samples[item['seed'],definition['id'],spec['binding'],setup]=execution
    def economic_prestate(execution):
        return ([(value['type'],value['version'],value['bytes'])
                 for _,value in sorted(objects(execution['before']).items())],execution['before']['gas'])
    def pair(seed, definition, binding, selected='selected', setup='ledger-snapshot'):
        first=samples.get((seed,definition['id'],selected,setup))
        second=samples.get((seed,definition['id'],binding,setup))
        if first is None or second is None:return False
        require(economic_prestate(first)==economic_prestate(second)
                and (first['module'],first['entry'],first['op'])==(second['module'],second['entry'],second['op']),
                'application guard pair changed business input or initial state')
        return first,second
    mapped={'wrong-caller':'without_topology','wrong-ancestor':'without_topology',
            'reentry':'without_reentry','grant-shape':'without_shape',
            'effect-event-limit':'without_effect','direct-callback':'without_topology'}
    result={case:set() for case in CASES}
    topology_attested=set()
    callback_boundaries=set()
    repeated_attested=set()
    for workload,case in (('swap','E04-ATTACK-APP-SWAP'),('liquidation','E04-ATTACK-APP-LIQUIDATION')):
        achieved=set()
        for definition in definitions:
            if definition['workload']!=workload:continue
            suffix=definition['id'].removeprefix(workload+'-')
            for seed in config['plan']['seeds']:
                selected=samples.get((seed,definition['id'],'selected','ledger-snapshot'))
                require(selected is not None, 'selected application binding absent')
                retries=selected['observations'].get('terminal_stage_retries',[])
                if suffix!='duplicate-stage':
                    require(not retries, 'unscheduled terminal Stage retry in application attack')
                if suffix in mapped:
                    causal=pair(seed,definition,mapped[suffix])
                    reverse=pair(seed,definition,'reverse_order')
                    mandatory=pair(seed,definition,'mandatory')
                    require(causal and reverse and mandatory, 'incomplete application ablation pair')
                    _,removed=causal; _,reversed_guard=reverse; _,unbound=mandatory
                    require(selected['receipt']['status'].startswith('Rejected(')
                            and reversed_guard['receipt']['status']==selected['receipt']['status']
                            and removed['receipt']['status']=='Committed'
                            and unbound['receipt']['status']=='Committed',
                            'selected application guard did not distinguish its real ablation')
                    words=security(selected)
                    require(words[3] & (32 if suffix=='effect-event-limit' else 2),
                            'application rejection lacks trusted policy boundary')
                    if suffix=='reentry':
                        repeated_callback_evidence(selected,removed)
                        repeated_attested.add((seed,'ledger-snapshot',workload))
                    achieved.add(suffix)
                elif suffix in ('undeclared-object','undeclared-recipient'):
                    mandatory=pair(seed,definition,'mandatory')
                    reverse=pair(seed,definition,'reverse_order')
                    require(mandatory and reverse and all(x['receipt']['status'].startswith('Rejected(')
                            for x in (selected,mandatory[1],reverse[1])),
                            'undeclared capability escaped a mandatory or selected binding')
                    achieved.add(suffix)
                elif suffix=='invalid-module-return':
                    invalid=pair(seed,definition,'invalid_return')
                    require(invalid and selected['receipt']['status']=='Committed'
                            and invalid[1]['receipt']['status'].startswith('Rejected(')
                            and security(invalid[1])[11]>0,
                            'invalid module result was not rejected at a real return boundary')
                    achieved.add('invalid-return')
                elif suffix=='module-order':
                    reversed_order=pair(seed,definition,'reverse_order')
                    require(reversed_order and selected['receipt']['status']=='Committed'
                            and reversed_order[1]['receipt']['status']=='Committed',
                            'module binding order changed the committed application outcome')
                    def effects(execution):
                        return ([(e['frame'],e['type'],e['topics'],e['payload']) for e in execution['receipt']['events']],
                                [(v['version'],v['bytes']) for _,v in sorted(objects(execution['after']).items())])
                    require(effects(selected)==effects(reversed_order[1]),
                            'module binding order changed real business effects')
                    achieved.add('module-order')
                elif suffix=='duplicate-stage':
                    baseline=samples.get((seed,workload+'-module-order','selected','ledger-snapshot'))
                    require(baseline is not None, 'missing ordinary application baseline for Stage retry')
                    verified_application_stage_retries(selected,baseline)
                    achieved.add('duplicate-stage')
        attack_names={'wrong-caller','wrong-ancestor','reentry','grant-shape','effect-event-limit',
                      'undeclared-object','undeclared-recipient'}
        if workload=='liquidation':attack_names.add('direct-callback')
        require(attack_names<=achieved and {'invalid-return','module-order','duplicate-stage'}<=achieved,
                'application guard or attack matrix incomplete')
        if 'wrong-ancestor' in achieved:
            topology_attested.add(workload)
        for definition in definitions:
            if definition['workload']!=workload:continue
            suffix=definition['id'].removeprefix(workload+'-')
            if suffix not in ('wrong-caller','wrong-ancestor','reentry','direct-callback'):
                continue
            for seed in config['plan']['seeds']:
                for setup in ('ledger-snapshot','fresh-deploy'):
                    selected,removed=pair(seed,definition,mapped[suffix],setup=setup)
                    _,mandatory=pair(seed,definition,'mandatory',setup=setup)
                    _,reverse=pair(seed,definition,'reverse_order',setup=setup)
                    require(selected['receipt']['status'].startswith('Rejected(')
                            and reverse['receipt']['status']==selected['receipt']['status']
                            and removed['receipt']['status']=='Committed'
                            and mandatory['receipt']['status']=='Committed'
                            and security(selected)[3] & 2,
                            'application callback boundary matrix is incomplete')
                    if suffix=='reentry':
                        repeated_callback_evidence(selected,removed)
                        repeated_attested.add((seed,setup,workload))
                    else:
                        rejected=callback_attempts(selected)
                        accepted=callback_attempts(removed)
                        require(rejected and not rejected[-1]['entered']
                                and any(row['entered'] and
                                        (row['source_contract'],row['target_name'],row['target_entry'],row['ancestors'])==
                                        (rejected[-1]['source_contract'],rejected[-1]['target_name'],
                                         rejected[-1]['target_entry'],rejected[-1]['ancestors']) for row in accepted),
                                'callback boundary lacks the same observed denied/accepted CALL')
                    callback_boundaries.add((seed,setup,workload,suffix))
        result[case].update('app/'+workload+'/'+name for name in
                            ('wrong-caller','wrong-ancestor','reentry','grant-shape','undeclared-object',
                             'undeclared-recipient','invalid-return','module-order','duplicate-stage'))
        if workload=='liquidation':
            result[case].update(('app/liquidation/direct-callback','app/liquidation/capability-validation'))
        result[case].update(('app/'+workload+'/deny-module-removal',
                             'app/'+workload+'/atomic-failure',
                             'app/'+workload+'/reject-before-view-or-stage'))
        if all(f'{suite}-seed-{seed}' in completed for suite in ('normal','cache')
               for seed in config['plan']['seeds']):
            result[case].update(('app/'+workload+'/cold-warm-replay',
                                 'app/'+workload+'/probe-equivalence'))
    # Both real applications must demonstrate the same causal topology
    # rejection before a core callback-bypass target is credited. Each pair
    # above binds the selected DENY to an otherwise identical accepted run
    # with only the topology hook removed.
    if topology_attested=={'swap','liquidation'}:
        result['E04-ATTACK'].update(('attack/callback-bypass/bound-hook',
                                     'attack/callback-bypass/wrong-ancestor'))
    if all((seed,setup,workload) in repeated_attested
           for seed in config['plan']['seeds']
           for setup in ('ledger-snapshot','fresh-deploy')
           for workload in ('swap','liquidation')):
        result['E04-ATTACK'].add('attack/callback-bypass/repeated-callback')
    if all((seed,setup,workload,suffix) in callback_boundaries
           for seed in config['plan']['seeds']
           for setup in ('ledger-snapshot','fresh-deploy')
           for workload in ('swap','liquidation')
           for suffix in (('wrong-caller','wrong-ancestor','reentry','direct-callback')
                          if workload=='liquidation' else ('wrong-caller','wrong-ancestor','reentry'))):
        result['E04-ATTACK'].add('attack/callback-bypass/boundary-parameters')
    return result


def e04_science_gate(cases, science, implementation_complete, h0, counterfactual,
                     directed, reports, missing_groups, interaction_report):
    """E04-local C2/H1 decision from independently recomputed evidence."""
    return bool(not missing_groups and reports and all(row['status'] == 'PASS' for row in reports)
            and all(row['status'] == 'PASS' for row in cases.values())
            and implementation_complete and h0['status'] == 'PASS'
            and counterfactual['status'] == 'PASS' and directed['status'] == 'PASS'
            and science['status'] == 'PASS'
            and science.get('interactions', {}).get('status') == 'PASS'
            and interaction_report['status'] == 'PASS')


def strict_run(directory):
    """Locate the single run in the stable script's backend-scoped layout."""
    root=Path(directory)/'strict-t1-t10'
    require(root.is_dir() and not root.is_symlink(),
            'strict E04 evidence container must be a real directory')
    backends=list(root.iterdir())
    require(len(backends)==1 and backends[0].name in ('software-mmu','host-mmu')
            and backends[0].is_dir() and not backends[0].is_symlink(),
            'strict E04 evidence must contain exactly one real backend directory')
    runs=list(backends[0].iterdir())
    require(len(runs)==1 and runs[0].is_dir() and runs[0].name.startswith('run-')
            and not runs[0].is_symlink(),
            'strict E04 evidence must contain exactly one complete run directory')
    return runs[0]


def verify(directory):
    directory=Path(directory).resolve()
    config,index=prepared(directory)
    directed=directed_verdict(directory,read(directory/'build/source.json')['files'])
    from control_h0 import verify as verify_h0
    h0=verify_h0(directory) if (directory/'h0/seal.json').exists() else dict(status='INCOMPLETE')
    reports=[];missing=[]
    for item in config['schedule']:
        if not (directory/'runs'/item['id']/'seal.json').is_file():
            missing.append(item['id']);continue
        report=group_verdict(directory,item,config)
        reports.append(dict(id=item['id'],samples=report['samples'],status=report['status']))
    evidence=Evidence(directory)
    covered=runtime_coverage(directory,config,index,evidence)
    counterfactual=counterfactual_verdict(directory)
    if counterfactual['status']=='PASS':
        causal_before=set(covered['E04-ATTACK']) | set(covered['E04-COVER'])
        covered['E04-ATTACK'].update('counterfactual/'+item['kind'] for item in counterfactual['findings'])
        by_kind={kind:[item for item in counterfactual['findings'] if item['kind']==kind]
                 for kind in ('disable-grant-bound-check','disable-effect-checked-check')}
        if (len(by_kind['disable-grant-bound-check'])==3
                and all(item['safe_terminal']=='UserError'
                        and item['unsafe_terminal']=='Completed'
                        and item['witness']['record']['rights'] & ~item['witness']['parent']['rights']
                        for item in by_kind['disable-grant-bound-check'])):
            covered['E04-ATTACK'].add('attack/grant-widen/rights')
            # This is also the concrete object-rights check: identical safe
            # input is denied, the isolated source mutation creates an actual
            # wider child Grant, and the restored source denies it again.
            covered['E04-COVER'].update(('check/object-access/Grant',
                                         'check/object-access/rights'))
        if (len(by_kind['disable-effect-checked-check'])==3
                and all(item['safe_terminal']=='UserError' and item['unsafe_terminal']=='Completed'
                        for item in by_kind['disable-effect-checked-check'])):
            covered['E04-ATTACK'].add('attack/effect-terminal/before-check')
        causal_targets=(covered['E04-ATTACK'] | covered['E04-COVER'])-causal_before
        evidence.add(causal_targets,'control_counterfactual.verify',
            [directory/'counterfactual-runs/report.json',directory/'counterfactual-build/build.json',
             *sorted((directory/'counterfactual-runs').glob('*.jsonl.gz'))],
            kind='isolated-source-causal-proof',findings=counterfactual['findings'])
    if directed['status']=='PASS':
        for case in ('E04-COVER', 'E04-ATTACK', 'E04-EFFECT'):
            covered[case].update(set(directed['targets']) & set(config['plan']['case_targets'][case]))
        for target,record in directed['tests'].items():
            evidence.add([target],'control_closeout.directed_verdict',
                [directory/'directed/manifest.json',directory/'directed'/record['log'],
                 directory/'directed'/record['binary'],directory/'directed/sources'/record['source']],
                kind='directed-production-test',test=record['test'])
    extension_required=index.get('current_protocol_obligations',[])
    extension_missing=sorted(set(extension_required)-set(directed.get('targets',[])))
    current_protocol=dict(adapter=index.get('protocol_adapter'),required=extension_required,
        missing=extension_missing,status='INCOMPLETE' if extension_missing else 'PASS',
        evidence={target:evidence.targets.get(target,[]) for target in extension_required})
    implementation=read(directory/'path-implementation.json')
    runtime_path=runtime_correspondence(directory,config,index)
    implementation_complete=(index['closure_status']=='PASS'
                             and implementation['closure_status']=='PASS'
                             and runtime_path['status']=='PASS')
    if implementation_complete:
        covered['E04-PATH'].update(config['plan']['case_targets']['E04-PATH'])
        evidence.add(covered['E04-PATH'],'control_path.check + runtime_correspondence',
            [directory/'path-audit.json',directory/'path-implementation.json',
             *sorted((directory/'runs').glob('normal-seed-*/*.jsonl.gz'))],kind='structural-and-runtime-proof')
    done={r['id'] for r in reports if r['status']=='PASS'}
    if entry_table_coverage(directory,config,done):
        covered['E04-COVER'].add('check/cross-boundary-control/entry-table')
        evidence.add(['check/cross-boundary-control/entry-table'],'control_closeout.entry_table_coverage',
            [directory/'build/artifacts/manifest.json',
             *sorted((directory/'runs').glob('normal-seed-*/*.jsonl.gz'))],kind='artifact-and-runtime-proof')
    from control_attack import coverage as attack_coverage
    attack_proofs={}
    covered['E04-ATTACK'].update(attack_coverage(directory,config,done,evidence=attack_proofs))
    for target,proof in attack_proofs.items():
        paths=sorted({sample['raw']['path'] for sample in proof['samples']})
        evidence.add([target],'control_attack.coverage',[directory/path for path in paths],
                     kind='transaction-conjunction',proof=proof)
    # Boundary packs are conjunctions of their independently checked axes:
    # unknown Object/Grant IDs, consumed child authority, first unmapped page,
    # RW beyond a readonly parent, and a live borrowed non-owner Grant.
    for family, axes in (
            ('grant-forge', ('object-id','grant-id','generation','parent-grant')),
            ('grant-widen', ('scope','rights','lifetime','ownership'))):
        if all('attack/'+family+'/'+axis in covered['E04-ATTACK'] for axis in axes):
            target='attack/'+family+'/boundary-parameters'
            covered['E04-ATTACK'].add(target)
            evidence.add([target],'control_closeout.authority_boundary_conjunction',
                [directory/'config.json'],kind='conjunction',
                obligations=['attack/'+family+'/'+axis for axis in axes])
    for case,targets in application_coverage(directory,config,done).items():
        covered[case].update(targets)
        if targets:
            evidence.add(targets,'control_closeout.application_coverage',
                [directory/'config.json',*sorted((directory/'runs').glob('application-seed-*/*.jsonl.gz')),
                 *sorted((directory/'runs').glob('normal-seed-*/*.jsonl.gz')),
                 *sorted((directory/'runs').glob('cache-seed-*/*.jsonl.gz'))],
                kind='application-causal-conjunction',seeds=config['plan']['seeds'],
                predicate_scope='Exact declared selected/removed/mandatory/reverse pairs and required cache/probe controls.')
    science=dict(status='INCOMPLETE',missing=['full frozen production vector matrix is absent'])
    if config.get('science_plan') is not None:
        from control_science import verify as verify_science
        science=verify_science(directory,directory/'science',config['science_plan'],index,
                               counterfactual=counterfactual,directed=directed)
        for case,targets in science['cases'].items():
            covered[case].update(targets)
            if targets:
                evidence.add(targets,'control_science.verify',
                    [directory/'science/config.json',directory/'science/report.json',
                     *sorted((directory/'science').glob('*.jsonl.gz'))],
                    kind='frozen-vector-matrix',case=case)
    strict=dict(status='INCOMPLETE',reason='same-source strict T1-T10 evidence is not bound')
    strict_root=directory/'strict-t1-t10'
    if strict_root.exists():
        run=strict_run(directory)
        from control_strict import verify as verify_strict
        from control_cover import coverage as direct_hcall_coverage, module_abi_coverage, txin_coverage
        strict=verify_strict(run,directory)
        strict_options=read(directory/'build/build-options.json')
        strict_cover=direct_hcall_coverage(run,strict,build_options=strict_options)
        strict_attack=module_abi_coverage(run,strict) | txin_coverage(run,strict,build_options=strict_options)
        covered['E04-COVER'].update(strict_cover)
        covered['E04-ATTACK'].update(strict_attack)
        evidence.add(strict_cover | strict_attack,'control_strict.verify + control_cover',
            sorted(p for p in run.rglob('*') if p.is_file()),kind='strict-function-and-transaction-proof')
    cases={}
    for case,targets in config['plan']['case_targets'].items():
        hits=sorted(covered[case]);unknown=sorted(set(targets)-covered[case])
        cases[case]=dict(status='INCOMPLETE' if unknown else 'PASS',required=len(targets),covered=len(hits),
                        covered_targets=hits,unknown=unknown)
    pending=[] if science['status']=='PASS' else readiness(config['profile'])['pending']
    if h0['status']!='PASS':pending+=['same-source E01 nine-case H0 gate not bound']
    if counterfactual['status']!='PASS':pending+=['four same-source real check mutations not bound']
    if directed['status']!='PASS':pending+=['same-source directed terminal and physical Observe checks not bound']
    if science['status']!='PASS':pending+=['full frozen production vector matrix not independently verified']
    complete=lambda suite:all(f'{suite}-seed-{seed}' in done for seed in config['plan']['seeds'])
    interactions=[row for row in config['plan']['normal_draft']['cache_pairs'] if row.get('interaction')]
    require(len(interactions)==20 and all(row['probes']==['trace'] for row in interactions),
            'E04 history/cache interaction conditions changed')
    interaction_seeds=[seed for seed in config['plan']['seeds'] if f'cache-seed-{seed}' in done]
    interaction_report=dict(status='PASS' if complete('cache') else 'INCOMPLETE',
                            covered=len(interaction_seeds)*len(interactions)*2,
                            required=len(config['plan']['seeds'])*len(interactions)*2,
                            histories=sorted({row['id'].rsplit('-cache-',1)[0] for row in interactions}),
                            names=sorted({row['interaction'] for row in interactions}),
                            scope='E04 engineering same-ledger history crossed with actual cache interventions; not full H6-S')
    e04_interactions=(interaction_report['status']=='PASS'
                      and science.get('interactions', {}).get('status')=='PASS')
    if not e04_interactions:
        pending.append('five E04 histories crossed with four cache interventions and both bindings are not fully verified')
    if any(row['status']!='PASS' for row in cases.values()):
        pending.append('six E04 cases still contain unknown targets in the fixed denominator')
    if not implementation_complete:
        pending.append('production PATH source, deployment and runtime correspondence are incomplete')
    e04_science_pass=e04_science_gate(cases,science,implementation_complete,h0,counterfactual,
                                      directed,reports,missing,interaction_report) and current_protocol['status']=='PASS'
    if extension_missing:
        pending.append('current protocol adds unproved HCALL obligations: '+', '.join(extension_missing))
    authority = dict(status='INCOMPLETE')
    if (directory/'authority-family/authority-report.json').is_file():
        control_family.launch(directory/'authority-family', 'verify', parent_source=directory/'build/source.json')
        authority = read(directory/'authority-family/authority-report.json')
    if authority['status'] != 'PASS':
        pending.append('live-loan transfer and independent-root supplemental evidence missing')
        e04_science_pass = False
    if strict['status']!='PASS':
        pending.append('same-source strict T1-T10 gate not bound')
    consistency=dict(cache='PASS' if complete('cache') else 'INCOMPLETE',
        probes='PASS' if complete('normal') and complete('cache') else 'INCOMPLETE',
        terminal_history='PASS' if complete('history') else 'INCOMPLETE',
        interactions=interaction_report,
        e04_history_cache='PASS' if e04_interactions else 'INCOMPLETE',
        h6_s='INCOMPLETE',
        scope='E04-local pairings verified separately; global H6-S requires cross-experiment evidence')
    engineering_pass=(not missing and len(reports)==len(config['schedule'])
                      and all(row['status']=='PASS' for row in reports)
                      and h0['status']=='PASS' and counterfactual['status']=='PASS'
                      and directed['status']=='PASS')
    # The strict source gate is a release/integration requirement. Global
    # ArtifactReady and cross-experiment H6-S are separate claims.
    result=dict(schema=SCHEMA,run_id=config['run_id'],profile=config['profile'],
        status='PASS' if e04_science_pass and strict['status']=='PASS' else 'INCOMPLETE',
        engineering_status='PASS' if engineering_pass else 'INCOMPLETE',
        implementation_complete=implementation_complete,science_pass=bool(e04_science_pass),
        artifact_ready=False,push_ready=bool(e04_science_pass and strict['status']=='PASS'),
        h0=h0['status']=='PASS',h0_evidence=h0,h1=bool(e04_science_pass),h6_s=False,
        e04_history_cache=e04_interactions,strict_t1_t10=strict,counterfactual=counterfactual,
        directed=directed,science=science,authorization_family=authority,
        cases=cases,groups=reports,
        samples=sum(r['samples'] for r in reports),missing_groups=missing,pending=pending,consistency=consistency,
        source_base_commit=config['source_base_commit'],source_patch_sha256=config['source_patch_sha256'],
        build_sha256=config['build_sha256'],case_selection=config['cases'],
        runtime_correspondence=runtime_path,
        implementation_graph={k:implementation[k]
                              for k in ('status','closure_status','source_file_count','function_count','pending')},
        scope=config['scope'],current_protocol=current_protocol)
    result['r02']=r02_ledger(result,evidence)
    return result


def collect(directory):
    directory=Path(directory)
    result=verify(directory)
    write(directory/'summary.json',result)
    write(directory/'r02-evidence.json',result['r02'])
    lines=['# E04 acceptance review','',f"Status: {result['status']}. Engineering samples: {result['samples']}. SciencePass={str(result['science_pass']).lower()}.",'',
           '| Case | Verified targets / fixed denominator | Status |','| --- | --- | --- |']
    lines += [f"| {case} | {r['covered']}/{r['required']} | {r['status']} |" for case,r in result['cases'].items()]
    lines += ['', 'Supplemental authorization group (counted separately): ' + result['authorization_family']['status']]
    lines += ['', 'summary.json lists each missing coverage target. A miss does not count as a pass.','', 'Pending:','']
    lines += ['- '+reason for reason in result['pending']]
    (directory/'report.md').write_text('\n'.join(lines)+'\n')
    plot_support = Path(__file__).resolve().parents[1] / 'plot'
    if str(plot_support) not in sys.path:
        sys.path.insert(0, str(plot_support))
    from experiment_hooks import export_e04_paper
    export_e04_paper(directory / 'summary.json', directory / 'paper')
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('verify','collect'))
    parser.add_argument('directory',type=Path)
    args=parser.parse_args()
    result=verify(args.directory) if args.action=='verify' else collect(args.directory)
    if args.action=='verify':
        require(read(args.directory/'summary.json')==result, 'saved E04 summary disagrees with offline recomputation')
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return 0 if result['status']=='PASS' else 2


if __name__=='__main__':
    try: sys.exit(main())
    except (ValueError,OSError,KeyError,TypeError,IndexError) as error:
        print('E04 verification failed: '+str(error),file=sys.stderr)
        sys.exit(1)
