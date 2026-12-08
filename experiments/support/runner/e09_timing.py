"""Unified E09 local service timing: production builds, quiet loops, full business admission."""
import argparse
from contextlib import ExitStack
import json
import math
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import sys
import traceback

from workspace_paths import require_root

ROOT = require_root(__file__)
sys.path.insert(0, str(ROOT/'scripts'))

from build_storage import record_source, source_identity, source_layout, verify_provenance
import e01_build
import e09_cases
import e09_executor
import e09_holdout
from e09_timing_build import build
from e09_timing_oracle import check_mutations, verify, verify_reference
from performance_host import check_snapshot, exclusive, lane, snapshot, topology

PRIMARY = e09_cases.PRIMARY


def admitted_cases(requested=None):
    """A new functional case does not implicitly acquire a validated timing protocol."""
    selected = list(e09_cases.DEFAULT_SERVICE) if requested is None else list(requested)
    if not selected or any(case not in PRIMARY for case in selected):
        raise ValueError('case lacks a validated E09 service timing protocol')
    return selected


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True)+'\n')


def read(path):
    return json.loads(path.read_text())


def silent(stdout, stderr):
    if stdout.stat().st_size or stderr.stat().st_size:
        raise ValueError('output in production timing process; retain raw and reject run: ' + str(stdout.parent))


def sequence_reference(artifacts, spec, directory, iteration):
    """Produce the full baseline business reference with its two native roles."""
    from e09_adapter import run_pair
    from e09_sequence_timing import verify_native_pair
    manifest_path = artifacts/'manifest.json'
    manifest = read(manifest_path)
    if not manifest['options'].get('e09_quiet_timing'):
        raise ValueError('baseline service timing requires the registered production/diagnostic artifact pair')
    directory.mkdir(parents=True)
    local_spec = directory/'input-spec.json'
    shutil.copy2(spec, local_spec)
    env = {k:v for k,v in os.environ.items() if not k.startswith('TXPLANE_')}
    env.update(TXPLANE_SEED='0', TXPLANE_ITERATION=str(iteration))
    raw = run_pair(artifacts, directory, local_spec, env, e01_build.sha(manifest_path))
    verify_native_pair(directory, manifest, read(directory/'provenance.json'), raw)
    return raw


def invoke(binary, artifacts, spec, directory, cpu, iteration, *, production):
    if not production and artifacts.name in e09_cases.SEQUENCE_CASES:
        return sequence_reference(artifacts, spec, directory, iteration)
    directory.mkdir(parents=True)
    output = directory/'result.json'
    command = ['taskset', '-c', str(cpu), str(binary), str(artifacts/'kernel.elf'),
               str(artifacts/'smoke.bpa'), str(spec), str(output)]
    env = {k: v for k, v in os.environ.items() if not k.startswith('TXPLANE_')}
    env.update(TXPLANE_SEED='0', TXPLANE_ITERATION=str(iteration), TXPLANE_REPORT_MEMORY_BACKEND='0')
    with (directory/'stdout').open('w') as stdout, (directory/'stderr').open('w') as stderr:
        with subprocess.Popen(command, cwd=ROOT, env=env, stdout=stdout, stderr=stderr) as process:
            identity = dict(pid=process.pid, boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                            start_ticks=Path(f"/proc/{process.pid}/stat").read_text().rsplit(")",1)[1].split()[19])
            try:
                returncode = process.wait(timeout=300)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
    write(directory/'invocation.json', dict(command=command, returncode=returncode, process=identity,
          binary_sha256=e01_build.sha(binary),
          environment={k: env[k] for k in ('TXPLANE_SEED', 'TXPLANE_ITERATION', 'TXPLANE_REPORT_MEMORY_BACKEND')}))
    if returncode:
        raise ValueError('E09 process failed: ' + str(directory))
    if production:
        silent(directory/'stdout', directory/'stderr')
    raw = read(output)
    if (raw['seed'], raw['iteration']) != (0, iteration):
        raise ValueError('sample identity mismatch')
    return raw


def paired_interval(ratios):
    """Fixed-seed block bootstrap, paired A/A log ratios; no outlier deletion."""
    values = [math.log(x) for x in ratios]
    rng = random.Random(1709)
    draws = sorted(math.expm1(statistics.mean(rng.choices(values, k=len(values)))) * 100 for _ in range(5000))
    return dict(point_percent=math.expm1(statistics.mean(values))*100,
                bootstrap_95_percent=[draws[124], draws[4874]], blocks=len(values))


def summarize(rows, cases, backends, primary_operations=None):
    primary_operations = PRIMARY if primary_operations is None else primary_operations
    result = []
    for backend in backends:
        for case in cases:
            group = [r for r in rows if r['backend'] == backend and r['case'] == case and r['phase'] == 'measurement']
            operations = []
            for name in [o['operation'] for o in group[0]['operations']]:
                values = [next(o for o in r['operations'] if o['operation'] == name) for r in group if r['arm'] == 'A']
                median = statistics.median(o['elapsed_ns'] for o in values)
                operations.append(dict(operation=name, status=values[0]['status'], median_ns=median,
                                       inverse_latency_tps=1e9/median, samples=len(values)))
            primary = {}
            for r in group:
                selected = [o for o in r['operations'] if o['operation'] in primary_operations[case]]
                if len(selected) != len(primary_operations[case]) or any(o['status'] != 'Committed' for o in selected):
                    raise ValueError('primary service metric includes a missing or rejected operation')
                primary[r['block'], r['arm']] = sum(o['elapsed_ns'] for o in selected)/len(selected)
            blocks = sorted({r['block'] for r in group})
            baseline = statistics.median(primary[b, 'A'] for b in blocks)
            result.append(dict(backend=backend, case=case, primary_operations=primary_operations[case],
                               median_service_ns=baseline, inverse_latency_tps=1e9/baseline,
                               aa=paired_interval([primary[b, 'A']/primary[b, 'B'] for b in blocks]), operations=operations))
    return result


def validate_artifact_sources(root, manifest, *, current_sources=None, frozen_layout=None):
    from configured_build import options as configured_options, compiler_options
    options = manifest['options']
    base = {k: v for k, v in options.items() if k != 'configuration'}
    if compiler_options(configured_options(root, base)) != compiler_options(options):
        raise ValueError('frozen Guest/Kernel build configuration differs')
    if current_sources is None:
        current_sources = source_identity(root)
    inputs = e01_build.guest_compilation_inputs(current_sources, options, root=root)
    if (inputs !=
            e01_build.guest_compilation_inputs(manifest['source_files'], options, root=root)):
        raise ValueError('frozen Guest/Kernel compilation sources differ')
    if frozen_layout is not None and source_layout(root, inputs) != {n:frozen_layout.get(n) for n in inputs}:
        raise ValueError('frozen Guest/Kernel source layout differs')


def artifact_origin(source, manifest):
    """Legacy compact batches retain a digest-bound link to the full build receipts."""
    proof = source
    visited = set()
    while manifest["schema_version"] == 2 and not (proof/"source.json").is_file():
        if proof in visited or not (proof/"origin.json").is_file():
            raise ValueError("missing original Guest/Kernel build receipts: " + str(proof))
        visited.add(proof)
        link = read(proof/"origin.json")
        proof = Path(link["directory"]).resolve()
        original = proof/"manifest.json"
        if not original.is_file() or e01_build.sha(original) != link["manifest_sha256"] or read(original) != manifest:
            raise ValueError("original Guest/Kernel manifest differs from its reuse receipt")
    return proof


def checked_artifact_origin(root, source, manifest, *, current_sources=None):
    for name in ("kernel.elf", "smoke.bpa"):
        if e01_build.sha(source/name) != manifest["artifacts"][name]:
            raise ValueError("artifact content changed: " + str(source/name))
    proof = artifact_origin(source, manifest)
    e01_build.check_build_artifacts(proof, manifest)
    layout = verify_provenance(proof)['layout'] if (proof/'source.json').is_file() else None
    validate_artifact_sources(root, manifest, current_sources=current_sources, frozen_layout=layout)
    return proof


def copy_artifacts(source, directory, manifest):
    proof = checked_artifact_origin(ROOT, source, manifest)
    names = {"manifest.json", "kernel.elf", "smoke.bpa"}
    if manifest["schema_version"] == 2:
        names.update(("source.json","source.patch","build-origin.json","toolchains.json"))
        origin = read(proof/"build-origin.json")
        names.update(name if name in origin["products"] else "origin-logs/"+name for name in origin["files"])
        if manifest["options"].get("vm_pgo"):
            names.update(p.name for p in proof.glob("pgo-*") if p.is_file())
    for name in sorted(names):
        target = directory/name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(proof/name, target)
    e01_build.check_build_artifacts(directory, manifest)
    write(directory/"origin.json", dict(directory=str(source), manifest_sha256=e01_build.sha(source/"manifest.json")))


def prepare_artifacts(args, cases, out):
    from intra_execution import parallel_map
    def prepare_one(case):
        directory = out/'artifacts'/case
        directory.mkdir(parents=True)
        if args.artifact_batch:
            source = args.artifact_batch.resolve()/'artifacts'/case
            manifest = read(source/'manifest.json')
            copy_artifacts(source, directory, manifest)
        else:
            manifest = e01_build.build(ROOT, directory, experiment='e09-application',
                                      workload=e09_cases.workload(case), members=e09_cases.members(case), kernel_features='',
                                      backend='software-mmu' if case in e09_cases.SEQUENCE_CASES else None)
        from txplane_config.integration import require_clean_kernel
        require_clean_kernel(directory/'kernel.elf')
        shutil.copy2(ROOT/e09_cases.specification(case), directory/'spec.json')
        return case, dict(path=directory, manifest=manifest, spec=read(directory/'spec.json'))
    return dict(parallel_map('E09-guests', cases, prepare_one, phase='build', out=out))


def run(args):
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    active = None
    try:
        if args.freeze_executor:
            e09_executor.freeze(ROOT, out, args)
            print("Frozen E09 executors:", out, flush=True)
            return 0
        if args.report:
            from e09_study_report import replay
            replay([path.resolve() for path in args.report], out, args.application_batch)
            return 0
        paired = args.study == "E09-PGO-HOLDOUT"
        functional_only = []
        bundle = cohort = None
        backends = args.backend or ['software-mmu', 'host-mmu']
        if paired:
            bundle = e09_executor.open_executor(ROOT, args.executors, backends)
            cohort = e09_holdout.select(ROOT, args, bundle)
            cases = [case for case, entry in cohort["cases"].items() if not entry["exclusion"]]
            write(out/"cohort.json", cohort)
            if not cases:
                raise ValueError("no eligible holdout cases; see cohort.json")
        else:
            cases = admitted_cases(args.case or (list(PRIMARY) if args.study else None))
            if args.study == 'E09-APP-FIT' and not (args.case or args.smoke or args.application_batch or args.artifact_batch):
                functional_only = [case for case, row in e09_cases.CATALOG.items()
                                   if row['status'] == 'ready' and case not in PRIMARY]
        if len(set(cases)) != len(cases) or len(set(backends)) != len(backends):
            raise ValueError('duplicate case/backend')
        if args.cpu not in os.sched_getaffinity(0) or args.blocks < (1 if args.smoke else 6) or args.warmups < 1:
            raise ValueError('requires an allowed CPU, at least 6 blocks and at least 1 warmup')
        if any(os.environ.get(k) for k in ('LD_PRELOAD', 'LD_AUDIT', 'LLVM_PROFILE_FILE')):
            raise ValueError('external instrumentation is not admitted')
        frozen = source_identity(ROOT)
        record_source(ROOT, out/'source', frozen)
        protocol = dict(schema='txplane.e09.service-protocol.v1', cases=cases, backends=backends,
                        cpu=args.cpu, blocks=args.blocks, warmups=args.warmups,
                        window='TransactionRunner::run_next', unit='ns',
                        includes=['dequeue', 'input validation', 'VM execution', 'effect validation', 'memory commit', 'fees', 'cleanup'],
                        excludes=['transaction construction and submit', 'genesis and deployment', 'snapshot/receipt serialization',
                                  'independent oracle', 'RPC', 'consensus', 'durable storage'],
                        primary_operations={k: PRIMARY[k] for k in cases},
                        state_policy='fresh ledger per process; complete continuous case sequence; no restore between steps',
                        warmup_policy='discard complete warmup processes; no selective step/result deletion',
                        arm_policy='A and B are identical production bytes; alternate AB/BA by block and case; rotate cases and backends',
                        topology=topology(args.cpu), pgo=False, log_policy='production stdout and stderr must both be empty',
                        interpretation='local single-thread service latency and its reciprocal, not sustained chain throughput',
                        paper_candidate=False)
        machine_id = Path("/etc/machine-id")
        protocol["host"] = dict(name=os.uname().nodename, os_release=os.uname().release,
                                machine_id_sha256=e01_build.sha(machine_id) if machine_id.is_file() else None)
        if functional_only:
            protocol['functional_only'] = functional_only
        artifacts = prepare_artifacts(args, cases + functional_only, out)
        study_path, definition = e09_cases.study(args.study or "E09-APP-FIT")
        protocol["study_definition"] = definition
        protocol["study_sha256"] = e01_build.sha(study_path)
        if paired and args.seed is None:
            args.seed = definition["seed"]
        phases = [("warmup", args.warmups)]
        if paired:
            cases = e09_holdout.bind_guests(cohort, artifacts, bundle)
            for case in cases:
                cohort["cases"][case]["kernel_image_sha256"] = e09_holdout.kernel_image_sha256(artifacts[case]["path"]/"kernel.elf")
            if len({cohort["cases"][c]["kernel_image_sha256"] for c in cases}) > 1:
                raise ValueError("holdout cases have different executable Kernel images")
            write(out/"cohort.json", cohort)
            if not cases:
                raise ValueError("all Guest packages overlapped with training")
            if not args.calibration_only:
                phases.append(("calibration", args.calibration_blocks))
            protocol.update(cases=cases, pgo=True, calibration_only=args.calibration_only, study_id=args.study, seed=args.seed,
                bootstrap_draws=definition["bootstrap_draws"], calibration_blocks=args.calibration_blocks,
                executor_sha256=e01_build.sha(args.executors/"executor.json"),
                cohort_sha256=e01_build.sha(out/"cohort.json"),
                primary_operations={c:cohort["cases"][c]["success_operations"] for c in cases},
                arm_policy="calibration off/off; measurement A=off B=on; randomized balanced within backend and contract",
                interpretation="paired sum of predeclared expected-success run_next service times, off/on")
        else:
            protocol["study_id"] = "E09-APP-FIT"
        if args.calibration_only:
            protocol.update(arm_policy="A and B are the same frozen PGO-off executable in every process",
                            interpretation="independent off/off pilot for choosing held-out pairing precision")
        phases.append(("measurement", args.blocks))
        from intra_execution import mode
        protocol['execution_mode']=mode()
        protocol["smoke"] = args.smoke
        if paired:
            order = e09_holdout.schedule(cases, backends, phases, args.seed)
        else:
            order = [(phase, block, backend, case, arm) for phase, count in phases for block in range(count)
                     for bi, backend in enumerate(backends if block % 2 == 0 else list(reversed(backends)))
                     for ci, case in enumerate(cases[block % len(cases):]+cases[:block % len(cases)])
                     for arm in ("AB" if (block+ci+bi)%2 == 0 else "BA")]
        protocol["order"] = order
        write(out/'protocol.json', protocol)
        prices = read(ROOT/'experiments/e01-functional/expected/w-smoke-v1.json')
        write(out/'prices.json', prices)
        if paired:
            for name in ["reference", *(backend+"/"+arm for backend in backends for arm in ("off","on"))]:
                dest = out/"builds"/name
                dest.mkdir(parents=True)
                for file in ("driver", "build.json"):
                    source = args.executors/"builds"/name/file
                    shutil.copy2(source, dest/file)
                    if e01_build.sha(dest/file) != bundle["hashes"][f"builds/{name}/{file}"]:
                        raise ValueError("executor changed during staging")
            shutil.copy2(args.executors/"executor.json", out/"executor.json")
            if e01_build.sha(out/"executor.json") != protocol["executor_sha256"]:
                raise ValueError('executor identity changed during staging')
        else:
            with exclusive():
                from intra_execution import parallel_map
                parallel_map('E09-executors', [*backends, 'reference'],
                    lambda name: build(ROOT, out/'builds'/name,
                        'software-mmu' if name=='reference' else name, diagnostics=name=='reference'),
                    phase='build', out=out)
        if source_identity(ROOT) != frozen:
            raise ValueError('source changed during preparation')
        inputs = {str(p.relative_to(out)): e01_build.sha(p) for p in out.rglob('*') if p.is_file()
                  and (p.name in ('kernel.elf', 'smoke.bpa', 'spec.json', 'driver', 'build.json') or p.name in ('protocol.json','prices.json','manifest.json','executor.json','cohort.json'))}
        write(out/'input-hashes.json', inputs)
        def assert_inputs():
            for name, digest in inputs.items():
                if e01_build.sha(out/name) != digest:
                    raise ValueError('frozen timing input changed: ' + name)
        records, references = [], {}
        with ExitStack() as stack:
            stack.enter_context(exclusive())
            for case in cases + functional_only:
                a = artifacts[case]
                raw = invoke(out/'builds/reference/driver', a['path'], a['path']/'spec.json',
                             out/'reference'/case, args.cpu, 0, production=False)
                verdict = verify_reference(raw, case, a['spec'], prices, a['manifest'])
                write(out/'reference'/case/'verification.json', verdict)
                if case in cases:
                    references[case] = raw
                for name in ('result.json', 'verification.json'):
                    path = out/'reference'/case/name
                    inputs[path.relative_to(out).as_posix()] = e01_build.sha(path)
            write(out/'input-hashes.json', inputs)
            from intra_execution import measurement_plan, measure
            def file_stats():
                return {n:(p.stat().st_ino,p.stat().st_size,p.stat().st_mtime_ns,p.stat().st_ctime_ns)
                        for n in inputs for p in [out/n]}
            frozen_stats = file_stats()
            def assert_input_stats():
                if file_stats()!=frozen_stats:
                    raise ValueError('frozen timing input changed during sampling')
            assert_inputs()
            for phase, _ in phases:
                phase_order=[row for row in order if row[0]==phase]
                groups=[phase_order[i:i+2] for i in range(0,len(phase_order),2)]
                if any(len(g)!=2 or g[0][:4]!=g[1][:4] or {g[0][4],g[1][4]}!={'A','B'} for g in groups):
                    raise ValueError('E09 complete AB pair required')
                binding=dict(study=protocol['study_sha256'], runner=e01_build.sha(__file__),
                    primary=protocol['primary_operations'], seed=args.seed,
                    files={n:h for n,h in inputs.items() if n.endswith(('driver','kernel.elf','smoke.bpa','spec.json'))})
                schedule=measurement_plan('E09-'+phase,groups,binding,args.cpu,out,
                    strata=[g[0][2]+'/'+g[0][3] for g in groups],workers=None if phase=='measurement' else 1)
                def run_pair(index, group, cpu):
                    rows=[]
                    for phase,block,backend,case,arm in group:
                        a = artifacts[case]
                        assert_input_stats()
                        directory = out/'raw'/f'{phase}-{block:02}-{backend}-{case}-{arm}'
                        before = snapshot(cpu)
                        binary = out/"builds"/backend
                        if paired:
                            binary = binary/("off" if args.calibration_only or phase == "calibration" or arm == "A" else "on")
                        binary = binary/"driver"
                        raw = invoke(binary, a['path'], a['path']/'spec.json',
                                     directory, cpu, block, production=True)
                        after = snapshot(cpu)
                        for host in (before, after):
                            check_snapshot(schedule['host'][str(cpu)], host)
                        verdict = verify(raw, case, a['spec'], a['manifest'], references[case], backend)
                        if phase == 'warmup' and block == 0 and arm == 'A':
                            write(directory/'negative-gates.json', check_mutations(raw, case, a['spec'], a['manifest'], references[case], backend))
                        record = dict(phase=phase, block=block, arm=arm, backend=backend, case=case,
                                      raw=str((directory/'result.json').relative_to(out)),
                                      binary_sha256=inputs[binary.relative_to(out).as_posix()],
                                      raw_sha256=e01_build.sha(directory/'result.json'), host_before=before, host_after=after, **verdict)
                        write(directory/'verification.json', record)
                        rows.append(record)
                    return rows
                def native_metrics(rows):
                    return {r['arm']+'/'+o['operation']:o['elapsed_ns'] for r in rows for o in r['operations']}
                for group in measure(schedule,run_pair,out,metrics=native_metrics):
                    records.extend(group)
            assert_inputs()
            for record in records:
                if e01_build.sha(out/record['raw']) != record['raw_sha256']:
                    raise ValueError('raw output changed after business validation: ' + record['raw'])
            if source_identity(ROOT) != frozen:
                raise ValueError('source changed during measurement')
        write(out/'results.json', records)
        if paired:
            e09_holdout.publish(out, e09_holdout.summarize(records, cohort, protocol))
        else:
            write(out/'summary.json', dict(status='validated-local-service-timing', measurement_valid=True,
                  paper_candidate=False, formal_sampling_eligible=protocol['execution_mode']=='normal', execution_mode=protocol['execution_mode'], complete_processes=len(records), rows=summarize(records, cases, backends),
                  interpretation=protocol['interpretation'], aa_note='paired block bootstrap; pointwise 95% intervals, no multiplicity correction'))
            from e09_study_report import application
            application(out, cases, read(out/"summary.json"), args.application_batch, functional_only=functional_only)
        sealed = {p.relative_to(out).as_posix(): e01_build.sha(p) for p in out.rglob('*')
                  if p.is_file() and 'cargo' not in p.relative_to(out).parts and 'paper' not in p.relative_to(out).parts}
        write(out/'sealed-files.json', sealed)
        print('Validated E09 service timing:', out, flush=True)
        return 0
    except BaseException as error:
        write(out/'failure.json', dict(status='failed', failed_cell=active, reason=str(error),
             traceback=traceback.format_exc(), measurement_valid=False))
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, prog='./experiments/run.sh timing E09')
    parser.add_argument('--output', type=Path, required=True, help='new evidence directory; never overwritten')
    parser.add_argument('--cpu', type=int)
    parser.add_argument('--case', choices=list(e09_cases.CATALOG), action='append')
    parser.add_argument('--backend', choices=['software-mmu', 'host-mmu'], action='append')
    parser.add_argument('--blocks', type=int, default=12)
    parser.add_argument('--warmups', type=int, default=2)
    parser.add_argument('--artifact-batch', type=Path, help='optional validated E09 batch for frozen Guest/Kernel reuse')
    parser.add_argument('--study', choices=['E09-APP-FIT', 'E09-PGO-HOLDOUT'])
    parser.add_argument('--freeze-executor', action='store_true', help='train on the foundation list and seal both arms')
    parser.add_argument('--training-inputs', type=Path, help='verified PGO-off quick-perf inputs for the selected training list')
    parser.add_argument('--training-plan', type=Path, help='TOML with one [training] table; defaults to the study recipe')
    parser.add_argument('--llvm-profdata', type=Path)
    parser.add_argument('--executors', type=Path, help='reusable calibrated build bundle from --freeze-executor')
    parser.add_argument('--cohort', type=Path, help='TOML [holdout] cases, tuning_cases, optional first_observed')
    parser.add_argument('--calibration-only', action='store_true', help='run identical off/off arms to plan precision before measuring PGO')
    parser.add_argument('--calibration-blocks', type=int, default=2, help='off/off pairs before holdout measurement')
    parser.add_argument('--seed', type=int, help='predeclared paired scheduling and bootstrap seed')
    parser.add_argument('--smoke', action='store_true', help='allow short engineering runs; omit holdout intervals')
    parser.add_argument('--application-batch', type=Path, action='append', help='existing verified functional or continuous-batch evidence')
    parser.add_argument('--report', type=Path, action='append', help='rebuild offline; repeat for new contracts on the same frozen executors')
    args = parser.parse_args(argv)
    if args.report and (args.freeze_executor or args.executors or args.cohort or args.training_inputs or args.case or args.backend):
        parser.error('--report consumes the frozen selection from its source batch')
    if not args.report and args.cpu is None:
        parser.error('--cpu is required for execution')
    if (args.freeze_executor or args.executors or args.training_plan or args.training_inputs or args.cohort or args.llvm_profdata) and args.study != 'E09-PGO-HOLDOUT':
        parser.error('executor, training and cohort options require --study E09-PGO-HOLDOUT')
    if args.calibration_only and (args.report or not args.executors or args.study != 'E09-PGO-HOLDOUT'):
        parser.error('--calibration-only requires the holdout study and a frozen executor')
    if args.study == 'E09-PGO-HOLDOUT' and not args.report:
        if args.freeze_executor == bool(args.executors):
            parser.error('choose --freeze-executor to train or --executors to measure')
        if args.calibration_blocks < 1 or (args.freeze_executor and (args.case or args.cohort)) or (not args.freeze_executor and (args.training_plan or args.training_inputs or args.llvm_profdata)):
            parser.error('invalid calibration or options for this phase')
    return run(args)


if __name__ == '__main__':
    raise SystemExit(main())
