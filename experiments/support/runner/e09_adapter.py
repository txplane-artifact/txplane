"""Execute production timing and diagnostic replay as separate native processes."""
import json
import os
from pathlib import Path
import subprocess

import e09_cases
from e08_adapter import artifacts_for
from e01_build import sha


def save(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, separators=(',', ':'))
        stream.write('\n')


def launch(artifacts, sample, role, spec, environment):
    binary = 'txplane-e09-quiet' if role == 'timing' else 'txplane-e09'
    output = sample / (role + '.json')
    command = [str(artifacts/binary), '--' + role, str(artifacts/'kernel.elf'),
               str(artifacts/'smoke.bpa'), str(spec), str(output)]
    logs = [sample / (role + extension) for extension in ('.stdout', '.stderr')]
    with logs[0].open('xb') as stdout, logs[1].open('xb') as stderr:
        process = subprocess.Popen(command, env=environment, stdout=stdout, stderr=stderr)
        identity = dict(pid=process.pid, boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            start_ticks=Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[19])
        code = process.wait()
    record = dict(command=command, process=identity, binary_sha256=sha(artifacts/binary),
                  returncode=code, result_sha256=sha(output) if output.is_file() else None,
                  logs={log.name: dict(bytes=log.stat().st_size, sha256=sha(log)) for log in logs})
    save(sample / (role + '-process.json'), record)
    if code:
        raise subprocess.CalledProcessError(code, command)
    if role == 'timing' and any(log.stat().st_size for log in logs):
        raise ValueError('production timing produced output; inspect timing.stdout and timing.stderr')
    return record


def combine(timing, diagnostic):
    header = lambda obj: {k:v for k,v in obj.items() if k not in ('scales','variants','timed_sequence')}
    if header(timing) != header(diagnostic):
        raise ValueError('native timing/diagnostic identities differ')
    def paired(quiet, detail):
        if header(quiet) != header(detail) or 'variants' in quiet or 'timed_sequence' in detail:
            raise ValueError('native sequence role or identity differs')
        return dict(detail, timed_sequence=quiet['timed_sequence'])
    if timing['case_id'] == 'E09-COIN-SPLIT-MERGE':
        if any([s['rounds'] for s in v['scales']] != [1, 8] for v in (timing, diagnostic)):
            raise ValueError('native Coin scales differ')
        return dict(diagnostic, scales=[paired(a,b) for a,b in zip(timing['scales'],diagnostic['scales'])])
    return paired(timing, diagnostic)


def run_pair(artifacts, sample, spec, env, manifest_sha256):
    quiet = launch(artifacts, sample, 'timing', spec, dict(env, TXPLANE_VM_QUIET='1', TXPLANE_REPORT_MEMORY_BACKEND='0'))
    detail = launch(artifacts, sample, 'diagnostics', spec, env)
    result = combine(*(json.loads((sample/(role+'.json')).read_bytes()) for role in ('timing','diagnostics')))
    save(sample/'result.json', result)
    save(sample/'provenance.json', dict(schema='txplane.e09.quiet-pair.v1', command=quiet['command'],
        process=quiet['process'], returncode=0, timing=quiet, diagnostics=detail,
        artifact_manifest_sha256=manifest_sha256,
        input_spec_sha256=sha(spec), result_sha256=sha(sample/'result.json')))
    return result


def main():
    run, sample = Path(os.environ['TXPLANE_RUN_DIR']), Path(os.environ['TXPLANE_SAMPLE_DIR'])
    config = json.loads((run/'config/effective.json').read_text())
    if config['profile']['name'] == 'paper':
        from e09_scope import RETIRED
        raise ValueError(RETIRED)
    artifacts, _ = artifacts_for(run, config['e09'])
    env = {k:v for k,v in os.environ.items() if not k.startswith('TXPLANE_')}
    env.update({k:os.environ[k] for k in ('TXPLANE_SEED','TXPLANE_ITERATION')})
    case = config['case']['id']
    if case in e09_cases.SCENARIOS:
        spec = run / 'config/inputs' / e09_cases.specification(case)
        command = [str(artifacts/'txplane-e09'), str(artifacts/'kernel.elf'), str(artifacts/'smoke.bpa'),
                   str(spec), str(sample/'result.json')]
        subprocess.run(command, env=env, check=True)
        save(sample/'provenance.json', dict(command=command, returncode=0,
             artifact_manifest_sha256=config['e09']['artifact_manifest_sha256'], result_sha256=sha(sample/'result.json')))
        return
    from e09_sampling import for_run
    spec = sample/'input-spec.json'
    save(spec, for_run(run, config))
    run_pair(artifacts, sample, spec, env, config['e09']['artifact_manifest_sha256'])


if __name__ == '__main__':
    main()
