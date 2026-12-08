"""Complete G3 branch pilot using existing builds, semantic gates and oracles."""
from dataclasses import asdict
from copy import deepcopy
import json
from pathlib import Path
import statistics

from build_storage import record_source, source_identity
from e05_comp import command, write
from e07_g3_r04 import prepare, current_config, diagnostic_builds
import e07_g3_r04_admission as admission
import e07_g3_sampling as sampling
from e07_g3_mixed import run as mixed_run
from e07_r06_contract import freeze_opt012_design
from performance_host import exclusive, snapshot, topology
from real_evidence import require

ROOT = Path(__file__).resolve().parents[3]


def run(out, cpu):
    out = Path(out).resolve()
    config = current_config()
    prepare(out, config=config)
    source = record_source(ROOT, out/'source')
    freeze_opt012_design(ROOT, out)
    config['builds'] = {name: str(out/'builds'/(name+'-off')) for name in ('mixed','nr','gs')}
    traces = {name: out/'builds'/(name+'-trace') for name in ('mixed','nr','gs')}
    identities = diagnostic_builds(out)
    real = [s for s in sampling.timing_scenarios(config) if s.rule != 'MixedStateScanV2']
    require(len(real) == 7, 'G3 real-rule catalog changed')
    protocol = dict(schema='txplane.branch-g3-pilot.v1', cpu=cpu, config=config,
        real_scenarios=[asdict(s) for s in real], real_blocks=1, real_roles=sampling.roles(),
        mixed_profile='quick', mixed_blocks=4, mixed_steady=10,
        comparisons=sampling.comparisons(config), capacity_policy=config['capacity_policy'],
        formal_timing_eligible=False, host=topology(cpu))
    write(out/'pilot-protocol.json', protocol)
    mixed = Path(config['builds']['mixed'])
    with exclusive():
        evidence = admission.mixed_evidence(mixed, traces['mixed'], out/'mixed-admission', cpu,
            builds=identities, capacity_policy=config['capacity_policy'])
        evidence.update(admission.real_evidence(config, {k:traces[k] for k in ('nr','gs')}, out/'real-admission', cpu))
        settings = dict(memory_backend='software-mmu', interpreter_loop='reference-with-step-quiet',
            toolchain=admission.read(mixed/'toolchains.json')['toolchains'],
            optimization=admission.read(mixed/'compile-profile.json')['environment'],
            resource_budgets=admission.read(mixed/'build-options.json')['configuration']['projections']['abi'])
        spec = dict(schema=admission.INPUT_SCHEMA, config=config, builds=identities,
                    common_settings=settings, evidence=evidence)
        write(out/'admission-input.json', spec)
        accepted = admission.audit(spec)
        write(out/'admission.json', accepted)
        require(all(accepted['gates'][name] == 'PASS' for name in admission.SEMANTIC_GATES),
                'G3 semantic gates incomplete; preserve attempt')
        mixed_run(mixed, out/'mixed-pilot', 'quick', cpu)
        rows = []
        for scenario in real:
            build = sampling.build_for(config, scenario)
            for placement in sampling.positions(config, 0):
                directory = out/'real-pilot'/scenario.id/placement
                directory.mkdir(parents=True)
                request = sampling.request_for(build, scenario, placement, 0)
                write(directory/'request.json', request)
                driver = sampling.driver_for(build, scenario, placement)
                before = snapshot(cpu)
                command(['env','-u','TXPLANE_CACHE_ROOT','taskset','-c',str(cpu),driver,
                    '--control-sequence',directory/'request.json',directory/'raw.jsonl'],ROOT,directory,timeout=3600)
                write(directory/'host.json',dict(cpu=cpu,host_before=before,host_after=snapshot(cpu)))
                result = sampling.verify_cell(directory, scenario, placement, request,
                    process=dict(driver=driver,expected_cpu=cpu))
                write(directory/'verification.json',result)
                rows.append(dict(scenario=scenario.id,placement=placement,block=0,
                    directory=directory.relative_to(out).as_posix(),result=result))
                write(out/'real-pilot-progress.json',rows)
        require(source_identity(ROOT) == source['files'], 'source changed during G3 branch pilot')
        result = dict(status='PASS', real_cells=len(rows), real_transactions=len(rows)*103,
            mixed=admission.read(out/'mixed-pilot/summary.json'), semantic_gates=accepted['gates'],
            formal_timing_eligible=False, qualification='complete branch pilot catalog; no twelve-block formal G3 claim')
        write(out/'completion.json', result)
    return result


def validate_real_protocol(protocol, real):
    # JSON encodes the dataclass axes tuple as an array. Compare the exact
    # registered scenario fields in that same wire representation.
    expected = [asdict(s) | {'axes': list(s.axes)} for s in real]
    require(protocol['real_scenarios'] == expected and protocol['real_blocks'] == 1
            and protocol['real_roles'] == sampling.roles(), 'G3 real plan differs')


def verify(out):
    """Rebuild pilot results and admission from raw, including after relocation."""
    from e07_g3_execution import verify_command
    from e07_g3_mixed import matrix, request, verify as mixed_verify
    from e07_g3_matrix import PLACEMENTS
    out = Path(out).resolve()
    read = admission.read
    protocol, original = read(out/'pilot-protocol.json'), read(out/'admission-input.json')
    old = Path(original['config']['builds']['mixed']).parent.parent
    def moved(value):
        path = Path(value)
        require(path.is_absolute() and path.is_relative_to(old), 'unknown G3 result locator')
        return out/path.relative_to(old)
    config = deepcopy(original['config'])
    config['builds'] = {name:str(moved(path)) for name,path in config['builds'].items()}
    config['mixed_trace_build'] = str(out/'builds/mixed-trace')
    config['real_trace_builds'] = {name:str(out/'builds'/(name+'-trace')) for name in ('nr','gs')}
    identities = {str(moved(path)):digest for path,digest in original['builds'].items()}
    common = dict(original, config=config, builds=identities, evidence={})
    admission.audit(common, config, identities)
    saved = read(out/'admission.json')
    require(set(original['evidence']) == set(admission.SEMANTIC_GATES), 'G3 semantic inventory differs')
    for name in admission.SEMANTIC_GATES:
        item = dict(original['evidence'][name])
        item['path'] = str(moved(item['path']))
        directory, evidence = admission.load_evidence(item,name,original['builds'])
        value = admission.VERIFIERS[name](directory,evidence,config)
        require(json.loads(json.dumps(value)) == saved['results'][name] and saved['gates'][name] == 'PASS',
                'G3 semantic replay differs: '+name)
    cpu = protocol['cpu']
    real = [s for s in sampling.timing_scenarios(config) if s.rule != 'MixedStateScanV2']
    validate_real_protocol(protocol, real)
    rows = read(out/'real-pilot-progress.json')
    expected = {(s.id,p) for s in real for p in PLACEMENTS}
    require(len(rows) == len(expected) == 28, 'G3 real pilot population differs')
    seen = set()
    for row in rows:
        key = row['scenario'], row['placement']
        require(key in expected and key not in seen and row['block'] == 0, 'G3 repeated or unknown real cell')
        seen.add(key)
        scenario = next(s for s in real if s.id == key[0])
        directory = out/'real-pilot'/key[0]/key[1]
        require(row['directory'] == directory.relative_to(out).as_posix(), 'G3 real path changed')
        build = sampling.build_for(config,scenario)
        actual = read(directory/'request.json')
        admission.compare_request(actual,sampling.request_for(build,scenario,key[1],0))
        result = sampling.verify_cell(directory,scenario,key[1],actual,process=dict(
            driver=sampling.driver_for(build,scenario,key[1]),
            original_driver=sampling.driver_for(Path(original['config']['builds'][
                'nr' if scenario.rule == 'NoReentry' else 'gs']),scenario,key[1]),
            original_directory=old/row['directory'],expected_cpu=cpu))
        require(result == row['result'] == read(directory/'verification.json'), 'G3 real raw replay differs')
    build = Path(config['builds']['mixed'])
    original_build = Path(original['config']['builds']['mixed'])
    mixed = out/'mixed-pilot'
    plan = read(mixed/'plan.json')
    points = matrix()
    require(plan['profile'] == 'quick' and plan['points'] == points and plan['blocks'] == 4
            and plan['steady'] == 10 and plan['cpu'] == cpu, 'G3 mixed pilot schedule differs')
    def cell(relative,place,point,block,steps):
        directory = mixed/relative
        actual = read(directory/'request.json')
        admission.compare_request(actual,request(build,place,point['S'],point['R'],point['N'],block,steps))
        verify_command(directory,actual,admission.gate_driver(build,place),
            original_directory=old/'mixed-pilot'/relative,
            original_driver=admission.gate_driver(original_build,place),expected_cpu=cpu)
        result = mixed_verify(directory)
        require(result == read(directory/'verification.json'), 'G3 mixed raw oracle differs')
        return result
    for place in PLACEMENTS:
        cell(Path('gates')/place,place,dict(S=1024,R=1,N=4),0,[('negative',3),('recovery',None)])
    records = read(mixed/'progress.json')
    keys = {(p['id'],place,b) for p in points for place in PLACEMENTS for b in range(4)}
    require(len(records) == len(keys), 'G3 mixed pilot missing/extra cells')
    steps = [('cold',None)]+[('warmup',None)]*2+[('steady',None)]*10
    for row in records:
        key = row['point'],row['placement'],row['block']
        require(key in keys, 'G3 unknown/duplicate mixed point');keys.remove(key)
        point = next(p for p in points if p['id'] == key[0])
        relative = Path(f'block-{key[2]:02}')/key[0]/key[1]
        require(row['directory'] == str(relative), 'G3 mixed path differs')
        result = cell(relative,key[1],point,key[2],steps)
        warm = [r for r in result['results'] if r['role'] == 'steady']
        derived = dict(point=key[0],placement=key[1],block=key[2],directory=str(relative),
            service_ns=statistics.median(r['service_ns'] for r in warm),
            cpu_ns=statistics.median(r['cpu_ns'] for r in warm),gas=statistics.median(r['gas'] for r in warm),
            cold_ns=result['results'][0]['service_ns'])
        require(derived == row, 'G3 pilot block statistics differ')
    summaries = []
    for point in points:
        entry = dict(point)
        for place in PLACEMENTS:
            selected = [r for r in records if r['point'] == point['id'] and r['placement'] == place]
            ns = statistics.median(r['service_ns'] for r in selected)
            entry[place] = dict(warm_ms=ns/1e6,tps=1e9/ns,gas=statistics.median(r['gas'] for r in selected),
                cold_ms=statistics.median(r['cold_ns'] for r in selected)/1e6)
        summaries.append(entry)
    summary = dict(status='PASS',scope='mixed-v2 paired exploratory rerun',profile='quick',blocks=4,steady=10,
        formal_timing_eligible=False,scenarios=summaries,transaction_count=len(records)*13+8)
    require(summary == read(mixed/'summary.json'), 'G3 mixed summary differs')
    result = dict(status='PASS',real_cells=28,real_transactions=28*103,mixed=summary,semantic_gates=saved['gates'],
        formal_timing_eligible=False,qualification='complete branch pilot catalog; no twelve-block formal G3 claim')
    require(result == read(out/'completion.json'), 'G3 combined pilot result differs')
    return result
