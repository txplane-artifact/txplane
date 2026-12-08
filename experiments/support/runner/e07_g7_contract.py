"""G7 frozen workload, build and sampling contracts; no execution or qualification shortcut."""
from collections import Counter

from e05_experiment import require
from e07_r06_contract import public_capacity

CASE = 'E07-EXECUTION-ORGANIZATION'
MODES = {'T': 'transaction-vm', 'F': 'frame-fresh', 'P': 'frame-pool', 'H': 'host-frames'}
PROBES = ('off', 'count', 'trace')
ORDERS = ('TFHP', 'FPTH', 'PHFT', 'HTPF')
CAPACITY = public_capacity()


def scenes():
    rows = [(f'scale-{n}', dict(calls=n)) for n in (1, 8, 64)]
    rows += [(f'object-{mode}-{size}', dict(calls=8, size=size, semantic=mode,
              write_pages=int(mode == 'rw'))) for mode in ('ro', 'rw')
             for size in (256, 4096, 65536) if (mode, size) != ('ro', 4096)]
    rows += [(f'depth-{depth}', dict(calls=3, depth=depth)) for depth in (2, 4)]
    return [dict(id=name, calls=1, depth=2, size=4096, semantic='ro', write_pages=0) | values
            for name, values in rows]


def plan(profile, sampling_revision=2):
    require(profile in ('quick', 'debug', 'paper'), 'G7 profile must be quick/debug/paper')
    paper = profile == 'paper'
    require(type(sampling_revision) is int and sampling_revision in (1,2), 'unknown G7 sampling revision')
    steady = (100 if sampling_revision == 1 else 20) if paper else 1
    jobs = []
    for scene in scenes():
        for block in range(12 if paper else 1):
            for position, mode in enumerate(ORDERS[block % 4]):
                jobs.append(dict(id=f"{scene['id']}-b{block:02}-{mode}-off", scene=scene['id'],
                    block=block, position=position, mode=mode, probe='off',
                    input={k: v for k, v in scene.items() if k != 'id'},
                    cold=1, warmup=2 if paper else 0, steady=steady))
    return dict(schema='txplane.e07.g7.plan.v3' if paper and sampling_revision == 2 else 'txplane.e07.g7.plan.v2', case_id=CASE, profile=profile,
        **(dict(sampling_revision=2) if paper and sampling_revision == 2 else {}),
        modes=MODES, scenes=scenes(), jobs=jobs,
        sampling=dict(blocks=12 if paper else 1, orders=list(ORDERS), rotations=3 if paper else 0,
            cold=1, warmup=2 if paper else 0, steady=steady,
            seed=0, bootstrap_replicates=10000, confidence=.95,
            unit='paired block steady medians', comparisons=['T-F', 'T-P', 'T-H']),
        controls=dict(memory_backend='software-mmu', formal_loop='reference-with-step-quiet',
            gas_budget=50_000_000, process_memory_bytes=4 * 1024**3,
            public_capacity=CAPACITY, engine='serial', object_ro='controlled-shared-backing',
            object_rw='unique-write-authority-handoff', cleanup_policy='dirty-pages',
            cold_factory='new-after-deployment-ledger-snapshot',
            readonly_preparation='empty-factory-caches'),
        scope='main matrix only; semantic, resource, clean and calibration gates are separate',
        science_pass=False)


def features(mode, probe, *, backend="software-mmu"):
    require(mode in MODES and probe in PROBES, 'G7 invalid compiled organization/probe')
    require(backend in ('software-mmu', 'host-mmu'), 'G7 unknown memory backend')
    return [backend+'-only', 'e07-execution-' + MODES[mode]] + (
        ['e07-probe-' + probe] if probe != 'off' else [])


def compiled(mode, probe, *, backend="software-mmu"):
    features(mode, probe, backend=backend)
    return dict(reference_paths=True, execution_mode=MODES[mode], probe_mode=probe,
                cleanup_policy='dirty-pages', formal_loop='reference-with-step-quiet',
                memory_backend=backend)


def verify_build_selection(resolved, mode, probe, *, split_boundaries=False, backend="software-mmu"):
    """Exact resolved Cargo feature sets, never requested labels alone.

    Formal builds exclude the additional foundation/workload acceptance observer;
    those artifacts are separately identified semantic diagnostics.
    """
    requested = set(features(mode, probe, backend=backend))
    common = {backend, backend+'-only', 'e07-reference-paths',
              'e07-cleanup-dirty-pages', 'e07-execution'} | requested
    expected = {'txplane_chain': common | {'riscv32-vm'},
                'riscv32_vm': common | (set() if split_boundaries and mode=='T' else {'e07-execution-boundaries'})}
    require(set(resolved) == set(expected), 'G7 missing or extra resolved crate')
    for crate, selected in resolved.items():
        require(len(selected) == len(set(selected)) and set(selected) == expected[crate],
                'G7 resolved features differ: ' + crate)


def verify_schedule(metadata):
    from science_acceptance import stage_record
    metadata = stage_record(metadata)
    require(metadata == plan(metadata['profile'], metadata.get('sampling_revision',1)), 'G7 frozen main schedule differs')
    expected = 12 if metadata['profile'] == 'paper' else 1
    cells = Counter((j['scene'], j['mode']) for j in metadata['jobs'])
    require(len(cells) == 40 and set(cells.values()) == {expected}, 'G7 missing main path cell')
