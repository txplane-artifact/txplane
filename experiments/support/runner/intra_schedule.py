"""Read-only, host-derived intra-experiment execution table; never starts a run."""
import argparse
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path

from component_reuse import write
from domain_execution import discover_topology
from intra_execution import allocations, physical_cpus

# A row describes a real adapter and its indivisible unit, not an invented CLI.
CATALOG = (
    ('E01', 'real_batch.py', 'Final state function', 'All states are completed → RESET', 'No timing required; check the component cache first'),
    ('E02', 'experiments/e02-authorization/pipeline.py', 'Existing native fork workers', 'Retain the original limits of 1–4 workers per process and single-threaded parent processes', 'No timing required; keep the existing implementation as it is'),
    ('E03', 'domain_build.py / domain_experiment.py', 'Generate the source code pool; native off-sequence', 'Tools → Independent Source Code Pool; Maintain block/checkpoint/calibration barriers', 'The preliminary and formal plans are verified separately; anything less than ten artifacts must be registered separately to control the budget'),
    ('E04', 'control_closeout.py / control_build.py / control_normal.py / control_science.py', 'Independent variant compilation; normal/science supports up to 4 lanes; complete three-way comparison and historical data', 'Independent e04-only batch: Prepare → Strict reuse/necessary rework → Composite run → Verify', 'Use e04-reuse for complete original artifacts. Verify safe, overlay, PATH and regression evidence separately from the main batch'),
    ('E05', 'e05_experiment.py', 'Shared construction; FUNC/SEC; COMP Complete Sample Pieces', 'Two types of artifacts are prepared simultaneously; after COMP is released, the entire function pool will be available', 'No timing required; reuse of identical artifact and original'),
    ('E06', 'e06_r07_profile.py / e06_paper_run.py', 'Variant×mode compilation; complete production of the block', 'Limited diagnosis → production block; seven cases within the block follow a fixed order', 'The original agreement stipulates that seven artifacts cannot be expanded; they can only be explicitly registered as whole-run-pairs'),
    ('E07-G1', 'e07_build.py / e07_experiment.py', 'Host variant; conditions × all paired block variants', 'Pre-check/Original calibration → Admission → samples', 'Pre-check serial; officially ten blocks for independent pairing'),
    ('E07-G2', 'e07_g2_causal.py', 'Independent transport objects and static linking; complete transport paired group', 'Neutral core once; unified original ELF audit after parallel linking', 'Twelve pieces; the negative remains reserved and does not serve as a performance duplicate'),
    ('E07-G3', 'e07_g3_r04.py / e07_g3_sampling.py', 'Rules ×probe construction; scenarios ×block in four positions', 'Prepare the lock according to the same rules; rotate the position within the block', 'Twelve pieces; identical construction and admission originals'),
    ('E07-G4', 'e07_g4_sampling.py', 'Independent component construction; point×block three routes', 'The artifact is generated once, with independent target/logs. The original semantics/capacity gate → complete three-way block', 'Ten pieces; no successful TPS due to capacity rejection, no interference with performance comparison'),
    ('E07-G5', 'e07_g5_current.py', 'policy×probe – Construction; scene×block – Two strategies', 'Fix the active slots of each CPU; maintain constraints on input and inode', 'Ten yuan; the complete business history is not split'),
    ('E07-G6', 'e07_g6_closeout.py / e07_g6_experiment.py', 'Variant compilation; bypass/reuse for both arms', 'Clear Diagnosis → Original Calibration/Admission → Paired Blocks', 'Ten yuan; no splitting of cache history'),
    ('E07-G7', 'e07_g7_build.py / e07_g7_experiment.py', 'mode×probe compilation; scene×block four modes', 'Sharing Guest/Kernel → Host variant; original admission gate', 'Twelve pieces; four modes per pair with the same core'),
    ('E08', 'e08_batch.py / e08_group_build.py / e08_crossover.py', 'A–E; represent artifacts; point×block dual backends', 'A–E → F; the true independent reconstruction of F is retained', 'Crossover: twelve pieces; continue to reference the original G1/G2 artifacts'),
    ('E09', 'e09_batch.py / e09_executor.py / e09_timing.py', 'Artifact; PGO backend; Application × Backend × AB Block', 'Receipt → Instrument → Train → Merge → On; Warmup/AA Barrier', '27 services/28 functions; only measurement across LLC; at least ten paired blocks per condition'),
    ('E10', 'e10_experiment.py', 'Native strongly scalable worker model', 'Wait for all other tasks to exit; the system operates in a monopolistic mode', 'Keep the original CPU mask, core count hierarchy, sampling, and statistics; no concurrent matrix units'),
)


def render(out):
    out = Path(out).resolve()
    if out.exists():
        raise ValueError('preserve the previous table; use a new output directory')
    lanes = discover_topology()
    rows = [dict(zip(('experiment', 'adapter', 'unit', 'barrier', 'qualification'), row)) for row in CATALOG]
    build = allocations('build', 100)
    functional = allocations('functional', 100)
    value = dict(schema='txplane.intra-schedule.v1', status='CAPABILITY_INVENTORY_NOT_EXECUTABLE',execution_authority=False,
        observed_at=datetime.now(timezone.utc).isoformat(), affinity=sorted(os.sched_getaffinity(0)),
        physical_cpus=physical_cpus(), llc_lanes=lanes, build_pools=build,
        functional_pools=functional, experiments=rows,
        limitation='Reservations only. Native controls and original experiment oracles are still required.')
    write(out / 'schedule.json', value)
    with (out / 'schedule.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader(); writer.writerows(rows)
    lines = ['# Internal multi-core capability list (not execution schedule))', '', 'This is the theoretical upper limit for entry capabilities and the overall system. The execution only reads the schedule-plan.json for a unified batch. This file does not allocate any running resources.', '',
        f"Observation time: {value['observed_at']}; Physical core {len(value['physical_cpus'])}; Independent LLC lane {lanes['workers']}.", '',
        'Compilation process CPU pool: `' + json.dumps(build) + '`; Functional Process CPU Pool:`' + json.dumps(functional) + '`.', '',
        'Selected CPU for formal calculation: `' + ','.join(map(str, lanes['cpus'])) + 'The CPU, memory, and I/O reservations of the parent scheduler will further tighten these limits.', '',
        '| Experiment | Actual entrance | Irreplaceable units | Dependency/Barrier | Reuse and parallel qualification |',
        '| --- | --- | --- | --- | --- |']
    for row in rows:
        lines.append('| ' + ' | '.join(row.values()) + ' |')
    lines += ['', 'Compiling requires checking the content cache first. When the timing evidence is missing, it will be handled according to the main planning timing_policy. Tasks that require qualifications should not be quietly retried in serial; no automatic rerun control is provided.'
        'The table lists candidate CPU assignments. Each batch records its actual bindings and start and end times under intra/.', '']
    (out / 'capability-inventory.md').write_text('\n'.join(lines))
    print(out / 'capability-inventory.md')
    return value


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    render(parser.parse_args().output)
