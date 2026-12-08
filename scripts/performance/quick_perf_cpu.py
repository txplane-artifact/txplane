"""Choose once before sampling, using host load rather than benchmark scores."""
import os
from pathlib import Path
import time


def counters():
    result = {}
    for line in Path('/proc/stat').read_text().splitlines():
        fields = line.split()
        if fields and fields[0].startswith('cpu') and fields[0][3:].isdigit():
            values = list(map(int, fields[1:9]))  # guest time is already included in user/nice
            if len(values) == 8:
                result[int(fields[0][3:])] = (sum(values), values[3])
    return result


def rank_samples(samples, allowed, siblings):
    rows = []
    for cpu in sorted(allowed):
        group = set(siblings.get(cpu) or [cpu]) | {cpu}
        own, core = [], []
        for before, after in zip(samples, samples[1:]):
            loads = {}
            for member in group:
                if member not in before or member not in after:
                    break
                total = after[member][0] - before[member][0]
                idle = after[member][1] - before[member][1]
                if total <= 0 or idle < 0 or idle > total:
                    break
                loads[member] = 1 - idle / total
            if len(loads) != len(group):
                break
            own.append(loads[cpu])
            core.append(max(loads.values()))
        if len(own) == len(samples) - 1 and own:
            rows.append({'cpu': cpu, 'siblings': sorted(group),
                         'topology_known': bool(siblings.get(cpu)),
                         'busy_mean': sum(own) / len(own), 'busy_peak': max(own),
                         'core_busy_mean': sum(core) / len(core), 'core_busy_peak': max(core)})
    return sorted(rows, key=lambda r: (not r['topology_known'], r['core_busy_peak'],
                                      r['core_busy_mean'], r['busy_mean'], r['cpu']))


def select_cpu(requested=None):
    allowed = os.sched_getaffinity(0)
    if not allowed:
        raise ValueError('no CPUs available in process affinity')
    if requested is not None:
        if requested not in allowed:
            raise ValueError('requested CPU not available')
        return requested, {'mode': 'explicit', 'selected_cpu': requested}
    from performance_host import cpu_list, optional_text
    siblings = {cpu: cpu_list(optional_text(
        f'/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list')) for cpu in allowed}
    start = time.monotonic()
    try:
        samples = [counters()]
        for _ in range(3):
            time.sleep(0.3)
            samples.append(counters())
        rows = rank_samples(samples, allowed & os.sched_getaffinity(0), siblings)
    except (OSError, ValueError) as error:
        raise ValueError('CPU load detection failed; specify --cpu explicitly') from error
    if not rows:
        raise ValueError('no valid CPU load samples; specify --cpu explicitly')
    cpu = rows[0]['cpu']
    warning = None
    if rows[0]['core_busy_peak'] > 0.2:
        warning = 'Selected core was busy (>20% in at least one window); contention may affect TPS.'
    if not rows[0]['topology_known']:
        warning = 'SMT topology unavailable; sibling contention could not be evaluated.'
    return cpu, {'mode': 'auto-load', 'selected_cpu': cpu, 'allowed_cpus': sorted(allowed),
                 'sampling_seconds': time.monotonic() - start, 'candidates': rows,
                 'policy': 'minimize peak then mean core busy fraction, own mean, CPU ID; fixed for whole run',
                 'warning': warning,
                 'limitation': 'Host load heuristic, not fastest-core proof or exclusive CPU reservation.'}


DEFAULT_PRIME_MS = 250


def primed_command(command, evidence, milliseconds=DEFAULT_PRIME_MS):
    """Keep taskset affinity and exec the driver immediately after host-only work."""
    import sys
    if not 0 <= milliseconds <= 5000:
        raise ValueError("CPU priming must be between 0 and 5000 ms")
    if milliseconds == 0:
        return command
    return command[:3] + [sys.executable, str(Path(__file__).resolve()),
                          "--prime-exec", str(milliseconds), str(evidence)] + command[3:]


def prime_and_exec(milliseconds, evidence, command):
    import json
    if not 0 < milliseconds <= 5000 or not command:
        raise ValueError("invalid CPU priming request")
    cpus = sorted(os.sched_getaffinity(0))
    if len(cpus) != 1:
        raise ValueError("CPU priming requires exactly one pinned CPU")
    frequency = Path(f"/sys/devices/system/cpu/cpu{cpus[0]}/cpufreq/scaling_cur_freq")
    def read_frequency():
        try:
            return frequency.read_text().strip()
        except OSError:
            return None
    before = read_frequency()
    start, cpu_start = time.monotonic_ns(), time.process_time_ns()
    # Fixed CPU time, never conditional on measured TPS/frequency. No Guest is
    # run and no transaction state is warmed. Contention remains observable.
    while time.process_time_ns() - cpu_start < milliseconds * 1_000_000:
        pass
    record = dict(schema="txplane.cpu-priming.v1", cpu=cpus[0], requested_ms=milliseconds,
                  cpu_ns=time.process_time_ns()-cpu_start, wall_ns=time.monotonic_ns()-start,
                  frequency_khz_before=before, frequency_khz_after=read_frequency(),
                  policy="fixed-host-cpu-time-before-exec; no Guest calls; no frequency guarantee")
    with Path(evidence).open("x") as output:
        json.dump(record, output, indent=2)
        output.write("\n")
    os.execv(command[0], command)


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 5 or sys.argv[1] != "--prime-exec":
        raise SystemExit("internal usage: --prime-exec MILLISECONDS EVIDENCE DRIVER [ARGS...]")
    prime_and_exec(int(sys.argv[2]), sys.argv[3], sys.argv[4:])
