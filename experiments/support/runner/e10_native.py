"""Frozen native parallel-bench invocation with an external process-pool observer."""
from experiment_timing import timed
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import signal
import sys
import subprocess
import time

from e10_contract import require
from e10_provenance import sha
from e10_resources import monitor,record,observe_membership
from performance_host import snapshot, topology, check_snapshot


def write(path, value):
    Path(path).write_text(json.dumps(value,indent=2,sort_keys=True)+'\n')


def physical_cpus(required=None, *, host=None):
    from e10_topology import discover
    selected = (host if host is not None else discover())['physical']
    if required is not None:
        require(len(selected) >= required, f'{required} distinct physical cores required')
        selected = selected[:required]
    return [dict(cpu=cpu, topology=topology(cpu)) for cpu in selected]


@contextmanager
def native_child(argv, options, cpus, controller):
    if controller is None:
        with subprocess.Popen(argv, preexec_fn=lambda: os.sched_setaffinity(0,cpus), **options) as child:
            yield child, None
        return
    # The user process starts on housekeeping, waits for the guardian to move its
    # PID, pins itself and execs the native binary. The exec preserves PID / ticks.
    # CLOEXEC acknowledges successful exec before any pool observation.
    with ExitStack() as stack:
        start_r, start_w = [stack.enter_context(os.fdopen(fd, mode, buffering=0))
                            for fd, mode in zip(os.pipe(), ('rb','wb'))]
        ready_r, ready_w = [stack.enter_context(os.fdopen(fd, mode, buffering=0))
                            for fd, mode in zip(os.pipe(), ('rb','wb'))]
        code = """import os, sys
gate, ready = map(int, sys.argv[1:3])
if os.read(gate, 1) != b'1': sys.exit(125)
os.close(gate)
os.set_inheritable(ready, False)
os.sched_setaffinity(0, set(map(int, sys.argv[3].split(','))))
os.execv(sys.argv[4], sys.argv[4:])
"""
        launcher = [sys.executable, '-I', '-S', '-c', code, str(start_r.fileno()),
                    str(ready_w.fileno()), ','.join(map(str,cpus)), *argv]
        with subprocess.Popen(launcher, pass_fds=(start_r.fileno(),ready_w.fileno()), **options) as child:
            start_r.close()
            ready_w.close()
            try:
                attachment = controller.request('attach', pid=child.pid)
                start_w.write(b'1')
                start_w.close()
                if ready_r.read(1) or child.poll() is not None:
                    raise RuntimeError('isolated native child failed to start')
                yield child, attachment
            finally:
                start_w.close()
                if child.poll() is None:
                    try: os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError: pass
                    child.wait()


@timed('Execute sub-task')
def invoke(root, binary, arguments, output, cpus, *, timeout=1800, resources=False, runtime=None, controller=None, short_batch_observer=False):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    argv=list(map(str,[binary,*arguments]));before={str(cpu):snapshot(cpu) for cpu in cpus}
    info={str(cpu):topology(cpu) for cpu in cpus}
    from execution_protocol import execution_environment
    binding={} if runtime is None else dict(runtime_manifest=str(runtime),runtime_manifest_sha256=sha(runtime))
    environment=execution_environment(**binding)
    environment.update(TXPLANE_VM_QUIET='1',TXPLANE_REPORT_MEMORY_BACKEND='1')
    write(output/'command.json',dict(argv=argv,cwd=str(root),binary_sha256=sha(binary),runtime=binding,
        cpus=cpus,timeout_seconds=timeout,resource_observation=resources,
        environment_overrides=dict(TXPLANE_VM_QUIET='1',TXPLANE_REPORT_MEMORY_BACKEND='1')))
    started=time.monotonic_ns();code=None;pool=None;failure=None;identity=None
    if controller is not None:
        from e10_host_policy import observation, verify_observation
        isolated = dict(stage=controller.stage, host_policy=controller.name, before=observation(controller.stage, controller.host))
        verify_observation(controller.stage, isolated['before'], controller.host)
    try:
        with (output/'stdout.log').open('xb') as stdout,(output/'stderr.log').open('xb') as stderr:
            # Apply the budget before exec, so the first procfs sweep cannot
            # mistakenly observe the wrapper's broader inherited affinity.
            options = dict(cwd=root, stdout=stdout, stderr=stderr, start_new_session=True, env=environment)
            with native_child(argv, options, cpus, controller) as (child, attachment):
                if controller is not None:
                    isolated['attachment'] = attachment
                identity=dict(pid=child.pid,boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    start_ticks=int(Path(f'/proc/{child.pid}/stat').read_text().rsplit(')',1)[1].split()[19]))
                try:
                    if resources:
                        pool=record(child.pid)
                        group = None
                        if short_batch_observer:
                            from e10_host_policy import CG, GROUP
                            require(controller is not None,'fast membership census needs an exclusive cgroup')
                            group = CG / GROUP
                        with observe_membership(pool,group):
                            monitor(child,timeout,evidence=pool)
                    code=child.wait(timeout=timeout)
                except BaseException:
                    try:os.killpg(child.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    code=child.wait();raise
    except BaseException as error:
        failure=repr(error);raise
    finally:
        after={str(cpu):snapshot(cpu) for cpu in cpus}
        write(output/'exit.json',dict(returncode=code,wall_ns=time.monotonic_ns()-started,error=failure))
        if identity is not None:write(output/'process.json',identity)
        description = 'cooperative activity lock; no IRQ/SMT/frequency or external-process isolation'
        if controller is not None:
            isolated['after'] = observation(controller.stage, controller.host)
            write(output/'isolation.json', isolated)
            description = controller.name
            for key in info:
                info[key]['coordination'] = controller.name
                before[key]['note'] = after[key]['note'] = 'outside guest timing; see isolation.json for applied controls'
        write(output/'host.json',dict(topology=info,before=before,after=after,isolation=description))
        if pool is not None:write(output/'pool.json',pool)
    require(code==0,'native command failed; preserve '+str(output))
    for cpu in cpus:
        check_snapshot(info[str(cpu)],before[str(cpu)]);check_snapshot(info[str(cpu)],after[str(cpu)])
    return pool
