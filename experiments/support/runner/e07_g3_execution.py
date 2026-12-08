"""Bind G3 raw data to a completed sealed-driver process, without rerunning it.

The JSONL footer precedes the producer's final flush/fsync. A valid transcript
alone therefore cannot establish successful process completion. Historical
v1/v2 samplers retain their frozen verifier; R04 requires this additional proof.
"""
import json
import math
from pathlib import Path, PurePosixPath
import re

from e05_comp import DRIVER_LAUNCH_SETTINGS
from e07_security import sha
from real_evidence import require


def absolute_locator(value):
    require(isinstance(value, str) and value and PurePosixPath(value).is_absolute()
            and '..' not in PurePosixPath(value).parts, 'invalid original process locator')
    return str(PurePosixPath(value))


def relocated_reference(item, original_root, directory):
    """Resolve an original locator within its sealed relocated evidence tree."""
    original = PurePosixPath(absolute_locator(item['path']))
    base = PurePosixPath(absolute_locator(str(original_root)))
    require(original.is_relative_to(base), 'artifact was outside original sealed evidence')
    directory = Path(directory).resolve()
    path = directory / original.relative_to(base)
    require(path.resolve().is_relative_to(directory) and path.is_file() and not path.is_symlink(),
            'relocated artifact escapes evidence or is missing')
    require(sha(path) == item['sha256'], 'relocated artifact digest differs')
    return path


def verify_command(directory, request, driver, *, original_directory=None,
                   original_driver=None, allow_setup=False, expected_cpu=None):
    """Read relocated bytes while checking the exact recorded input locators.

    ``driver`` names the actual sealed artifact available for verification;
    original_driver/original_directory retain paths from the frozen run when
    the evidence has moved. A declared expected_cpu requires an explicit
    taskset binding; inherited affinity alone is not recorded process proof.
    No historical command is executed by this checker.
    """
    require(not Path(driver).is_symlink(), 'process driver cannot be a symlink')
    directory, driver = Path(directory).resolve(), Path(driver).resolve()
    recorded_directory = absolute_locator(str(original_directory or directory))
    recorded_driver = absolute_locator(str(original_driver or driver))
    require(Path(recorded_driver).name == driver.name, 'relocated driver filename changed')
    require(not driver.is_symlink() and driver.is_file(), 'missing sealed process driver')
    manifest = json.loads((driver.parent / 'resolved.json').read_text())
    expected_digest = manifest['files'].get(driver.name)
    require(isinstance(expected_digest, str) and sha(driver) == expected_digest,
            'process driver differs from sealed build')
    probes = {vector['probe'] for vector in request['vectors']}
    require(len(probes) == 1 and manifest.get('compiled_probe') in probes,
            'process driver probe differs from requested probe')
    commands_path = directory / 'commands.json'
    require(not commands_path.is_symlink(), 'process commands cannot be a symlink')
    commands = json.loads(commands_path.read_text())
    require(isinstance(commands, list) and commands and (allow_setup or len(commands) == 1),
            'unexpected process command count')
    files, control, logs = {'commands.json': sha(commands_path)}, [], set()
    for index, command in enumerate(commands):
        require(isinstance(command, dict) and type(command.get('exit_code')) is int
                and command['exit_code'] == 0 and command.get('outcome') == 'finished',
                'failed/incomplete process cannot supply G3 evidence')
        elapsed = command.get('elapsed_seconds')
        require(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= 0,
                'missing process duration')
        argv = command.get('argv')
        require(isinstance(argv, list) and argv and all(isinstance(a, str) and a for a in argv),
                'invalid recorded process command')
        log = command.get('log')
        require(isinstance(log, str) and re.fullmatch(r'command-[0-9]{3,}\.log', log)
                and log not in logs, 'invalid/duplicate process log')
        path = directory / log
        require(not path.is_symlink() and path.is_file(), 'missing process log')
        logs.add(log); files[log] = sha(path)
        if '--control-sequence' in argv:
            control.append((index, command))
    require({p.name for p in directory.glob('command-*.log')} == logs,
            'unrecorded process attempt/log')
    require(len(control) == 1 and control[0][0] == len(commands) - 1,
            'exactly one final control-sequence process is required')
    execute = control[0][1]
    argv = execute['argv']
    expected_tail = [recorded_driver, '--control-sequence',
                     str(PurePosixPath(recorded_directory) / 'request.json'),
                     str(PurePosixPath(recorded_directory) / 'raw.jsonl')]
    short = ['env', '-u', 'TXPLANE_CACHE_ROOT']
    expanded = ['env', *(part for name in DRIVER_LAUNCH_SETTINGS for part in ('-u', name))]
    wrapper = expanded if argv[:len(expanded)] == expanded else short
    require(argv[:len(wrapper)] == wrapper and argv[-4:] == expected_tail,
            'process did not execute the frozen driver/request/raw paths')
    prefix = argv[len(wrapper):-4]
    require(not prefix or len(prefix) == 3 and prefix[:2] == ['taskset', '-c']
            and prefix[2].isascii() and prefix[2].isdecimal(), 'unregistered process wrapper/options')
    if expected_cpu is not None:
        require(type(expected_cpu) is int and expected_cpu >= 0, 'invalid frozen process CPU')
        require(prefix == ['taskset', '-c', str(expected_cpu)],
                'process taskset CPU differs from the frozen plan or is missing')
    require(execute.get('environment') == {}, 'unregistered process environment')
    absolute_locator(execute.get('cwd'))
    return dict(driver=dict(path=recorded_driver, sha256=expected_digest), files=files)
