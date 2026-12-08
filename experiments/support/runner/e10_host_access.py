"""Locate the administrator-installed E10 guardian for this exact source version."""
import hashlib
from pathlib import Path
import subprocess
import sys

RUNNER = Path(__file__).resolve().parent
INSTALL = Path('/usr/local/libexec/txplane-e10')
FILES = ('e10_host_control.py', 'e10_frequency_probe.py', 'e10_host_policy.py',
         'e10_topology.py', 'e10_contract.py', 'e10_resources.py')
SETUP = 'sudo bash scripts/install-env.sh --system-only --with-e10-host-control'


def version(root):
    digest = hashlib.sha256()
    for name in FILES:
        digest.update(name.encode() + b'\0' + hashlib.sha256((root/name).read_bytes()).digest())
    return digest.hexdigest()


def command(action, *args):
    installed = INSTALL/version(RUNNER)/FILES[0]
    if installed.is_file():
        return ['sudo', '-n', '-k', str(installed), action, *args]
    if INSTALL.exists():
        raise ValueError(f'Install the matching E10 host controller from this checkout using: {SETUP}')
    # Existing dedicated hosts may already authorize this precise invocation.
    return ['sudo', '-n', '-k', '/usr/bin/python3', '-IB', str(RUNNER/FILES[0]), action, *args]


def main():
    action, = sys.argv[1:]
    if action not in ('preflight', 'historical-preflight', 'recover'):
        raise ValueError('unexpected host control action')
    result = subprocess.run(command(action), stderr=subprocess.PIPE, text=True)
    if result.returncode:
        sys.stderr.write(result.stderr)
        if 'sudo:' in result.stderr:
            print(f'An administrator can provision noninteractive E10 access using: {SETUP}', file=sys.stderr)
    return result.returncode


if __name__ == '__main__':
    sys.exit(main())
