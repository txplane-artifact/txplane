"""Install a root-owned, versioned guardian and authorize only its checked operations."""
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'experiments/support/runner'))
from e10_host_access import FILES, INSTALL, RUNNER, version

SUDOERS = Path('/etc/sudoers.d')


def trusted_directory(path):
    for directory in (path, *path.parents):
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError(f'E10 installation requires a root-owned protected directory: {directory}')


def install(user):
    if os.geteuid() != 0 or not user or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]*', user) or pwd.getpwnam(user).pw_uid == 0:
        raise ValueError('run the administrator step with sudo from the experiment account')
    source_version = version(RUNNER)
    destination = INSTALL/source_version
    for path in (*reversed(INSTALL.parents), INSTALL):
        if not path.exists():
            path.mkdir(mode=0o755)
        trusted_directory(path)
    if not destination.exists():
        with tempfile.TemporaryDirectory(dir=INSTALL) as temp:
            stage = Path(temp)/'guardian'
            stage.mkdir(mode=0o755)
            for name in FILES:
                (stage/name).write_bytes((RUNNER/name).read_bytes())
                (stage/name).chmod(0o755 if name == FILES[0] else 0o644)
            if version(stage) != source_version:
                raise ValueError('E10 guardian changed while being installed')
            stage.rename(destination)
    trusted_directory(destination)
    if version(destination) != source_version:
        raise ValueError('installed E10 guardian differs from its version')
    trusted_directory(SUDOERS)
    # Only the root-owned executable is authorized. The checkout and all other
    # Python commands remain outside this rule.
    text = f'{user} ALL=(root) NOPASSWD: NOSETENV: {destination/FILES[0]}\n'
    with tempfile.TemporaryDirectory(dir=SUDOERS, prefix='.txplane-') as temp:
        entry = Path(temp)/'rule'
        entry.write_text(text)
        entry.chmod(0o440)
        subprocess.run(['/usr/sbin/visudo', '-cf', str(entry)], check=True)
        os.replace(entry, SUDOERS/f'txplane-e10-{user}')


if __name__ == '__main__':
    install(sys.argv[1])
