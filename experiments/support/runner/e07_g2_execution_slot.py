"""Run sealed G2 executables on one private file backing within a paired sample."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import uuid

SCHEME = 'same-file-per-pair-v1'
PAGE = 4096
CHUNK = 256 * 1024


def digest_file(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(CHUNK), b''):
            result.update(block)
    return result.hexdigest()


def paired_request_bytes(request):
    # Only the host's sequence label previously named the transport. All guest
    # fields, including the immutable artifact identities and seed, remain bound.
    fields = {k:v for k,v in request.items() if k != 'sequence_id'}
    payload = json.dumps(fields, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    fields['sequence_id'] = 'g2-' + hashlib.sha256(payload).hexdigest()
    return (json.dumps(fields, sort_keys=True, indent=2, ensure_ascii=False)+'\n').encode()


def command(directory, cpu, disable_aslr=True):
    args = ['taskset', '-c', str(cpu), str(directory/'driver'), '--ipc-object-sequence',
            str(directory/'request.json'), str(directory/'result.json')]
    return ['setarch', 'x86_64', '-R', *args] if disable_aslr else args


def write_changed_pages(source, target):
    """Keep each identical file page intact. Only a scratch inode is writable."""
    pages = 0
    with source.open('rb') as src, target.open('r+b', buffering=0) as dst:
        offset = 0
        for part in iter(lambda: src.read(CHUNK), b''):
            old = dst.read(len(part))
            if old != part:
                for at in range(0, len(part), PAGE):
                    desired = part[at:at+PAGE]
                    if old[at:at+PAGE] != desired:
                        dst.seek(offset+at)
                        if dst.write(desired) != len(desired):
                            raise OSError('short write to private G2 executable')
                        pages += 1
                dst.seek(offset+len(part))
            offset += len(part)
        if os.fstat(dst.fileno()).st_size != offset:
            dst.truncate(offset)
    return pages


def stat_is_private(info, state):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
            and (info.st_dev, info.st_ino) == (state['device'], state['inode']))


def verify_binding(groups, key, sha256, binding, request_sha256=None):
    """All arms of a paired sample must execute from the same scratch inode."""
    if (not isinstance(binding, dict) or binding.get('scheme') != SCHEME
            or binding.get('group') != key or binding.get('executable_sha256') != sha256
            or not isinstance(binding.get('request_sha256'), str) or len(binding['request_sha256']) != 64
            or (request_sha256 is not None and binding['request_sha256'] != request_sha256)
            or not isinstance(binding.get('generation'), str) or not binding['generation']
            or not all(type(binding.get(k)) is int and binding[k] >= 0
                       for k in ('device','inode','changed_file_pages'))):
        raise ValueError('G2 executable binding does not match the registered arm')
    identity = (binding['device'], binding['inode'], binding['generation'], binding['request_sha256'])
    if groups.setdefault(key, identity) != identity:
        raise ValueError('G2 paired arms used different executable backings or request bytes')


class ExecutionSlot:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.driver = self.directory/'driver'
        self.record = self.directory/'slot.json'
        self.state = json.loads(self.record.read_text()) if self.record.exists() else None

    def select(self, group):
        if self.state is not None and self.state['group'] == group:
            stat = self.driver.stat(follow_symlinks=False)
            if not stat_is_private(stat, self.state):
                raise ValueError('the registered private backing of this G2 pair was replaced')
            return
        with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as fresh:
            os.fchmod(fresh.fileno(), 0o700)
            stat = os.fstat(fresh.fileno())
        os.replace(fresh.name, self.driver)
        self.state = dict(group=group, device=stat.st_dev, inode=stat.st_ino, generation=uuid.uuid4().hex)
        tmp = self.record.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.state)+'\n')
        tmp.replace(self.record)

    @contextmanager
    def launch(self, group, binary, sha256, request, output):
        self.select(group)
        if os.path.samefile(self.driver, binary):
            raise ValueError('G2 staging must have its own inode')
        response = self.directory/'result.json'
        if response.exists():
            archive = self.directory/'interrupted'
            archive.mkdir(exist_ok=True)
            response.replace(archive/(uuid.uuid4().hex+'.json'))
        if output.exists():
            raise FileExistsError(output)
        pages = write_changed_pages(Path(binary), self.driver)
        if digest_file(self.driver) != sha256:
            raise ValueError('staged G2 executable differs from its audited ELF')
        submitted = request.read_bytes()
        (self.directory/'request.json').write_bytes(submitted)
        try:
            yield dict(scheme=SCHEME, **self.state, changed_file_pages=pages, executable_sha256=sha256,
                       request_sha256=hashlib.sha256(submitted).hexdigest())
        finally:
            if response.exists():
                response.replace(output)

    def finish(self):
        """Call only after all requested receipts have been sealed."""
        for p in (self.driver, self.record, self.directory/'request.json'):
            p.unlink(missing_ok=True)
        if not any(self.directory.iterdir()):
            self.directory.rmdir()
