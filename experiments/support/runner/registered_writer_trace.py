"""Freeze the declared guest, run its business sequence and bind offline replay to the actual driver."""
from pathlib import Path
import json

from build_storage import verify_provenance
from e05_comp import command, write
from e07_r06_build import fixture
from performance_host import exclusive, selected_cpu
from real_evidence import file_digest as sha, require


def trace_artifacts(output, build):
    return dict(kernel=build/'kernel-module.elf', symbols=build/'kernel-module-symbols.txt',
                guest_bpa=output/'fixture/guest.bpa')


def verify_fixture(output, build, project, members):
    work = output/'fixture'
    producer = json.loads((build/'resolved.json').read_bytes())
    driver = build/'plain-trace-driver'
    artifacts = trace_artifacts(output, build)
    source = verify_provenance(work/'source')
    guest = json.loads((work/'manifest.json').read_bytes())
    require(producer['compiled_probe'] == 'trace' and
            all(sha(p) == producer['files'][p.name] for p in (artifacts['kernel'], artifacts['symbols'], driver)),
            'writer trace producer identity differs')
    require(guest['source_sha256'] == sha(work/'source/source.json') and guest['project'] == project
            and guest['members'] == list(members) and set(guest['artifacts']) ==
            {'kernel.elf', 'guest.bpa', *(n+'.so' for n in members)}
            and all(sha(work/n) == h for n,h in guest['artifacts'].items())
            and sha(artifacts['kernel']) == guest['artifacts']['kernel.elf'], 'writer guest or kernel differs')
    return artifacts, source


def execute(root, output, build, project, members, request_for, reader):
    root, output, build = (Path(p).resolve() for p in (root, output, build))
    with exclusive():
        output.mkdir(parents=True, exist_ok=False)
        paths = trace_artifacts(output, build)
        fixture(output/'fixture', project, members, kernel=paths['kernel'])
        request = request_for({k: dict(path=str(p), sha256=sha(p)) for k,p in paths.items()},
                              sha(root/project/'guest.rs'), sha(reader))
        write(output/'request.json', request)
        command(['taskset', '-c', str(selected_cpu()), build/'plain-trace-driver', '--control-sequence',
                 output/'request.json', output/'raw.jsonl'], root, output)
