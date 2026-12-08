"""Cargo dependency evidence shared by experiment executor builds."""
import json
import os
from pathlib import Path
import shlex
import tarfile

from e05_experiment import require
from e07_build import sha, tomllib


def cargo_depfiles(target, cargo_output):
    """Select one rustc dependency inventory per artifact reported by this Cargo invocation."""
    target = Path(target).resolve()
    selected = set()
    for line in Path(cargo_output).read_text().splitlines():
        if not line.startswith('{'):
            continue
        artifact = json.loads(line)
        if artifact.get('reason') != 'compiler-artifact':
            continue
        candidates = set()
        for name in artifact['filenames']:
            product = Path(name).resolve()
            require(product.is_relative_to(target) and product.is_file(), 'Cargo product outside its build target or missing: '+name)
            if 'custom-build' in artifact['target']['kind']:
                # Cargo gives the published build-script name; the rustc depfile uses its hashed name.
                candidates.update(path for path in product.parent.glob('*.d')
                                  if path.with_suffix('').is_file() and path.with_suffix('').samefile(product))
            elif name == artifact.get('executable'):
                candidates.add(product.with_suffix('.d'))
            elif product.name.startswith('lib') and product.suffix in ('.rlib','.rmeta','.so','.a','.dylib'):
                candidates.add(product.with_name(product.stem[3:]+'.d'))
        require(len(candidates)==1 and all(path.is_file() for path in candidates),
                'Missing or ambiguous dependency inventory for Cargo artifact '+artifact['target']['name'])
        selected.update(candidates)
    require(selected, 'Cargo emitted no compiler artifact dependency inventory')
    return sorted(selected)


def host_dependencies(root, target, inputs, *, registry_record=None, cargo_output=None):
    """Bind local includes and verify Cargo registry inputs even inside checkout.

    A task-local CARGO_HOME is storage, not project source. Its selected files
    must match the .crate archive pinned by a recorded Cargo.lock; merely
    residing below a cache-named directory never exempts an input.
    """
    root,target=Path(root).resolve(),Path(target).resolve();found=set();registry_files={}
    cargo_home=Path(os.environ.get('CARGO_HOME',str(Path.home()/'.cargo'))).resolve()
    registry=cargo_home/'registry/src'
    depfiles = cargo_depfiles(target,cargo_output) if cargo_output is not None else (target/'release/deps').glob('*.d')
    for depfile in depfiles:
        for name in shlex.split(depfile.read_text().replace('\\\n',' ')):
            if name.endswith(':'):continue
            path=(root/name).resolve()
            if not path.is_file() or path.is_relative_to(target):continue
            if path.is_relative_to(registry):
                parts=path.relative_to(registry).parts
                require(len(parts)>=3,'invalid registry dependency path')
                registry_files.setdefault(parts[:2],set()).add(path)
            elif path.is_relative_to(root):
                found.add(str(path.relative_to(root)))
    evidence=dict(schema='txplane.cargo-registry-inputs.v1',locks={},packages=[])
    if cargo_output is not None:
        evidence['cargo_output_sha256']=sha(cargo_output)
        evidence['active_depfiles']={p.relative_to(target).as_posix():sha(p) for p in depfiles}
    if registry_files:
        pins={}
        for name,digest in inputs.items():
            if Path(name).name!='Cargo.lock':continue
            require(sha(root/name)==digest,'compiler Cargo.lock changed: '+name)
            evidence['locks'][name]=digest
            for package in tomllib.loads((root/name).read_text()).get('package',[]):
                if package.get('source','').startswith('registry+') and package.get('checksum'):
                    pins.setdefault(package['name']+'-'+package['version'],set()).add(package['checksum'])
        for (index,package),paths in sorted(registry_files.items()):
            archive=cargo_home/'registry/cache'/index/(package+'.crate')
            require(archive.is_file() and len(pins.get(package,()))==1
                    and sha(archive) in pins[package], 'registry archive is not locked: '+package)
            selected={p.relative_to(registry/index/package).as_posix():sha(p) for p in paths}
            with tarfile.open(archive) as bundle:
                for name,digest in selected.items():
                    member=bundle.getmember(package+'/'+name)
                    require(member.isfile(),'registry source is not a regular archive member')
                    stream=bundle.extractfile(member)
                    require(stream is not None and __import__('hashlib').sha256(stream.read()).hexdigest()==digest,
                            'registry source differs from locked archive: '+package+'/'+name)
            evidence['packages'].append(dict(package=package,archive_sha256=sha(archive),files=selected))
    if registry_record is not None:registry_record.update(evidence)
    require(found,'compiler dependency evidence absent')
    require(found<=inputs.keys(),'compiler inputs missing from cache identity: '+str(sorted(found-inputs.keys())))
    return sorted(found)
