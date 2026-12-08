#!/usr/bin/env python3
"""Content-addressed Stable V1 build cache. Never cache execution evidence.

Only an isolated, clean source checkout may call this helper. The shell builder
holds a per-key flock across lookup/build/publication. A cache is local build
state, not an authenticated artifact distribution service.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROLES = {'kernel', 'object_reader', 'object_writer', 'multi_member', 'byte_return',
         'observe_module', 'observe_error_module', 'observe_no_write_module', 'direct_module', 'cross_view',
         'call_enter_deny_module'}
ROLES.update(f'observe_{n}' for n in (0, 1, 2, 8, 9, 20))


import importlib.util
_digest_spec = importlib.util.spec_from_file_location('build_file_digests', Path(__file__).resolve().parents[2] / 'scripts/build_tools/build-file-digests.py')
_digests = importlib.util.module_from_spec(_digest_spec)
_digest_spec.loader.exec_module(_digests)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def source_inputs(root):
    # Conservative dependency closure: retain all SDK, ABI, Kernel, contract and
    # build scripts, including tracked ABI dependencies and linker scripts.
    # Host VM/Chain implementation and documentation do not generate workloads.
    roots = ['kernel', 'common', 'sdk-and-tools', 'contract-examples', 'scripts',
             'vm/scripts', 'chain/txplane-chain/programs', 'Cargo.toml',
             'Cargo.lock', 'rust-toolchain.toml', '.cargo']
    listing = subprocess.check_output(['git', '-C', str(root), 'ls-tree', '-rz',
                                       'HEAD', '--', *roots])
    inputs = []
    for row in listing.split(b'\0'):
        if not row:
            continue
        info, name = row.split(b'\t', 1)
        path = name.decode()
        parts = Path(path).parts
        if path == 'kernel/kernel.elf':
            continue
        if parts[0] == 'contract-examples' and any(
                p in {'out', 'target', 'target-gen-meta', '.make'} for p in parts):
            continue
        inputs.append([path, info.decode()])
    return inputs


def identity(root, report):
    value = json.loads(report.read_text())
    if value.get('status') != 'PASS':
        raise ValueError('cache requires successful toolchain preflight')
    # Run-private checkout paths are not build inputs.
    normalized = json.loads(json.dumps(value).replace(str(root), '$SOURCE'))
    external = {}
    trees = set()
    for toolchain in value['toolchains'].values():
        for name in ('rustc', 'cargo'):
            external[toolchain[name]['path']] = _digests.sha256(toolchain[name]['path'])
        rustc = Path(toolchain['rustc']['path'])
        trees.add(rustc.parent.parent / 'lib')
    for tool in value['linker'].values():
        # Toolchain reports also contain unavailable optional tools and nested
        # guest/build input inventories.  Those complete records already feed
        # the normalized identity above.  Hash executable entries themselves;
        # unlike a Rust sysroot, their parent directories may be shared system
        # trees with unrelated symlinks and are not an input closure.
        if not isinstance(tool, dict) or not tool.get('path'):
            continue
        path = Path(tool['path']).resolve()
        if not path.is_file():
            raise ValueError('missing linker tool: ' + str(path))
        external[str(path)] = _digests.sha256(path)
    # Hash sysroot libraries as well as executables: a version string alone does
    # not detect a locally replaced linker, target library or shared library.
    for tree in sorted(trees):
        for path in sorted(tree.rglob('*')):
            if path.is_symlink() and path.is_dir():
                raise ValueError('cannot fingerprint symlinked toolchain directory: ' + str(path))
            if path.is_file():
                external[str(path)] = _digests.sha256(path)
    assembler = shutil.which('riscv64-unknown-elf-as')
    if not assembler:
        raise ValueError('missing RV32 assembler')
    external[str(Path(assembler).resolve())] = _digests.sha256(assembler)
    cargo_home = Path(os.environ.get('CARGO_HOME', str(Path.home() / '.cargo')))
    for name in ('config', 'config.toml'):
        path = cargo_home / name
        if path.exists():
            external[str(path)] = _digests.sha256(path)
    env = {k: v for k, v in os.environ.items() if k.startswith(
        ('RUST', 'CARGO', 'GEN_CONTRACT', 'RISCV', 'CC', 'CXX', 'AR', 'LD', 'SDK', 'MAKE',
         'PROFILE', 'FEATURES', 'STRIP', 'ABI_', 'META_', 'PATH'))
        and k not in {'CARGO_TARGET_DIR', 'CARGO_BUILD_JOBS', 'CARGO_MAKEFLAGS',
                      'MAKEFLAGS', 'MFLAGS', 'MAKELEVEL'}}
    value = dict(schema=1, suite_id=7, sources=source_inputs(root),
                 toolchains=normalized, external=external, environment=env)
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def checked_files(directory, manifest):
    if manifest.get('schema') != 1 or manifest.get('suite_id') != 7 or manifest.get('fallback') != 0:
        raise ValueError('invalid cache manifest')
    rows = manifest['artifacts']
    if len(rows) != len(ROLES) or {row['role'] for row in rows} != ROLES:
        raise ValueError('incomplete or duplicate cache roles')
    for row in rows:
        relative = Path(row['path'])
        path = directory / relative
        if relative.is_absolute() or '..' in relative.parts or not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError('artifact escapes cache directory')
        if path.is_symlink() or not path.is_file() or not path.stat().st_size or digest(path) != row['sha256']:
            raise ValueError('missing/corrupt cache artifact: ' + str(relative))
    return {row['path'] for row in rows}


def restore(entry, output, key, commit):
    if not entry.exists() and not entry.is_symlink():
        return False
    try:
        if entry.is_symlink():
            raise ValueError('cache entry is a symlink')
        manifest = json.loads((entry / 'manifest.json').read_text())
        if manifest['cache']['key'] != key:
            raise ValueError('cache key mismatch')
        producer = manifest['cache']['built_from_commit']
        if not isinstance(producer, str) or not producer or producer != manifest['source_commit']:
            raise ValueError('missing or inconsistent producer provenance')
        paths = checked_files(entry, manifest)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ValueError('CACHE_INVALID: '+str(error)) from error
    for relative in paths:
        target = output / relative
        # Existing parent directories belong to this run's private checkout.
        if not target.resolve().is_relative_to(output.resolve()):
            raise ValueError('artifact escapes output directory')
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry / relative, target)
    checked_files(output, manifest)
    manifest['source_commit'] = commit
    manifest['cache']['hit'] = True
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return True


def publish(entry, output, key):
    if entry.exists() or entry.is_symlink():
        raise ValueError('CACHE_INVALID: refusing to overwrite existing entry')
    manifest = json.loads((output / 'manifest.json').read_text())
    paths = checked_files(output, manifest)
    manifest['cache'] = dict(key=key, built_from_commit=manifest['source_commit'], hit=False)
    entry.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix='.publish-', dir=entry.parent))
    try:
        for relative in paths:
            target = temporary / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(output / relative, target)
        (temporary / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        checked_files(temporary, manifest)
        temporary.rename(entry)
        (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['key', 'restore', 'publish'])
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--entry', type=Path)
    parser.add_argument('--key')
    args = parser.parse_args()
    if args.action == 'key':
        print(identity(args.source_root, args.output_dir / 'toolchains.json'))
    elif args.action == 'restore':
        commit = subprocess.check_output(['git', '-C', str(args.source_root), 'rev-parse', 'HEAD'], text=True).strip()
        return 0 if restore(args.entry, args.output_dir, args.key, commit) else 1
    else:
        publish(args.entry, args.output_dir, args.key)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(str(error),file=sys.stderr)
        raise SystemExit(2)
