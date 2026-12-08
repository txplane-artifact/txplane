#!/usr/bin/env python3
"""Run contract Cargo with the selected linker; copy its reported dynamic library."""
import argparse
import filecmp
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact-name')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--keep-unchanged', action='store_true',
                        help='preserve destination mtime when the ELF bytes are unchanged')
    parser.add_argument('cargo', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.cargo[1:] if args.cargo[:1] == ['--'] else args.cargo
    if not command or bool(args.artifact_name) != bool(args.output):
        parser.error('supply a Cargo command and both --artifact-name/--output for builds')
    env = os.environ.copy()
    if Path(command[0]).name == 'cargo':
        sys.path.insert(0, str(Path(__file__).resolve().parents[4] / 'scripts'))
        from txplane_config.integration import build_environment
        env = build_environment(command, env, prepare=True, script_recipe=True)
    linker = Path(__file__).resolve().with_name('riscv-linker.sh')
    env['CARGO_TARGET_RISCV32IM_UNKNOWN_LINUX_MUSL_LINKER'] = str(linker)
    # Cargo cannot see environment read inside a fixed linker wrapper. Include
    # its selected toolchain in rustc's options so switching toolchains in the
    # same target directory cannot return a fresh ELF linked by the previous one.
    toolchain = Path(env.get('RISCV_TOOLCHAIN', '/opt/riscv32g-musl-new')).absolute()
    identity = hashlib.sha256(str(toolchain).encode() + b'\0' + linker.read_bytes())
    gcc = toolchain / 'bin/riscv32-linux-musl-gcc'
    if gcc.is_file():
        identity.update(gcc.read_bytes())
    flag = f'--cfg=txplane_riscv_toolchain="{identity.hexdigest()}"'
    if 'CARGO_ENCODED_RUSTFLAGS' in env:
        env['CARGO_ENCODED_RUSTFLAGS'] += ('\x1f' if env['CARGO_ENCODED_RUSTFLAGS'] else '') + flag
    elif 'RUSTFLAGS' in env:
        env['RUSTFLAGS'] += (' ' if env['RUSTFLAGS'] else '') + flag
    else:
        # Cargo merges this array with project rustflags; never replace a
        # project's atomic/static linking, entry symbol or strict ELF flags.
        command += ['--config', 'target.riscv32im-unknown-linux-musl.rustflags=' + json.dumps([flag])]
    if args.output is None:
        return subprocess.run(command, env=env).returncode
    # Remove host source paths from guest ELF panic locations and debug sections.
    command += ['-Ztrim-paths', '--config', 'profile.release.trim-paths="object"']
    command.append('--message-format=json-render-diagnostics')
    artifacts = set()
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                print(line, end='', flush=True)
                continue
            if message.get('reason') == 'compiler-message':
                rendered = message.get('message', {}).get('rendered')
                if rendered:
                    print(rendered, end='', file=sys.stderr)
            target = message.get('target', {})
            if (message.get('reason') == 'compiler-artifact'
                    and target.get('name') == args.artifact_name
                    and {'cdylib', 'dylib'}.intersection(
                        target.get('crate_types', target.get('kind', [])))):
                artifacts.update(Path(p).resolve() for p in message.get('filenames', [])
                                 if p.endswith('.so'))
        status = process.wait()
    if status:
        return status
    if len(artifacts) != 1 or not next(iter(artifacts), Path()).is_file():
        print(f'expected exactly one Cargo dynamic library for {args.artifact_name}; got {sorted(map(str, artifacts))}',
              file=sys.stderr)
        return 1
    source = artifacts.pop()
    if args.keep_unchanged and args.output.is_file() and filecmp.cmp(source, args.output, shallow=False):
        print(f'Cargo artifact unchanged: {source} -> {args.output}')
        return 0
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        shutil.copy2(source, temporary_path)
        temporary_path.replace(args.output)
    finally:
        temporary_path.unlink(missing_ok=True)
    print(f'Cargo artifact: {source} -> {args.output}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
