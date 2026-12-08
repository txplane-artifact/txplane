"""OPT-010 L13/L15: source-built members, FUNCTION and V4 request guard."""
import argparse
import json
import shutil
import sys
from pathlib import Path

from e05_comp import command, write
from e07_security import ROOT, sha
from e07_g3_trace_build import guard_linker
from opt010_objects import prepare as prepare_objects


def prepare(out, kernel):
    prepare_objects(out, kernel, type_counts=(4,), functions=True)
    template = ROOT / 'contract-examples/txplane_perf_sensitive'
    cache = ROOT / 'experiments/results/compiler-cache/opt010-objects'
    env = dict(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4')
    command(['cargo', 'build', '--offline', '--locked', '--manifest-path', ROOT / 'sdk-and-tools/Cargo.toml',
             '-p', 'txplane-kernel-module', '--bin', 'txplane-security-pack'], ROOT, out,
            env | {'CARGO_TARGET_DIR': str(cache / 'security-pack')})
    packer = cache / 'security-pack/debug/txplane-security-pack'
    manifest = json.loads((out / 'resolved.json').read_text())
    for name, sdk, source, module_id in [
        ('function_guard', 'txplane-security-sdk', 'function_guard.rs', 98),
        ('function_service', 'txplane-function-sdk', 'function_service.rs', 99),
    ]:
        work = out / name
        (work / 'src').mkdir(parents=True)
        for directory in ('.platform', '.cargo'):
            shutil.copytree(template / 'security-modules' / directory, work / directory)
        shutil.copyfile(template / 'rust-toolchain.toml', work / 'rust-toolchain.toml')
        shutil.copyfile(ROOT / 'experiments/workloads/w-opt010-objects-v1' / source, work / 'src/lib.rs')
        linker = guard_linker(ROOT, work, name == 'function_guard')
        (work / 'Cargo.toml').write_text(f'''[package]
name="opt010_{name}"
version="0.1.0"
edition="2021"
[workspace]
[lib]
crate-type=["cdylib"]
[dependencies]
{sdk}={{path="{ROOT}/sdk-and-tools/crates/{sdk}"}}
[profile.release]
panic="abort"
opt-level="z"
lto=true
codegen-units=1
''')
        (work / 'build.rs').write_text('fn main(){println!("cargo:rustc-link-arg=-T' + str(linker) + '");println!("cargo:rustc-link-arg=-Wl,-soname,libopt010_' + name + '.so");}')
        command([sys.executable, ROOT / 'sdk-and-tools/crates/txplane-build/scripts/cargo_module.py',
                 '--artifact-name', 'opt010_' + name, '--output', out / (name + '.elf'), '--',
                 'cargo', 'build', '--release', '--target', '.platform/riscv32im-unknown-linux-musl.json'],
                work, out, env | {'CARGO_TARGET_DIR': str(cache / 'security')})
        options = ['pack', '--hook-mask', '2', '--abi-version', '4', '--error-code', '77', '--kernel', kernel]
        if name == 'function_service':
            options = ['pack-function', '--max-request-bytes', '16384', '--max-result-bytes', '4', '--error-code', '78']
        command([packer, *options, '--input', out / (name + '.elf'), '--output', out / (name + '.txar'),
                 '--module-id', str(module_id), '--stack-budget', '1024', '--target-profile', 'stable-v1'], ROOT, out, env)
        manifest[name] = {'path': str(out / (name + '.txar')), 'sha256': sha(out / (name + '.txar'))}
        manifest[name + '_source_sha256'] = sha(work / 'src/lib.rs')
    write(out / 'resolved.json', manifest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.output.resolve(), args.kernel.resolve())
