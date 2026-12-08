"""L14 fixture: root and returned sibling policies share the cumulative budget."""
import argparse
import json
import shutil
import sys
from pathlib import Path

from e05_comp import command, write
from e07_security import ROOT, sha
from opt010_objects import prepare as prepare_objects


def prepare(out, kernel):
    prepare_objects(out, kernel, type_counts=(4,), policies=True)
    template = ROOT / 'contract-examples/txplane_perf_sensitive'
    work = out / 'security'
    work.mkdir()
    for name in ('.platform', '.cargo'):
        shutil.copytree(template / 'security-modules' / name, work / name)
    shutil.copyfile(template / '.platform/txplane-security.ld', work / '.platform/txplane-security.ld')
    shutil.copyfile(template / 'rust-toolchain.toml', work / 'rust-toolchain.toml')
    module = work / 'guard'
    (module / 'src').mkdir(parents=True)
    shutil.copyfile(ROOT / 'experiments/workloads/w-opt010-objects-v1/policy_guard.rs', module / 'src/lib.rs')
    (work / 'Cargo.toml').write_text('[workspace]\nmembers=["guard"]\nresolver="2"\n[profile.release]\npanic="abort"\nstrip=true\nopt-level="z"\nlto=true\ncodegen-units=1\n')
    (module / 'Cargo.toml').write_text(f'[package]\nname="opt010_policy_guard"\nversion="0.1.0"\nedition="2021"\n[lib]\ncrate-type=["cdylib"]\n[dependencies]\ntxplane-security-sdk={{path="{ROOT}/sdk-and-tools/crates/txplane-security-sdk"}}\n')
    (module / 'build.rs').write_text('fn main(){if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a|a=="riscv32"){println!("cargo:rustc-link-arg=-T{}/../.platform/txplane-security.ld",std::env::var("CARGO_MANIFEST_DIR").unwrap());println!("cargo:rustc-link-arg=-Wl,-soname,libopt010_policy_guard.so");}}')
    cache = ROOT / 'experiments/results/compiler-cache/opt010-objects'
    env = dict(CARGO_NET_OFFLINE='true', CARGO_BUILD_JOBS='4')
    command([sys.executable, ROOT / 'sdk-and-tools/crates/txplane-build/scripts/cargo_module.py',
             '--artifact-name', 'opt010_policy_guard', '--output', out / 'policy_guard.elf', '--',
             'cargo', 'build', '--release', '--target', '.platform/riscv32im-unknown-linux-musl.json',
             '-p', 'opt010_policy_guard'], work, out, env | {'CARGO_TARGET_DIR': str(cache / 'security')})
    command(['cargo', 'build', '--offline', '--locked', '--manifest-path', ROOT / 'sdk-and-tools/Cargo.toml',
             '-p', 'txplane-kernel-module', '--bin', 'txplane-security-pack'], ROOT, out,
            env | {'CARGO_TARGET_DIR': str(cache / 'security-pack')})
    command([cache / 'security-pack/debug/txplane-security-pack', 'pack', '--input', out / 'policy_guard.elf',
             '--output', out / 'policy_guard.txar', '--module-id', '97', '--hook-mask', '4',
             '--stack-budget', '1024', '--error-code', '77', '--target-profile', 'stable-v1',
             '--kernel', kernel], ROOT, out, env)
    manifest = json.loads((out / 'resolved.json').read_text())
    manifest['policy_guard'] = {'path': str(out / 'policy_guard.txar'), 'sha256': sha(out / 'policy_guard.txar')}
    manifest['policy_guard_source_sha256'] = sha(module / 'src/lib.rs')
    write(out / 'resolved.json', manifest)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.output.resolve(), args.kernel.resolve())
