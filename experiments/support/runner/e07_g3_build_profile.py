"""Common experimental compiler profile; production templates remain unchanged.

An rv32im linker flag does not enable Rust M code generation. Give generated
guest/module workspaces an explicit matching target as well as matching release
optimization, so software multiplication cannot masquerade as placement cost.
"""
import json
import hashlib
import os
from pathlib import Path

ENV = {
    'CARGO_PROFILE_RELEASE_OPT_LEVEL': '3',
    'CARGO_PROFILE_RELEASE_LTO': 'true',
    'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1',
    'CARGO_PROFILE_RELEASE_LTO_OPT_LEVEL': '3',
}

def llvm_tool(toolchains, name):
    """Use the verified pinned toolchain, not a developer's PATH/absolute path."""
    kernel=toolchains['kernel']
    path=Path(kernel['sysroot'])/'lib/rustlib'/kernel['rustc']['host']/'bin'/name
    if not path.is_file():raise ValueError('missing pinned LLVM tool: '+str(path))
    return path


def target(work, template):
    work, template = Path(work), Path(template)
    value = json.loads(template.read_text())
    value['features'] = '+m,-a,-c,-f,-d'
    path = work / '.platform/riscv32im-unknown-linux-musl.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + '\n')
    return path


def workspace(work):
    work = Path(work)
    manifest = work / 'Cargo.toml'
    text = manifest.read_text()
    text = text.replace('opt-level="z"', 'opt-level=3').replace('lto=false', 'lto=true')
    manifest.write_text(text)
    target(work, work / '.platform/riscv32im-unknown-linux-musl.json')
    # Generated guest AND guard configs must follow the selected toolchain.
    # Setting Make's RISCV_TOOLCHAIN alone leaves Cargo's linker/sysroot stale.
    config = work / '.cargo/config.toml'
    if config.is_file():
        selected = str(Path(os.environ.get('RISCV_TOOLCHAIN', '/opt/riscv32g-musl-new')).resolve())
        text = config.read_text().replace('/opt/riscv32g-musl-new', json.dumps(selected)[1:-1])
        config.write_text(text)


def record(build):
    build = Path(build)
    paths = sorted(set(build.glob('workspace*/.platform/riscv32im-unknown-linux-musl.json')) |
                   set(build.glob('guard-workspace/.platform/riscv32im-unknown-linux-musl.json')))
    files = {}
    for path in paths:
        if json.loads(path.read_text())['features'] != '+m,-a,-c,-f,-d':
            raise ValueError('G3 target does not enable M')
        for item in (path, path.parent.parent / 'Cargo.toml', path.parent.parent / 'Cargo.lock',
                     path.parent.parent / '.cargo/config.toml'):
            if not item.is_file():
                continue
            files[str(item.relative_to(build))] = hashlib.sha256(item.read_bytes()).hexdigest()
    if not files:
        raise ValueError('no generated G3 targets')
    (build / 'compile-profile.json').write_text(json.dumps(dict(
        schema='txplane.e07.g3-compile-profile.v1', environment=ENV, files=files,
        kernel_target='riscv32im-unknown-none-elf', guest_features='+m,-a,-c,-f,-d',
        note='Same opt-level 3, full LTO, one codegen unit; PIC guest versus static Kernel ABI remains intrinsic.'
    ), indent=2) + '\n')
