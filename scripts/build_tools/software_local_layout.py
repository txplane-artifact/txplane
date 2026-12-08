#!/usr/bin/env python3
"""Build the opt-in Linux/x86-64 Software hot-layout performance candidate.

No Cargo defaults or VM instructions are changed. Rust v0 names identify the
scalar <4> specialization; the compiler-generated symbol hash is never a rule.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / 'experiments/support/runner'))


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sections(path):
    data = path.read_bytes()
    require(data[:6] == b'\x7fELF\x02\x01', 'layout requires ELF64 little endian')
    require(struct.unpack_from('<H', data, 18)[0] == 62, 'layout requires x86-64')
    offset = struct.unpack_from('<Q', data, 40)[0]
    width, count, strings = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * width) for i in range(count)]
    names = headers[strings]
    names = data[names[4]:names[4] + names[5]]
    return {names[h[0]:].split(b'\0', 1)[0].decode(): {
        'type': h[1], 'flags': h[2], 'address': h[3], 'size': h[5], 'alignment': h[8],
        'link': h[6], 'info': h[7], 'entry_size': h[9],
        'sha256': hashlib.sha256(data[h[4]:h[4] + h[5]]).hexdigest() if h[1] != 8 else None,
    } for h in headers}


def object_symbols(path):
    """Preserve every ELF symbol index and field, permitting string-table repacking."""
    data = path.read_bytes()
    offset = struct.unpack_from('<Q', data, 40)[0]
    width, count, _ = struct.unpack_from('<HHH', data, 58)
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + i * width) for i in range(count)]
    result = []
    for h in headers:
        if h[1] != 2:
            continue
        strings = headers[h[6]]
        strings = data[strings[4]:strings[4] + strings[5]]
        records = []
        for offset in range(h[4], h[4] + h[5], h[9]):
            name, info, other, section, value, size = struct.unpack_from('<IBBHQQ', data, offset)
            records.append((strings[name:].split(b'\0', 1)[0], info, other, section, value, size))
        result.append(records)
    return result


def instructions(driver, symbol, info):
    """Only normalize link-time addresses; retain opcode/operand and branch offsets."""
    output = subprocess.check_output(['objdump', '-dw', '--no-show-raw-insn',
                                     '--disassemble=' + symbol, str(driver)], text=True)
    rows = []
    start, end = info['address'], info['address'] + info['size']
    for line in output.splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s*(.*)', line)
        if not match:
            continue
        address, text = int(match[1], 16), match[2]
        def target(m):
            value = int(m[1], 16)
            return 'SELF+' + hex(value - start) if start <= value < end else '<' + m[2] + '>'
        text = re.sub(r'\b([0-9a-f]+) <([^>]+)>', target, text)
        if '(%rip)' in text:
            text = re.sub(r'-?0x[0-9a-f]+\(%rip\)', 'RIP(%rip)', text).split('#')[0].rstrip()
        rows.append((address - start, text))
    require(rows, 'empty target disassembly')
    return rows


def symbols(path):
    args = ['nm', '-S', '--defined-only', '--no-sort']
    raw = subprocess.check_output([*args, str(path)], text=True).splitlines()
    pretty = subprocess.check_output([*args, '--demangle=rust', str(path)], text=True).splitlines()
    require(len(raw) == len(pretty), 'symbol demangling changed inventory')
    result = {}
    for left, right in zip(raw, pretty):
        a, b = left.split(maxsplit=3), right.split(maxsplit=3)
        if len(a) != 4:
            continue
        require(a[:3] == b[:3], 'symbol demangling changed identity')
        result[a[3]] = dict(address=int(a[0], 16), size=int(a[1], 16), kind=a[2], name=b[3])
    return result


def capture_link(output, args):
    folder = output / 'capture'
    folder.mkdir()
    inputs = folder / 'inputs'
    inputs.mkdir()
    replay = ['cc']
    for index, arg in enumerate(args):
        source = Path(arg)
        if source.is_file() and source.suffix in ('.o', '.a', '.rlib'):
            dest = inputs / (str(index) + '-' + source.name)
            shutil.copy2(source, dest)
            replay.append(str(dest))
        else:
            replay.append(arg)
    write(folder / 'link.json', dict(command=['cc', *args], replay=replay, cwd=str(ROOT)))
    return subprocess.run(['cc', *args]).returncode


def build_reference(output):
    from performance.quick_perf_driver import check_features
    from build_storage import record_source
    for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_TARGET_DIR', 'RUSTC_WRAPPER',
                'RUSTC_WORKSPACE_WRAPPER', 'RUSTUP_TOOLCHAIN', 'RUSTC'):
        require(not os.environ.get(key), 'unset ' + key)
    require(not any(k.startswith(('CARGO_PROFILE_', 'CARGO_TARGET_')) or
                    (k.startswith('CARGO_BUILD_') and k != 'CARGO_BUILD_JOBS') for k in os.environ),
            'unset Cargo profile/target/build overrides')
    output.mkdir(parents=True)
    source = record_source(ROOT, output / 'source')
    # Cargo fingerprints this output-specific linker path. A stable linker path
    # plus an untracked environment variable could reuse a cached executable
    # without invoking the capture linker for a new output directory.
    linker = output / 'capture-linker.py'
    linker.write_text('#!/usr/bin/env python3\nimport runpy\nrunpy.run_path(' +
                      repr(str(Path(__file__).resolve())) + ', run_name="__main__")\n')
    linker.chmod(0o755)
    command = ['cargo', 'rustc', '--locked', '--release', '-p', 'txplane-chain',
               '--no-default-features', '--features', 'software-mmu-only',
               '--bin', 'txplane-contract-runner', '--message-format=json-render-diagnostics',
               '--', '-C', 'save-temps=yes', '-C', 'linker=' + str(linker)]
    # Opt-in process-local override only; v0 carries the const-generic width.
    flags = '-C\x1fsymbol-mangling-version=v0'
    env = os.environ | {'CARGO_ENCODED_RUSTFLAGS': flags,
                        'CARGO_PROFILE_RELEASE_LTO': 'true',
                        'CARGO_PROFILE_RELEASE_CODEGEN_UNITS': '1',
                        'TXPLANE_LOCAL_LAYOUT_CAPTURE': str(output)}
    from txplane_config.integration import build_environment
    env = build_environment(command, env, prepare=True, script_recipe=True)
    with (output / 'cargo.jsonl').open('x') as messages, (output / 'build.log').open('x') as log:
        subprocess.run(command, cwd=ROOT, env=env, stdout=messages, stderr=log, check=True)
    features, executable = {}, None
    for line in (output / 'cargo.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') != 'compiler-artifact':
            continue
        name = item['target']['name']
        if name in ('riscv32_vm', 'txplane_chain', 'txplane_abi'):
            features[name] = item['features']
        if name == 'txplane-contract-runner' and item.get('executable'):
            executable = Path(item['executable'])
    check_features(features, memory_backend='software-mmu')
    require(executable is not None, 'Cargo did not report the executable')
    (output / 'reference').mkdir()
    shutil.copy2(executable, output / 'reference/driver')
    record = dict(source_commit=source['base_commit'], source_patch_sha256=source['patch_sha256'],
                  resolved_features=features, command=command, encoded_rustflags=flags,
                  path=str(output / 'reference/driver'), driver_sha256=sha(output / 'reference/driver'))
    write(output / 'reference/build.json', record)
    print('REFERENCE BUILT', flush=True)


def layout(output):
    from execution_protocol import probe_capabilities
    from performance.quick_perf_driver import check_features
    ref = read(output / 'reference/build.json')
    check_features(ref['resolved_features'], memory_backend='software-mmu')
    driver = Path(ref['path'])
    require(sha(driver) == ref['driver_sha256'], 'reference artifact changed')
    actual = {m: probe_capabilities(driver, m, instrumented=False, memory_backend='software-mmu')
              for m in ('t6', 'workload')}
    ref['capabilities'] = actual
    write(output / 'reference/build.json', ref)
    sym = symbols(driver)
    selected = []
    for symbol, info in sym.items():
        # rust-demangle may include crate disambiguators; remove only those.
        name = re.sub(r'\[[0-9a-f]+\]', '', info['name'])
        loop = '<riscv32_vm::core::base_vm::BaseVMImpl>::run_formal_loop_bound::<'
        caller = '<riscv32_vm::core::base_vm::BaseVMImpl>::run_to_exit_status_with_loop::'
        if name.startswith(loop + caller) and name.endswith(', false, false, false>'):
            selected.append(dict(symbol=symbol, role='loop', **info))
        elif name == '<riscv32_vm::core::vm_state::VMState>::write_virtual_one::<4>':
            selected.append(dict(symbol=symbol, role='write4', **info))
    write(output / 'discovered-symbols.json', sym)
    require(sum(v['role'] == 'loop' for v in selected) == 1,
            'expected one full-check reference-loop specialization; review protocol/source changes')
    require(sum(v['role'] == 'write4' for v in selected) == 1, 'expected exactly one scalar <4> specialization')
    require(all(v['symbol'].startswith('_R') for v in selected), 'layout requires Rust v0 symbols')
    selected.sort(key=lambda v: (v['role'] != 'loop', v['name']))
    link = read(output / 'capture/link.json')
    objects = [Path(a) for a in link['replay'] if a.endswith('.o')]
    candidates = [p for p in objects if all('.text.' + v['symbol'] in sections(p) for v in selected)]
    require(len(candidates) == 1, 'targets must belong to one captured post-LTO object')
    original = candidates[0]
    obj = output / 'layout.o'
    rename, transform = {}, ['llvm-objcopy']
    for index, v in enumerate(selected):
        old, new = '.text.' + v['symbol'], '.opt008.software.hot.' + str(index)
        rename[old] = new
        rename['.rela' + old] = '.rela' + new
        v.update(section=new, original_phase=v['address'] % 64,
                 extent=math.ceil((v['size'] + 63) / 64) * 64)
        transform += ['--rename-section', old + '=' + new]
    transform += [str(original), str(obj)]
    subprocess.run(transform, check=True)
    before, after = sections(original), sections(obj)
    require([rename.get(n, n) for n in before] == list(after), 'object section indices changed')
    for name, value in before.items():
        if value['type'] == 3:
            require(value['flags'] == 0 and after[name]['type'] == 3 and after[name]['flags'] == 0,
                    'string metadata became allocated')
            continue
        if value['type'] == 2:
            require({k: v for k, v in value.items() if k != 'sha256'} ==
                    {k: v for k, v in after[name].items() if k != 'sha256'},
                    'symbol table structure changed')
            continue
        require(value == after[rename.get(name, name)], 'object content/flags changed: ' + name)
    require(object_symbols(original) == object_symbols(obj), 'ELF symbol identity/index/attributes changed')
    write(output / 'selection.json', dict(functions=selected, transform=transform,
          original_object_sha256=sha(original), layout_object_sha256=sha(obj),
          rule='Full-check run_to_exit_status_with_loop specialization (PERF/QUIET_ENTRY/SECURITY_BINDING=false), plus exactly write_virtual_one::<4>.'))
    builds = {'reference': ref}
    control_symbols = None
    expected_code = {v['symbol']: instructions(driver, v['symbol'], v) for v in selected}
    for mode in ('phase-control', 'local64'):
        dest = output / mode
        dest.mkdir()
        # This compact region reserves at most 126 bytes per function beyond its
        # body. Both modes reserve exactly the same extent; no page-sized slots.
        lines = ['SECTIONS {', ' .opt008_software_hot ALIGN(64) : {']
        for index, v in enumerate(selected):
            offset = v['original_phase'] if mode == 'phase-control' else 0
            lines += [f'  __opt008_local_{index} = .;',
                      f'  . = __opt008_local_{index} + {offset};',
                      '  KEEP(*(' + v['section'] + '))',
                      f'  ASSERT(. <= __opt008_local_{index} + {v["extent"]}, "hot slot overflow");',
                      f'  . = __opt008_local_{index} + {v["extent"]};']
        lines += [' }', '}', 'INSERT AFTER .text;']
        script = dest / 'layout.ld'
        script.write_text('\n'.join(lines) + '\n')
        argv = [str(obj) if a == str(original) else a for a in link['replay']]
        argv[argv.index('-o') + 1] = str(dest / 'driver')
        argv += ['-Wl,-T,' + str(script)]
        with (dest / 'link.log').open('x') as log:
            subprocess.run(argv, cwd=ROOT, stdout=log, stderr=log, check=True)
        current = symbols(dest / 'driver')
        hot = sections(dest / 'driver')['.opt008_software_hot']
        require(hot['flags'] == 6, 'hot region must be allocated executable, not writable')
        for v in selected:
            require(current[v['symbol']]['size'] == v['size'], 'hot function size changed')
            require(instructions(dest / 'driver', v['symbol'], current[v['symbol']]) == expected_code[v['symbol']],
                    'hot machine instructions changed')
            expected = v['original_phase'] if mode == 'phase-control' else 0
            require(current[v['symbol']]['address'] % 64 == expected, 'unexpected function alignment')
        if control_symbols is None:
            control_symbols = current
        else:
            allowed = {v['symbol'] for v in selected}
            require(current.keys() == control_symbols.keys(), 'defined symbol inventory changed')
            require(all(v == control_symbols[n] for n, v in current.items() if n not in allowed),
                    'local alignment moved a non-target symbol')
        caps = {m: probe_capabilities(dest / 'driver', m, instrumented=False, memory_backend='software-mmu')
                for m in ('t6', 'workload')}
        require(caps == actual, 'candidate changed runtime capabilities')
        builds[mode] = dict(ref, path=str(dest / 'driver'), driver_sha256=sha(dest / 'driver'),
                            layout=mode, command=argv, region=hot, selected_functions=selected)
        write(dest / 'build.json', builds[mode])
        print('LINKED', mode, 'functions', len(selected), flush=True)
    write(output / 'artifacts.json', builds)


def main():
    capture = os.environ.get('TXPLANE_LOCAL_LAYOUT_CAPTURE')
    if capture:
        return capture_link(Path(capture), sys.argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--relink-captured', action='store_true', help='reuse a retained capture; never rebuild or retry measurements')
    args = parser.parse_args()
    require(platform.system() == 'Linux' and platform.machine() == 'x86_64', 'Linux/x86-64 only')
    from performance_host import exclusive
    output = args.output.resolve()
    with exclusive():
        if not args.relink_captured:
            require(not output.exists(), 'output already exists; preserve previous attempts')
            build_reference(output)
        layout(output)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
