"""Compile-only stage marker wiring for newly generated V4 workspaces."""
from pathlib import Path


def kernel_features(features, probe):
    """The empty NR control is clean even in a trace build directory."""
    if probe not in ('off', 'count', 'trace'):
        raise ValueError('unknown compiled Kernel probe')
    if not features or probe == 'off':
        return features
    return features + (',e07-stage-trace' if probe == 'trace'
                       else ',security-evidence,capacity-observation')


def audit_kernel_probes(build, probe, *, write_output=True):
    """Audit real Kernel images/symbols; off must not retain legacy counters."""
    import hashlib, json, struct
    build = Path(build)
    records = []
    for symbols in sorted(build.glob('*-symbols.txt')):
        tag = symbols.name.removesuffix('-symbols.txt')
        elf = build / (tag + '.elf')
        data = elf.read_bytes()
        if data[:6] != b'\x7fELF\x01\x01':
            raise ValueError('Kernel must be ELF32 little endian')
        shoff = struct.unpack_from('<I', data, 32)[0]
        entsize, count = struct.unpack_from('<HH', data, 46)
        if entsize != 40 or shoff + count * entsize > len(data):
            raise ValueError('invalid Kernel section table')
        markers = 0
        for i in range(count):
            section = struct.unpack_from('<10I', data, shoff + i * entsize)
            if not section[2] & 4:
                continue
            offset, length = section[4:6]
            if length % 4 or offset + length > len(data):
                raise ValueError('invalid RV32IM executable section')
            for (word,) in struct.iter_unpack('<I', data[offset:offset + length]):
                tag_word = word >> 20
                if word & 0x7fff == 0x13 and (
                    0x601 <= tag_word <= 0x60a or 0x681 <= tag_word <= 0x68a
                    or 0x701 <= tag_word <= 0x708):
                    markers += 1
        diagnostic = [line for line in symbols.read_text().splitlines()
                      if 'minikernel::security_evidence::' in line
                      or 'minikernel::capacity_observation::' in line
                      or 'minikernel::slot_alloc::record_occupancy' in line]
        actual_probe = 'off' if tag == 'clean' else probe
        if actual_probe == 'off' and (markers or diagnostic):
            raise ValueError('off Kernel retains diagnostic code: ' + tag)
        if actual_probe != 'off' and not any('::call_enter_begin' in line for line in diagnostic):
            raise ValueError('diagnostic Kernel lacks SEV1 producer: ' + tag)
        if actual_probe == 'trace' and not markers:
            raise ValueError('trace Kernel lacks stage/count markers: ' + tag)
        if actual_probe == 'count' and markers:
            raise ValueError('count Kernel unexpectedly includes stage markers: ' + tag)
        records.append(dict(kernel=elf.name, sha256=hashlib.sha256(data).hexdigest(),
                            symbols=symbols.name, symbols_sha256=hashlib.sha256(symbols.read_bytes()).hexdigest(),
                            probe=actual_probe, marker_instructions=markers, diagnostic_symbols=diagnostic))
    if not records:
        raise ValueError('missing actual Kernel symbol tables')
    result = dict(schema='txplane.e07.g3-kernel-probe-audit.v1', status='PASS', probe=probe, kernels=records)
    if write_output:
        (build / 'kernel-probe-audit.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def guest_markers(root, work, enabled):
    if not enabled:
        return
    root, work = Path(root), Path(work)
    # A Rust `mod measurement` is also collected as a logical contract module,
    # even with pub(crate) helpers. Keep diagnostic helpers private at the
    # generated crate root so the real business module/entry ABI is unchanged.
    marker=(root/'experiments/support/g3_stage_marker.rs').read_text()
    marker=marker.replace('StageGuard', 'G3TraceGuard')
    marker=marker.replace('pub struct ', 'struct ').replace('pub fn ', 'fn ')
    marker=marker.replace('fn count<', 'fn g3_trace_count<')
    (work/'measurement.rs').write_text(marker)
    guest=work/'guest.rs'
    text=guest.read_text()
    text='include!("measurement.rs");\n'+text
    # Scope 5 is shared rule computation only. Query/copy remains outside.
    for name in ('synthetic_guard', 'gs_packet', 'allows', 'check'):
        rule=work/'rule.rs'
        source=rule.read_text()
        # rule files are generated workspace copies, never historical originals.
        import re
        match=re.search(r'\bfn '+name+r'(?:<[^>]+>)?\(',source)
        if match:
            body=source.index('{',match.start())
            depth=1; end=body+1
            while depth:
                if source[end]=='{':depth+=1
                elif source[end]=='}':depth-=1
                end+=1
            source=source[:body+1]+'\n    G3TraceGuard::<5>::measure(|| {'+source[body+1:end-1]+'\n    })\n'+source[end-1:]
            rule.write_text(source)
    guest.write_text(text)
    for manifest in (work/'modules').glob('*/Cargo.toml'):
        text=manifest.read_text().replace('[features]', '[features]\ne07-stage-trace=[]')
        if 'default=' in text:
            text=text.replace('default=[', 'default=["e07-stage-trace",',1)
        else:
            text=text.replace('[features]', '[features]\ndefault=["e07-stage-trace"]',1)
        manifest.write_text(text)


def sdk_markers(manifest, enabled):
    if not enabled:
        return
    path=Path(manifest)
    text=path.read_text()
    # Feature lives on the generated guard package and forwards to the SDK.
    text+='\n[features]\ndefault=["e07-stage-trace"]\ne07-stage-trace=["txplane-security-sdk/e07-stage-trace"]\n'
    path.write_text(text)


def guard_linker(root, work, borrowed_v4):
    template=Path(root)/'contract-examples/txplane_t7_entryprobe_v2/.platform/txplane-security.ld'
    if not borrowed_v4:
        return template
    target=Path(work)/'txplane-security-v4.ld'
    source=template.read_text().replace('  .rodata :', '  .txplane.security_facts : { KEEP(*(.txplane.security_facts)) } :rodata\n  .rodata :',1)
    target.write_text(source)
    return target
