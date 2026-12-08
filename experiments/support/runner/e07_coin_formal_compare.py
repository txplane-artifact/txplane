#!/usr/bin/env python3
"""Two interleaved E07-G4 campaigns using the original 10 x 100 protocol."""
import argparse
import contextlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import e07_coin as coin
from performance_host import exclusive, selected_cpu, snapshot, topology


def validate_inputs(before, after, reference, compatibility):
    old = coin.read_json(reference / 'sampling.json')
    expected = dict(profile='paper', blocks=10, steady=100, warmup=2, cold=1, cpu=3, orders=coin.ORDERS)
    for key, value in expected.items():
        assert old[key] == value, ('historical protocol', key)
    assert selected_cpu() == old['cpu'], 'CPU differs from historical protocol'
    manifests = {}
    for label, build in [('before', before), ('after', after), ('historical', reference / 'build')]:
        manifest = coin.read_json(build / 'manifest.json')
        for name, entry in manifest['files'].items():
            assert coin.sha(build / name) == entry['sha256'], (label, name)
        manifests[label] = manifest
    for name in ('user.bpa', 'coin-function.txar'):
        assert coin.sha(before / name) == coin.sha(after / name) == coin.sha(reference / 'build' / name)
    assert coin.sha(before / 'A/kernel.elf') == coin.sha(after / 'A/kernel.elf'), 'A control changed'
    for name in ('kernel_profile', 'module_profile', 'host_profile', 'budget', 'backend', 'security'):
        assert manifests['before'][name] == manifests['after'][name] == manifests['historical'][name], name
    # These are the only runtime-source changes in the two guest builds.
    changed = {name for name in set(manifests['before']['source_files']) | set(manifests['after']['source_files'])
               if manifests['before']['source_files'].get(name) != manifests['after']['source_files'].get(name)}
    assert {name for name in changed if name.endswith('.rs')} == {
        'kernel/src/coin/host.rs', 'kernel/src/execution_profile_v4.rs', 'kernel/src/function_service_imports.rs'}
    host = reference / 'build/driver-off'
    assert coin.read_json(compatibility / 'verification.json')['status'] == 'PASS'
    for label, build in [('before', before), ('after', after)]:
        for route in coin.ROUTES:
            for op, n in coin.CELLS:
                raw = coin.read_json(compatibility / f'{label}-{route}-op{op}-n{n}.json')
                coin.verify(raw)
                assert raw['driver_sha256'] == coin.sha(host)
                assert raw['kernel_sha256'] == coin.sha(build / route / 'kernel.elf')
                assert raw['bpa_sha256'] == coin.sha(build / 'user.bpa')
    return manifests


def assemble_bundle(guest, historical, out):
    """Pin the selected artifacts and keep both component source provenances."""
    out.mkdir(parents=True, exist_ok=False)
    for route in coin.ROUTES:
        (out / route).mkdir()
        shutil.copy2(guest / route / 'kernel.elf', out / route / 'kernel.elf')
    for name in ('user.bpa', 'coin-function.txar', 'driver-off', 'driver-diagnostic', 'toolchains.json',
                 'user.log', 'module.log', 'driver-off.log', 'driver-diagnostic.log'):
        shutil.copy2(historical / name, out / name)
    for name in ('source.tar.gz', 'source.patch', 'kernel-builtin.log', 'kernel-module.log', 'host-reference.log'):
        shutil.copy2(guest / name, out / name)
    provenance = out / 'components'
    provenance.mkdir()
    shutil.copy2(guest / 'manifest.json', provenance / 'guest-original-manifest.json')
    for name in ('manifest.json', 'source.tar.gz', 'source.patch'):
        shutil.copy2(historical / name, provenance / ('historical-' + name))
    footprint = coin.read_json(historical / 'footprint.json')
    rows = []
    for route in coin.ROUTES:
        kernel = (out / route / 'kernel.elf').stat().st_size
        module = (out / 'coin-function.txar').stat().st_size if route == 'C' else 0
        rows.append(dict(route=route, kernel_elf_bytes=kernel, coin_txar_bytes=module,
                         packaged_guest_artifacts_bytes=kernel + module))
    coin.write(out / 'footprint.json', dict(rows=rows, module_elf_bytes=footprint['module_elf_bytes'],
        txar_prefix_bytes=footprint['txar_prefix_bytes'], common_user_bpa_bytes=(out / 'user.bpa').stat().st_size,
        common_probe_off_host_driver_bytes=(out / 'driver-off').stat().st_size,
        unavailable=['resident pages', 'Host RSS', 'PT_LOAD segment accounting not recomputed']))
    manifest = coin.read_json(guest / 'manifest.json')
    manifest['files'] = {str(p.relative_to(out)): dict(sha256=coin.sha(p), bytes=p.stat().st_size)
                         for p in sorted(out.rglob('*')) if p.is_file()}
    manifest['source_files_scope'] = ('Guest build snapshot, including unused Host source files. '
        'The executed Host and common USER/module come from the separately pinned historical component; '
        'this is an artifact assembly, not a claim that one source snapshot built all selected artifacts.')
    manifest['component_sources'] = dict(
        guest_kernel=dict(manifest='components/guest-original-manifest.json', source='source.tar.gz'),
        host_user_module=dict(manifest='components/historical-manifest.json', source='components/historical-source.tar.gz'))
    manifest['commands'] = [dict(argv=['python3', str(Path(__file__).resolve()), 'artifact-assembly'],
                                 note='No recompilation; original component commands preserved in component manifests')]
    coin.write(out / 'manifest.json', manifest)


def run(before, after, reference, compatibility, out):
    manifests = validate_inputs(before, after, reference, compatibility)
    out.mkdir(parents=True, exist_ok=False)
    cpu = selected_cpu()
    bundles = {}
    for variant, guest in [('before', before), ('after', after)]:
        bundles[variant] = out / 'bundles' / variant
        assemble_bundle(guest, reference / 'build', bundles[variant])
    protocol = dict(schema='txplane.e07.coin-full-comparison.v1', status='running', started_unix_ns=time.time_ns(),
        reference=str(reference), reference_sampling_sha256=coin.sha(reference / 'sampling.json'),
        blocks=10, cold=1, warmup=2, steady=100, samples_per_valid_cell=1000, cells=coin.CELLS,
        orders=coin.ORDERS, cpu=cpu, topology=topology(cpu), default='B', probe='off', resource_limit=50000000,
        variants='before/after adjacent for each sequence; pair order alternates by block, route and cell index',
        traversal='block -> route in original order -> original operation/count order -> variant pair',
        historical_common_artifacts={name: coin.sha(reference / 'build' / name)
                                     for name in ('driver-off', 'user.bpa', 'coin-function.txar')},
        source_baseline_heads={v: manifests[v]['head'] for v in ('before', 'after')},
        historical_limits='Original method, parameters and common artifacts reused. Current pre-optimization Kernel is the baseline; historical Kernel revisions and external host load are not asserted identical.',
        script_sha256=coin.sha(__file__))
    coin.write(out / 'comparison-protocol.json', protocol)
    shutil.copy2(__file__, out / 'comparison-script.py')
    shutil.copytree(compatibility, out / 'compatibility')
    indices = {v: [] for v in bundles}
    for variant, bundle in bundles.items():
        dest = out / variant
        dest.mkdir()
        coin.write(dest / 'sampling.json', dict(schema='txplane.e07.coin-sampling.v1', profile='paper',
            seed=0, bootstrap_seed=0, bootstrap_samples=10000, blocks=10, orders=coin.ORDERS,
            steady=100, warmup=2, cold=1, cpu=cpu, topology=protocol['topology'],
            build=str(bundle), manifest_sha256=coin.sha(bundle / 'manifest.json'),
            campaign_script_sha256=coin.sha(__file__), comparison_variant=variant,
            operation_names={'0':'fib10','1':'transfer','2':'split','3':'merge'},
            clock=coin.read_json(reference / 'sampling.json')['clock'],
            failure_policy='retain first resource rejection, stop this sequence; never create success timings for failed N=64'))
    env = {k: v for k, v in os.environ.items() if k != 'TXPLANE_PERF_CPU'}
    env['TXPLANE_MEMORY_BACKEND'] = 'software-mmu'
    total = 0
    try:
        with exclusive():
            for block, order in enumerate(coin.ORDERS):
                block_effects = {}
                for route_index, route in enumerate(order):
                    for cell_index, (op, n) in enumerate(coin.CELLS):
                        variants = ['before', 'after'] if (block + route_index + cell_index) % 2 == 0 else ['after', 'before']
                        for variant in variants:
                            dest, bundle = out / variant, bundles[variant]
                            name = f'b{block:02d}-{route}-op{op}-n{n}'
                            reqpath = dest / (name + '.request.json')
                            rawpath = dest / (name + '.json')
                            coin.write(reqpath, coin.request(bundle, route, op, n))
                            host_before = snapshot(cpu)
                            coin.run(['taskset', '-c', str(cpu), bundle / 'driver-off', '--coin-sequence', reqpath, rawpath],
                                     dest / (name + '.log'), env)
                            raw = coin.read_json(rawpath)
                            effects = coin.verify(raw)
                            assert raw['driver_sha256'] == protocol['historical_common_artifacts']['driver-off']
                            assert raw['kernel_sha256'] == coin.sha(bundle / route / 'kernel.elf')
                            assert len(effects) == (1 if n == 64 else 103)
                            if (op, n) in block_effects:
                                assert effects == block_effects[op, n], ('six-way business mismatch', block, route, variant, op, n)
                            else:
                                block_effects[op, n] = effects
                            indices[variant].append(dict(name=name, block=block, route=route, operation=op, count=n,
                                raw=rawpath.name, sha256=coin.sha(rawpath), host_before=host_before, host_after=snapshot(cpu)))
                            coin.write(dest / 'index.json', indices[variant])
                            total += 1
                            print(f'{total}/600 {variant} {name} {raw["transactions"][0]["receipt"]["status"]}', flush=True)
            for variant in bundles:
                dest = out / variant
                verified = coin.verify_saved(dest)
                assert verified['sequences'] == 300 and verified['committed'] == 21630 and verified['rejected_resource_points'] == 90
                coin.write(dest / 'consistency.json', dict(status='PASS', blocks=10,
                    scope='three routes and both variants; all cold/warmup/steady business effects, errors and full rollback'))
                with (dest / 'report.log').open('w') as stream, contextlib.redirect_stdout(stream):
                    coin.report(dest)
        protocol.update(status='complete', completed_unix_ns=time.time_ns(), sequences=total,
                        committed=43260, rejected=180, steady_samples=42000, six_way_business_consistency='PASS')
        coin.write(out / 'comparison-protocol.json', protocol)
    except BaseException as error:
        protocol.update(status='failed', completed_sequences=total, error=repr(error))
        coin.write(out / 'comparison-protocol.json', protocol)
        raise
    print('FULL_COMPARISON PASS sequences=600 steady_samples=42000 samples_per_valid_cell_per_variant=1000', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'reference', 'compatibility', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    run(*(getattr(args, name).resolve() for name in ('before', 'after', 'reference', 'compatibility', 'output')))


if __name__ == '__main__':
    main()
