"""Bind a prepared runtime configuration to a native process and its evidence.

Resolution belongs to the launcher's preparation phase. These helpers only read
and validate a frozen manifest; they never resolve TOML or install defaults.
"""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path

from t6_scan import encoded, require

SCHEMA = 'txplane.runtime-configuration.v1'
MANIFEST_ENV = 'TXPLANE_RUNTIME_MANIFEST'
SHA_ENV = 'TXPLANE_RUNTIME_MANIFEST_SHA256'


def _object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate runtime manifest key: ' + key)
        result[key] = value
    return result


def bind_manifest(path, *, expected_identity=None):
    """Read once and return an immutable-by-convention launch/evidence binding."""
    from txplane_config import FIELDS, digest, flatten, validate_field
    path = Path(path).resolve()
    payload = path.read_bytes()
    manifest = json.loads(payload, object_pairs_hook=_object)
    require(type(manifest.get('schema_version')) is int and manifest['schema_version'] == 1,
            'unsupported runtime manifest schema')
    identity = manifest['execution_identity']
    require(isinstance(identity, str) and len(identity) == 64
            and all(c in '0123456789abcdef' for c in identity), 'invalid runtime execution identity')
    require(digest(manifest['projections']['abi']) == identity, 'runtime manifest ABI identity mismatch')
    require(expected_identity is None or identity == expected_identity, 'runtime manifest execution identity differs')
    chain = deepcopy(manifest['effective']['chain'])
    flat = flatten({'chain': chain})
    required = {k for k, f in FIELDS.items() if k.startswith('chain.') and not f.optional}
    require(required <= set(flat) and all(k in FIELDS and k.startswith('chain.') for k in flat),
            'runtime manifest Chain fields are incomplete or unknown')
    for key, value in flat.items():
        validate_field(key, value)
    projected = manifest['projections']['runtime']
    require(flat == {k: v for k, v in projected.items() if k.startswith('chain.')},
            'runtime manifest Chain projection differs from effective settings')
    scheduler = chain['scheduler']
    cpus, control = scheduler['cpu_set'], scheduler.get('control_cpu')
    require(not cpus or len(cpus) == scheduler['workers'], 'runtime worker CPU count differs')
    require(control not in cpus, 'runtime control and worker CPUs overlap')
    available = set(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else set(range(os.cpu_count() or 1))
    require(set(cpus) <= available and (control is None or control in available),
            'runtime CPUs are outside launcher affinity')
    scheduler.setdefault('control_cpu', None)
    metadata = dict(schema=SCHEMA, manifest_sha256=hashlib.sha256(payload).hexdigest(),
                    execution_identity=identity, chain=chain)
    return dict(manifest_path=str(path), manifest_sha256=metadata['manifest_sha256'],
                runtime_configuration=metadata)


def select_runtime(binding, capabilities, *, allow_legacy=False):
    """Select only from an admitted capability reply, never by a missing file."""
    advertised = capabilities.get('runtime_configuration_schema')
    require(advertised in (None, SCHEMA), 'unsupported frozen runtime capability')
    require(advertised is not None or allow_legacy, 'driver lacks required frozen runtime support')
    return {**deepcopy(binding), 'mode': 'frozen-manifest' if advertised else 'legacy-project-resolver',
            'capability_schema': advertised,
            'legacy_note': None if advertised else
                'Driver predates manifest admission; retains its original project resolver/default behavior. '
                'Archived manifest declares comparison settings; no native frozen-config attestation is claimed.'}


def runtime_environment(binding):
    from execution_protocol import execution_environment
    if binding['mode'] == 'frozen-manifest':
        return execution_environment(runtime_manifest=binding['manifest_path'],
                                     runtime_manifest_sha256=binding['manifest_sha256'])
    require(binding['mode'] in ('legacy-project-resolver', 'historical-unbound-legacy'), 'unknown runtime launch mode')
    return execution_environment()


def validate_runtime(value, binding):
    actual = value.get('runtime_configuration')
    if binding['mode'] == 'frozen-manifest':
        require(encoded(actual) == encoded(binding['runtime_configuration']),
                'executed runtime configuration differs from frozen launch binding')
    else:
        require(binding['mode'] in ('legacy-project-resolver', 'historical-unbound-legacy') and actual is None,
                'legacy driver produced an unrequested runtime binding')


def require_equivalent_runtime(left, right):
    if left.get('mode') == 'historical-unbound-legacy' or right.get('mode') == 'historical-unbound-legacy':
        require(left.get('mode') == right.get('mode') == 'historical-unbound-legacy'
                and left['runtime_configuration'] is None and right['runtime_configuration'] is None,
                'cannot mix unbound historical and declared runtime settings')
        return
    fields = ('execution_identity', 'chain')
    require({k: left['runtime_configuration'][k] for k in fields}
            == {k: right['runtime_configuration'][k] for k in fields},
            'paired runtime settings or execution identity differ')


def verify_manifest(binding):
    if binding.get('mode') == 'historical-unbound-legacy':
        require(binding['runtime_configuration'] is None, 'historical runtime must remain unattested')
        return
    require(hashlib.sha256(Path(binding['manifest_path']).read_bytes()).hexdigest()
            == binding['manifest_sha256'], 'runtime manifest changed during execution')
    for path, expected in binding.get('legacy_configuration_inputs', {}).items():
        require(hashlib.sha256(Path(path).read_bytes()).hexdigest() == expected,
                'legacy resolver configuration input changed: ' + path)


def process_record(result, *, preparation_started_ns):
    """Keep native lifetime and parent preparation distinct, with an honest sum."""
    preparation_ns = result.launch_monotonic_ns - preparation_started_ns
    require(preparation_ns >= 0, 'process preparation clock is not monotonic')
    return dict(schema='txplane.process-timing.v1', method=result.wait_method,
                process_elapsed_ns=result.process_elapsed_ns,
                launch_monotonic_ns=result.launch_monotonic_ns,
                exit_monotonic_ns=result.exit_monotonic_ns,
                preparation_elapsed_ns=preparation_ns,
                preparation_and_process_ns=result.exit_monotonic_ns - preparation_started_ns,
                scope='per-launch preparation through observed child exit; excludes shared run/case preparation; '
                      'includes any explicitly recorded CPU priming command')


def prepare_comparison_runtime(reports, roots, binaries, output, *, backend, baseline_config=None,
                               allow_unbound_legacy=False, capability_overrides=()):
    """Bind archived manifests and probe each copied executable before sampling.

    Caller holds the performance lease. A legacy capability is an explicit,
    recorded comparison mode, never a fallback after failed manifest admission.
    """
    import time
    from execution_protocol import probe_capabilities
    started = time.monotonic()
    bindings = {}
    def probe_recorded(label, report):
        probed = {}
        for mode in ('t6', 'workload'):
            actual = probe_capabilities(binaries[label], mode, instrumented=False, memory_backend=backend)
            recorded = report.get('timing_build', {}).get('capabilities', {}).get(mode)
            require(label in capability_overrides or recorded is None or recorded == actual,
                    'copied driver capabilities differ from archived timing build')
            probed[mode] = actual
        return probed

    missing = {label for label, report in reports.items()
               if not report.get('configuration_manifest') and not (label == 'A' and baseline_config)}
    if missing:
        require(allow_unbound_legacy and missing == set(reports) == {'A', 'B'},
                'paired comparison requires archived runtime manifests for both sides')
        for label, report in reports.items():
            probed = probe_recorded(label, report)
            require(all('runtime_configuration_schema' not in value for value in probed.values()),
                    'manifest-capable driver requires a frozen runtime manifest')
            bindings[label] = dict(mode='historical-unbound-legacy', runtime_configuration=None,
                capability_schema=None, admitted_capabilities=probed,
                capability_provenance='explicit-host-override' if label in capability_overrides else 'archived-driver',
                legacy_note='Both historical drivers predate manifest admission and both source summaries lack '
                    'runtime manifests. Original comparison constraints apply; runtime settings are unattested.')
        return bindings, dict(seconds=time.monotonic() - started, resolutions=0,
            description='historical ordinary comparison only; no runtime manifest or settings attestation',
            reuse=None, source_preparation=None)

    for label, report in reports.items():
        external = baseline_config if label == 'A' else None
        source = Path(external) if external else Path(roots[label]) / report['configuration_manifest']
        if external:
            require(json.loads(source.read_text())['source_commit'] == report['source_commit'],
                    'legacy runtime manifest is not bound to the baseline commit')
        target = Path(output) / ('runtime-' + label + '.json')
        target.write_bytes(source.read_bytes())
        frozen = bind_manifest(target, expected_identity=report.get('execution_config_identity'))
        probed = probe_recorded(label, report)
        selections = [select_runtime(frozen, probed[mode], allow_legacy=True) for mode in ('t6', 'workload')]
        require(selections[0] == selections[1], 'driver modes disagree on frozen runtime support')
        bindings[label] = {**selections[0], 'source_manifest': str(source.resolve()),
                           'admitted_capabilities': probed,
                           'capability_provenance': 'explicit-host-override' if label in capability_overrides else 'archived-driver'}
        if bindings[label]['mode'] == 'legacy-project-resolver':
            manifest = json.loads(target.read_text())
            if external:
                bindings[label]['legacy_audited_source_commit'] = manifest['source_commit']
            else:
                inputs = manifest.get('inputs')
                require(isinstance(inputs, dict) and bool(inputs),
                        'legacy resolver needs archived configuration input hashes')
                bindings[label]['legacy_configuration_inputs'] = inputs
            verify_manifest(bindings[label])
    require_equivalent_runtime(bindings['A'], bindings['B'])
    return bindings, dict(seconds=time.monotonic() - started, resolutions=0,
                         description='copy and validate archived manifests; probe native capabilities once before sampling',
                         reuse='the same bound manifest reused across all paired processes',
                         source_preparation={k: v.get('runtime_preparation') for k, v in reports.items()})
