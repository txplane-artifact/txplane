"""Translate explicit frozen measurement selectors; never upgrade legacy jobs."""
from copy import deepcopy

from e06_completeness import MODE, PATHS, REGISTRY_SCHEMA, RUNNER_SOURCE, validate_input
from t6_scan import encoded, read, require, sha


def bind(request, cell, bundle, build, *, clocks, probe):
    config = request['execution']['configuration']
    if 'mechanism_proof' in cell:
        from e06_mechanisms import MODE as MECHANISM_MODE
        require(clocks and cell['mechanism_proof'] == MECHANISM_MODE
                and cell.get('execution_partition') == 'symbol-dispatch-v1'
                and cell.get('caller_context') == 'verified-calls-v1'
                and cell.get('deployment_proof') == MODE,
                'mechanism proof requires frozen partition/caller/deployment selectors')
    if 'caller_context' in cell:
        require(clocks and cell['caller_context'] == 'verified-calls-v1'
                and cell.get('execution_partition') == 'symbol-dispatch-v1',
                'caller context requires a frozen clocked execution partition')
        if 'e06_execution_partition' in config:
            config['e06_execution_partition']['caller_context'] = cell['caller_context']
    if not any(name in cell for name in ('deployment_proof', 'deployment_input')):
        return
    require(clocks and cell.get('deployment_proof') == MODE,
            'deployment proof requires an explicit clocked frozen selector')
    frozen_input = cell.get('deployment_input')
    validate_input(frozen_input)
    require(request.get('schema') == 'txplane.workload-sequence.request.v2'
            and request.get('e06_first_invoke_sequence') is None and request.get('arrival') is None,
            'deployment proof requires bounded continuous workload')
    require(frozen_input['artifact_sha256'] == request.get('bpa_sha256'),
            'frozen deployment input differs from selected artifact')
    if probe == 'diagnostic' or config.get('host_stage_probe') not in ('count', 'coarse-v1', 'trace'):
        return
    require(request.get('kernel_sha256') == build.get('kernel_sha256'),
            'deployment proof Kernel differs from selected build')
    source_path = bundle / 'source-files.json'
    require(source_path.is_file(), 'deployment proof requires frozen source inventory')
    sources = read(source_path)
    require(isinstance(sources, dict) and sha(encoded(sources)) == build.get('source_files_sha256'),
            'deployment proof source inventory differs from build')
    identities = {name: build.get(name) for name in ('driver_sha256', 'kernel_sha256', 'source_files_sha256')}
    identities['runner_source_sha256'] = sources.get(RUNNER_SOURCE)
    require(all(isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)
                for value in identities.values()), 'deployment proof has invalid build/source identity')
    config['e06_path_proof'] = MODE
    request['e06_path_registry'] = {'schema': REGISTRY_SCHEMA, 'scope': 'deployment-only',
                                  **identities, 'paths': list(PATHS)}
    request['e06_deployment_input'] = deepcopy(frozen_input)
