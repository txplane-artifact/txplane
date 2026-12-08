"""Compiler-resolved implementation graph and closed dispatch inventory for E04.

``syn`` still supplies the complete source/function index and binds frozen
source anchors to functions.  Closure, however, is decided from rustc MIR:
direct calls have already been type resolved by the compiler, while every
trait-object or function-pointer call is retained in an explicit dispatch
boundary inventory.  Artifact/profile and runtime correspondence are checked
separately by ``control_inventory`` and ``control_closeout``.
"""
from configured_build import environment as configured_environment, options as configured_options
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from control_inventory import ROOT, PROTOCOL_ADAPTER, audit, digest, require, source_anchors
from performance_host import coordination_root, exclusive

PREFIXES = ('kernel/src/', 'vm/riscv32_vm/src/', 'chain/txplane-chain/src/', 'common/txplane_abi/src/')
UNITS = ('kernel', 'vm', 'chain', 'abi')

# Reviewed terminal/path anchors.  Equality with this table is checked; adding
# a path or removing an anchor cannot silently inherit a PASS.
TERMINAL_ANCHORS = {
    'user-kcall': ['ecall-mode', 'call-resolve', 'kcall-table', 'frame-failure'],
    'user-hcall': ['ecall-mode', 'frame-failure'],
    'kernel-hcall': ['hcall-registry', 'hcall-allowlist', 'gas-price', 'effect-stage', 'effect-abort'],
    'kernel-invalid-call': ['hcall-registry', 'hcall-allowlist'],
    'module-direct-hcall': ['hcall-registry', 'hcall-allowlist', 'gas-price'],
    'cross-boundary-control': ['entry-check', 'memory-fetch', 'return-failure'],
    'intra-domain-allowed': ['entry-check', 'call-resolve'],
    'object-access': ['grant-publish', 'grant-revoke', 'memory-range', 'memory-fetch'],
    'gas-fee': ['gas-price', 'invoke', 'invoke-commit', 'deploy'],
    'effect-terminal': ['effect-source', 'effect-stage', 'effect-abort', 'effect-discard',
                        'effect-check-observer', 'memory-reclaim'],
}


def sources(root):
    names = subprocess.check_output(['git', '-C', str(root), 'ls-files', '--cached', '--others',
                                     '--exclude-standard', '-z']).decode().split('\0')
    return sorted({n for n in names if n.endswith('.rs') and n.startswith(PREFIXES)})


def callgraph(rows, roots):
    nodes, symbols = {}, defaultdict(list)
    for row in rows:
        for function in row['functions']:
            identity = f"{row['file']}:{function['line']}:{function['scope']}::{function['name']}"
            require(identity not in nodes, 'duplicate AST function')
            nodes[identity] = dict(function, file=row['file'])
            symbols[function['name']].append(identity)
    frontier = []
    for file, name in roots:
        matches = [n for n in symbols[name] if nodes[n]['file'] == file]
        require(matches, 'missing implementation root: ' + file + ':' + name)
        frontier.extend(matches)
    root_ids = sorted(set(frontier))
    reached, edges, unresolved = set(), [], []
    while frontier:
        identity = frontier.pop()
        if identity in reached:
            continue
        reached.add(identity)
        function = nodes[identity]
        for call in function['calls']:
            # Same-name candidates are an overapproximation, never a guessed
            # unique resolution. Non-path expressions remain explicitly unknown.
            target = call['target']
            simple = re.fullmatch(r'(?:[A-Za-z_][A-Za-z_0-9]*\s*::\s*)*([A-Za-z_][A-Za-z_0-9]*)', target)
            candidates = symbols.get(simple[1], []) if simple else []
            edge = dict(source=identity, site=call, targets=sorted(candidates))
            edges.append(edge)
            if candidates:
                frontier.extend(candidates)
            else:
                unresolved.append(dict(edge, reason='external, generic, indirect or unindexed call needs explicit resolution'))
        for macro in function['macros']:
            unresolved.append(dict(source=identity, site=macro, targets=[], reason='unexpanded macro'))
    # Item macros can generate entries or implementations absent from this AST.
    # Retain all of them, even if no current syntactic call reaches their tokens.
    unresolved.extend(dict(source=row['file'], site=macro, targets=[], reason='unexpanded item macro')
                      for row in rows for macro in row['item_macros'])
    return dict(roots=root_ids, nodes={n:{k:nodes[n][k] for k in ('file','scope','name','line','end_line')} for n in sorted(reached)},
                edges=sorted(edges, key=lambda e:(e['source'],e['site']['line'],e['site']['target'])),
                unresolved=sorted(unresolved, key=lambda e:(e['source'],e['site']['line'],e['reason'])))


def mir_call_target(line):
    """Return a MIR call operand without being confused by generic parens."""
    stripped = line.strip()
    if ' = ' not in stripped or ') -> [' not in stripped:
        return None
    expression = stripped.split(' = ', 1)[1]
    close = expression.rfind(') -> [')
    if close < 0:
        return None
    depth = 0
    for index in range(close, -1, -1):
        token = expression[index]
        if token == ')':
            depth += 1
        elif token == '(':
            if depth == 1:
                return expression[:index]
            depth -= 1
    return None


def parse_mir(text, unit):
    """Parse canonical function bodies and compiler-resolved call operands."""
    lines = text.splitlines()
    functions = []
    index = 0
    while index < len(lines):
        if not lines[index].startswith('fn '):
            index += 1
            continue
        start = index
        index += 1
        while index < len(lines) and lines[index] != '}':
            index += 1
        require(index < len(lines), 'unterminated MIR function')
        index += 1
        block = lines[start:index]
        header = block[0]
        name = header[3:header.find('(')]
        calls = [target for target in map(mir_call_target, block) if target is not None]
        instance = sum(row['name'] == name for row in functions)
        functions.append(dict(name=name, instance=instance,
                              body_sha256=hashlib.sha256(('\n'.join(block)+'\n').encode()).hexdigest(),
                              calls=calls))
    require(functions, 'empty MIR function inventory: '+unit)
    return functions


def reviewed_dispatch(ast, units):
    """Bind the two R01 additions to concrete source scopes and MIR bodies.

    These are finite production boundaries, not permission for arbitrary
    instrumentation pointers or new ledger implementations.
    """
    vm = 'vm/riscv32_vm/src/core/workload_stage.rs'
    host = 'chain/txplane-chain/src/chain/host_backend.rs'
    stages = 'chain/txplane-chain/src/workload_stages.rs'
    parallel = 'chain/txplane-chain/src/chain/parallel_ledger.rs'
    definitions = {
        'workload-observer-callback': dict(
            callers=[(vm, 'ExecutionPhase', 'emit', ''),
                     (vm, 'ExecutionPhase as Drop', 'drop', ''),
                     (vm, '', 'span', '::{closure#0}'),
                     (vm, 'Guard as Drop', 'drop', '')],
            providers=[(stages, '', name, '') for name in
                       ('enter', 'leave', 'execution_phase', 'execution_context')],
            installers=[(stages, 'Session', 'with_capacity', '')]),
        'package-authorized-ledger-read': dict(
            callers=[(host, "TransactionHost < '_ >", name, '') for name in ('get_artifact', 'get_object')],
            providers=[(file, scope, name, '') for file, scope in
                       ((host, 'MemoryLedger as LedgerRead'),
                        (parallel, 'ExecutionReadView as super :: host_backend :: LedgerRead'))
                       for name in ('artifact', 'object')], installers=[]),
    }
    indexed = {row['file']: row['functions'] for row in ast}

    def bind(entry):
        file, scope, name, suffix = entry
        source = [f for f in indexed.get(file, []) if f['scope'] == scope and f['name'] == name]
        require(len(source) == 1, 'reviewed dispatch source missing or ambiguous: '+str(entry))
        source = source[0]
        unit, module = root_unit(file), Path(file).stem
        candidates = []
        for function in units[unit]:
            identity = function['name']
            if not scope:
                if identity in (name+suffix, module+'::'+name+suffix):
                    candidates.append((source['line'], function))
            else:
                match = re.fullmatch(re.escape(module+'::<impl at '+file)+
                                     r':(\d+):\d+: \d+:\d+>::'+re.escape(name+suffix), identity)
                if match and int(match[1]) < source['line']:
                    candidates.append((int(match[1]), function))
        # MIR records the impl header's location. The closest preceding header
        # for this exact file/method owns the AST function, even for Drop.
        nearest = max((line for line, _ in candidates), default=-1)
        candidates = [f for line, f in candidates if line == nearest]
        require(len(candidates) == 1, 'reviewed dispatch lacks exact MIR body: '+str(entry))
        function = candidates[0]
        return dict(file=file, scope=scope, name=name, line=source['line'], end_line=source['end_line'],
                    unit=unit, mir_function=function['name'], body_sha256=function['body_sha256'])

    expected_implementations = {entry[:3] for entry in definitions['package-authorized-ledger-read']['providers']}
    implementations = {(row['file'], f['scope'], f['name']) for row in ast for f in row['functions']
                       if re.search(r'\bas\s+(?:super\s*::\s*host_backend\s*::\s*)?LedgerRead$', f['scope'])}
    require(implementations == expected_implementations, 'unreviewed LedgerRead implementation or method')
    return {boundary: {role: [bind(entry) for entry in entries] for role, entries in definition.items()}
            for boundary, definition in definitions.items()}


def dynamic_boundary(unit, function, target, reviewed=None):
    """Classify every call rustc leaves behind a vtable/function pointer."""
    if target.startswith('<dyn std::fmt::Write '):
        return 'rust-format-vtable'
    if target.startswith('<dyn LedgerPort '):
        return 'txplane-ledger-port'
    if target.startswith("<dyn for<'a> FnMut(&'a mut VMState)"):
        return 'fixed-hcall-registry'
    if target.startswith('<dyn VmFactory '):
        return 'txplane-vm-factory'
    if target.startswith('<dyn VmInstance '):
        return 'txplane-vm-instance'
    if target.startswith('<dyn HostBackend '):
        return 'txplane-host-backend'
    if target.startswith('<dyn MaterialResolver '):
        return 'txplane-material-resolver'
    reviewed = reviewed or {}
    allowed = lambda boundary: any(row['unit'] == unit and row['mir_function'] == function
                                  for row in reviewed.get(boundary, {}).get('callers', []))
    if allowed('package-authorized-ledger-read'):
        for method in ('artifact', 'object'):
            if function.endswith('::get_'+method) and target == f'<dyn LedgerRead as LedgerRead>::{method}':
                return 'package-authorized-ledger-read'
    if re.fullmatch(r'(?:copy|move) _[0-9]+', target):
        if allowed('workload-observer-callback'):
            return 'workload-observer-callback'
        if unit == 'kernel' and 'kcall' in function and function.endswith('::dispatch'):
            return 'profile-kcall-table'
        if unit == 'chain' and function.startswith('run_contract::'):
            return 'runtime-contract-callback'
        if unit == 'abi':
            return 'bounded-abi-decoder-callback'
    return None


def compiler_graph(units, ast=None):
    """Build a whole-crate superset graph; unknown indirect calls fail closed."""
    rows, indirect, unresolved = {}, [], []
    reviewed = reviewed_dispatch(ast, units) if ast is not None else {}
    for unit in UNITS:
        functions = units[unit]
        rows[unit] = dict(function_count=len(functions),
                          call_count=sum(len(row['calls']) for row in functions),
                          functions_sha256=digest(functions))
        for function in functions:
            for target in function['calls']:
                is_indirect = target.startswith('<dyn ') or re.fullmatch(r'(?:copy|move) _[0-9]+', target)
                if not is_indirect:
                    continue
                boundary = dynamic_boundary(unit, function['name'], target, reviewed)
                site = dict(unit=unit, function=function['name'], target=target, boundary=boundary)
                indirect.append(site)
                if boundary is None:
                    unresolved.append(site)
    return dict(scope='all functions emitted for the four production crates; a conservative superset of root reachability',
                units=rows, reviewed_dispatch=reviewed, indirect_sites=indirect, unresolved=unresolved,
                direct_calls=sum(row['call_count'] for row in rows.values())-len(indirect))


def root_unit(file):
    if file.startswith('kernel/'):
        return 'kernel'
    if file.startswith('vm/'):
        return 'vm'
    if file.startswith('chain/'):
        return 'chain'
    if file.startswith('common/txplane_abi/'):
        return 'abi'
    raise ValueError('implementation root outside compiled units: '+file)


def compiler_roots(ast, roots, units):
    """Bind every source anchor function to one exact MIR definition."""
    ast_rows = {row['file']: row for row in ast}
    result = []
    for file, name in roots:
        unit = root_unit(file)
        candidates = [row for row in units[unit]
                      if row['name'] == name or row['name'].endswith('::'+name)]
        module = Path(file).stem
        if len(candidates) > 1:
            narrowed = [row for row in candidates if module+'::' in row['name']]
            if narrowed:
                candidates = narrowed
        require(len(candidates) == 1, 'source root lacks unique compiler definition: '+file+':'+name)
        source = next(function for function in ast_rows[file]['functions'] if function['name'] == name)
        result.append(dict(file=file, line=source['line'], name=name, unit=unit,
                           mir_function=candidates[0]['name'], body_sha256=candidates[0]['body_sha256']))
    return sorted(result, key=lambda row:(row['file'], row['line'], row['name']))


def terminal_proof(specification, locations):
    anchors = {row['id'] for row in locations if len(row['lines']) == 1}
    require(set(TERMINAL_ANCHORS) == {row['id'] for row in specification['paths']},
            'terminal proof does not cover frozen paths')
    proof = []
    for path in specification['paths']:
        witnesses = TERMINAL_ANCHORS[path['id']]
        require(set(witnesses) <= anchors, 'terminal proof references missing source anchor')
        proof.append(dict(path=path['id'], exits=path['exits'], anchors=witnesses))
    return proof


def implementation_roots(index, locations):
    # Anchors identify the audited function, not a claimed callgraph edge.
    # Locate the containing AST function for statement anchors as well.
    roots = []
    rows = {r['file']:r for r in index}
    for location in locations:
        line = location['lines'][0]
        functions = [f for f in rows[location['file']]['functions'] if f['line'] <= line <= f['end_line']]
        if functions:
            chosen = min(functions, key=lambda f:f['end_line']-f['line'])
            roots.append([location['file'], chosen['name']])
    require(roots, 'no implementation roots')
    return sorted({tuple(r) for r in roots})


def extract(root, scanner, mir_paths, artifact_directory):
    root = Path(root).resolve()
    names = sources(root)
    hashed = {n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in names}
    process = subprocess.run([str(Path(scanner).resolve()),str(root)], input='\n'.join(names)+'\n',
                             text=True,capture_output=True,check=True)
    rows = [json.loads(line) for line in process.stdout.splitlines()]
    require([r['file'] for r in rows] == names, 'AST omitted or reordered source files')
    require(hashed == {n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in names}, 'source changed during AST extraction')
    inventory = audit(root)
    require(inventory['source_index_status'] == 'PASS', 'current source inventory failed')
    locations=inventory['source_locations']
    roots = implementation_roots(rows,locations)
    units = {unit:parse_mir(Path(mir_paths[unit]).read_text(), unit) for unit in UNITS}
    graph = compiler_graph(units, rows)
    require(not graph['unresolved'], 'unclassified compiler-indirect call')
    boundaries = {site['boundary'] for site in graph['indirect_sites']}
    require({'fixed-hcall-registry', 'profile-kcall-table', 'txplane-ledger-port',
             'txplane-vm-factory', 'txplane-vm-instance', 'txplane-host-backend',
             'txplane-material-resolver'} <= boundaries, 'production dispatch boundary missing from MIR')
    compiler_root_rows = compiler_roots(rows, roots, units)
    proof = terminal_proof(inventory['specification'], locations)
    artifact_directory = Path(artifact_directory).resolve()
    unit_records = {unit:dict(path=Path(mir_paths[unit]).resolve().relative_to(artifact_directory).as_posix(),
                              sha256=hashlib.sha256(Path(mir_paths[unit]).read_bytes()).hexdigest(),
                              functions=units[unit]) for unit in UNITS}
    compilation_path = artifact_directory/'compilation.json'
    compilation = json.loads(compilation_path.read_text())
    return dict(schema='txplane.control-implementation-graph.v3', protocol_adapter=PROTOCOL_ADAPTER,
                compilation=compilation, compilation_sha256=hashlib.sha256(compilation_path.read_bytes()).hexdigest(),
                status='PASS',
                closure_status='PASS', source_files=hashed, ast=rows, roots=roots,
                syntax_diagnostic=callgraph(rows,roots), compiler_graph=graph,
                compiler_roots=compiler_root_rows, mir_units=unit_records,
                path_specification=inventory['specification']['paths'], terminal_proof=proof,
                source_locations=locations, scanner_sha256=hashlib.sha256(Path(scanner).read_bytes()).hexdigest(),
                ast_sha256=digest(rows), source_file_count=len(rows), function_count=sum(len(r['functions']) for r in rows),
                mir_function_count=sum(len(rows) for rows in units.values()), pending=[],
                method='rustc MIR resolved direct calls over a whole-crate superset; every remaining vtable/function pointer is classified; syn binds source anchors')


def checked_mir_units(record, artifact_directory):
    require(set(record['mir_units']) == set(UNITS), 'compiler unit omitted')
    artifact_directory = Path(artifact_directory).resolve()
    units = {}
    for unit in UNITS:
        entry = record['mir_units'][unit]
        require(entry['path'] == f'mir/{unit}.mir', 'MIR artifact path changed')
        path = artifact_directory / entry['path']
        require(not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(artifact_directory),
                'MIR artifact missing or escaped batch')
        raw = path.read_bytes()
        require(hashlib.sha256(raw).hexdigest() == entry['sha256'], 'MIR artifact bytes changed')
        parsed = parse_mir(raw.decode('utf-8'), unit)
        require(entry['functions'] == parsed, 'MIR function inventory differs from sealed compiler bytes')
        units[unit] = parsed
    return units


def check(record, artifact_directory):
    require(record['schema']=='txplane.control-implementation-graph.v3'
            and record.get('protocol_adapter') == PROTOCOL_ADAPTER, 'wrong implementation graph schema/adapter')
    compilation_path = Path(artifact_directory)/'compilation.json'
    require(compilation_path.is_file() and not compilation_path.is_symlink()
            and hashlib.sha256(compilation_path.read_bytes()).hexdigest() == record['compilation_sha256']
            and json.loads(compilation_path.read_text()) == record['compilation'],
            'MIR compilation recipe changed')
    check_compilation(record['compilation'])
    require(record['ast_sha256']==digest(record['ast']), 'AST changed')
    require([r['file'] for r in record['ast']]==sorted(record['source_files']), 'AST/source inventory differs')
    require(record['source_file_count']==len(record['ast']) and record['function_count']==sum(len(r['functions']) for r in record['ast']), 'AST counts changed')
    require([list(r) for r in record['roots']]==[list(r) for r in implementation_roots(record['ast'],record['source_locations'])], 'implementation roots reduced')
    require(record['syntax_diagnostic']==callgraph(record['ast'],record['roots']), 'syntax diagnostic changed')
    units = checked_mir_units(record, artifact_directory)
    require(record['mir_function_count']==sum(len(rows) for rows in units.values()), 'MIR function count changed')
    graph = compiler_graph(units, record['ast'])
    require(record['compiler_graph']==graph and graph['unresolved']==[], 'compiler graph changed or indirect target unresolved')
    require(record['compiler_roots']==compiler_roots(record['ast'],record['roots'],units), 'compiler root binding changed')
    frozen = json.loads((Path(__file__).resolve().parents[2]/'workloads/control-security/v1/inventory.json').read_text())
    declared_anchors = source_anchors(frozen)
    require(len(record['source_locations']) == len(declared_anchors)
            and all({key: actual.get(key) for key in expected} == expected and len(actual.get('lines', [])) == 1
                    for actual, expected in zip(record['source_locations'], declared_anchors)),
            'MIR current-protocol source roots changed')
    require(record['path_specification']==frozen['paths'], 'terminal proof substituted a smaller path set')
    require(record['terminal_proof']==terminal_proof(frozen,record['source_locations']), 'terminal proof changed')
    require(record['status']==record['closure_status']=='PASS' and record['pending']==[],
            'compiler implementation closure did not pass')
    return record


def mir_artifact(target, stem):
    matches = [path for path in Path(target).rglob(stem+'-*.mir') if path.is_file()]
    require(len(matches) == 1, 'rustc emitted missing or ambiguous MIR for '+stem)
    return matches[0]


def check_compilation(record):
    """Reject a resealed graph compiled with a weaker feature/configuration set."""
    from control_build import OPTIONS
    require(record.get('schema') == 'txplane.e04-mir-compilation.v1'
            and set(record.get('commands', {})) == set(UNITS), 'MIR compilation recipe missing')
    options = record.get('options', {})
    require({key: value for key, value in options.items() if key != 'configuration'} ==
            dict(recipe='e04-mir-r02-v1', kernel_features=OPTIONS['kernel_features']),
            'MIR compilation options changed')
    kernel = options.get('configuration', {}).get('projections', {}).get('kernel', {})
    coin = {'host-reference': 'coin-host', 'kernel-builtin': 'coin-builtin', 'kernel-module': 'coin-module'}
    location = kernel.get('kernel.function_location', 'kernel-builtin')
    require(location in coin, 'unknown MIR Kernel Coin location')
    features = dict(vm='test-support,workload-measurement', chain='foundation-e2e,workload-measurement',
                    abi='stable-v1,host-cost-observation',
                    kernel=','.join(('stable-v1', OPTIONS['kernel_features'], coin[location])))
    for unit, command in record['commands'].items():
        require(command.count('--features') == 1 and command[command.index('--features')+1] == features[unit]
                and command[-2:] == ['--', '--emit=mir'] and command[0] == 'cargo',
                'MIR feature/emission recipe changed: '+unit)
        if unit == 'kernel':
            require('--no-default-features' in command and command.count('--profile') == 1
                    and command[command.index('--profile')+1] == kernel.get('build.kernel_profile', 'release-lto')
                    and command.count('--target') == 1
                    and command[command.index('--target')+1] == 'riscv32im-unknown-none-elf',
                    'MIR Kernel profile/target changed')
        else:
            require('--release' in command, 'MIR host optimization recipe changed')
    return record


def run_logged(command, cwd, environment, log):
    with Path(log).open('x') as stream:
        subprocess.run(command,cwd=cwd,env=configured_environment(cwd, command, environment),stdout=stream,stderr=stream,check=True)


def build_mir(root, directory):
    root, directory = Path(root).resolve(), Path(directory)
    cache_parent = coordination_root(root)/'experiments/results/compiler-cache'
    cache_parent.mkdir(parents=True,exist_ok=True)
    sealed = directory/'mir'
    sealed.mkdir(exist_ok=False)
    # Like kernel/Makefile, the build-only shared ABI/Coin mirror must resolve
    # configuration from the real source checkout, not its generated directory.
    environment = os.environ | {'CARGO_NET_OFFLINE':'true',
                                'RUSTUP_AUTO_INSTALL':'0',
                                'TXPLANE_CONFIG_SOURCE_ROOT':str(root)}
    from control_build import OPTIONS
    options = configured_options(root, dict(recipe='e04-mir-r02-v1', kernel_features=OPTIONS['kernel_features']))
    kernel_configuration = options.get('configuration', {}).get('projections', {}).get('kernel', {})
    location = kernel_configuration.get('kernel.function_location', 'kernel-builtin')
    coin_features = {'host-reference': 'coin-host', 'kernel-builtin': 'coin-builtin', 'kernel-module': 'coin-module'}
    require(location in coin_features, 'unsupported MIR Kernel Coin location')
    kernel_features = ','.join(('stable-v1', OPTIONS['kernel_features'], coin_features[location]))
    # Fresh target directories make it impossible to select a MIR left by a
    # previous source/batch. Only the four exact compiler outputs survive.
    with tempfile.TemporaryDirectory(prefix='e04-path-mir-',dir=cache_parent) as temporary:
        cache = Path(temporary)
        commands = {
            'vm':['cargo','rustc','--offline','--locked','-p','riscv32_vm','--features','test-support,workload-measurement',
                  '--lib','--release','--target-dir',str(cache/'vm'),'--','--emit=mir'],
            'chain':['cargo','rustc','--offline','--locked','-p','txplane-chain',
                     '--features','foundation-e2e,workload-measurement','--lib','--release',
                     '--target-dir',str(cache/'chain'),'--','--emit=mir'],
            'abi':['cargo','rustc','--offline','--locked','--manifest-path',
                   str(root/'common/txplane_abi/Cargo.toml'),'--features','stable-v1,host-cost-observation','--lib','--release',
                   '--target-dir',str(cache/'abi'),'--','--emit=mir'],
        }
        for unit in ('vm','chain','abi'):
            run_logged(commands[unit],root,environment,directory/(unit+'.log'))
        shared = directory/'shared-source'
        run_logged(['python3','-B',str(root/'kernel/scripts/prepare-shared-abi.py'),str(root),str(shared)],
                   root,environment,directory/'kernel-shared.log')
        kernel_env = environment | {'CARGO_TARGET_DIR':str(cache/'kernel'),
            'RUSTFLAGS':'-C relocation-model=static -C link-arg=--no-relax -C link-arg=-zmax-page-size=4096 '
                        f'--remap-path-prefix={root}=/txplane --remap-path-prefix={shared}=/txplane'}
        kernel = ['cargo','+nightly-2025-11-25','rustc','--locked','--offline',
                  '--config',f'paths=["{shared}/common/txplane_abi","{shared}/common/txplane_coin"]',
                  '-Z','build-std=core,alloc',
                  '--target','riscv32im-unknown-none-elf','-p','minikernel','--lib','--profile',
                  kernel_configuration.get('build.kernel_profile', 'release-lto'),
                  '--no-default-features','--features',kernel_features,'--','--emit=mir']
        # The command's cwd is kernel/, while the configuration generator and
        # ABI projections belong to the repository root.
        kernel_env = configured_environment(root, kernel, kernel_env, cwd=root/'kernel')
        compilation = check_compilation(dict(schema='txplane.e04-mir-compilation.v1', options=options,
                                             commands=dict(commands, kernel=kernel)))
        (directory/'compilation.json').write_text(json.dumps(compilation, sort_keys=True, indent=2)+'\n')
        run_logged(kernel,root/'kernel',kernel_env,directory/'kernel.log')
        products = {'vm':mir_artifact(cache/'vm','riscv32_vm'),
                    'chain':mir_artifact(cache/'chain','txplane_chain'),
                    'abi':mir_artifact(cache/'abi','txplane_abi'),
                    'kernel':mir_artifact(cache/'kernel','minikernel')}
        for unit, path in products.items():
            shutil.copyfile(path,sealed/(unit+'.mir'))
    return {unit:sealed/(unit+'.mir') for unit in UNITS}


def prepare(root, output, build_directory):
    directory=Path(build_directory)
    directory.mkdir(parents=True,exist_ok=False)
    target=coordination_root(root)/'experiments/results/compiler-cache/e04-path-syn'
    command=['cargo','build','--offline','--locked','--manifest-path',
             str(Path(root)/'experiments/support/control-path/Cargo.toml'),
             '--target-dir',str(target.resolve())]
    with exclusive():
        with (directory/'build.log').open('x') as stream:
            subprocess.run(command,cwd=root,env=configured_environment(root, command, os.environ.copy()),stdout=stream,stderr=stream,check=True)
        scanner=directory/'scanner'
        shutil.copy2(target/'debug/txplane-control-path',scanner)
        mir_paths=build_mir(root,directory)
        record=check(extract(root,scanner,mir_paths,directory),directory)
    Path(output).write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    return record


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=ROOT)
    parser.add_argument('--scanner',type=Path,required=True)
    parser.add_argument('--mir',type=Path,nargs=4,metavar=UNITS,required=True)
    parser.add_argument('--compilation',type=Path,required=True,
                        help='original build_mir compilation.json for these exact compiler artifacts')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    artifact_directory=args.output.with_name(args.output.stem+'-artifacts')
    artifact_directory.mkdir(exist_ok=False)
    (artifact_directory/'mir').mkdir()
    shutil.copyfile(args.compilation, artifact_directory/'compilation.json')
    for unit, path in zip(UNITS,args.mir):
        shutil.copyfile(path,artifact_directory/'mir'/(unit+'.mir'))
    mir_paths={unit:artifact_directory/'mir'/(unit+'.mir') for unit in UNITS}
    record=check(extract(args.root,args.scanner,mir_paths,artifact_directory),artifact_directory)
    args.output.write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:record[k] for k in ('status','source_file_count','function_count')} |
                     dict(mir_functions=record['mir_function_count'],
                          indirect=len(record['compiler_graph']['indirect_sites']))))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
