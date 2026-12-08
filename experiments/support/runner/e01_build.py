"""Legacy W-SMOKE/E08 builds: live inputs, isolated outputs, cached artifacts."""
from configured_build import check_linker_selection, environment as configured_environment, compilation_files, options as configured_options, recipe_matches
from compile_policy import metadata as input_metadata, included as included_inputs, importer, verify_origin
import hashlib
import json
import os
from pathlib import Path
from e05_comp import symbol_tool
import shutil
import sys
import tempfile

from build_storage import (artifact_cache, cache_key, record_source, source_identity,
                           source_layout, tool_identity, verify_provenance)
from build_workspace import prepare_guest

RECIPE = "w-smoke-out-of-tree-v1"


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


identity = source_identity


def source_files(root):
    return sorted(identity(root))


def legacy_compilation_inputs(files, options):
    files = compilation_files(files)
    guest = options["workload"]
    guest_path = guest if "/" in guest else "workloads/" + guest
    prefixes = (f"experiments/{guest_path}/",
                f"experiments/{options['experiment']}/adapter/", "experiments/e08-consistency/adapter/", "experiments/support/transaction-driver/")
    helpers = {"experiments/support/runner/" + name for name in
               ("e01_build.py", "e09_pgo.py", "build_storage.py", "build_workspace.py", "process_budget.py")}
    return {name: digest for name, digest in files.items()
            if not name.startswith("experiments/") or name.startswith(prefixes) or name in helpers}


def compilation_inputs(files, options, *, root=None, included=()):
    from compile_policy import select
    legacy = legacy_compilation_inputs(files, options)
    if options.get('experiment') == 'e09-application':
        # The host includes the serial-callback contract declarations. Other
        # independent contract projects are not dependencies of an E09 build.
        legacy = {n:h for n,h in legacy.items() if not n.startswith('contract-examples/') or
                  n.startswith(('contract-examples/txplane_foundation_acceptance/',
                                'contract-examples/txplane_t9_serial_callback/contracts/'))}
    return select(legacy, root=root, inventory=files, included=included)


def compilation_policy(files, options, inputs):
    # Offline verification uses the current experiment scope. A dependency
    # restored by include!/#[path] must be explicit even when the broader legacy
    # inventory already contained it (for example E09's serial fixture codes).
    return input_metadata(inputs, compilation_inputs(files, options))


def guest_compilation_inputs(files, options, *, root=None):
    """Kernel and selected Guest members, excluding unrelated contract projects.

    Kernel/SDK inputs include their generators and shared ABI data. The frozen
    manifest and outputs are verified separately before checking applicability.
    """
    from compile_policy import select
    guest = options['workload']
    guest_path = 'experiments/' + (guest if '/' in guest else 'workloads/' + guest)
    if Path(guest_path).is_absolute() or '..' in Path(guest_path).parts:
        raise ValueError('invalid Guest source path')
    members = set(options.get('members', []))
    def workload_input(name):
        if not name.startswith(guest_path+'/'):
            return False
        relative = name[len(guest_path)+1:]
        if relative.startswith('modules/'):
            return relative.split('/')[1] in members
        return True
    prefixes = ('kernel/', 'common/', 'sdk-and-tools/', '.cargo/',
                'contract-examples/txplane_foundation_acceptance/', 'scripts/txplane_config/')
    names = {'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', 'scripts/build-toolchains.json',
             'scripts/configure.py', 'scripts/txplane-build.py', 'scripts/build_tools/txplane-compile-id.py',
             'scripts/build_tools/write-txplane-provenance.sh', 'scripts/txplane-module-reuse.mk',
             'scripts/build_tools/native_build_policy.py', 'scripts/build_tools/native_link_layout.py',
             'experiments/support/runner/build_workspace.py'}
    selected = {n:h for n,h in compilation_files(files,root=root).items()
                if n in names or n.startswith(prefixes) or workload_input(n)}
    if root is not None:
        # Follow path/build dependencies of the selected members, including a
        # sibling module when its Cargo manifest actually declares that edge.
        import sys
        sys.path.insert(0, str(Path(root)/'scripts'))
        from txplane_build_cache.components import crate_inputs
        for member in members:
            manifest = guest_path+'/modules/'+member+'/Cargo.toml'
            if manifest in files and (Path(root)/manifest).is_file():
                selected.update(crate_inputs(Path(root).resolve(), manifest, files))
    return select(selected, root=root, inventory=files)


def required_products(options):
    binary = "txplane-" + options["experiment"].split("-")[0]
    result = {"kernel.elf", "smoke.bpa", binary}
    if options.get("e09_quiet_timing"):
        result.update(("txplane-e09-quiet", "timing-features.json"))
    if options["e08"]:
        result.add("txplane-e08")
    if options["experiment"] == "e02-authorization":
        result.add("kernel-symbols.txt")
    for member in options["members"]:
        result.update((f"{member}/package.abi", f"{member}/{member}.so", f"{member}/{member}_struct_layouts.yaml"))
    if options.get("memory_backend"):
        result.add("backend-features.json")
    if options.get("vm_pgo"):
        from e09_pgo import PRODUCTS
        result.update(PRODUCTS)
    return result


def backend_features(metadata, backend):
    """Prove the resolved graph excludes the other backend, not just flags."""
    if backend not in ("software-mmu", "host-mmu"):
        raise ValueError("W-SMOKE needs an explicit single backend")
    names = {p["id"]: p["name"] for p in metadata["packages"]}
    resolved = {names[n["id"]]: sorted(n["features"]) for n in metadata["resolve"]["nodes"]
                if names[n["id"]] in ("txplane-chain", "riscv32_vm")}
    if set(resolved) != {"txplane-chain", "riscv32_vm"}:
        raise ValueError("missing resolved backend crates")
    forbidden = "host-mmu" if backend == "software-mmu" else "software-mmu"
    for crate, features in resolved.items():
        if not {backend, backend + "-only"} <= set(features) or any(x.startswith(forbidden) for x in features):
            raise ValueError("backend capability graph differs: " + crate)
    return dict(schema="txplane.e08.backend-features.v1", memory_backend=backend,
                fallback=False, resolved=resolved)


def required_executables(options):
    result = {"txplane-" + options["experiment"].split("-")[0]}
    if options["e08"]:
        result.add("txplane-e08")
    if options.get("e09_quiet_timing"):
        result.add("txplane-e09-quiet")
    return result


def read_backend_features(log, backend):
    try:
        return backend_features(json.loads(log.read_bytes()), backend)
    except (ValueError, KeyError) as error:
        raise ValueError(f'invalid Cargo metadata in {log}: {error}') from error


def compiler_options(options):
    # The host adapter caches keep their existing backend-specific identity.
    return {key: value for key, value in options.items() if key not in {"e08_shared_kernel", "e09_pgo_configuration"}}


def configuration_root(root, options, cwd):
    # PGO compiles the adapter inside its immutable training snapshot. Its Cargo
    # build scripts must receive projections generated for that same root.
    selected = options.get("vm_pgo", {}).get("identity", {}).get("source")
    if selected is not None and Path(cwd).resolve() == Path(selected).resolve():
        return Path(selected).resolve()
    return Path(root).resolve()


def kernel_compiler(root, tools, options):
    selected = compiler_options(options)
    if selected.get("e09_quiet_timing"):
        # Guest code is independent of host PGO and of the selected application.
        selected = {k: v for k, v in selected.items() if k not in ("vm_pgo", "workload", "members")}
    if selected.get("e08") and selected.get("memory_backend") in ("software-mmu", "host-mmu"):
        # A guest Kernel does not select the host VM backend. Cargo crate IDs
        # can depend on the target workspace path despite path remapping; use
        # the exact same target namespace for both sides of the E08 comparison.
        selected = selected | {"memory_backend": "software-mmu"}
    return Path(root) / "experiments/results/compiler-cache" / RECIPE / cache_key(RECIPE, {}, tools, selected) / "kernel"


def check_cache(directory):
    directory = Path(directory)
    value = json.loads((directory / "manifest.json").read_text())
    if value.get("recipe") != RECIPE or not required_products(value["options"]) <= value["products"].keys():
        raise ValueError("incomplete W-SMOKE artifact cache")
    if not value.get("commands") or any(row.get("exit_code") != 0 or row.get("outcome") != "finished"
                                        for row in value["commands"]):
        raise ValueError("W-SMOKE build commands incomplete")
    if value["key"] != cache_key(RECIPE, value["inputs"], value["tools"], value["options"], value["source_layout"]):
        raise ValueError("W-SMOKE cache key changed")
    verify_origin(directory, value)
    paths = list(directory.rglob("*"))
    if any(path.is_symlink() for path in paths):
        raise ValueError("W-SMOKE cache may not contain symlinks")
    actual = {path.relative_to(directory).as_posix(): sha(path) for path in paths
              if path.is_file() and path != directory / "manifest.json"}
    if actual != value["files"] or any(actual.get(name) != digest for name, digest in value["products"].items()):
        raise ValueError("W-SMOKE artifact cache corrupted")
    if any(row.get("log") not in actual for row in value["commands"]):
        raise ValueError("W-SMOKE build command log missing")
    if any(not os.access(directory / name, os.X_OK) for name in required_executables(value["options"])):
        raise ValueError("W-SMOKE cached driver is not executable")
    return value


def check_build_artifacts(directory, manifest):
    """New provenance is batch-local; old manifest readers remain supported."""
    if manifest.get("schema_version") == 1:
        return
    if manifest.get("schema_version") != 2 or manifest.get("source_mode") != "live-read-only":
        raise ValueError("unknown W-SMOKE provenance schema")
    directory = Path(directory)
    source = verify_provenance(directory)
    if source["files"] != manifest["source_files"] or source["base_commit"] != manifest["source_commit"]:
        raise ValueError("W-SMOKE source provenance differs")
    origin = json.loads((directory / "build-origin.json").read_text())
    verify_origin(directory, origin, origin_directory=directory/'origin-logs')
    options = manifest["options"]
    if any(not os.access(directory / name, os.X_OK) for name in required_executables(options)):
        raise ValueError("W-SMOKE driver is not executable")
    inputs = (compilation_inputs(manifest["source_files"], options, included=included_inputs(manifest))
              if 'compiler_input_policy' in manifest else legacy_compilation_inputs(manifest["source_files"], options))
    layout = {name:source["layout"][name] for name in inputs}
    tools = tool_identity(json.loads((directory / "toolchains.json").read_text()))
    key = cache_key(RECIPE, inputs, tools, options, layout)
    if (origin.get("recipe") != RECIPE or manifest.get("recipe") != RECIPE
            or manifest.get("cache_key") != key or origin.get("key") != key
            or origin.get("inputs") != inputs or origin.get("options") != options or origin.get("tools") != tools
            or origin.get("source_layout") != layout
            or not required_products(options) <= origin.get("products", {}).keys()):
        raise ValueError("W-SMOKE build origin differs")
    if not origin.get("commands") or any(row.get("exit_code") != 0 or row.get("outcome") != "finished"
                                         for row in origin["commands"]):
        raise ValueError("W-SMOKE build origin incomplete")
    if (manifest.get("commands") != origin["commands"]
            or any(row.get("log") not in origin["files"] for row in origin["commands"])
            or any(origin["files"].get(name) != digest or manifest["artifacts"].get(name) != digest
                   for name, digest in origin["products"].items())):
        raise ValueError("W-SMOKE build origin binding incomplete")
    for name, digest in origin["files"].items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("unsafe W-SMOKE build origin path")
        target = directory / (name if name in origin["products"] else "origin-logs/" + name)
        if not target.resolve().is_relative_to(directory.resolve()) or sha(target) != digest:
            raise ValueError("W-SMOKE build origin file changed: " + name)
    if options.get("vm_pgo"):
        from e09_pgo import verify
        verify(directory, options["vm_pgo"], source)


def build(root, output, experiment="e01-functional", workload="w-smoke-v1", members=("e01_root", "e01_worker"), *, e08=False, backend=None, pgo_build=None, kernel_features="security-evidence"):
    from performance_host import exclusive
    from storage import maintenance_lock
    root, output = Path(root).resolve(), Path(output).resolve()
    with maintenance_lock(root), exclusive():
        return _build(root, output, experiment, workload, members, e08=e08, backend=backend, pgo_build=pgo_build, kernel_features=kernel_features)


def _build(root, output, experiment, workload, members, *, e08, backend=None, pgo_build=None, kernel_features="security-evidence"):
    from compiler_command import run_logged
    if e08 and experiment != "e01-functional":
        raise ValueError("E08 reuses the E01 W-SMOKE build only")
    if kernel_features != "security-evidence" and not (experiment == "e09-application" and kernel_features == ""):
        raise ValueError("only E09 admits a production Kernel through this builder")
    if (output / "manifest.json").exists():
        raise ValueError("artifact manifest already exists")
    check_linker_selection()
    for name in ("CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "MAKEFLAGS",
                 "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "SDK_ROOT", "GEN_CONTRACT_META",
                 "SHARED_ABI_ROOT", "PROFILE", "OUT_DIR", "ABI_DEPS_0X1", "RUNTIME_OUT", "META_TOOLCHAIN",
                 "META_TARGET", "RUST_BPA_PACK", "TARGET_JSON", "WORKSPACE_ROOT", "APP_NAME", "MAKEFILES", "RUSTC"):
        if os.environ.get(name):
            raise ValueError(f"external build override not admitted: {name}")
    if any(key.startswith(("CARGO_PROFILE_", "CARGO_TARGET_", "TXPLANE_RUSTC_")) or
           (key.startswith("CARGO_BUILD_") and key != "CARGO_BUILD_JOBS") for key in os.environ):
        raise ValueError("unregistered Cargo profile/target override")
    options = dict(experiment=experiment, workload=workload, members=list(members), e08=e08,
                   suite=7, profile="release", guest_flags="--offline --locked", kernel_features=kernel_features)
    if backend is not None:
        if not (experiment == "e01-functional" and backend in ("software-mmu", "host-mmu") or
                experiment == "e09-application" and backend == "software-mmu"):
            raise ValueError("backend selection requires the W-SMOKE adapter")
        options["memory_backend"] = backend
    if experiment == "e09-application" and backend == "software-mmu":
        options['host_profile'] = dict(opt_level=3, lto=True, codegen_units=1)
        options['e09_quiet_timing'] = 1
        options['kernel_features'] = ''
    if pgo_build is not None:
        if experiment != 'e09-application' or backend != 'software-mmu':
            raise ValueError('production PGO selection is restricted to E09 Software-only')
        from e09_pgo import select
        options['vm_pgo'] = select(root, pgo_build)
        options['e09_pgo_configuration'] = 'frozen-host-source-v1'
    options = configured_options(root, options)
    if e08 and backend == "host-mmu":
        # Do not reuse an older Host cache containing a separately built guest.
        options["e08_shared_kernel"] = dict(revision=1)
    files = identity(root)
    source = record_source(root, output, files)
    tmp = output / "tmp"
    tmp.mkdir()
    env = dict(os.environ, CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0",
               GEN_CONTRACT_META_NO_INSTALL="1", GEN_CONTRACT_META_LOCKED="1", RISCV_TOOLCHAIN_MODE="check",
               PYTHONDONTWRITEBYTECODE="1", TXPLANE_STRICT_SOURCE="1", TMPDIR=str(tmp))
    commands = []

    def run(argv, cwd=root, overrides=None):
        argv = list(map(str, argv))
        index = len(commands)
        print("BUILD", *argv, flush=True)
        selected=configured_environment(configuration_root(root, options, cwd),argv,env | (overrides or {}),cwd=cwd)
        log=output/f"build-{index:02}.log"
        code,elapsed,state=run_logged(root,argv,cwd,selected,log,timeout=1800)
        commands.append(dict(argv=argv, cwd=str(cwd), environment=overrides or {}, exit_code=code,
                             elapsed_seconds=elapsed, outcome=state, log=log.name, stderr=log.with_suffix('.stderr').name))
        return index

    run([sys.executable, "-B", root / "scripts/build_tools/check-build-toolchains.py", "--output", output / "toolchains.json"])
    report = json.loads((output / "toolchains.json").read_text())
    if report.get("status") != "PASS":
        raise ValueError("toolchain preflight failed")
    report["linker"]["e01-llvm-nm"] = symbol_tool(report)
    (output / "toolchains.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    inputs, tools = compilation_inputs(files, options, root=root), tool_identity(report)
    policy = compilation_policy(files, options, inputs)
    layout = {name:source["layout"][name] for name in inputs}
    key = cache_key(RECIPE, inputs, tools, options, layout)
    cache = root / "experiments/results/build-cache" / RECIPE / key
    compiler = root / "experiments/results/compiler-cache" / RECIPE / cache_key(RECIPE, {}, tools, compiler_options(options))
    metadata = report["toolchains"]["metadata"]
    env.update(GEN_CONTRACT_META_RUSTC=metadata["rustc"]["path"], GEN_CONTRACT_META_CARGO=metadata["cargo"]["path"],
               GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler / "metadata-tool"), RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler / "packer"))
    reuse = importer(cache, check_cache, inputs, layout, tools, options, policy, layout_field='source_layout',
                     project=lambda old:compilation_inputs(old, options, included=policy['included']))
    with artifact_cache(cache, check_cache, reuse=reuse) as (products, hit):
        if not hit:
            if shutil.disk_usage(output).free < 8 * 1024**3:
                raise ValueError("W-SMOKE build requires 8 GiB free")
            with tempfile.TemporaryDirectory(prefix="smoke-build-", dir=tmp) as temporary:
                guest_source = root / "experiments" / (workload if "/" in workload else "workloads/" + workload)
                guest = prepare_guest(root, guest_source, Path(temporary) / "guest")
                template = root / "contract-examples/txplane_foundation_acceptance"
                for member in members:
                    module = guest / "modules" / member
                    run(["make", "-f", template / "module_artifacts.mk", f"PROJECT_NAME={member}",
                         f"SDK_ROOT={root / 'sdk-and-tools'}", f"MAKEFILE_DIR={module}/", "CARGO_FLAGS=--offline --locked", "artifacts"], module)
                pack = root / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
                module_args = [arg for member in members for arg in ("--module", guest / "modules" / member)]
                run(["sh", pack, "pack", *module_args, "-o", products / "smoke.bpa"])
                run(["sh", pack, "verify", "-i", products / "smoke.bpa"])
                kernel_target = kernel_compiler(root, tools, options)
                # E01's CHECK/STAGE oracle consumes SEV1. This diagnostic
                # Kernel also remains shared by its historical E08 probe modes.
                run(["make", "-C", root / "kernel", "ABI_SUITE=7", "FEATURES=" + options["kernel_features"], f"CARGO_TARGET_DIR={kernel_target}", f"KERNEL_ELF={products / 'kernel.elf'}", "all"])
                if experiment == "e02-authorization":
                    index = run([report["linker"]["e01-llvm-nm"]["path"], "-S", "-C", products / "kernel.elf.symbols.elf"])
                    shutil.copyfile(output / f"build-{index:02}.log", products / "kernel-symbols.txt")
                binary = "txplane-" + experiment.split("-")[0]
                host_root = Path(options['vm_pgo']['identity']['source']) if options.get('vm_pgo') else root
                adapter = host_root / "experiments" / experiment / "adapter"
                # The adapters always compile workload-measurement through their
                # dependencies. Declare it in the command as well, so the public
                # configuration recipe agrees with Cargo's resolved VM features.
                diagnostic = experiment in ("e01-functional", "e09-application")
                features = ([backend + "-only"] if backend else []) + (["workload-measurement"] if diagnostic else [])
                selected = (["--no-default-features"] if backend else []) + (["--features", ",".join(features)] if features else [])
                if backend:
                    metadata_log = run(["cargo", "metadata", "--format-version", "1", "--offline", "--locked",
                        "--manifest-path", adapter / "Cargo.toml", *selected], cwd=host_root)
                    resolved = read_backend_features(output / f"build-{metadata_log:02}.log", backend)
                    (products / "backend-features.json").write_text(json.dumps(resolved, sort_keys=True, indent=2) + "\n")
                profile = [arg for key,value in options.get('host_profile',{}).items()
                           for arg in ('--config', 'profile.release.'+key.replace('_','-')+'='+str(value).lower())]
                host_target = compiler / "host"
                if experiment == "e09-application":
                    # Case members select Guest modules. The host adapter is
                    # selected by its own backend, features and native profile.
                    host_options = {k: v for k, v in compiler_options(options).items() if k not in ("workload", "members")}
                    host_target = compiler.parent / cache_key(RECIPE, {}, tools, host_options) / "host"
                host_overrides = {"CARGO_TARGET_DIR": str(host_target)}
                target = []
                if options.get('vm_pgo'):
                    pgo_identity = options['vm_pgo']['identity']
                    host_overrides['CARGO_ENCODED_RUSTFLAGS'] = '\x1f'.join(pgo_identity['rustflags'])
                    target = ['--target', pgo_identity['target']]
                build_log = run(["cargo", "build", "--release", "--offline", "--locked", "--manifest-path", adapter / "Cargo.toml", "--bin", binary]
                    + (["--bin", "txplane-e08"] if e08 else []) + selected + profile + target,
                    cwd=host_root, overrides=host_overrides)
                if options.get('vm_pgo'):
                    if any('hash mismatch' in (output/f'build-{build_log:02}.{ext}').read_text().lower()
                           for ext in ('log','stderr')):
                        raise ValueError('E09 PGO hash mismatch; preserve failed build and retrain')
                    from e09_pgo import capture, select
                    if select(root,pgo_build) != options['vm_pgo']:
                        raise ValueError('PGO source/profile changed during application build')
                    capture(products, options['vm_pgo'])
                for name in [binary] + (["txplane-e08"] if e08 else []):
                    built = host_target
                    if target:
                        built /= target[1]
                    shutil.copy2(built/'release'/name, products / name)
                if options.get("e09_quiet_timing"):
                    quiet_args = ["cargo", "build", "--release", "--offline", "--locked", "--manifest-path",
                                  adapter / "Cargo.toml", "--bin", binary, "--no-default-features",
                                  "--features", "software-mmu-only", "--message-format=json-render-diagnostics"]
                    index = run(quiet_args + profile + target, cwd=host_root, overrides=host_overrides)
                    text = (output / f"build-{index:02}.log").read_text()
                    if options.get("vm_pgo") and ("hash mismatch" in text.lower() or
                            "hash mismatch" in (output/f'build-{index:02}.stderr').read_text().lower()):
                        raise ValueError("PGO profile/quiet production code mismatch")
                    records = [json.loads(line) for line in text.splitlines()]
                    compiled = [row for row in records if row.get("reason") == "compiler-artifact"]
                    features = {row["target"]["name"]: row["features"] for row in compiled
                                if row["target"]["name"] in ("txplane_chain", "riscv32_vm", "txplane_abi")}
                    from performance.quick_perf_driver import check_features
                    check_features(features, memory_backend="software-mmu")
                    executable, = [row["executable"] for row in compiled if row["target"]["name"] == binary and row.get("executable")]
                    shutil.copy2(executable, products / "txplane-e09-quiet")
                    (products / "timing-features.json").write_text(json.dumps(dict(
                        resolved=features, binary_sha256=sha(products / "txplane-e09-quiet"),
                        kernel_features=options["kernel_features"]), indent=2, sort_keys=True) + "\n")
                for member in members:
                    shutil.copytree(guest / "modules" / member / "out", products / member)
            if identity(root) != files or source_layout(root, files) != source["layout"]:
                raise ValueError("source changed during W-SMOKE build")
            product_hashes = {path.relative_to(products).as_posix(): sha(path) for path in products.rglob("*") if path.is_file()}
            for log in output.glob("build-*"):
                shutil.copy2(log, products / log.name)
            value = dict(recipe=RECIPE, key=key, inputs=inputs, source_layout=layout, tools=tools, options=options, commands=commands,
                         compiler_input_policy=policy,
                         products=product_hashes, files={path.relative_to(products).as_posix(): sha(path) for path in products.rglob("*") if path.is_file()})
            (products / "manifest.json").write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
        origin = check_cache(products)
        if (origin["key"] != key or origin["inputs"] != inputs or origin["source_layout"] != layout
                or origin["tools"] != tools or origin["options"] != options):
            raise ValueError("W-SMOKE artifact cache identity differs")
        shutil.copy2(products / "manifest.json", output / "build-origin.json")
        for name in origin["files"]:
            destination = output / (name if name in origin["products"] else "origin-logs/" + name)
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(products / name, destination)
    if identity(root) != files or source_layout(root, files) != source["layout"]:
        raise ValueError("source changed while binding W-SMOKE artifacts")
    artifacts = set(origin["products"]) | {"toolchains.json", "source.json", "source.patch", "build-origin.json"}
    artifacts |= {path.relative_to(output).as_posix() for path in (output / "origin-logs").rglob("*") if path.is_file()}
    manifest = dict(schema_version=2, suite_id=7, fallback=0, source_mode="live-read-only", source_commit=source["base_commit"],
                    compiler_input_policy=policy,
                    source_files=files, recipe=RECIPE, cache_key=key, cache_hit=hit, options=options, commands=origin["commands"],
                    artifacts={name: sha(output / name) for name in sorted(artifacts)},
                    build_logs={path.name: sha(path) for path in output.glob("build-*")
                                if path.suffix in ('.log', '.stderr')})
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    check_build_artifacts(output, manifest)
    print("BUILD CACHE " + ("HIT" if hit else "PUBLISHED") + ": " + key, flush=True)
    return manifest


if __name__ == "__main__":
    build(Path(__file__).resolve().parents[3], Path(sys.argv[1]))
