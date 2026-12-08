"""E07 G1 fixed-mechanism builds using the shared ENG-001 artifact cache.

The production driver and the six fixed mechanism/probe variants share one checkout.
"""
from configured_build import check_linker_selection, environment as configured_environment, compilation_files, options as configured_options, recipe_matches
from compile_policy import metadata as input_metadata, included as included_inputs, importer, verify_origin
from contextlib import contextmanager
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import zlib
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

from build_storage import (artifact_cache, cache_key, record_source,
                           source_identity, source_layout, tool_identity, verify_provenance)
from build_workspace import prepare_guest
from process_budget import run as supervised

RECIPE = "e07-private-reset-v2"
BASE_FEATURES = ["software-mmu-only"]
BUILD_OPTIONS = dict(profile="release", opt_level=3, suite=7, offline=True, locked=True, lto=True, codegen_units=1,
                     memory_backend="software-mmu", interpreter="production", target_cpu="toolchain-default")
GUEST_BUILD_OPTIONS = dict(suite=7, offline=True, locked=True,
    kernel=dict(profile="release-lto", opt_level=3, lto=True, codegen_units=1, target="riscv32im-unknown-none-elf"),
    user=dict(profile="release", opt_level="z", lto=False, codegen_units=1, target="riscv32im-unknown-linux-musl"))
POLICIES = {"full": "full-private-pages", "dirty": "dirty-pages"}
VARIANTS = {"clean": dict(cleanup_policy="dirty-pages", probe_mode="off", reference_paths=False)}
VARIANTS.update({f"{side}-{probe}": dict(cleanup_policy=policy, probe_mode=probe, reference_paths=True)
                 for side, policy in POLICIES.items() for probe in ("off", "count", "trace")})
GUEST_PROJECT = "contract-examples/txplane_private_reset"
HELPERS = {"experiments/support/runner/" + name for name in
           ("e07_build.py", "build_storage.py", "build_workspace.py", "process_budget.py")}
CONFORMANCE_TESTS = ("e07_cleanup_reset_recipes_and_write_set_across_resident_and_store",
                     "e07_cleanup_store_bad_cardinality_is_atomic",
                     "e07_cleanup_adopted_store_pages_precede_later_batch_writes",
                     "e07_cleanup_store_restore_respects_prior_extent_operations",
                     "e07_cleanup_prior_clone_reads_old_extent_before_store_adoption",
                     "e07_cleanup_canonical_cold_and_resident_observations_match_pages")

# CLI configuration wins over Cargo.toml and every discovered Cargo config.
HOST_PROFILE_ARGS = ["--config", "profile.release.opt-level=3", "--config", "profile.release.lto=true",
                     "--config", "profile.release.codegen-units=1"]


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n")


def _inventory(path):
    path = Path(path)
    entries = list(path.rglob("*"))
    if any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in entries):
        raise ValueError("E07 build bundle contains a link or special file")
    return {p.relative_to(path).as_posix(): sha(p) for p in entries
            if p.is_file() and p != path / "manifest.json"}


def _cargo_configuration(root, files):
    """Freeze ambient config without discarding the user's registry/git caches.

    Cargo discovers both legacy config and config.toml, including ancestor and
    default Cargo-home files. Source configs must already be recorded inputs;
    ambient configs may select caches/registries, never compiler behavior.
    """
    root = Path(root).resolve()
    cargo_home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))).expanduser().resolve()
    folders = {cargo_home}
    manifests = [root / name for name in files if Path(name).name == "Cargo.toml"]
    for directory in [root, *(p.parent for p in manifests)]:
        folders.update(parent / ".cargo" for parent in (directory, *directory.parents))
    external = {}
    safe = {"net", "http", "source", "registries", "registry", "credential-alias", "term", "cache"}
    for folder in sorted(folders):
        for name in ("config", "config.toml"):
            path = folder / name
            if not path.exists():
                continue
            if not path.is_file():
                raise ValueError("invalid Cargo configuration: " + str(path))
            config = tomllib.loads(path.read_text())
            if path.is_relative_to(root) and folder != cargo_home:
                relative = path.relative_to(root).as_posix()
                if files.get(relative) != sha(path):
                    raise ValueError("unrecorded or changed source Cargo configuration: " + str(path))
            else:
                if (set(config) - safe - {"build"} or
                        set(config.get("build", {})) - {"jobs", "target-dir"}):
                    raise ValueError("external Cargo configuration changes compilation: " + str(path))
                external[str(path)] = sha(path)
    return dict(schema="txplane.e07.cargo-configuration.v1", cargo_home=str(cargo_home), files=external)


def _check_compiler_settings(path, required):
    """Read actual verbose rustc invocations, not requested manifest labels."""
    found = {}
    for line in Path(path).read_text().splitlines():
        match = re.search(r"Running `(.+)`$", line)
        if not match:
            continue
        words = shlex.split(match[1])
        if "--crate-name" not in words:
            continue
        crate = words[words.index("--crate-name") + 1]
        if crate not in required:
            continue
        flags = {}
        index = 0
        while index < len(words):
            word = words[index]
            if word == "-C":
                index += 1
                option = words[index]
            elif word.startswith("-C"):
                option = word[2:]
            else:
                index += 1
                continue
            key, _, value = option.partition("=")
            flags[key] = value or True
            index += 1
        if (flags.get("opt-level") != "3" or flags.get("codegen-units") != "1"
                or not (flags.get("lto") in (True, "fat", "true") or flags.get("linker-plugin-lto") is True)
                or "target-cpu" in flags):
            raise ValueError("E07 actual compiler optimization settings differ: " + crate)
        found[crate] = flags
    if set(found) != set(required):
        raise ValueError("E07 actual compiler invocation evidence missing: " + ",".join(sorted(set(required) - set(found))))
    return found


def _isolation_evidence(ir, actual, options):
    if not all(re.search(r"^" + field + r"\s*=", ir, re.MULTILINE)
               for field in ("source_filename", "target datalayout", "target triple")):
        raise ValueError("E07 compiler output is not a complete LLVM module")
    definitions = re.findall(r"^define [^\n]*?(?:restore_resident_backing|cold_install_domain_load)[^\n]*\n.*?^}",
                             ir, re.MULTILINE | re.DOTALL)
    headers = [body.splitlines()[0] for body in definitions]
    if (not any("restore_resident_backing_from_store" in h for h in headers)
            or not any("restore_resident_backing" in h and "from_store" not in h for h in headers)):
        raise ValueError("E07 compiler output lacks inspectable resident/store restoration definitions")
    references = sorted(set(re.findall(r"[^\n]*e07_cleanup[^\n]*", ir)))
    if not options["reference_paths"] and references:
        raise ValueError("production clean includes E07 experiment code")
    return dict(schema="txplane.e07.isolation.v2", resolved_features=actual,
        restore_definitions=headers, experimental_references=references,
        method="optimized VM LLVM IR plus actual Cargo feature graph; inspect hot-path-ir.txt and vm.ll.gz",
        performance_regression="measured with paired same-source clean and dirty-off runs",
        ir_sha256=hashlib.sha256(ir.encode()).hexdigest()), "\n\n".join(definitions) + "\n"


def _check_isolation(directory, actual, options):
    try:
        ir = gzip.decompress((directory / "vm.ll.gz").read_bytes()).decode("utf-8")
    except (OSError, EOFError, UnicodeError, zlib.error) as error:
        raise ValueError("E07 invalid compressed LLVM evidence") from error
    expected, functions = _isolation_evidence(ir, actual, options)
    if (json.loads((directory / "isolation.json").read_text()) != expected
            or (directory / "hot-path-ir.txt").read_text() != functions):
        raise ValueError("E07 isolation evidence differs from actual LLVM module")


def features(options):
    result = BASE_FEATURES.copy()
    if options["reference_paths"]:
        result += ["e07-reference-paths", "e07-cleanup-" + options["cleanup_policy"]]
        if options["probe_mode"] != "off":
            result.append("e07-probe-" + options["probe_mode"])
    elif options["probe_mode"] != "off" or options["cleanup_policy"] != "dirty-pages":
        raise ValueError("clean supports only production dirty restoration without probes")
    return result


def _check_features(actual, options):
    expected = set(features(options)) | {"software-mmu"}
    if (set(actual) != {"txplane_chain", "riscv32_vm", "txplane_abi"}
            or set(actual["txplane_chain"]) != expected | {"riscv32-vm"}
            or set(actual["riscv32_vm"]) != expected
            or "host-cost-observation" in actual["txplane_abi"]):
        raise ValueError("E07 actual Cargo feature graph differs from frozen build")


def _cargo_evidence(path):
    actual, executable = {}, None
    for number, line in enumerate(Path(path).read_text().splitlines(), 1):
        # Cargo -vv interleaves build-script stdout with its JSON events. Keep
        # the raw stream, but only this explicit package/version prefix is text.
        if re.fullmatch(r"\[[A-Za-z0-9_-]+ [0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?\] .*", line):
            continue
        item = json.loads(line)
        if not isinstance(item, dict) or item.get("reason") not in {
                "compiler-artifact", "compiler-message", "build-script-executed", "build-finished"}:
            raise ValueError(f"invalid Cargo JSON event on line {number}")
        if item.get("reason") != "compiler-artifact":
            continue
        target = item["target"]["name"]
        if target in ("txplane_chain", "riscv32_vm", "txplane_abi", "txplane-contract-runner"):
            profile = item.get("profile", {})
            if (profile.get("opt_level") != "3" or profile.get("debug_assertions") is not False
                    or profile.get("test") is not False):
                raise ValueError("E07 actual Cargo release profile differs: " + target)
        if target in ("txplane_chain", "riscv32_vm", "txplane_abi"):
            actual[target] = item["features"]
        if target == "txplane-contract-runner" and item.get("executable"):
            executable = Path(item["executable"])
    if executable is None:
        raise ValueError("Cargo did not identify the E07 driver")
    return actual, executable


def _check_compiled(value, options):
    if (value.get("schema") != "txplane.e07-build-info.v1"
            or value.get("reference_paths") is not options["reference_paths"]
            or options["reference_paths"] and any(value.get(k) != options[k] for k in ("cleanup_policy", "probe_mode"))):
        raise ValueError("E07 executable compiled mode differs from requested build")


def check_component(directory):
    directory = Path(directory)
    value = json.loads((directory / "manifest.json").read_text())
    expected_options = GUEST_BUILD_OPTIONS if value.get("options",{}).get("component") == "guest" else BUILD_OPTIONS
    if (value.get("recipe") != RECIPE or any(value["options"].get(k) != v for k, v in expected_options.items())
            or value["options"].get("cargo_configuration", {}).get("schema") != "txplane.e07.cargo-configuration.v1"
            or _inventory(directory) != value.get("files")
            or value.get("key") != cache_key(RECIPE, value["inputs"], value["tools"], value["options"], value["layout"])
            or not value.get("commands") or any(c.get("exit_code") != 0 or c.get("outcome") != "finished"
                                                    for c in value["commands"])
            or any(c.get("log") not in value["files"] or c.get("stderr") not in value["files"]
                   for c in value["commands"])
            or any(value["files"].get(p) != h for p, h in value.get("products", {}).items())):
        raise ValueError("E07 cached build identity, inventory or commands changed")
    if value["options"]["component"] == "host":
        actual, _ = _cargo_evidence(directory / "cargo-messages.jsonl")
        _check_features(actual, value["options"])
        if actual != value["resolved_features"] or not os.access(directory / "driver", os.X_OK):
            raise ValueError("E07 cached executable/features changed")
        capabilities = json.loads((directory / "capabilities.json").read_text())
        _check_compiled(capabilities["compiled"], value["options"])
        if value["options"]["reference_paths"]:
            _check_compiled(json.loads((directory / "compiled.json").read_text()), value["options"])
        if not {"driver", "vm.ll.gz", "hot-path-ir.txt", "isolation.json", "capabilities.json",
                "host-rustc.log", "ir-rustc.log"} <= value["products"].keys():
            raise ValueError("E07 compilation isolation evidence missing")
        _check_isolation(directory, actual, value["options"])
        settings = _check_compiler_settings(directory / "host-rustc.log",
                                            {"txplane_chain", "riscv32_vm", "txplane_contract_runner"})
        ir_settings = _check_compiler_settings(directory / "ir-rustc.log", {"riscv32_vm"})
        if value.get("compiler_settings") != dict(host=settings, ir=ir_settings):
            raise ValueError("E07 actual compiler settings evidence changed")
        conformance = value.get("conformance")
        required = not value["options"]["reference_paths"] or value["options"]["probe_mode"] == "count"
        if required:
            if (not conformance or conformance.get("filter") != "e07_cleanup_"
                    or conformance.get("tests_passed", 0) < len(CONFORMANCE_TESTS)
                    or value["commands"][conformance["command_index"]]["log"] != conformance["log"]):
                raise ValueError("E07 VM conformance evidence missing")
            log = (directory / conformance["log"]).read_text()
            match = re.search(r"test result: ok\. (\d+) passed; 0 failed;", log)
            if not match or int(match[1]) != conformance["tests_passed"] or not all(
                    re.search(r"::" + name + r" \.\.\. ok", log) for name in CONFORMANCE_TESTS):
                raise ValueError("E07 VM conformance did not execute its required tests")
        elif conformance is not None:
            raise ValueError("unexpected E07 conformance identity")
    elif value["options"]["component"] == "guest":
        if not {"kernel.elf", "private-reset.bpa"} <= value["products"].keys():
            raise ValueError("E07 guest products missing")
    else:
        raise ValueError("unknown E07 build component")
    verify_origin(directory, value)
    return value


def check_build(output):
    """Verify the shared source, artifacts and compile-time feature selections."""
    output = Path(output)
    value = json.loads((output / "manifest.json").read_text())
    if value.get("schema") != "txplane.e07.build.v2" or value.get("recipe") != RECIPE or _inventory(output) != value.get("files"):
        raise ValueError("E07 build bundle inventory changed")
    source = verify_provenance(output / "provenance")
    if source["base_commit"] != value["source_commit"]:
        raise ValueError("E07 source revision binding changed")
    guest = check_component(output / "guest")
    guest_inputs = (_inputs(source['files'], 'guest', included=included_inputs(guest))
                    if 'compiler_input_policy' in guest else legacy_inputs(source['files'], 'guest'))
    if (guest["key"] != value["guest"]["key"] or guest["inputs"] != guest_inputs
            or guest["layout"] != {n: source["layout"][n] for n in guest["inputs"]}
            or guest["tools"] != value["tools"]
            or guest["options"]["cargo_configuration"] != value.get("cargo_configuration")):
        raise ValueError("E07 guest component binding changed")
    if set(value["variants"]) != set(VARIANTS):
        raise ValueError("E07 fixed build matrix incomplete")
    for name, row in value["variants"].items():
        options = VARIANTS[name]
        expected_path = "variants/" + name + "/driver"
        component = check_component(output / "variants" / name)
        if (row.get("driver") != expected_path or row.get("key") != component["key"]
                or component["tools"] != value["tools"]
                or component["options"]["cargo_configuration"] != value.get("cargo_configuration")
                or row.get("sha256") != sha(output / expected_path)
                or any(row.get(k) != v or component["options"].get(k) != v for k, v in options.items())
                or row.get("compiled") != json.loads((output / "variants" / name / "capabilities.json").read_text())):
            raise ValueError("E07 requested/resolved artifact mismatch: " + name)
        if row.get("conformance") != component.get("conformance"):
            raise ValueError("E07 conformance component binding changed")
        host_inputs = (_inputs(source['files'], 'host', included=included_inputs(component))
                       if 'compiler_input_policy' in component else legacy_inputs(source['files'], 'host'))
        if (component["inputs"] != host_inputs
                or component["layout"] != {n: source["layout"][n] for n in component["inputs"]}):
            raise ValueError("E07 variant does not share the frozen source baseline")
    return value


def legacy_inputs(files, component):
    files = compilation_files(files)
    if component == "host":
        return {n: h for n, h in files.items() if not n.startswith("experiments/") or n in HELPERS}
    prefixes = ("kernel/", "common/", "sdk-and-tools/", GUEST_PROJECT + "/",
                "contract-examples/txplane_foundation_acceptance/", "scripts/")
    return {n: h for n, h in files.items() if n.startswith(prefixes) or n in HELPERS
            or n in {"Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/config.toml"}}


def _inputs(files, component, *, root=None, included=()):
    from compile_policy import select
    return select(legacy_inputs(files, component), root=root, inventory=files, included=included)


def _reject_overrides():
    check_linker_selection()
    names = ("CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "MAKEFLAGS",
             "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "SDK_ROOT", "GEN_CONTRACT_META",
             "SHARED_ABI_ROOT", "PROFILE", "OUT_DIR", "ABI_DEPS_0X1", "RUNTIME_OUT", "META_TOOLCHAIN", "META_TARGET",
             "RUST_BPA_PACK", "TARGET_JSON", "WORKSPACE_ROOT", "APP_NAME", "MAKEFILES",
             "CC", "CXX", "AR", "LD", "CARGOFLAGS", "CARGO_FLAGS", "TXPLANE_CARGO_CONFIG",
             "RISCV32_AS", "RISCV32_LD", "RUSTC_BOOTSTRAP", "CARGO_INCREMENTAL")
    for name in os.environ:
        if os.environ[name] and (name in names or name.startswith(("CARGO_PROFILE_", "CARGO_TARGET_", "TXPLANE_RUSTC_"))
                                or name.startswith("CARGO_BUILD_") and name != "CARGO_BUILD_JOBS"):
            raise ValueError("unregistered E07 build override: " + name)


def _command_runner(root, output, env, files, configuration, work):
    commands = []
    def command(argv, cwd=None, overrides=None, stdout_name=None):
        if _cargo_configuration(root, files) != configuration:
            raise ValueError("E07 Cargo configuration changed during build")
        source_configs = {h for n, h in files.items() if n.endswith(("/.cargo/config", "/.cargo/config.toml"))
                          or n in (".cargo/config", ".cargo/config.toml")}
        directory = Path(cwd or root).resolve()
        for parent in (directory, *directory.parents):
            for name in ("config", "config.toml"):
                path = parent / ".cargo" / name
                if not path.is_file():
                    continue
                digest = sha(path)
                recorded = (path.is_relative_to(root) and files.get(path.relative_to(root).as_posix()) == digest)
                materialized = path.is_relative_to(work) and digest in source_configs
                if not (recorded or materialized or configuration["files"].get(str(path)) == digest):
                    raise ValueError("unregistered Cargo configuration in build directory: " + str(path))
        argv = list(map(str, argv))
        index = len(commands)
        log = output / (stdout_name or f"build-{index:02}.log")
        err = output / f"build-{index:02}.stderr"
        started = time.monotonic_ns()
        environment = env.copy()
        for name, value in (overrides or {}).items():
            if value is None:
                environment.pop(name, None)
            else:
                environment[name] = value
        environment = configured_environment(root, argv, environment, cwd=cwd or root)
        def execute(actual):
            with log.open('w') as out,err.open('w') as stderr:
                return supervised(actual,env=environment,stdout=out,stderr=stderr,timeout=1800,cwd=cwd or root)
        if Path(root).resolve()==Path(__file__).resolve().parents[3]:
            from compiler_command import run as reuse_command
            code,_,outcome=reuse_command(root,argv,cwd or root,environment,[log,err],execute)
        else:
            code,_,outcome=execute(argv)  # Historical source exports keep their original build entry.
        commands.append(dict(argv=argv, cwd=str(cwd or root), environment=overrides or {}, exit_code=code,
                             outcome=outcome, elapsed_ns=time.monotonic_ns() - started,
                             log=log.name, stderr=err.name))
        _write(output / "commands.json", commands)
        if code != 0 or outcome != "finished":
            raise ValueError(f"E07 build failed ({outcome}/{code}): {err}")
        return log
    return command, commands


def _guest(root, output, work, compiler, command):
    command(["make", "-C", root / "kernel", "ABI_SUITE=7", "FEATURES=",
             f"CARGO_TARGET_DIR={compiler / 'kernel'}", f"KERNEL_ELF={output / 'kernel.elf'}", "all"])
    template = root / "contract-examples/txplane_foundation_acceptance/module_artifacts.mk"
    pack = root / "sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
    for project, members, product in ((GUEST_PROJECT, ["private_reset", "reset_driver"], "private-reset.bpa"),):
        guest = prepare_guest(root, root / project, work / Path(project).name)
        for member in members:
            module = guest / "modules" / member
            command(["make", "-f", template, f"PROJECT_NAME={member}", f"SDK_ROOT={root / 'sdk-and-tools'}",
                     f"MAKEFILE_DIR={module}/", "CARGO_FLAGS=--offline --locked", "artifacts"], cwd=module)
        command(["sh", pack, "pack", *[x for m in members for x in ("--module", guest / "modules" / m)],
                 "-o", output / product])
        command(["sh", pack, "verify", "-i", output / product])
    return {n: sha(output / n) for n in ("kernel.elf", "private-reset.bpa")}, {}


def _host(root, output, work, compiler, command, options):
    target = compiler / "host"
    # A component-cache miss needs real rustc command evidence. Rebuild only
    # the affected crates; Cargo keeps the unchanged dependency outputs.
    command(["cargo", "clean", "--release", "--locked", "--offline", "-p", "txplane-chain", "-p", "riscv32_vm"],
            overrides={"CARGO_TARGET_DIR": str(target)})
    cargo = ["cargo", "build", *HOST_PROFILE_ARGS, "-vv", "--release", "--locked", "--offline", "-p", "txplane-chain", "--no-default-features",
             "--features", ",".join(features(options)), "--bin", "txplane-contract-runner", "--message-format=json-render-diagnostics"]
    command(cargo, overrides={"CARGO_TARGET_DIR": str(target)}, stdout_name="cargo-messages.jsonl")
    commands = json.loads((output / "commands.json").read_text())
    shutil.copyfile(output / commands[-1]["stderr"], output / "host-rustc.log")
    host_settings = _check_compiler_settings(output / "host-rustc.log",
                                             {"txplane_chain", "riscv32_vm", "txplane_contract_runner"})
    actual, executable = _cargo_evidence(output / "cargo-messages.jsonl")
    _check_features(actual, options)
    shutil.copy2(executable, output / "driver")
    runtime_environment = {name: None for name in os.environ if name.startswith("TXPLANE_") or name == "RISCV_ITEXT"}
    runtime_environment["TXPLANE_STRICT_SOURCE"] = None
    command([output / "driver", "--private-reset-sequence", "--capabilities"],
            overrides=runtime_environment, stdout_name="capabilities.json")
    _check_compiled(json.loads((output / "capabilities.json").read_text())["compiled"], options)
    if options["reference_paths"]:
        command([output / "driver", "--e07-build-info"], overrides=runtime_environment, stdout_name="compiled.json")
        _check_compiled(json.loads((output / "compiled.json").read_text()), options)
    # Same optimized VM cfg, independently retained for inspection. This emits
    # compiler output; absence of a symbol alone is not the isolation argument.
    ir_target = compiler / "ir"
    if options["reference_paths"]:
        ir_target = ir_target / cache_key(RECIPE, {}, {}, dict(features=actual["riscv32_vm"]))
    command(["cargo", "clean", "--release", "--locked", "--offline", "-p", "riscv32_vm"],
            overrides={"CARGO_TARGET_DIR": str(ir_target)})
    for stale in (ir_target / "release/deps").glob("riscv32_vm-*.ll"):
        stale.unlink()
    command(["cargo", "rustc", *HOST_PROFILE_ARGS, "-vv", "--release", "--locked", "--offline", "-p", "riscv32_vm", "--no-default-features",
             "--features", ",".join(actual["riscv32_vm"]), "--lib", "--", "--emit=llvm-ir"],
            overrides={"CARGO_TARGET_DIR": str(ir_target)})
    commands = json.loads((output / "commands.json").read_text())
    shutil.copyfile(output / commands[-1]["stderr"], output / "ir-rustc.log")
    ir_settings = _check_compiler_settings(output / "ir-rustc.log", {"riscv32_vm"})
    candidates = list((ir_target / "release/deps").glob("riscv32_vm-*.ll"))
    if len(candidates) != 1:
        raise ValueError("E07 VM compilation output is missing or ambiguous")
    ir = candidates[0].read_text()
    isolation, functions = _isolation_evidence(ir, actual, options)
    with (output / "vm.ll.gz").open("wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as zipped:
        zipped.write(ir.encode())
    (output / "hot-path-ir.txt").write_text(functions)
    _write(output / "isolation.json", isolation)
    products = {n: sha(output / n) for n in ("driver", "vm.ll.gz", "hot-path-ir.txt", "isolation.json", "capabilities.json",
                                           "host-rustc.log", "ir-rustc.log")}
    if options["reference_paths"]:
        products["compiled.json"] = sha(output / "compiled.json")
    conformance = None
    if not options["reference_paths"] or options["probe_mode"] == "count":
        log = command(["cargo", "test", "--locked", "--offline", "-p", "riscv32_vm", "--lib", "--no-default-features",
                       "--features", ",".join(actual["riscv32_vm"]), "e07_cleanup_", "--", "--test-threads=1"],
                      overrides={"CARGO_TARGET_DIR": str(compiler / "conformance")})
        matched = re.search(r"test result: ok\. (\d+) passed; 0 failed;", log.read_text())
        if not matched or int(matched[1]) < len(CONFORMANCE_TESTS) or not all(
                re.search(r"::" + name + r" \.\.\. ok", log.read_text()) for name in CONFORMANCE_TESTS):
            raise ValueError("E07 VM conformance did not run all required tests")
        commands = json.loads((output / "commands.json").read_text())
        conformance = dict(required=True, command_index=len(commands) - 1, log=log.name,
                           filter="e07_cleanup_", tests_passed=int(matched[1]))
    return products, dict(resolved_features=actual, conformance=conformance,
                          compiler_settings=dict(host=host_settings, ir=ir_settings))


def _component(root, output, files, layout, tools, report, options):
    if options["component"] == "host" and sha(root / "rust-toolchain.toml") != tools["toolchains"]["host"]["config"]["sha256"]:
        raise ValueError("E07 host toolchain configuration differs")
    configuration = _cargo_configuration(root, files)
    options = configured_options(root, options | dict(cargo_configuration=configuration))
    inputs = _inputs(files, options["component"], root=root)
    policy = input_metadata(inputs, legacy_inputs(files, options['component']))
    selected_layout = {name: layout[name] for name in inputs}
    key = cache_key(RECIPE, inputs, tools, options, selected_layout)
    cache = root / "experiments/results/build-cache" / RECIPE / key
    # Keep mutable compiler targets separate by effective variant options.
    # Complete component cache hits still bypass compilation across run IDs.
    from configured_build import compiler_options as effective_compiler_options
    compiler_options = effective_compiler_options(options)
    compiler = root / "experiments/results/compiler-cache" / RECIPE / cache_key(RECIPE, {}, tools, compiler_options)
    reuse = importer(cache, check_component, inputs, selected_layout, tools, options, policy)
    with artifact_cache(cache, check_component, reuse=reuse) as (products, hit):
        if not hit:
            with _compiler_lock(compiler), tempfile.TemporaryDirectory(prefix="e07-work-", dir=products.parent) as temporary:
                work = Path(temporary)
                meta = report["toolchains"]["metadata"]
                env = dict(os.environ, CARGO_HOME=configuration["cargo_home"], CARGO_NET_OFFLINE="true", TMPDIR=str(work),
                           RUSTUP_AUTO_INSTALL="0", GEN_CONTRACT_META_NO_INSTALL="1", GEN_CONTRACT_META_LOCKED="1",
                           RISCV_TOOLCHAIN_MODE="check", TXPLANE_STRICT_SOURCE="1", PYTHONDONTWRITEBYTECODE="1",
                           GEN_CONTRACT_META_RUSTC=meta["rustc"]["path"], GEN_CONTRACT_META_CARGO=meta["cargo"]["path"],
                           GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler / "metadata"),
                           RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler / "packer"))
                command, commands = _command_runner(root, products, env, files, configuration, work)
                try:
                    built, extra = (_guest(root, products, work, compiler, command) if options["component"] == "guest"
                                    else _host(root, products, work, compiler, command, options))
                except BaseException:
                    failed = output.with_name(output.name + "-failed-" + str(time.time_ns()))
                    shutil.copytree(products, failed)
                    print(f"E07 failed build retained: {failed}", file=sys.stderr, flush=True)
                    raise
                if ({n: sha(root / n) for n in inputs} != inputs or source_layout(root, inputs) != selected_layout
                        or _cargo_configuration(root, files) != configuration):
                    raise ValueError("E07 component inputs changed during build")
                record = dict(recipe=RECIPE, key=key, inputs=inputs, layout=selected_layout, tools=tools,
                              compiler_input_policy=policy,
                              options=options, commands=commands, products=built, files=_inventory(products), **extra)
                _write(products / "manifest.json", record)
        record = check_component(products)
        if _cargo_configuration(root, files) != configuration:
            raise ValueError("E07 Cargo configuration changed before artifact delivery")
        shutil.copytree(products, output)
    print(f"E07 {options['component']} cache {'HIT' if hit else 'PUBLISHED'} {key}", flush=True)
    return record


@contextmanager
def _compiler_lock(compiler):
    """Keep reusable Cargo outputs stable until they have been copied/sealed."""
    compiler.parent.mkdir(parents=True, exist_ok=True)
    with compiler.with_name(compiler.name + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def prepare(root, output, *, consistency=False):
    from performance_host import exclusive
    _reject_overrides()
    with exclusive():
        return _prepare(root, output, consistency=consistency)


def _prepare(root, output, *, consistency=False):
    """Build the shared guest, clean driver and six fixed cleanup/probe variants."""
    root, output = Path(root).resolve(), Path(output).resolve()
    _reject_overrides()
    if output.exists():
        raise ValueError("E07 build destination already exists")
    output.mkdir(parents=True)
    files = source_identity(root)
    source = record_source(root, output / "provenance", files)
    layout = source["layout"]
    configuration = _cargo_configuration(root, files)
    subprocess.run([sys.executable, "-B", root / "scripts/build_tools/check-build-toolchains.py", "--output", output / "toolchains.json"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    report = json.loads((output / "toolchains.json").read_text())
    if report.get("status") != "PASS":
        raise ValueError("E07 toolchain preflight failed")
    tools = tool_identity(report)
    common = BUILD_OPTIONS
    guest = _component(root, output / "guest", files, layout, tools, report, GUEST_BUILD_OPTIONS | dict(component="guest"))
    (output / "variants").mkdir()
    def host(name):
        mode = VARIANTS[name]
        record = _component(root, output / "variants" / name, files, layout, tools, report,
                            common | dict(component="host") | mode)
        variant = mode | dict(key=record["key"], driver=f"variants/{name}/driver",
            sha256=record["products"]["driver"], conformance=record.get("conformance"),
            compiled=json.loads((output / "variants" / name / "capabilities.json").read_text()))
        return name,variant
    from intra_execution import parallel_map
    variants = dict(parallel_map("E07-G1-hosts", list(VARIANTS), host, phase="build", out=output))
    if (_inputs(source_identity(root), "host") != _inputs(files, "host") or source_layout(root, files) != layout
            or _cargo_configuration(root, files) != configuration):
        raise ValueError("E07 inputs changed during build")
    value = dict(schema="txplane.e07.build.v2", recipe=RECIPE, source_commit=source["base_commit"], tools=tools,
                 cargo_configuration=configuration,
                 guest=dict(key=guest["key"], artifacts={n: "guest/" + n for n in guest["products"]}), variants=variants,
                 files=_inventory(output))
    if consistency:
        value['scope'] = 'consistency'
    _write(output / "manifest.json", value)
    check_build(output)
    return output
