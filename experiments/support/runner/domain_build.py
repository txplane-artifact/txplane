"""E03 live-source build and immutable, shared artifact bundle.

Only compiler products are cached. A build never carries an experiment verdict,
and runs reference the sealed bundle instead of copying it into every sequence.
"""
from configured_build import check_linker_selection, environment as configured_environment, compilation_files, options as configured_options, recipe_matches
from compile_policy import metadata as input_metadata, included as included_inputs, importer, verify_origin
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

from build_storage import (artifact_cache, cache_key as artifact_key, record_source, seal_inputs,
                           source_identity as identity, source_layout, verify_inputs, verify_provenance)
from domain_workloads import CURRENT_SAMPLING_REVISION, ROOT, SIZES, VARIANTS, encoded, plan, require, sha
from execution_protocol import probe_capabilities, validate_capabilities
from process_budget import run as run_process
from t6_scan import read, write_new

SCHEMA = "txplane.domain-tradeoff.build.v1"
LEGACY_RECIPE = "domain-stable-v1-release-v1"
PRE_R07_RECIPE = "domain-out-of-tree-v2"
R07_INITIAL_RECIPE = "domain-current-review-v3"
R07_MATERIAL_RECIPE = "domain-current-review-v4"
RECIPE = "domain-current-review-v5"
CONTRACT = "experiments/workloads/domain-tradeoff/v1/contract.json"
FEATURES = ["workload-measurement", "foundation-e2e"]
CURRENT_DESIGN = "experiments/workloads/domain-tradeoff/v1/r07-design-source.json"


def inventory(directory):
    require(not any(p.is_symlink() for p in directory.rglob("*")), "bundle may not contain symlinks")
    return {p.relative_to(directory).as_posix(): sha(p) for p in sorted(directory.rglob("*"))
            if p.is_file() and p != directory / "build.json"}


def member_names(variant, size, flavor="full"):
    require(variant in VARIANTS and size in SIZES and flavor in ("full", "internal"), "unknown E03 artifact projection")
    return (["e03_a"] if variant == "static" else
            ["e03_a", "e03_b", "e03_c"] + [f"e03_idle{i}" for i in range(3, size)]) + (["e03_x"] if flavor == "full" else [])


def package_key(case):
    flavor = case.get("flavor", "full")
    require(flavor in ("full", "internal"), "unknown E03 deployment flavor")
    name = ("internal-" if flavor == "internal" else "") + f'{case["variant"]}-{case["size"]}'
    if case["declared"] != case["size"]:
        name += f'-declared-{case["declared"]}'
    return name


def snapshot_member(module, destination):
    """Retain the production output closure, including compile provenance.

    The packer verifies the original sidecar and dependency configuration;
    copying only ELF/ABI/layout loses that evidence at the staging boundary.
    """
    module, destination = Path(module), Path(destination)
    required = (f"{module.name}.so", f"{module.name}.so.provenance.json",
                "package.abi", f"{module.name}_struct_layouts.yaml", "txplane-depend-compile.toml")
    require(all((module / "out" / name).is_file() for name in required),
            "member output lacks the production provenance closure: " + module.name)
    for name in ("Cargo.toml", "src/lib.rs", "build.rs", "link.map"):
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(module / name, target)
    shutil.copytree(module / "out", destination / "out")


def package_selections(selected):
    """Only packages demanded by the frozen matrix; no unused full N8+X image."""
    rows = {(package_key(case), case.get("flavor", "full"), case["variant"], case["size"], case["declared"])
            for case in selected["cases"]}
    require(len({row[0] for row in rows}) == len(rows), "ambiguous E03 package key")
    return sorted(rows)


def source_pools(selected):
    pools = {}
    for _, flavor, variant, size, _ in package_selections(selected):
        pools[(flavor, variant)] = max(size, pools.get((flavor, variant), 0))
    return pools


def guest_scope(selected):
    # Material validation consumes a copy of a normal group's prepared input.
    # The guest and its object declarations are identical to the business run.
    scope = selected.get("case_scope")
    if scope == "runtime-protection":
        # Boundary probes need the full guest, including outside-member code.
        return None
    return "business" if scope == "business-material" else scope


def design(root, destination):
    """E03 owns its reviewed contract; E01/E02's semantic lock is unrelated."""
    contract = read(root / CONTRACT)
    require(contract.get("schema") == "txplane.domain-tradeoff.contract.v1"
            and contract.get("id") == "E03-shared-domain-v1", "unreviewed E03 contract")
    from public_protocol import freeze
    review = read(root / CURRENT_DESIGN)
    freeze(root, review, destination / "current")
    shutil.copy2(root / CURRENT_DESIGN, destination / "current-review.json")
    callback = contract["callback_source"]
    require(sha(root / callback["path"]) == callback["sha256"], "callback source contract changed")
    return contract


def legacy_compilation_inputs(files):
    files = compilation_files(files)
    return {name:checksum for name, checksum in files.items() if not name.startswith("experiments/")
            or name.startswith("experiments/workloads/domain-tradeoff/")
            or name in {"experiments/support/runner/" + module + ".py" for module in
                        ("domain_build", "domain_workloads", "build_storage", "build_workspace")}}


def compilation_inputs(files, *, root=None, included=()):
    from compile_policy import select
    return select(legacy_compilation_inputs(files), root=root, inventory=files, included=included)


def build_options(selected):
    return dict(profile="release", features=FEATURES, lto=True, codegen_units=1, suite=7,
                **({"case_scope": selected["case_scope"]} if "case_scope" in selected else {}),
                packages=package_selections(selected))


def provenance_input(name):
    return name in {"source-files.json", "source.json", "source.patch", "inputs.json", "plan.json"} or name.startswith("inputs/")


def replay_inputs(files, recipe=RECIPE, *, replay_version=2):
    # This is the complete offline E03 import closure, plus its data contract.
    # It deliberately contains neither Rust workspaces nor compiler payloads.
    modules = ("domain_build domain_workloads domain_experiment domain_acceptance domain_oracle "
               "domain_execution domain_optimization domain_plot domain_statistics build_storage "
               "execution_protocol process_budget performance_host t6_scan workspace_paths "
               "benchmark_stats stage_stats measurement slot_geometry configured_build real_evidence").split()
    require(type(replay_version) is int and replay_version in (1, 2), "unknown E03 replay input version")
    if recipe == RECIPE and replay_version == 2:
        modules.extend(("control_strict", "strict_artifacts", "acceptance_reuse", "source_applicability"))
    if 'experiments/support/runner/intra_execution.py' in files:
        modules += ['intra_execution','intra_qualification','campaign_intra','component_reuse','calibration_policy','campaign_policy','e07_stats',
                    'e05_experiment','real_build','build_workspace','r01_protocol','e05_comp']
    if 'experiments/support/runner/experiment_timing.py' in files:
        modules.append('experiment_timing')
    if 'experiments/support/runner/compile_policy.py' in files:
        modules.append('compile_policy')
    if CURRENT_DESIGN in files:
        modules += ["coverage_index", "execution_symbol_timing"]
        if recipe in (R07_MATERIAL_RECIPE, RECIPE):
            modules += ["lifecycle_protocol", "e06_completeness"]
    names = {f"experiments/support/runner/{name}.py" for name in modules} | {CONTRACT}
    if CURRENT_DESIGN in files:
        names.update(name for name in files if name.startswith("scripts/") or name in
                     ("txplane.toml", "txplane.local.toml", "common/txplane_abi/src/protocol/stable_v1/mod.rs"))
        names.add(CURRENT_DESIGN)
    require(names <= files.keys(), "missing E03 offline validator input")
    return names


def executable_sections(path):
    """Bind symbol addresses from the linked ELF to deployed instruction bytes.

    Production stripping removes metadata and symbols. Its executable sections
    must preserve both virtual addresses and bytes for nm evidence to apply.
    """
    data = Path(path).read_bytes()
    require(data[:6] == b"\x7fELF\x01\x01" and len(data) >= 52, "expected little-endian ELF32")
    offset = struct.unpack_from("<I", data, 32)[0]
    entry_size, count = struct.unpack_from("<HH", data, 46)
    require(entry_size >= 40 and count > 0 and offset + entry_size * count <= len(data), "invalid ELF section table")
    result = []
    for index in range(count):
        _, kind, flags, address, start, size, *_ = struct.unpack_from("<10I", data, offset + index * entry_size)
        if flags & 4 and kind != 8 and size:
            require(start + size <= len(data), "executable section exceeds ELF")
            result.append(dict(address=address, bytes=size, sha256=hashlib.sha256(data[start:start + size]).hexdigest()))
    require(result, "ELF contains no executable sections")
    return sorted(result, key=lambda row: row["address"])


def static_symbols(symbols):
    names = re.findall(r"\s[tT]\s+([^\n]+)", symbols)
    result = {member: [name for name in names if re.search(r"::" + member + r"(?:::[hH][0-9a-f]+)?$", name)]
              for member in ("a", "b", "c")}
    require(all(result.values()), "static artifact must contain actual A/B/C business functions")
    return {"business_functions": result, "idle_functions": [name for name in names if "idle" in name],
            "interpretation": "unreferenced static members may be removed by the compiler; composition.json records the physical modules"}


def tool_identity(report):
    result = json.loads(json.dumps(report))
    for tool in result["toolchains"].values():
        tool.get("config", {}).pop("path", None)
    return {key: result[key] for key in ("toolchains", "linker")}


def check_source_archive(archive_path, expected):
    seen = set()
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive:
            require(member.isfile() and member.name in expected and member.name not in seen,
                    "source archive has missing/extra/unsafe entries")
            seen.add(member.name)
            stream = archive.extractfile(member)
            from real_evidence import stream_digest
            require(stream_digest(stream) == expected[member.name],
                    f"archived source changed: {member.name}")
    require(seen == set(expected), "source archive is incomplete")


def check_build(bundle):
    bundle = Path(bundle).resolve()
    record = read(bundle / "build.json")
    require(record.get("schema") == SCHEMA and record.get("recipe") in (LEGACY_RECIPE, PRE_R07_RECIPE, R07_INITIAL_RECIPE, R07_MATERIAL_RECIPE, RECIPE)
            and record.get("workload") == "domain" and record.get("status") == "LOCAL_BUILD_RECORDED",
            "a recorded E03 build is required; legacy T6 evidence is not E03")
    require(record.get("files") == inventory(bundle), "E03 bundle checksum/file inventory mismatch")
    required = {"driver", "kernel.elf", "kernel-symbols.txt", "source-files.json",
                "toolchains.json", "artifact-tools.json", "capabilities.json", "plan.json", "contract.json", "packages.json"}
    require(required <= record["files"].keys(), "incomplete E03 build bundle")
    require(record.get("commands") and all(row.get("exit_code") == 0 and row.get("outcome") == "finished"
            and row.get("log") in record["files"] for row in record["commands"]), "incomplete build commands")
    source_files = read(bundle / "source-files.json")
    require(record["source_files_sha256"] == hashlib.sha256(encoded(source_files)).hexdigest(), "source inventory changed")
    if record["recipe"] == LEGACY_RECIPE:
        check_source_archive(bundle / "source.tar.gz", source_files)
    else:
        require(os.access(bundle / "driver", os.X_OK), "E03 driver is not executable")
        require({"source.json", "source.patch", "inputs.json"} <= record["files"].keys(), "missing E03 source provenance")
        expected_inputs = (compilation_inputs(source_files, included=included_inputs(record))
                           if 'compiler_input_policy' in record else legacy_compilation_inputs(source_files))
        require(record.get("compilation_inputs") == expected_inputs, "compiled source inventory differs")
        provenance = verify_provenance(bundle)
        require(record.get("compilation_layout") == {name:provenance["layout"][name] for name in record["compilation_inputs"]}, "compiled source mode/link identity differs")
        require(provenance["files"] == source_files and provenance["base_commit"] == record["source_commit"], "source provenance differs")
        inputs = read(bundle / "inputs.json")
        names = replay_inputs(source_files, record["recipe"], replay_version=record.get("replay_version", 1))
        require(inputs == {name:source_files[name] for name in names}, "offline validator closure differs")
        verify_inputs(bundle / "inputs", inputs)
        if "build_origin_sha256" in record:
            require(record["files"].get("build-origin.json") == record["build_origin_sha256"], "build origin changed")
            origin = read(bundle / "build-origin.json")
            require(origin["recipe"] == record["recipe"] and origin["commands"] == record["commands"]
                    and record["compilation_inputs"] == origin["compilation_inputs"]
                    and record["compilation_layout"] == origin["compilation_layout"]
                    and all(record["files"].get(name) == checksum for name, checksum in origin["files"].items()
                            if not provenance_input(name)), "cached build origin differs")
            current = read(bundle / "current-toolchains.json")
            require(current.get("status") == "PASS" and tool_identity(current) == tool_identity(read(bundle / "toolchains.json")), "cached build toolchain differs")
            options = build_options(read(bundle / "plan.json"))
            if "configuration" in record: options["configuration"] = record["configuration"]
            require(record["cache_key"] == artifact_key(record["recipe"], expected_inputs, tool_identity(current), options, record["compilation_layout"]), "E03 cache identity differs")
        verify_origin(bundle, record, ignore=provenance_input if 'build_origin_sha256' in record else None)
    require(source_files.get("experiments/support/runner/domain_build.py") == record["build_script_sha256"], "build script provenance missing")
    require(source_files.get(CONTRACT) == record["files"]["contract.json"], "built contract differs from source")
    contract = read(bundle / "contract.json")
    require(contract.get("id") == "E03-shared-domain-v1" and contract.get("design_files"), "invalid E03 contract")
    require(record.get("design_commit") == contract.get("design_commit"), "historical design commit mismatch")
    require((CURRENT_DESIGN in source_files) == (record["recipe"] in (R07_INITIAL_RECIPE, R07_MATERIAL_RECIPE, RECIPE)),
            "E03 recipe/current review identity mismatch")
    if CURRENT_DESIGN in source_files:
        require(record["files"].get("design/current-review.json") == source_files[CURRENT_DESIGN],
                "current E03 review is absent or changed")
        review = read(bundle / "design/current-review.json")
        if review.get("schema") == "txplane.public-protocol.v1":
            require(review["contract_id"] == "E03-paired-effects" and review["inputs"]
                    and set(review["inputs"]) == set(review["documents"]), "invalid public E03 protocol")
            for name, path in review["inputs"].items():
                require(record["files"].get("design/current/" + name) == source_files.get(path)
                        == review["documents"][name], "E03 protocol differs from its source")
        else:
            require(review.get("schema") == "txplane.domain-current-design.v1"
                    and review.get("historical_contract_sha256") == source_files[CONTRACT],
                    "current E03 review changed its semantic baseline")
            # This legacy schema used a fixed UTF-8 path in the sealed review.
            evidence_path_digest = "8f008b607a149dc3a24598c365679515f128342edaa8ed061e3d862504536785"
            require(any(hashlib.sha256(name.encode()).hexdigest() == evidence_path_digest for name in review.get("documents", {})),
                    "current E03 review scope incomplete")
            for name, digest in review["documents"].items():
                require(record["files"].get("design/current/" + name) == digest,
                        "current E03 design snapshot changed")
    callback = contract["callback_source"]
    require(source_files.get(callback["path"]) == callback["sha256"], "callback source changed")
    if CURRENT_DESIGN not in source_files or review.get("schema") != "txplane.public-protocol.v1":
        for name, digest in contract["design_files"].items():
            require(record["files"].get(f"design/{name}") == digest, "design snapshot changed")
    require(record["plan_sha256"] == record["files"]["plan.json"]
            and read(bundle / "plan.json")["source_contract_sha256"] == record["files"]["contract.json"], "plan/contract mismatch")
    require(read(bundle / "toolchains.json").get("status") == "PASS", "toolchain preflight failed")
    validate_capabilities(read(bundle / "capabilities.json"), "domain")
    require(record.get("host_build") == dict(features=FEATURES, profile="release", lto=True, codegen_units=1), "host build profile changed")
    kernel = (bundle / "kernel.elf").read_bytes()
    require(kernel.startswith(b"\x7fELF") and b"TXPLANE_ABI_SUITE_7" in kernel
            and not any(f"TXPLANE_ABI_SUITE_{v}".encode() in kernel for v in (4, 5, 6)), "expected Stable V1 Suite7 kernel")
    packages = read(bundle / "packages.json")
    selected = read(bundle / "plan.json")
    if "case_scope" in selected:
        require(selected == plan(selected["profile"], selected["case_scope"], sampling_revision=selected.get("sampling_revision", 1)),
                "scoped E03 catalog changed")
    require(set(packages) == {name for name, *_ in package_selections(selected)}, "missing deployment/size/declaration artifact")
    for name, flavor, variant, size, declared in package_selections(selected):
        row = packages[name]
        path = f"artifacts/{name}.bpa"
        require(row == dict(path=path, sha256=record["files"].get(path), modules=member_names(variant, size, flavor),
                            **({"input_type_definer": "e03_a"} if record["recipe"] == RECIPE or guest_scope(selected) == "business" else {}),
                            flavor=flavor, variant=variant, size=size, declared=declared, declaration=f"packages/{name}/declaration.json")
                and row["sha256"], "artifact projection changed")
        declaration = read(bundle / row["declaration"])
        require(declaration["variant"] == variant and declaration["flavor"] == flavor and declaration["deployed_logical_members"] == size
                and declaration["declared_logical_members"] == declared, "declaration identity changed")
        staged = f"packages/{name}/e03_a"
        require(record["files"].get(f"{staged}/out/e03_a.so") == record["files"].get(f"members/{flavor}/{variant}/e03_a/out/e03_a.so")
                == declaration["root_elf_sha256"], "declaration changed guest ELF")
        require(record["files"].get(f"{staged}/out/package.abi") == declaration["root_abi_sha256"]
                and record["files"].get(f"{staged}/Cargo.toml") == declaration["root_cargo_sha256"], "declared metadata changed")
    for (flavor, variant), size in source_pools(selected).items():
        require(record["files"].get(f"generated/{flavor}/{variant}/business.rs") ==
                source_files.get("contract-examples/txplane_domain_tradeoff/business.rs"), "business source differs between variants")
        composition = read(bundle / f"generated/{flavor}/{variant}/composition.json")
        require(composition.get("case_scope") == guest_scope(selected), "guest and catalog scopes differ")
        require(composition["variant"] == variant and composition["flavor"] == flavor and composition["logical_members"] ==
                ["a", "b", "c"] + [f"idle{i}" for i in range(3, size)]
                and composition["physical_modules"] == [name.removeprefix("e03_") for name in member_names(variant, size, flavor)],
                "source pool composition changed")
        for member in member_names(variant, size, flavor):
            prefix = f"members/{flavor}/{variant}/{member}"
            for name in ("Cargo.toml", "src/lib.rs", "build.rs", "link.map", "symbols.txt", "disassembly.txt",
                         "linked.elf", "executable-sections.json", "out/package.abi", f"out/{member}.so", f"out/{member}_struct_layouts.yaml"):
                require(f"{prefix}/{name}" in record["files"], f"missing member evidence: {prefix}/{name}")
            sections = executable_sections(bundle / prefix / "linked.elf")
            require(sections == executable_sections(bundle / prefix / f"out/{member}.so")
                    == read(bundle / prefix / "executable-sections.json"), "symbols no longer describe deployed code")
    require(read(bundle / "static-symbols.json") == {flavor:static_symbols((bundle / f"members/{flavor}/static/e03_a/symbols.txt").read_text())
                for flavor, variant in source_pools(selected) if variant == "static"},
            "static business symbol evidence changed")
    return record


def write_reference(destination, bundle):
    """Store one relocatable, checksum-bound reference, never another bundle."""
    destination, bundle = Path(destination), Path(bundle).resolve()
    check_build(bundle)
    write_new(destination, dict(schema="txplane.domain-tradeoff.build-reference.v1",
                               path=os.path.relpath(bundle, destination.parent.resolve()),
                               build_sha256=sha(bundle / "build.json")))


def resolve_reference(reference):
    reference = Path(reference)
    value = read(reference)
    require(value.get("schema") == "txplane.domain-tradeoff.build-reference.v1"
            and isinstance(value.get("path"), str) and not Path(value["path"]).is_absolute(), "invalid E03 build reference")
    bundle = (reference.parent / value["path"]).resolve()
    require(sha(bundle / "build.json") == value.get("build_sha256"), "referenced build identity changed")
    check_build(bundle)
    return bundle


def build(output, profile, root=ROOT, *, scope=None, paper_samples=None):
    from performance_host import exclusive
    from storage import maintenance_lock
    with maintenance_lock(root), exclusive():
        selected = plan(profile, scope, sampling_revision=CURRENT_SAMPLING_REVISION, paper_samples=paper_samples)
        return _build(Path(output).resolve(), selected, Path(root).resolve())


def _build(output, selected, root):
    require(not output.exists() and not output.is_symlink(), "refusing to overwrite build bundle")
    check_linker_selection()
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER",
                "RUSTUP_TOOLCHAIN", "RUSTC", "CARGO_TARGET_DIR", "SDK_ROOT", "GEN_CONTRACT_META", "MAKEFLAGS",
                "RISCV32_AS", "RISCV32_LD", "SHARED_ABI_ROOT", "PROFILE", "OUT_DIR",
                "ABI_DEPS_0X1", "RUNTIME_OUT", "META_TOOLCHAIN", "META_TARGET", "RUST_BPA_PACK",
                "TARGET_JSON", "WORKSPACE_ROOT", "APP_NAME", "MAKEFILES"):
        require(not os.environ.get(key), f"unset {key} for the recorded recipe")
    require(not any(key.startswith(("CARGO_PROFILE_", "CARGO_TARGET_", "TXPLANE_RUSTC_")) or
                    (key.startswith("CARGO_BUILD_") and key != "CARGO_BUILD_JOBS") for key in os.environ),
            "unset unregistered Cargo overrides")
    output.mkdir(parents=True)
    files = identity(root)
    require("sdk-and-tools/crates/abi-deps/0x1/package.abi" in files, "recorded SDK runtime ABI is required; ignored runtime output is not an input")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", TXPLANE_STRICT_SOURCE="1", RUSTUP_AUTO_INSTALL="0")
    argv = [sys.executable, "-B", str(root / "scripts/build_tools/check-build-toolchains.py"), "--output", str(output / "current-toolchains.json")]
    start = time.monotonic_ns()
    with (output / "current-toolchains.log").open("xb") as stream:
        code, _, outcome = run_process(argv, cwd=root, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=1800)
    require(code == 0 and outcome == "finished", "E03 toolchain preflight failed")
    tools = read(output / "current-toolchains.json")
    require(tools.get("status") == "PASS", "E03 toolchain preflight failed")
    options = configured_options(root, build_options(selected))
    # The current source record/oracle is always fresh, even when only analysis
    # changed and the compiled artifacts are byte-for-byte reusable.
    design(root, output / "design")
    provenance = record_source(root, output, files)
    write_new(output / "source-files.json", files)
    write_new(output / "inputs.json", seal_inputs(root, output / "inputs", replay_inputs(files), files))
    write_new(output / "plan.json", selected)
    inputs = compilation_inputs(files, root=root)
    policy = input_metadata(inputs, legacy_compilation_inputs(files))
    layout = {name:provenance["layout"][name] for name in inputs}
    key = artifact_key(RECIPE, inputs, tool_identity(tools), options, layout)
    cache = root / "experiments/results/build-cache" / RECIPE / key
    def original_options(directory, record):
        choices = build_options(read(directory/'plan.json'))
        if 'configuration' in record:
            choices['configuration'] = record['configuration']
        elif (directory/'inputs/scripts/configure.py').is_file():
            # Older raw cache records kept the semantic configuration with the
            # sealed source instead of in build.json. Resolve that original.
            choices = configured_options(directory/'inputs', choices)
        return choices
    def update_import(record):
        if 'configuration' in options:
            record['configuration'] = options['configuration']
    reuse = importer(cache, check_build, inputs, layout, tool_identity(tools), options, policy,
                     manifest='build.json', inputs_field='compilation_inputs', layout_field='compilation_layout',
                     read_options=original_options, read_tools=lambda d,r:tool_identity(read(d/'toolchains.json')),
                     update=update_import)
    with artifact_cache(cache, check_build, reuse=reuse) as (products, hit):
        if not hit:
            preflight = dict(argv=argv, cwd=str(root), environment={k:env[k] for k in ("PYTHONDONTWRITEBYTECODE", "TXPLANE_STRICT_SOURCE", "RUSTUP_AUTO_INSTALL")}, exit_code=code, outcome=outcome,
                             elapsed_ns=time.monotonic_ns() - start, log="build-000.log")
            try:
                _compile(products, selected, root, files, tools, output / "current-toolchains.log", preflight)
            except BaseException:
                # Retain partial artifacts and source/tool records before the
                # unpublished cache staging tree is discarded. This is failed
                # evidence, never an eligible cache hit or completed build.
                shutil.copytree(products, output / "failed-products")
                for path in products.glob("build-*.log"):
                    shutil.copy2(path, output / ("failed-" + path.name))
                if (products / "failed-build.json").is_file():
                    shutil.copy2(products / "failed-build.json", output / "failed-build.json")
                raise
        original = check_build(products)
        require(original["compilation_inputs"] == inputs and original["compilation_layout"] == layout and tool_identity(read(products / "toolchains.json")) == tool_identity(tools), "E03 cache identity mismatch")
        for path in products.iterdir():
            if provenance_input(path.name) or path.name in ("inputs", "design"):
                continue
            target = output / ("build-origin.json" if path.name == "build.json" else path.name)
            if path.is_dir():
                shutil.copytree(path, target)
            else:
                shutil.copy2(path, target)
    require(identity(root) == files and source_layout(root, files) == provenance["layout"], "source changed while binding E03 cached build")
    record = dict(original, **({"configuration": options["configuration"]} if "configuration" in options else {}), cache_key=key, cache_hit=hit, source_commit=provenance["base_commit"], source_dirty=provenance["dirty"],
                  compiler_input_policy=policy, replay_version=2,
                  build_script_sha256=files['experiments/support/runner/domain_build.py'],
                  source_files_sha256=hashlib.sha256(encoded(files)).hexdigest(), plan_sha256=sha(output / "plan.json"),
                  build_origin_sha256=sha(output / "build-origin.json"), files=inventory(output))
    write_new(output / "build.json", record)
    check_build(output)
    print(f"LOCAL_BUILD_RECORDED ({'cache hit' if hit else 'compiled'}): {output}", flush=True)
    return record


def _compile(output, selected, root, files, tools, preflight_log, preflight):
    require(shutil.disk_usage(output).free >= 8 * 1024**3, "E03 build requires 8 GiB free")
    contract = design(root, output / "design")
    write_new(output / "source-files.json", files)
    shutil.copy2(root / CONTRACT, output / "contract.json")
    require(selected["source_contract_sha256"] == sha(output / "contract.json"), "plan uses another source contract")
    write_new(output / "plan.json", selected)
    provenance = record_source(root, output, files)
    write_new(output / "inputs.json", seal_inputs(root, output / "inputs", replay_inputs(files), files))
    write_new(output / "toolchains.json", tools)
    shutil.copy2(preflight_log, output / "build-000.log")
    commands = [preflight]
    with tempfile.TemporaryDirectory(prefix=".domain-build-", dir=output.parent) as temporary:
        source, work = root, Path(temporary)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", TXPLANE_STRICT_SOURCE="1",
                   CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0", GEN_CONTRACT_META_NO_INSTALL="1",
                   GEN_CONTRACT_META_LOCKED="1", RISCV_TOOLCHAIN_MODE="check")

        log_prefix = ""
        def run(argv, *, cwd=None, overrides=None, capture=None):
            argv = list(map(str, argv))
            if Path(argv[0]).name == "gen_contract_meta":
                # Declaration refresh launches its own Cargo children, outside
                # Make. Give those children the same prepared public config.
                argv = [sys.executable, "-B", str(root / "scripts/txplane-build.py"), "run", *argv]
            cwd = source if cwd is None else Path(cwd)
            index = len(commands)
            log = output / f"build-{log_prefix}{index:03}.log"
            print(f'E03 build {index + 1}: {" ".join(argv)}', flush=True)
            start = time.monotonic_ns()
            selected_env=configured_environment(root,argv,env |
                {k:v for k,v in os.environ.items() if k.startswith("TXPLANE_INTRA_") or k in
                 ("TXPLANE_EXPERIMENT_LEASE","TXPLANE_CONFIG_CLI","CARGO_BUILD_JOBS","TXPLANE_BUILD_JOBS")} |
                (overrides or {}),cwd=cwd)
            stderr = log.with_suffix('.stderr')
            def execute(actual):
                with log.open('xb') as stream, stderr.open('xb') as err:
                    return run_process(actual,cwd=cwd,env=selected_env,stdout=stream,stderr=err,timeout=3600)
            from compiler_command import run as reuse_command
            code,_,outcome=reuse_command(root,argv,cwd,selected_env,[log,stderr],execute)
            commands.append(dict(argv=argv, cwd=str(cwd), environment=overrides or {},
                                 exit_code=code, outcome=outcome, elapsed_ns=time.monotonic_ns() - start,
                                 log=log.name, stderr=stderr.name))
            if code != 0 or outcome != "finished":
                write_new(output / ("failed-build-"+log_prefix+"receipt.json"), dict(status="BUILD_FAILED", commands=commands))
                raise ValueError(f"build failed ({outcome}/{code}); see {log}")
            if capture is not None:
                shutil.copy2(log, capture)

        metadata = tools["toolchains"]["metadata"]
        env.update(GEN_CONTRACT_META_RUSTC=metadata["rustc"]["path"], GEN_CONTRACT_META_CARGO=metadata["cargo"]["path"])
        host = {"CARGO_PROFILE_RELEASE_LTO": "true", "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "1"}
        cache_key = hashlib.sha256(encoded(dict(tools=tool_identity(tools), lock=files["Cargo.lock"],
                                                features=FEATURES, profile=host, recipe=RECIPE))).hexdigest()
        cache = root / "experiments/results/compiler-cache" / RECIPE / cache_key
        run(["cargo", "build", "--offline", "--locked", "--release", "-p", "txplane-chain", "--features", ",".join(FEATURES),
             "--bin", "txplane-contract-runner"], overrides=host | {"CARGO_TARGET_DIR": str(cache / "host")})
        shutil.copy2(cache / "host/release/txplane-contract-runner", output / "driver")
        write_new(output / "capabilities.json", probe_capabilities(output / "driver", "domain"))
        run(["cargo", "build", "--locked", "--release", "--manifest-path", "sdk-and-tools/tools/source/rust_bpa_pack/Cargo.toml"], overrides=host | {"CARGO_TARGET_DIR": str(cache / "packer")})
        run(["cargo", "build", "--locked", "--manifest-path", "sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml"], overrides={"CARGO_TARGET_DIR": str(cache / "metadata-tool")})
        packer = cache / "packer/release/rust_bpa_pack"
        meta = cache / "metadata-tool/debug/gen_contract_meta"
        run(["make", "-C", "kernel", "ABI_SUITE=7", "FEATURES=", f"CARGO_TARGET_DIR={cache / 'kernel'}", f"KERNEL_ELF={output / 'kernel.elf'}", "all"])
        from e07_g3_build_profile import llvm_tool
        kernel_nm = llvm_tool(tools["toolchains"], "llvm-nm")
        run([kernel_nm, "-S", "-C", output / "kernel.elf.symbols.elf"],
            capture=output / "kernel-symbols.txt")
        spec = importlib.util.spec_from_file_location("domain_guest_generator", source / "contract-examples/txplane_domain_tradeoff/generate.py")
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        binaries = {tool: Path(tools["linker"][tool]["path"]) for tool in ("nm", "objdump")}
        require(all(path.is_file() for path in binaries.values()), "pinned RISC-V nm/objdump unavailable")
        write_new(output / "artifact-tools.json", {tool: dict(path=str(path), sha256=sha(path))
            for tool, path in dict(binaries, kernel_nm=kernel_nm).items()})
        (output / "artifacts").mkdir()
        packages = {}
        def build_pool(item):
            nonlocal log_prefix
            (flavor, variant), pool_size = item
            log_prefix=flavor+"-"+variant+"-"
            before_commands=len(commands)
            local_packages={}
            workspace = work / f"e03_generated_{flavor}_{variant}"
            modules = generator.materialize(source, workspace, variant, pool_size, flavor=flavor,
                                            business_only=guest_scope(selected) == "business")
            require([p.name for p in modules] == member_names(variant, pool_size, flavor), "generator returned wrong member pool")
            run(["cargo", "generate-lockfile", "--offline"], cwd=workspace)
            lock_digest = sha(workspace / "Cargo.lock")
            for module in modules:
                from component_reuse import acquire,record_commands
                linked=workspace/f"target/riscv32im-unknown-linux-musl/release/lib{module.name}.so"
                names=(module.name+'.so',module.name+'.so.provenance.json','package.abi',
                       module.name+'_struct_layouts.yaml','txplane-depend-compile.toml')
                products={name:module/'out'/name for name in names}
                audit=f'{flavor}-{variant}-{module.name}-compiler.json'
                products.update({'linked.elf':linked,'link.map':module/'link.map','compiler.json':output/audit})
                def compile_member():
                    run(["make", "-C", module, f"RUST_BPA_PACK={packer}", f"GEN_CONTRACT_META={meta}",
                         "CARGO_FLAGS=--offline --locked", "artifacts"])
                acquire(root,'e03-generated-member',['sdk-and-tools/crates/txplane-runtime/Cargo.toml',
                    'sdk-and-tools/crates/txplane-build/Cargo.toml',
                    'sdk-and-tools/tools/source/gen_contract_meta/Cargo.toml'],
                    dict(flavor=flavor,variant=variant,pool_size=pool_size,member=module.name,
                         business_only=guest_scope(selected)=='business',lock=lock_digest),products,
                    lambda:record_commands(output,audit,compile_member,commands=commands),report=tools,
                    extra=('contract-examples/txplane_domain_tradeoff','experiments/workloads/domain-tradeoff',
                           'contract-examples/txplane_trust_group', 'sdk-and-tools/crates/abi-deps/0x1',
                           'contract-examples/txplane_foundation_acceptance','experiments/support/runner/domain_build.py'),
                    compiler_target=workspace/'target',receipt=output/(audit+'.reuse.json'))
                require(sha(workspace / "Cargo.lock") == lock_digest, "generated dependency lock changed during compilation")
                destination = output / "members" / flavor / variant / module.name
                snapshot_member(module, destination)
                linked = workspace / f"target/riscv32im-unknown-linux-musl/release/lib{module.name}.so"
                shutil.copy2(linked, destination / "linked.elf")
                sections = executable_sections(linked)
                require(sections == executable_sections(destination / f"out/{module.name}.so"), "stripping changed executable bytes/addresses")
                write_new(destination / "executable-sections.json", sections)
                run([binaries["nm"], "-S", "-C", linked], capture=destination / "symbols.txt")
                run([binaries["objdump"], "-d", "-C", linked], capture=destination / "disassembly.txt")
            generated = output / "generated" / flavor / variant
            generated.mkdir(parents=True)
            for name in ("Cargo.toml", "Cargo.lock", "business.rs", "rust-toolchain.toml", "composition.json"):
                shutil.copy2(workspace / name, generated / name)
            require(sha(generated / "business.rs") == files["contract-examples/txplane_domain_tradeoff/business.rs"],
                    "generator changed the shared business core")
            for name in (".cargo", ".platform"):
                shutil.copytree(workspace / name, generated / name)
            for key, selected_flavor, selected_variant, size, declared in package_selections(selected):
                if selected_variant != variant or selected_flavor != flavor:
                    continue
                names = member_names(variant, size, flavor)
                staging = output / "packages" / key
                staging.parent.mkdir(exist_ok=True)
                roots = generator.freeze_package_members(source, workspace, staging, variant, size, declared,
                    lambda argv, cwd=None: run(argv, cwd=cwd), metadata_tool=meta)
                require([path.name for path in roots] == names, "metadata collector returned incorrect member selection")
                path = f"artifacts/{key}.bpa"
                argv = [packer, "pack"]
                for member in roots:
                    argv += ["--module", member if member.name == "e03_a" else output / "members" / flavor / variant / member.name]
                run(argv + ["-o", output / path])
                run([packer, "verify", "-i", output / path])
                local_packages[key] = dict(path=path, sha256=sha(output / path), modules=names, flavor=flavor, variant=variant,
                                     input_type_definer="e03_a",
                                     size=size, declared=declared, declaration=f"packages/{key}/declaration.json")

            # All source/ELF/metadata evidence for this pool is sealed above.
            # Remove each private target as soon as its pool is sealed.
            shutil.rmtree(workspace)
            return local_packages,commands[before_commands:]

        from intra_execution import parallel_map
        before_commands=len(commands)
        results=parallel_map("E03-generated-pools",list(source_pools(selected).items()),
            build_pool,phase="build",out=output)
        # In the one-worker path callbacks share this list; in forked workers
        # they do not. Replace the suffix in either case, once, in the parent.
        del commands[before_commands:]
        for local_packages,local_commands in results:
            packages.update(local_packages);commands.extend(local_commands)

        write_new(output / "static-symbols.json", {flavor:static_symbols((output / f"members/{flavor}/static/e03_a/symbols.txt").read_text())
                  for flavor, variant in source_pools(selected) if variant == "static"})
        write_new(output / "packages.json", packages)
        require(identity(root) == files and source_layout(root, files) == provenance["layout"],
                "source changed during build; keep failed evidence and rebuild")
        write_new(output / "storage.json", dict(source_mode="live-read-only", source_archive=None,
                                                temporary_build_outputs_removed=True, reusable_compiler_cache=str(cache), verdict_cache=False))
    compiled_inputs = compilation_inputs(files, root=root)
    configuration = configured_options(root, build_options(selected)).get('configuration')
    record = dict(schema=SCHEMA, recipe=RECIPE, replay_version=2, workload="domain", status="LOCAL_BUILD_RECORDED", suite_id=7,
                  compiler_input_policy=input_metadata(compiled_inputs, legacy_compilation_inputs(files)),
                  **({'configuration':configuration} if configuration is not None else {}),
                  commands=commands, source_commit=subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
                  source_mode="live-read-only", source_dirty=provenance["dirty"], compilation_inputs=compiled_inputs,
                  compilation_layout={name:provenance["layout"][name] for name in compiled_inputs},
                  source_files_sha256=hashlib.sha256(encoded(files)).hexdigest(),
                  build_script_sha256=files["experiments/support/runner/domain_build.py"],
                  design_commit=contract["design_commit"], plan_sha256=sha(output / "plan.json"),
                  host_build=dict(features=FEATURES, profile="release", lto=True, codegen_units=1),
                  trust="local source/commands/output provenance; not remote attestation or experiment verdict",
                  files=inventory(output))
    write_new(output / "build.json", record)
    check_build(output)
    print(f"LOCAL_BUILD_RECORDED: {output}", flush=True)
    return record
