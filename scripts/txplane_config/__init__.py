"""Single project configuration resolver and content-addressed generator."""
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

try:
    import tomllib
except ModuleNotFoundError:
    try:
        import tomli as tomllib
    except ModuleNotFoundError as error:
        raise RuntimeError("configuration requires Python 3.11+ or the controlled tomli environment") from error

from .compiler_sources import generator_files
from .schema import FIELDS, FROZEN, RECIPES, registry

ROOT = Path(__file__).resolve().parents[2]
MIB = 1048576
NOTE_MAGIC = b"TXPLANE_EXEC_CONFIG_V1\0"


class ConfigError(ValueError):
    pass


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def flatten(value, prefix=""):
    result = {}
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(item, dict):
            # Empty unknown tables must not disappear during flattening.
            if not any(field.startswith(name + ".") for field in FIELDS):
                raise ConfigError(f"{name}: unknown configuration table")
            result.update(flatten(item, name))
        else:
            result[name] = item
    return result


def nested(flat):
    result = {}
    for key, value in sorted(flat.items()):
        target = result
        parts = key.split(".")
        for part in parts[:-1]:
            target = target.setdefault(part, {})
        target[parts[-1]] = value
    return result


def read(path):
    try:
        return flatten(tomllib.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as error:
        raise ConfigError(f"{path}: {error}") from error


def fail(name, value, relation):
    field = FIELDS.get(name)
    owner = field.component if field else "configuration"
    raise ConfigError(f"{name}={value!r}: {relation}; affected component={owner}")


def validate_field(name, value, *, recipe=False):
    if name not in FIELDS:
        fail(name, value, "unknown field; remove it or use a registered field")
    field = FIELDS[name]
    if field.kind == "bool":
        good = type(value) is bool
    elif field.kind == "cpus":
        good = (isinstance(value, list) and all(type(v) is int and 0 <= v <= 0xFFFFFFFF for v in value)
                and len(set(value)) == len(value))
    elif field.kind in ("enum", "path"):
        good = isinstance(value, str) and bool(value)
    elif field.kind == "jobs" and value == "auto":
        good = True
    else:
        good = type(value) is int and field.minimum <= value <= field.maximum
    if not good:
        fail(name, value, f"expected {field.kind}, integer bounds {field.minimum}..{field.maximum}")
    if field.choices and value not in field.choices:
        if not (recipe and name == "toolchain.target_profile" and value == "format-only"):
            fail(name, value, f"choose one of {field.choices}")


def format_versions(root):
    text = (root / "common/txplane_abi/src/protocol/stable_v1/mod.rs").read_text()
    descriptor = text.split("pub const DESCRIPTOR:", 1)[1].split("};", 1)[0]
    versions = {key: int(value) for key, value in re.findall(r"^\s*(\w+): (\d+),$", descriptor, re.M)}
    versions["suite_id"] = int(re.search(r"pub const SUITE_ID: u32 = (\d+);", text).group(1))
    if versions.get("suite_id") != 7 or not versions.get("entry_abi"):
        raise ConfigError("cannot identify current Stable V1 format versions")
    versions["kernel_layout_note"] = 2
    versions["execution_config_note"] = 1
    return versions


def cli_overrides(env, overrides=None):
    try:
        inherited = json.loads(env.get("TXPLANE_CONFIG_CLI", "{}"))
    except (ValueError, TypeError) as error:
        raise ConfigError("TXPLANE_CONFIG_CLI must contain explicit JSON overrides") from error
    if not isinstance(inherited, dict):
        raise ConfigError("TXPLANE_CONFIG_CLI must be an object")
    # Validate inherited requests even if a new explicit request supersedes one.
    for name, value in inherited.items():
        validate_field(name, value)
        if not FIELDS[name].local:
            fail(name, value, "local/CLI override is forbidden")
    return inherited | (overrides or {})


def resolve(config=None, *, root=None, local=None, overrides=None, recipes=(), env=None, cpus=None):
    root = Path(root or ROOT).resolve()
    env = dict(os.environ if env is None else env)
    if env.get("TXPLANE_CONFIG_BUILD_JOBS") == env.get("CARGO_BUILD_JOBS"):
        env.pop("CARGO_BUILD_JOBS", None)
    overrides = cli_overrides(env, overrides)
    config = Path(config or env.get("TXPLANE_CONFIG") or root / "txplane.toml").resolve()
    values = read(config)
    missing = sorted(name for name, field in FIELDS.items() if not field.optional and name not in values)
    if missing:
        raise ConfigError("missing required fields: " + ", ".join(missing))
    for name, value in values.items():
        validate_field(name, value)
    sources = {name: [{"source": str(config), "value": value}] for name, value in values.items()}
    inputs = [config]

    def overlay(items, source, local_only=False, recipe=False):
        for name, value in items.items():
            validate_field(name, value, recipe=recipe)
            if local_only and not FIELDS[name].local:
                fail(name, value, "local/CLI override is forbidden; change the complete project configuration")
            values[name] = value
            sources.setdefault(name, []).append({"source": source, "value": value})

    local = local or env.get("TXPLANE_LOCAL_CONFIG")
    if local:
        local = Path(local).resolve()
        overlay(read(local), str(local), local_only=True)
        inputs.append(local)
    overlay(overrides or {}, "cli", local_only=True)
    selected = {}
    for recipe in recipes:
        if recipe not in RECIPES:
            raise ConfigError(f"unknown build recipe: {recipe}")
        for name, value in RECIPES[recipe].items():
            if name in selected and selected[name] != value:
                fail(name, value, "conflicting build recipes")
            selected[name] = value
        overlay(RECIPES[recipe], "recipe:" + recipe, recipe=True)

    # Legacy selectors are explicit requests, never silent fallbacks.
    for old, name in (("FUNCTION_LOCATION", "kernel.function_location"),
                      ("PROFILE", "build.host_profile" if env.get("PROFILE") == values["build.host_profile"] else "build.kernel_profile"),
                      ("TARGET_PROFILE", "toolchain.target_profile"), ("TXPLANE_TARGET_PROFILE", "toolchain.target_profile")):
        if env.get(old):
            if env[old] != values[name]:
                fail(name, values[name], f"conflicts with legacy {old}={env[old]!r}")
            sources[name].append({"source": "deprecated-env:" + old, "value": values[name]})

    for old, name in (("TXPLANE_BUILD_JOBS", "build.parallelism.build_jobs"),
                      ("CARGO_BUILD_JOBS", "build.parallelism.build_jobs"),
                      ("TXPLANE_ACCEPTANCE_BUILD_JOBS", "build.parallelism.build_jobs"),
                      ("TXPLANE_COMPONENT_JOBS", "build.parallelism.component_jobs"),
                      ("TXPLANE_TEST_JOBS", "build.parallelism.test_jobs")):
        if env.get(old):
            try: requested = int(env[old])
            except ValueError: fail(name, env[old], f"invalid legacy {old}")
            if values[name] != "auto" and values[name] != requested:
                fail(name, values[name], f"conflicts with legacy {old}={requested}")
            overlay({name: requested}, "deprecated-env:" + old, local_only=True)

    kernel = values["protocol.address_space.kernel_reserve_mib"] * MIB
    objects = values["protocol.address_space.object_arena_mib"] * MIB
    span = values["protocol.address_space.slot_span_mib"] * MIB
    user = values["protocol.address_space.user_arena_base"]
    if kernel < 35 * MIB:
        fail("protocol.address_space.kernel_reserve_mib", kernel // MIB,
             "must cover ABI offset 16 MiB + extent 19 MiB; restore the supported 64 MiB layout")
    if kernel + objects + user > (1 << 32):
        fail("protocol.address_space.object_arena_mib", objects // MIB, "regions overflow the 4 GiB address space")
    kernel_base, object_base = (1 << 32) - kernel, (1 << 32) - kernel - objects
    if span & (span - 1) or user % span or kernel_base % (4 * MIB) or object_base % (4 * MIB):
        fail("protocol.address_space.slot_span_mib", span // MIB, "requires power-of-two slot span and aligned region boundaries")
    slots = (object_base - user) // span
    if values["protocol.execution.max_active_slots"] > slots:
        fail("protocol.execution.max_active_slots", values["protocol.execution.max_active_slots"], f"exceeds geometry capacity {slots}")
    for name, supported in FROZEN.items():
        if values[name] != supported:
            fail(name, values[name], f"current versioned representation requires {supported}; a format/layout migration is needed")
    for key in ("max_policy_modules", "max_security_modules", "max_function_modules"):
        if values["protocol.modules." + key] > values["protocol.modules.max_total_modules"]:
            fail("protocol.modules." + key, values["protocol.modules." + key], "must not exceed max_total_modules")
    if values["protocol.abi.max_objects_per_direction"] > values["protocol.abi.max_positions_per_direction"]:
        fail("protocol.abi.max_objects_per_direction", values["protocol.abi.max_objects_per_direction"], "must not exceed max_positions_per_direction")
    for name in ("max_topics_bytes", "max_payload_bytes"):
        if values["protocol.events." + name] > values["protocol.events.max_total_bytes_per_tx"]:
            fail("protocol.events." + name, values["protocol.events." + name], "must fit the total event byte budget")
    for name in ("toolchain.contract_defaults.heap_bytes", "toolchain.contract_defaults.stack_bytes"):
        if values[name] % 4096:
            fail(name, values[name], "default allocation must be page aligned (4096 bytes)")
    if values["protocol.objects.grant_history_rows"] < 2:
        fail("protocol.objects.grant_history_rows", values["protocol.objects.grant_history_rows"], "must include reserved row 0 and a usable row")
    available = sorted(cpus if cpus is not None else (os.sched_getaffinity(0) if hasattr(os, "sched_getaffinity") else range(os.cpu_count() or 1)))
    selected_cpus = values["chain.scheduler.cpu_set"]
    control = values.get("chain.scheduler.control_cpu")
    if selected_cpus and len(selected_cpus) != values["chain.scheduler.workers"]:
        fail("chain.scheduler.cpu_set", selected_cpus, "nonempty CPU list must have one entry per worker")
    if not set(selected_cpus).issubset(available) or (control is not None and control not in available):
        fail("chain.scheduler.cpu_set", selected_cpus, f"CPU selection must be within allowed affinity {available}")
    if control in selected_cpus:
        fail("chain.scheduler.control_cpu", control, "control and worker CPUs must be distinct")
    effective = dict(values)
    for name, field in FIELDS.items():
        if field.kind == "jobs" and values[name] == "auto":
            effective[name] = min(len(available), field.maximum)
    manifest = (config.parent / values["toolchain.manifest"]).resolve()
    if not manifest.is_relative_to(root) or not manifest.is_file():
        fail("toolchain.manifest", values["toolchain.manifest"], "must identify an existing controlled file inside the source root")
    inputs.append(manifest)
    formats = format_versions(root)
    abi = {name: value for name, value in values.items() if FIELDS[name].component == "abi"}
    abi["formats"] = formats
    rule_id = digest(abi)
    tools = {"manifest": str(manifest.relative_to(root)), "sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}
    projections = {"abi": abi,
                   "vm": {name: value for name, value in values.items() if FIELDS[name].component == "vm"},
                   "sdk": {name: value for name, value in values.items() if FIELDS[name].component == "sdk"},
                   "kernel": {name: value for name, value in values.items() if FIELDS[name].component == "kernel"},
                   "runtime": {name: value for name, value in effective.items() if FIELDS[name].component == "runtime"}}
    projections["sdk"]["toolchain_identity"] = tools
    projections["vm"]["build.diagnostics"] = values["build.diagnostics"]
    projections["vm"]["build.host_profile"] = values["build.host_profile"]
    projections["kernel"]["execution_identity"] = rule_id
    projections["kernel"]["build.diagnostics"] = values["build.diagnostics"]
    warnings = []
    if values["chain.scheduler.window_size"] < values["chain.scheduler.workers"]:
        warnings.append("chain.scheduler.window_size < workers can limit utilization")
    for kind in ("pages", "stores"):
        if values[f"vm.host_mmu.material_cache.max_{kind}_per_engine"] > values[f"vm.host_mmu.material_cache.max_{kind}_per_process"]:
            warnings.append(f"Host material per-engine {kind} exceeds the shared process budget")
    if values["build.diagnostics"] and "diagnostic" not in recipes:
        fail("build.diagnostics", True, "requires the registered diagnostic recipe; clean timing cannot use observers")
    supported_reductions = {"protocol.abi.max_copied_bytes_per_tx": (524288, 1048576),
                            "protocol.events.max_events_per_tx": (4, 64)}
    for name, field in FIELDS.items():
        if name.startswith("protocol.") and name not in FROZEN:
            accepted = supported_reductions.get(name, (field.maximum,))
            if values[name] not in accepted:
                warnings.append(f"{name}={values[name]} is implemented but outside the declared acceptance cases")
    return {"schema_version": 1, "values": nested(values), "effective": nested(effective),
            "sources": sources, "registry": registry(), "execution_identity": rule_id, "projections": projections,
            "derived": {"kernel_base": kernel_base, "object_base": object_base,
                        "kernel_end_exclusive": 1 << 32, "geometry_slots": slots,
                        "slot_span": span, "kernel_reserve": kernel, "object_reserve": objects,
                        "grant_usable_rows": values["protocol.objects.grant_history_rows"] - 1,
                        "active_slots": values["protocol.execution.max_active_slots"],
                        "frame_history_rows": values["protocol.execution.max_frame_history_rows"]},
            "capabilities": {"page_bytes": 4096, "address_bits": 32, "object_descriptor_bytes": 24,
                             "envelope_header_bytes": 4, "vector_u32_max_elements": 1024,
                             "string_max_bytes": 4096, "struct_max_fields": 64,
                             "function_request_hook_max_bytes": 16384, "formats": formats},
            "baseline_deviations": ["user_arena_base=0: existing layout exception; no zero-page protection claim"],
            "warnings": warnings, "recipes": list(recipes), "root": str(root),
            "inputs": {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}}


def generator_identity(root=None):
    return digest({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in generator_files(root or ROOT)})


def rust_constants(result, component, *, symbols=None):
    flat = flatten(result["values"])
    lines = ["// Generated by ENG-003; do not edit.\n"]
    for name, field in FIELDS.items():
        if field.component == component and field.symbol and (symbols is None or field.symbol in symbols):
            lines.append(f"pub const {field.symbol}: u32 = {flat[name]};\n")
    if component == "abi":
        for key in ("kernel_base", "object_base", "slot_span", "kernel_reserve", "object_reserve"):
            if symbols is None or key.upper() in symbols:
                lines.append(f"pub const {key.upper()}: u32 = {result['derived'][key]};\n")
        if symbols is None:
            note = NOTE_MAGIC + bytes.fromhex(result["execution_identity"])
            lines.append(f"pub const EXECUTION_CONFIG_NOTE: [u8; {len(note)}] = {list(note)!r};\n")
            lines.append(f"pub const EXECUTION_CONFIG_ID: &str = \"{result['execution_identity']}\";\n")
    return "".join(lines).encode()


def publish(directory, files):
    """Verify an existing immutable generation or publish a complete new one."""
    directory = Path(directory)
    directory.parent.mkdir(parents=True, exist_ok=True)
    with (directory.parent / ".configure.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        if directory.is_symlink():
            raise ConfigError(f"refusing symlink generation: {directory}")
        if directory.exists():
            actual = {p.relative_to(directory).as_posix(): p.read_bytes() for p in directory.rglob("*") if p.is_file()}
            if any(p.is_symlink() for p in directory.rglob("*")) or actual != files:
                raise ConfigError(f"corrupt configuration generation: {directory}; remove this generation and regenerate")
            return directory
        stage = Path(tempfile.mkdtemp(prefix=".configure-", dir=directory.parent))
        try:
            for name, data in files.items():
                (stage / name).write_bytes(data)
            stage.rename(directory)
        finally:
            if stage.exists():
                shutil.rmtree(stage)
    return directory


def generate(result, *, output=None, component=None):
    root = Path(result["root"])
    output = Path(output or root / "target/config")
    generator = generator_identity(result["root"])
    paths = {}
    for name, projection in result["projections"].items():
        if component and name != component:
            continue
        key = digest({"component": name, "inputs": projection, "generator": generator})
        files = {"inputs.json": encoded({"component": name, "projection": projection,
                                        "generator": generator, "key": key})}
        if name in ("abi", "vm", "sdk"):
            files[f"{name}_config.rs"] = rust_constants(result, name)
        if name == "abi":
            files["gkostd_config.rs"] = rust_constants(result, "abi", symbols={
                "KERNEL_BASE", "KERNEL_STACK_BYTES", "EXECUTION_INPUT_BYTES", "PROFILE_BYTES"})
            d = result["derived"]
            stack = result["values"]["kernel"]["stack_bytes"]
            files["kernel_layout.ld"] = (f"POOL_KERNEL_BASE = {d['kernel_base']};\n"
                f"GUEST_KERNEL_ENTRY = POOL_KERNEL_BASE + 0x2000;\n"
                f"GUEST_KERNEL_STACK_BASE = POOL_KERNEL_BASE + 0xe00000;\n"
                f"GUEST_KERNEL_STACK_TOP = GUEST_KERNEL_STACK_BASE + {stack};\n").encode()
        paths[name] = str(publish(output / "components" / name / key, files))
    if component:
        return paths[component]
    key = digest({"resolved": result, "generator": generator})
    result = deepcopy(result)
    result.update(generator_identity=generator, component_paths=paths)
    publish(output / key, {"resolved.json": encoded(result), "build-inputs.json": encoded(result["projections"])})
    return str(output / key)
