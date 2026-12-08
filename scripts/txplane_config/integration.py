"""Adapters for existing build identities and explicit build recipes."""
import os
import hashlib
from pathlib import Path
from . import ROOT, cli_overrides, generate, generator_identity, resolve
import json
from .schema import DIAGNOSTIC_FEATURES


# The transaction-driver aliases select these component features transitively.
# In particular g3-probe-off removes observer installation in txplane-chain; it
# does not remove riscv32_vm/workload-measurement from the binary. Keep the VM's
# compiled diagnostic identity honest while its off execution emits no probes.
# Do not infer this from generic e07-*-host names: Kernel and VM crates also use
# those names without the driver's measurement dependency.
DRIVER_FEATURE_IMPLICATIONS = {
    "e06-control": ("software-mmu-only",),
    "e06-fine": ("e06-control", "transaction-breakdown"),
    "registered-ingress": ("software-mmu-only", "workload-measurement"),
    "control-experiment": ("workload-measurement",),
    "capacity-trace": ("control-experiment", "e07-security-attribution"),
    "e07-measure": ("control-experiment", "software-mmu-only"),
    "e07-sec-off": ("e07-measure", "g3-probe-off"),
    "e07-sec-count": ("e07-measure",),
    "e07-sec-trace": ("e07-measure", "e07-security-attribution"),
    "e08-host-measure": ("control-experiment", "host-mmu-only"),
    "e08-sec-off": ("e08-host-measure", "g3-probe-off"),
    "e08-sec-count": ("e08-host-measure",),
    "e08-sec-trace": ("e08-host-measure", "e07-security-attribution"),
}


def component_features(features):
    """Expand registered driver aliases before deriving component recipes."""
    expanded, pending = set(features), list(features)
    while pending:
        for feature in DRIVER_FEATURE_IMPLICATIONS.get(pending.pop(), ()):
            if feature not in expanded:
                expanded.add(feature)
                pending.append(feature)
    return expanded


def project(root=ROOT, recipes=()):
    env = dict(os.environ)
    if env.get("CARGO_MANIFEST_DIR"):
        env.pop("PROFILE", None)
    return resolve(root=root, recipes=env.get("TXPLANE_CONFIG_RECIPES", "").split() + list(recipes), env=env)


def component_inputs(root, kind, options=None):
    root = Path(root)
    # Small existing unit fixtures do not model a project. Actual checkouts
    # carry the generator and must fail if their configuration is absent.
    if not (root / "scripts/configure.py").exists():
        return {}
    options = options or {}
    features = options.get("features", [])
    if isinstance(features, str): features = features.replace(",", " ").split()
    argv = options.get("argv", ["cargo", "--features", ",".join(features)])
    environment = build_environment(argv)
    if environment.get("CARGO_MANIFEST_DIR"): environment.pop("PROFILE", None)
    result = resolve(root=root, recipes=environment.get("TXPLANE_CONFIG_RECIPES", "").split(), env=environment)
    selected = ["abi"]
    if kind.startswith("kernel"): selected.append("kernel")
    elif "guest" in kind or kind.startswith(("sdk", "metadata", "packer", "tool-")): selected.append("sdk")
    else: selected.extend(("sdk", "vm"))
    inputs = {"generator": generator_identity(root), "projections": {k: result["projections"][k] for k in selected}}
    if not kind.startswith("kernel") and "guest" not in kind:
        from build_tools.native_build_policy import source_identity
        policy = source_identity(root)
        if policy is not None: inputs["native_build_policy"] = policy
    return inputs


def build_environment(command, environment=None, *, prepare=False, script_recipe=False, root=ROOT, cwd=None):
    """Translate an existing explicit Cargo/Make recipe to registered choices."""
    env = dict(os.environ if environment is None else environment)
    args = [str(arg) for arg in command]
    features = []
    for i, arg in enumerate(args):
        if arg == "--features" and i+1 < len(args): features.extend(args[i+1].replace(",", " ").split())
        elif arg.startswith(("--features=", "FEATURES=")): features.extend(arg.split("=", 1)[1].replace(",", " ").split())
    features = [feature.rsplit('/', 1)[-1] for feature in features]
    features = component_features(features)
    if "host-mmu-only-flow-profile" in features:
        features.update(("host-mmu-only", "mmu-flow-profile"))
    recipes = env.get("TXPLANE_CONFIG_RECIPES", "").split()
    if script_recipe:
        # This adapter is for registered script commands, whose explicit
        # feature lists select each build independently of the previous phase.
        recipes = [r for r in recipes if r not in ("host", "software", "dual", "diagnostic")]
    backend = ("host" if "host-mmu-only" in features else "software" if "software-mmu-only" in features
               else "dual" if "host-mmu" in features else "software" if script_recipe else None)
    if backend:
        recipes = [r for r in recipes if r not in ("host", "software", "dual")] + [backend]
    for arg in args:
        if arg.startswith("FUNCTION_LOCATION="):
            selected = {"host-reference":"coin-host", "kernel-builtin":"coin-builtin", "kernel-module":"coin-module"}.get(arg.split("=",1)[1])
            if selected: recipes = [r for r in recipes if not r.startswith("coin-")] + [selected]
    if features & DIAGNOSTIC_FEATURES: recipes.append("diagnostic")
    env["TXPLANE_CONFIG_RECIPES"] = " ".join(dict.fromkeys(recipes))
    if prepare:
        from build_tools.native_build_policy import prepare_environment as prepare_native
        env = prepare_native(command, env, root=root, cwd=cwd)
        return prepare_environment(env, root=root)
    return env


def prepare_environment(environment=None, *, root=ROOT, overrides=None, components=None):
    """Validate before Cargo checks freshness; hand it immutable projections."""
    env = dict(os.environ if environment is None else environment)
    env["TXPLANE_CONFIG_CLI"] = json.dumps(cli_overrides(env, overrides), sort_keys=True)
    config_env = dict(env)
    if config_env.get("CARGO_MANIFEST_DIR"):
        config_env.pop("PROFILE", None)
    result = resolve(root=root, recipes=env.get("TXPLANE_CONFIG_RECIPES", "").split(),
                     overrides=overrides, env=config_env)
    manifest = Path(generate(result)) / "resolved.json"
    prepared = json.loads(manifest.read_bytes())
    for component in components or ("abi", "vm", "sdk", "kernel"):
        env["TXPLANE_PREPARED_" + component.upper()] = prepared["component_paths"][component]
    env["TXPLANE_RUNTIME_MANIFEST"] = str(manifest)
    env["TXPLANE_RUNTIME_MANIFEST_SHA256"] = hashlib.sha256(manifest.read_bytes()).hexdigest()
    env["CARGO_BUILD_JOBS"] = str(result["effective"]["build"]["parallelism"]["build_jobs"])
    env["TXPLANE_CONFIG_BUILD_JOBS"] = env["CARGO_BUILD_JOBS"]
    return env


def require_clean_kernel(path):
    """Formal timings use a clean Kernel even with a separate diagnostic Host."""
    from . import ConfigError
    if b"TXPLANE_KERNEL_DIAGNOSTIC_V1" in Path(path).read_bytes():
        raise ConfigError("formal measurement rejects a diagnostic/audit Kernel")
