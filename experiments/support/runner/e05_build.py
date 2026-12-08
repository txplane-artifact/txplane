"""Source builds for E05; all guest/compiler products live outside input trees."""
from configured_build import check_linker_selection, environment as configured_environment, compilation_files, options as configured_options, recipe_matches
from compile_policy import metadata as input_metadata, included as included_inputs, importer, verify_origin
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import uuid

from build_storage import artifact_cache, cache_key, source_identity, source_layout, tool_identity
from build_workspace import prepare_guest, _manifest
from process_budget import run as supervised

RECIPE = "e05-evolution-v2"
FEATURES = "software-mmu-only,workload-measurement,foundation-e2e"
OPTIONS = dict(suite=7, features=FEATURES, kernel_features="security-evidence", profile="release", offline=True, locked=True)
PRODUCTS = {"kernel.elf", "driver", "governance.bpa", "function-business.bpa", "function.txar", "fib.bpa",
            "sec-argument_constraint_fib.elf", "sec-invalid_decision.elf", "sec-invalid_error_code.elf",
            "sec-stack_overflow.elf", "sec-gas_loop.elf"}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def legacy_compilation_inputs(files):
    files = compilation_files(files)
    return {n: h for n, h in files.items() if not n.startswith("experiments/") or
            n in {"experiments/support/transaction-driver/src/observations.rs",
                  "experiments/support/transaction-driver/src/receipt_projection.rs"} or
            n in {"experiments/support/runner/" + name for name in
                  ("e05_build.py", "e05_comp.py", "e05_security_build.py", "control_build.py",
                   "configured_build.py", "build_storage.py", "build_workspace.py", "process_budget.py")}}


def compilation_inputs(files, *, root=None, included=()):
    from compile_policy import select
    return select(legacy_compilation_inputs(files), root=root, inventory=files, included=included)


def check_build(directory):
    directory = Path(directory)
    value = json.loads((directory / "manifest.json").read_text())
    actual = {p.name: sha(p) for p in directory.iterdir() if p.is_file() and p.name != "manifest.json"}
    if (value.get("recipe") != RECIPE or not recipe_matches(value.get("options"), OPTIONS) or
        not PRODUCTS <= value["files"].keys() or actual != value["files"] or
        any(p.is_symlink() or not p.is_file() for p in directory.iterdir()) or
        value["key"] != cache_key(RECIPE, value["inputs"], value["tools"], value["options"], value["layout"])):
        raise ValueError("E05 build bundle identity/inventory changed")
    commands = json.loads((directory / "commands.json").read_text())
    if not commands or any(c["exit_code"] != 0 or c["outcome"] != "finished" for c in commands):
        raise ValueError("E05 incomplete build commands")
    verify_origin(directory, value)
    return value


def reject_build_overrides():
    check_linker_selection()
    for name in ("CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTUP_TOOLCHAIN", "MAKEFLAGS",
                 "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "SDK_ROOT", "GEN_CONTRACT_META",
                 "SHARED_ABI_ROOT", "PROFILE", "OUT_DIR", "ABI_DEPS_0X1", "RUNTIME_OUT", "META_TOOLCHAIN", "META_TARGET",
                 "RUST_BPA_PACK", "TARGET_JSON", "WORKSPACE_ROOT", "APP_NAME", "MAKEFILES"):
        if os.environ.get(name):
            raise ValueError("unregistered E05 build override: " + name)
    for name in os.environ:
        if name.startswith(("CARGO_PROFILE_", "CARGO_TARGET_", "TXPLANE_RUSTC_")) or (
                name.startswith("CARGO_BUILD_") and name != "CARGO_BUILD_JOBS"):
            raise ValueError("unregistered E05 build override: " + name)


def prepare(root, output):
    root, output = Path(root).resolve(), Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise ValueError("E05 build destination already exists")
    reject_build_overrides()
    files = source_identity(root)
    inputs = compilation_inputs(files, root=root)
    policy = input_metadata(inputs, legacy_compilation_inputs(files))
    layout = source_layout(root, inputs)
    with tempfile.TemporaryDirectory(prefix="e05-prepare-", dir=output.parent) as temporary:
        temporary = Path(temporary)
        import subprocess
        subprocess.run([sys.executable, "-B", str(root / "scripts/build_tools/check-build-toolchains.py"),
                        "--output", str(temporary / "toolchains.json")], cwd=root, check=True,
                       stdout=subprocess.DEVNULL)
        tools = tool_identity(json.loads((temporary / "toolchains.json").read_text()))
        options = configured_options(root, OPTIONS)
        key = cache_key(RECIPE, inputs, tools, options, layout)
        cache = root / "experiments/results/build-cache" / RECIPE / key
        reuse = importer(cache, check_build, inputs, layout, tools, options, policy)
        with artifact_cache(cache, check_build, reuse=reuse) as (products, hit):
            if not hit:
                try:
                    work = _build(root, temporary / "build")
                except BaseException:
                    if (temporary / "build").exists():
                        failed = output.with_name(output.name + "-failed-" + uuid.uuid4().hex[:8])
                        shutil.move(str(temporary / "build"), failed)
                        print(f"E05 failed build logs retained: {failed}", file=sys.stderr, flush=True)
                    raise
                if compilation_inputs(source_identity(root), root=root) != inputs or source_layout(root, inputs) != layout:
                    raise ValueError("E05 compilation inputs changed during build")
                for path in work.iterdir():
                    if path.is_file():
                        shutil.copy2(path, products / path.name)
                record = dict(recipe=RECIPE, key=key, inputs=inputs, layout=layout, tools=tools, options=options,
                              compiler_input_policy=policy,
                              files={p.name: sha(p) for p in products.iterdir() if p.is_file()})
                (products / "manifest.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
            manifest = check_build(products)
            if manifest["inputs"] != inputs or manifest["tools"] != tools or manifest["layout"] != layout:
                raise ValueError("E05 reused build does not match current inputs")
            shutil.copytree(products, output)
    print(f"E05 evolution build cache {'HIT' if hit else 'PUBLISHED'} {key}", flush=True)
    return output


def _build(root, output):
    root, output = Path(root).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    workspace = output / "workspace"
    workspace.mkdir()
    compiler = root / "experiments/results/compiler-cache/e05-v1"
    tmp = output / "tmp"
    tmp.mkdir()
    env = dict(os.environ, CARGO_NET_OFFLINE="true", TMPDIR=str(tmp),
        RUSTUP_AUTO_INSTALL="0", GEN_CONTRACT_META_NO_INSTALL="1", GEN_CONTRACT_META_LOCKED="1",
        RISCV_TOOLCHAIN_MODE="check", TXPLANE_STRICT_SOURCE="1", PYTHONDONTWRITEBYTECODE="1",
        GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler / "metadata"),
        RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler / "packer"))
    commands=[]
    def command(argv, cwd=None, env=None):
        number=len(commands)
        argv=list(map(str,argv))
        log=output/f"build-{number:02}.log"
        started=time.monotonic_ns()
        selected=configured_environment(root,argv,build_env | (env or {}),cwd=cwd or root)
        logs=[log,output/f"build-{number:02}.stderr"]
        def execute(actual):
            with logs[0].open('w') as out,logs[1].open('w') as err:
                return supervised(actual,env=selected,stdout=out,stderr=err,timeout=1800,cwd=cwd or root)
        from compiler_command import run as reuse_command
        code,_,outcome=reuse_command(root,argv,cwd or root,selected,logs,execute)
        commands.append(dict(argv=argv,cwd=str(cwd or root),exit_code=code,outcome=outcome,
            elapsed_ns=time.monotonic_ns()-started,log=log.name))
        (output/"commands.json").write_text(json.dumps(commands,indent=2)+"\n")
        if code != 0 or outcome != "finished": raise ValueError(f"E05 build failed: {log}")
    build_env=env
    command([sys.executable,"-B",root/"scripts/build_tools/check-build-toolchains.py","--output",output/"toolchains.json"])
    tools=json.loads((output/"toolchains.json").read_text())
    if tools["status"]!="PASS": raise ValueError("toolchain preflight failed")
    meta=tools["toolchains"]["metadata"]
    build_env.update(GEN_CONTRACT_META_RUSTC=meta["rustc"]["path"],GEN_CONTRACT_META_CARGO=meta["cargo"]["path"])
    command(["make","-C",root/"kernel","ABI_SUITE=7","FEATURES="+OPTIONS["kernel_features"],
        f"CARGO_TARGET_DIR={compiler/'kernel'}",f"KERNEL_ELF={output/'kernel.elf'}","all"])
    pack=root/"sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
    template=root/"contract-examples/txplane_foundation_acceptance/module_artifacts.mk"
    for project,members in [("txplane_t8_governance",[("kernel_governance","governance.bpa"),
            ("function_kcall_acceptance","function-business.bpa")]),("txplane_fib_entry",[("fib","fib.bpa")])]:
        guest=prepare_guest(root,root/"contract-examples"/project,workspace/project)
        for member,product in members:
            module=guest/"modules"/member
            command(["make","-f",template,f"PROJECT_NAME={member}",f"SDK_ROOT={root/'sdk-and-tools'}",
                f"MAKEFILE_DIR={module}/","CARGO_FLAGS=--offline --locked","artifacts"],cwd=module)
            command(["sh",pack,"pack","--module",module,"-o",output/product])
            command(["sh",pack,"verify","-i",output/product])
    original=root/"contract-examples/txplane_t8_function_kcall"
    guest=prepare_guest(root,original,workspace/"function")
    module=guest/"modules/merkle_verify"
    module.mkdir(parents=True,exist_ok=True)
    _manifest(original/"modules/merkle_verify/Cargo.toml",module/"Cargo.toml",{})
    shutil.copy2(original/"modules/merkle_verify/Cargo.lock",module/"Cargo.lock")
    from component_reuse import acquire,record_commands
    def function_module():
        command(["make","-C",module,f"SDK_ROOT={root/'sdk-and-tools'}","all"],env={"CARGO_TARGET_DIR":str(compiler/"module-tool")})
        shutil.copy2(module/"out/merkle_verify.txar",output/"function.txar")
    acquire(root,'e05-function-module',['contract-examples/txplane_t8_function_kcall/modules/merkle_verify/Cargo.toml',
        'sdk-and-tools/crates/txplane-kernel-module/Cargo.toml'],dict(recipe='source-function-make-all-v1'),
        {'function.txar':output/'function.txar','compiler.json':output/'function-compiler.json'},
        lambda:record_commands(output,'function-compiler.json',function_module),report=tools,
        extra=('contract-examples/txplane_t8_function_kcall','experiments/support/runner/build_workspace.py'),
        compiler_target=compiler/'module-tool',receipt=output/'function-reuse.json')
    from e05_security_build import build as build_security
    build_security(root,workspace,output,command)
    command(["cargo","build","--release","--locked","--offline","-p","txplane-chain",
        "--no-default-features","--features",FEATURES,
        "--bin","txplane-contract-runner"],env={"CARGO_TARGET_DIR":str(compiler/"host")})
    shutil.copy2(compiler/"host/release/txplane-contract-runner",output/"driver")
    artifacts={p.name:sha(p) for p in output.iterdir() if p.is_file() and p.name not in {"commands.json"}}
    (output/"build.json").write_text(json.dumps({"schema":"txplane.e05.build.v1","commands":commands,
        "artifacts":artifacts,"features":["software-mmu-only","workload-measurement","foundation-e2e"]},indent=2)+"\n")
    return output
