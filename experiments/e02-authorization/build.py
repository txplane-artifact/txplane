"""Read source in place; seal small replay inputs and cache artifacts, never verdicts."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "support/runner"))
from contract import CONTRACT, DESIGN_CONTRACT_SHA256, semantic_identity
from configured_build import (check_linker_selection, environment as configured_environment, compilation_files,
                              options as configured_options, recipe_matches)
from compile_policy import (select as compiler_inputs, metadata as input_metadata,
                            included as included_inputs, importer, verify_origin)
from real_evidence import file_digest
from r01_protocol import identity as protocol_identity
from build_storage import (artifact_cache, cache_key, prebuilt_payload, record_source,
                           seal_inputs, source_identity, source_layout, tool_identity, verify_inputs, verify_provenance)


RECIPE = "e02-out-of-tree-r01-v2"
DESIGN_IDENTITY_SCHEMA = "txplane.e02.design-identity.v2"
OPTIONS = dict(profile="release", features=["foundation-e2e", "stable-v1"], kernel_features="", suite=7)
FROZEN_INPUTS = tuple("experiments/e02-authorization/" + name for name in
                      ("build.py", "pipeline.py", "contract.py", "oracle.py", "c1_scope.py", "family.py")) + tuple(
    "experiments/support/runner/" + name for name in
    ("build_storage.py", "build_workspace.py", "configured_build.py", "compile_policy.py", "r01_protocol.py",
     "real_evidence.py", "process_budget.py", "experiment_timing.py", "performance_host.py", "t6_scan.py",
     "workspace_paths.py", "science_acceptance.py")) + (
    "kernel/src/grant.rs", "kernel/src/object_table.rs", "kernel/src/grant/transition.rs",
    "kernel/src/grant/authority.rs", "kernel/src/grant/views.rs", "kernel/src/policy/type_authority.rs",
    "chain/txplane-chain/src/chain/runner.rs",
    "chain/txplane-chain/src/chain/execution_core.rs",
    "chain/txplane-chain/src/chain/ledger.rs",
    "chain/txplane-chain/src/vm/backends/txplane_rv32/ledger_bridge.rs",
    "common/txplane_abi/src/protocol/stable_v1/records/ledger/mod.rs",
    "kernel/src/write_epoch.rs", "kernel/src/frame_table.rs",
    "kernel/src/hcall/effect.rs", "kernel/src/hook.rs",
    "experiments/e02-authorization/driver/src/boundary.rs")


def sha(path):
    return file_digest(path)


def dump(path, value):
    path=Path(path)
    temporary=path.with_name(path.name+".pending-"+uuid.uuid4().hex)
    with temporary.open("x") as f:
        json.dump(value,f,ensure_ascii=False,sort_keys=True,separators=(",",":"))
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    # Same-filesystem, atomic, no replacement: an interrupted write never
    # appears as a sealed record. A prior final record can never be overwritten.
    os.link(temporary,path)
    temporary.unlink()
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def read(path):
    return json.loads(Path(path).read_text())


def legacy_snapshot_tree(root, *, include_prebuilt):
    """Use the inventory rules recorded by historical full-source snapshots."""
    names=subprocess.check_output(["git","-C",str(root),"ls-files","--cached","--others","--exclude-standard","-z"])
    return {n:sha(root/n) for n in sorted(set(os.fsdecode(n) for n in names.split(b"\0") if n))
            if not {"out","target","__pycache__"}.intersection(Path(n).parts)
            and (include_prebuilt or not prebuilt_payload(n)) and (root/n).is_file()}


def prepare_source(root, batch):
    """Pin bytes and dirty patch, retaining only the independent replay inputs."""
    from real_build import design
    files=source_identity(root)
    design(root,batch/"design", experiment="E02")
    semantic = semantic_identity()
    if semantic != DESIGN_CONTRACT_SHA256:
        raise ValueError("E02 semantic contract changed; update the reviewed contract")
    dump(batch / 'design/E02-identity.json',
         dict(schema=DESIGN_IDENTITY_SCHEMA, contract=CONTRACT, semantic_sha256=semantic,
              protocol_sha256=sha(batch / 'design/source.json')))
    provenance=record_source(root,batch,files)
    dump(batch/"build-options.json",configured_options(root,OPTIONS))
    sealed=seal_inputs(root,batch/"inputs",FROZEN_INPUTS,files)
    dump(batch/"inputs.json",sealed)
    if source_identity(root)!=files or source_layout(root,files)!=provenance["layout"]:
        raise ValueError("source changed while sealing replay inputs")
    return files


def verify_source(batch):
    if (batch/"inputs.json").is_file():
        manifest=verify_provenance(batch)
        sealed=read(batch/"inputs.json")
        recipe = (batch/'inputs/experiments/e02-authorization/build.py').read_text()
        required = set(FROZEN_INPUTS)
        # The archived builder determines which helpers must be present in its inventory.
        if 'experiment_timing.py' not in recipe:
            required.remove('experiments/support/runner/experiment_timing.py')
        current = 'from compile_policy import' in recipe
        expected = (required,) if current else (required, required - {'experiments/support/runner/compile_policy.py'})
        if set(sealed) not in expected or any(manifest["files"].get(n)!=h for n,h in sealed.items()):
            raise ValueError("frozen replay inputs differ from source provenance")
        verify_inputs(batch/"inputs",sealed)
        protocol_path = "experiments/e02-authorization/design-source.json"
        if protocol_path in manifest["files"]:
            retained = batch/"design/source.json"
            if sha(retained) != manifest["files"][protocol_path]:
                raise ValueError("E02 public protocol lock changed")
            protocol = read(retained)
            for name, relative in protocol["inputs"].items():
                if sha(batch/"design"/name) != protocol["documents"][name] or protocol["documents"][name] != sealed[relative]:
                    raise ValueError("E02 public protocol input changed: " + name)
        if current and not (batch/'design/E02-identity.json').is_file():
            raise ValueError('E02 retained design identity missing')
        if (batch/'design/E02-identity.json').is_file():
            identity=read(batch/'design/E02-identity.json')
            if identity['semantic_sha256'] != DESIGN_CONTRACT_SHA256 or identity['contract'] != CONTRACT:
                raise ValueError('E02 retained design identity changed')
            if DESIGN_IDENTITY_SCHEMA in recipe:
                if (identity.get('schema') != DESIGN_IDENTITY_SCHEMA
                        or identity.get('protocol_sha256') != manifest["files"][protocol_path]):
                    raise ValueError('E02 retained protocol identity changed')
            elif identity.get('schema') is not None:
                # Historical seals may still carry opaque readme_sha256 metadata; live
                # README markdown is not rehashed or required for current-source judgment.
                raise ValueError('E02 retained historical design identity changed')
        return manifest
    # Historical batches retain their original validator/source dependency.
    manifest=read(batch/"source.json")
    for name,h in manifest["files"].items():
        if sha(batch/"source"/name)!=h:
            raise ValueError(f"frozen source changed: {name}")
    # Additional executable/source files may otherwise shadow the oracle.
    if legacy_snapshot_tree(batch/"source",include_prebuilt=any(prebuilt_payload(n) for n in manifest["files"]))!=manifest["files"]:
        raise ValueError("frozen source inventory changed")
    return manifest


def source_inputs(batch):
    return batch/("inputs" if (batch/"inputs.json").is_file() else "source")


def artifact_directory(batch):
    directory=Path(read(batch/"artifacts.json")["directory"])
    if directory.is_absolute():
        return directory  # Read-compatible with existing immutable batches.
    result=(batch/directory).resolve()
    if not result.is_relative_to(batch.resolve()):
        raise ValueError("artifact directory escaped batch")
    return result


def historical_inputs(files, *, legacy=False):
    if not legacy:
        files=compilation_files(files)
    prefixes=("chain/","vm/","kernel/","common/","sdk-and-tools/","scripts/","experiments/support/transaction-driver/",
              "experiments/e02-authorization/driver/","experiments/e02-authorization/workload/")
    names=("Cargo.toml","Cargo.lock","rust-toolchain.toml",".cargo/config.toml","experiments/e02-authorization/build.py","experiments/support/runner/build_storage.py")
    if not legacy:
        prefixes+=("contract-examples/txplane_foundation_acceptance/",)
        names+=("experiments/support/runner/build_workspace.py", "experiments/support/runner/configured_build.py",
                "experiments/support/runner/r01_protocol.py")
    return {n:h for n,h in files.items() if n.startswith(prefixes) or n in names}


def compilation_inputs(files, *, legacy=False, root=None, included=()):
    selected=historical_inputs(files,legacy=legacy)
    if legacy:return selected
    return compiler_inputs(selected,root=root,inventory=files,included=included)


def verify_artifacts(batch):
    manifest=read(batch/"artifacts.json")
    cache=artifact_directory(batch)
    if sha(cache/"manifest.json")!=manifest["sha256"]:
        raise ValueError("build manifest changed")
    locked=read(cache/"manifest.json")
    if locked["contract"]!=CONTRACT or locked["suite"]!=7:
        raise ValueError("wrong artifact contract/Suite")
    if (batch/"inputs.json").exists() and "recipe" not in locked:
        raise ValueError("new batch requires a validated atomic artifact cache")
    provenance=read(batch/"source.json")
    expected=(compilation_inputs(provenance['files'],included=included_inputs(locked))
              if 'compiler_input_policy' in locked else
              historical_inputs(provenance['files'],legacy='recipe' not in locked))
    if locked["inputs"]!=expected:
        raise ValueError("artifact source dependencies differ")
    if "recipe" in locked:
        layout={n:provenance["layout"][n] for n in locked["inputs"]}
        options=read(batch/"build-options.json") if (batch/"build-options.json").is_file() else OPTIONS
        validate_cache(cache,locked["inputs"],read(cache/"toolchains.json"),layout,options)
        return cache,locked
    required={"driver","kernel.elf","kernel-symbols.txt","workload.bpa","policy-0.elf","policy-1.elf","policy-2.elf","policy-3.elf"}
    if not required <= locked["files"].keys():
        raise ValueError("incomplete artifact set")
    for name,h in locked["files"].items():
        p=(cache/name).resolve()
        if not p.is_relative_to(cache.resolve()) or sha(p)!=h:
            raise ValueError(f"artifact changed: {name}")
    return cache,locked


def validate_cache(directory, inputs, tools, layout, options=None):
    options=OPTIONS if options is None else options
    locked=read(directory/"manifest.json")
    expected_key=cache_key(RECIPE,inputs,tool_identity(tools),options,layout)
    if (locked.get("recipe")!=RECIPE or locked.get("cache_key")!=expected_key or
            locked.get("contract")!=CONTRACT or locked.get("suite")!=7 or
            locked.get("inputs")!=inputs or locked.get("source_layout")!=layout or locked.get("tools")!=tool_identity(tools) or
            not recipe_matches(options,OPTIONS) or locked.get("options")!=options):
        raise ValueError("artifact cache inputs/toolchain/options changed")
    if locked.get("protocol_adapter")!=protocol_identity(options):
        raise ValueError("artifact protocol adapter differs from frozen configuration")
    required={"driver","kernel.elf","kernel-symbols.txt","workload.bpa","toolchains.json","commands.json",
              "policy-0.elf","policy-1.elf","policy-2.elf","policy-3.elf"}
    files=locked["files"]
    actual={str(p.relative_to(directory)) for p in directory.rglob("*") if p.is_file() and p.name!="manifest.json"}
    if not required<=files.keys() or actual!=files.keys():
        raise ValueError("incomplete/extra artifact cache inventory")
    for name,h in files.items():
        path=directory/name
        if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()) or sha(path)!=h:
            raise ValueError("artifact cache changed: "+name)
    if not os.access(directory/"driver",os.X_OK):
        raise ValueError("artifact driver is not executable")
    if tool_identity(read(directory/"toolchains.json"))!=tool_identity(tools):
        raise ValueError("artifact toolchain evidence changed")
    verify_origin(directory,locked)
    return locked


def check_cache(directory):
    """Validate a frozen historical cache using its own recorded recipe."""
    locked=read(Path(directory)/'manifest.json')
    return validate_cache(Path(directory),locked['inputs'],read(Path(directory)/'toolchains.json'),
                          locked['source_layout'],locked['options'])


def bind_artifacts(batch,cache,hit):
    # Independent copies isolate a batch from both cache eviction
    # and corruption. Neither old batch paths nor execution verdicts are copied.
    destination=batch/"artifacts"
    if destination.exists():
        raise ValueError("unfinished artifact binding; retain evidence and use a new batch")
    shutil.copytree(cache,destination)
    dump(batch/"artifacts.json",dict(directory="artifacts",sha256=sha(destination/"manifest.json"),
         cache_hit=hit,cache_key=read(destination/"manifest.json")["cache_key"]))
    verify_artifacts(batch)


def build(root,batch,invoke):
    from build_workspace import prepare_guest
    import tempfile
    provenance=verify_source(batch);files=provenance["files"]
    if source_identity(root)!=files or source_layout(root,files)!=provenance["layout"]:
        raise ValueError("source changed before build; create a new batch")
    options=configured_options(root,OPTIONS)
    if options!=read(batch/"build-options.json"):
        raise ValueError("resolved build configuration changed; create a new batch")
    tmp=batch/"tmp";tmp.mkdir(exist_ok=True)
    check_linker_selection()
    for key in ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTUP_TOOLCHAIN","CARGO_TARGET_DIR",
                "RUSTC","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","SDK_ROOT","MAKEFLAGS","MFLAGS","MAKEFILES",
                "RISCV32_AS","RISCV32_LD","GEN_CONTRACT_META","GEN_CONTRACT_META_RUSTC",
                "GEN_CONTRACT_META_CARGO","GEN_CONTRACT_META_BUILD_TARGET_DIR","RUST_BPA_PACK",
                "RUST_BPA_PACK_BUILD_TARGET_DIR","ABI_DEPS_0X1","RUNTIME_OUT","META_TOOLCHAIN","META_TARGET","OUT_DIR",
                "TARGET_JSON","WORKSPACE_ROOT","APP_NAME"):
        if os.environ.get(key):
            raise ValueError(f"unregistered build override: {key}")
    if any(k.startswith(("CARGO_PROFILE_","CARGO_TARGET_")) or
           (k.startswith("CARGO_BUILD_") and k!="CARGO_BUILD_JOBS") for k in os.environ):
        raise ValueError("unregistered Cargo profile/target override")
    if any(k.startswith("TXPLANE_RUSTC_") for k in os.environ):
        raise ValueError("unregistered metadata compiler override")
    env=dict(os.environ,TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE="1",RUSTUP_AUTO_INSTALL="0",CARGO_NET_OFFLINE="true",CARGO_BUILD_JOBS="4",GEN_CONTRACT_META_NO_INSTALL="1",GEN_CONTRACT_META_LOCKED="1",TXPLANE_STRICT_SOURCE="1")
    commands=[]
    def run(argv,cwd=root,overrides=None):
        argv=list(map(str,argv));i=len(commands);commands.append(dict(argv=argv,cwd=str(cwd),overrides=overrides))
        print("BUILD",*argv,flush=True)
        code,_,state=invoke(argv,configured_environment(root,argv,dict(env,**(overrides or {})),cwd=cwd),batch/f"build-{i}.log",batch/f"build-{i}.stderr",1800,cwd=cwd)
        commands[-1].update(exit_code=code,outcome=state)
        if code or state!="finished":
            raise ValueError(f"build failed {state}/{code}: {batch}/build-{i}.log")
        return i
    run([sys.executable,"-B","scripts/build_tools/check-build-toolchains.py","--output",batch/"toolchains.json"])
    tools=read(batch/"toolchains.json");inputs=compilation_inputs(files,root=root)
    policy=input_metadata(inputs,historical_inputs(files))
    kernel_tools=tools["toolchains"]["kernel"]
    symbol_tool=Path(kernel_tools["sysroot"])/"lib/rustlib"/kernel_tools["rustc"]["host"]/"bin/llvm-nm"
    if not symbol_tool.is_file() or not os.access(symbol_tool,os.X_OK):
        raise ValueError(f"pinned Kernel llvm-nm missing: {symbol_tool}")
    tools["linker"]["e02-llvm-nm"]=dict(path=str(symbol_tool),sha256=sha(symbol_tool))
    (batch/"toolchains.json").write_text(json.dumps(tools,sort_keys=True,indent=2)+"\n")
    layout={n:provenance["layout"][n] for n in inputs}
    key=cache_key(RECIPE,inputs,tool_identity(tools),options,layout)
    cache=root/"experiments/results/build-cache"/RECIPE/key
    reuse=importer(cache,check_cache,inputs,layout,tool_identity(tools),options,policy,
        layout_field='source_layout',
        update=lambda record:record.update(cache_key=key,options=options,protocol_adapter=protocol_identity(options)))
    with artifact_cache(cache,lambda directory:validate_cache(directory,inputs,tools,layout,options),reuse=reuse) as (directory,hit):
        if not hit:
            metadata=tools["toolchains"]["metadata"]
            env.update(GEN_CONTRACT_META_RUSTC=metadata["rustc"]["path"],GEN_CONTRACT_META_CARGO=metadata["cargo"]["path"])
            compiler_key=cache_key(RECIPE,{"Cargo.lock":inputs["Cargo.lock"]},tool_identity(tools),options)
            compiler=root/"experiments/results/compiler-cache"/RECIPE/compiler_key
            env.update(GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler/"metadata"),
                       RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler/"packer"))
            # Only generated manifests/configuration/output live here. Guest
            # Rust input files link to the original read-only source tree.
            with tempfile.TemporaryDirectory(prefix="build-",dir=tmp) as temporary:
                work=Path(temporary)
                guest=prepare_guest(root,root/"experiments/e02-authorization/workload",work/"guest")
                template=root/"contract-examples/txplane_foundation_acceptance"
                for member in ("life_root","life_child"):
                    module=guest/"modules"/member
                    run(["make","-f",template/"module_artifacts.mk",f"PROJECT_NAME={member}",f"SDK_ROOT={root/'sdk-and-tools'}",f"MAKEFILE_DIR={module}/",f"WORKSPACE_ROOT={guest}","RISCV_TOOLCHAIN_MODE=check","CARGO_FLAGS=--offline --locked","artifacts"],module)
                pack=root/"sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
                run(["sh",pack,"pack","--module",guest/"modules/life_root","--module",guest/"modules/life_child","-o",directory/"workload.bpa"])
                run(["sh",pack,"verify","-i",directory/"workload.bpa"])
                policies=work/"policy"
                run(["bash",root/"chain/txplane-chain/scripts/build-policy-fixtures.sh",policies])
                for i in range(3):
                    shutil.copy2(policies/f"policy-{i}.elf",directory/f"policy-{i}.elf")
                run(["riscv64-unknown-elf-as","-march=rv32im","-mabi=ilp32","-o",policies/"policy-3.o",root/"experiments/e02-authorization/workload/unsafe-parent-policy.S"])
                sysroot=subprocess.check_output(["rustc","--print","sysroot"],cwd=root,text=True).strip()
                host=next(l[6:] for l in subprocess.check_output(["rustc","-vV"],cwd=root,text=True).splitlines() if l.startswith("host: "))
                run([Path(sysroot)/"lib/rustlib"/host/"bin/rust-lld","-flavor","gnu","-m","elf32lriscv","-shared","-Bsymbolic","--no-relax","--entry=policy_entry","-T",root/"chain/txplane-chain/programs/policy/module.ld","-o",directory/"policy-3.elf",policies/"policy-3.o"])
                kernel_target=compiler/"kernel"
                run(["make","-C",root/"kernel","ABI_SUITE=7","FEATURES=","PROFILE=release-lto",f"CARGO_TARGET_DIR={kernel_target}",f"SHARED_ABI_ROOT={kernel_target/'shared-source'}",f"KERNEL_ELF={directory/'kernel.elf'}","all"])
                i=run([symbol_tool,"-S","-C",kernel_target/"riscv32im-unknown-none-elf/release-lto/minikernel"])
                shutil.copy2(batch/f"build-{i}.log",directory/"kernel-symbols.txt")
                target=compiler/"driver"
                run(["cargo","build","--release","--locked","--offline","--manifest-path",root/"experiments/e02-authorization/driver/Cargo.toml","--target-dir",target])
                shutil.copy2(target/"release/e02-lifecycle-driver",directory/"driver")
            if source_identity(root)!=files or source_layout(root,files)!=provenance["layout"]:
                raise ValueError("source changed during build; artifacts not published")
            shutil.copy2(batch/"toolchains.json",directory/"toolchains.json")
            dump(directory/"commands.json",dict(commands=commands))
            for log in batch.glob("build-*"):
                shutil.copy2(log,directory/log.name)
            dump(directory/"manifest.json",dict(recipe=RECIPE,cache_key=key,contract=CONTRACT,suite=7,inputs=inputs,source_layout=layout,
                 compiler_input_policy=policy,
                 protocol_adapter=protocol_identity(options),
                 tools=tool_identity(tools),options=options,files={p.name:sha(p) for p in directory.iterdir() if p.is_file()}))
    if source_identity(root)!=files or source_layout(root,files)!=provenance["layout"]:
        raise ValueError("source changed while binding artifacts; create a new batch")
    bind_artifacts(batch,cache,hit)
    print("BUILD CACHE HIT" if hit else "BUILD CACHE PUBLISHED",key,flush=True)
