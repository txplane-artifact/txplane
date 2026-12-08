"""E04 live-input build, atomic artifact cache and batch-local provenance."""
from configured_build import environment as configured_environment, compilation_files, options as configured_options, recipe_matches
from compile_policy import metadata as input_metadata, included as included_inputs, importer, verify_origin
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import shlex
import subprocess
import sys
import tempfile
import time

from build_storage import artifact_cache, cache_key, record_source, source_identity, source_layout, tool_identity, verify_provenance
from control_workloads import sha
from control_inventory import KCALL_TABLE_SOURCE, digest, registered_kcalls, require
from performance_host import coordination_root, exclusive
from process_budget import run
from slot_geometry import SLOT_SPAN
from r01_protocol import identity as protocol_identity
from e05_comp import symbol_tool

RECIPE = "e04-control-defined-writers-r02-v4"
OPTIONS = dict(suite=7, profile="release", features=["control-experiment"], kernel_features="security-evidence", lto=True, codegen_units=1,
               guests=["core", "swap", "liquidation"], bindings=["mandatory", "selected", "without_topology",
               "without_reentry", "without_shape", "without_effect", "reverse_order", "invalid_return"])
GUARDS = [("no_reentry",91,59021,[77],1), ("callback_topology_guard",92,59022,[77],1),
          ("grant_shape_guard",93,59023,[78,79,80],1), ("effect_commitment_guard",94,59024,[77,81,82,83],6),
          ("fault_probe",95,59025,[],1)]


def pinned_symbol_tool(report):
    tool = symbol_tool(report)
    sysroot = Path(report["toolchains"]["kernel"]["sysroot"]).resolve()
    linked = subprocess.check_output(["ldd", tool["path"]], text=True)
    require("not found" not in linked, "pinned symbol reader has missing libraries")
    libraries = {}
    for name, path in re.findall(r"^\s*(\S+) => (/\S+) ", linked, re.M):
        path = Path(path).resolve()
        if path.is_relative_to(sysroot):
            libraries[name] = dict(path=str(path), sha256=sha(path))
    return dict(tool, libraries=libraries)


def package_symbol_tool(tool, products):
    # Preserve LLVM's $ORIGIN/../lib RPATH for detached replay. Copying only
    # llvm-nm leaves an implicit dependency on the producer's Rust sysroot.
    binary = products/"symbol-tools/bin/llvm-nm"
    binary.parent.mkdir(parents=True)
    library = products/"symbol-tools/lib"
    library.mkdir()
    shutil.copy2(tool["path"], binary)
    for name, record in tool["libraries"].items():
        shutil.copy2(record["path"], library/name)
    return binary


def bpa_module_hashes(packer, path):
    output=subprocess.check_output([str(packer),"list","-i",str(path)],text=True)
    modules={}
    current=None
    for line in output.splitlines():
        match=__import__('re').search(r'\] member=([^ ]+) logical=([^ ]+)$',line)
        if match:
            require(match.group(1)==match.group(2),"E04 member/logical module name differs")
            current=match.group(1)
        match=__import__('re').search(r'^\s+hash: ([a-f0-9]{64})$',line)
        if match and current is not None:
            modules[current]=match.group(1);current=None
    require(modules,"BPA export table missing")
    return modules


def bpa_exported_symbol_rva(packer, path, module, symbol):
    """Bind a control probe to an actual packaged ELF export, not a source label."""
    order=list(bpa_module_hashes(packer,path))
    require(module in order, "control probe member missing from verified BPA")
    blob=Path(path).read_bytes()
    starts=[match.start() for match in re.finditer(b"\x7fELF",blob)]
    require(len(starts)==len(order), "BPA ELF asset order is not independently identifiable")
    index=order.index(module)
    end=starts[index+1] if index+1<len(starts) else len(blob)
    with tempfile.NamedTemporaryFile(suffix=".so") as file:
        file.write(blob[starts[index]:end]);file.flush()
        output=subprocess.check_output([str(Path(packer).parent/"symbol-tools/bin/llvm-nm"),"-D","--defined-only",file.name],text=True)
    matches=re.findall(r"^([0-9a-fA-F]+)\s+T\s+"+re.escape(symbol)+r"$",output,re.M)
    require(len(matches)==1, "control probe ELF export missing/ambiguous")
    rva=int(matches[0],16)
    require(0<rva<SLOT_SPAN and rva%4==0, "control probe ELF export is not USER executable")
    return rva


def deployment_declarations(build_directory, root=None):
    """Derive the closed deployment/profile inventory from sealed artifacts."""
    root=Path(root or Path(__file__).resolve().parents[3]).resolve()
    artifacts=Path(build_directory).resolve()/"artifacts"
    record=check_cache(artifacts)
    spec=json.loads((root/"experiments/workloads/control-security/v1/inventory.json").read_text())
    module_source=root/"contract-examples/txplane_control_security/generate.py"
    module_spec=importlib.util.spec_from_file_location("e04_declaration_guests",module_source)
    generator=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(generator)
    registered=registered_kcalls((root/KCALL_TABLE_SOURCE).read_text())
    require(registered == spec["abi"]["registered_kcalls"], "production KCALL table differs from frozen inventory")
    packer=artifacts/"rust_bpa_pack"
    result={}
    optional={"core":["NoReentry","GrantShapeGuard","EffectCommitmentGuard"],
              "swap":["NoReentry","CallbackTopologyGuard","GrantShapeGuard","EffectCommitmentGuard"],
              "liquidation":["NoReentry","CallbackTopologyGuard","GrantShapeGuard","EffectCommitmentGuard"]}
    for flavor in OPTIONS["guests"]:
        packages={}
        for binding in OPTIONS["bindings"]:
            name=f"{flavor}-{binding}.bpa"
            packages[binding]=dict(sha256=record["files"][name],modules=bpa_module_hashes(packer,artifacts/name))
        selected=packages["selected"]["modules"]
        modules=[]
        for role,name in enumerate(generator.GRAPHS[flavor]):
            entries=[]
            for entry_id,entry_name in enumerate(generator.entries(flavor,role)):
                signature=dict(name=entry_name,id=entry_id,parameters=["u32"],returns=["u32"],
                               slots=generator.entry_slots(flavor,role,entry_id))
                entries.append(dict(id=entry_id,name=entry_name,abi_sha256=digest(signature)))
            modules.append(dict(name=name,sha256=selected[name],entries=entries,
                                hcall_requirements=[f"0x{value:08x}" for value in generator.ATTACK_HCALLS]))
        bindings=[dict(event="CALL_ENTER",source="system-fixed",status="mandatory",module="Kernel"),
                  dict(event="TX_EFFECT_CHECK",source="system-fixed",status="mandatory",module="Kernel")]
        bindings += [dict(event="ENTRY_OR_EFFECT",source="artifact-entry",status="bound-optional",module=name)
                     for name in optional[flavor]]
        table=[dict(name=name,id=spec["abi"]["kcalls"][name]) for name in registered]
        probe_rva=None
        if flavor=="core":
            probe_rva=bpa_exported_symbol_rva(packer,artifacts/"core-mandatory.bpa",
                generator.GRAPHS[flavor][0],"e04_same_domain_control_probe")
            require(probe_rva==bpa_exported_symbol_rva(packer,artifacts/"core-selected.bpa",
                generator.GRAPHS[flavor][0],"e04_same_domain_control_probe"),
                "core control probe differs between sealed BPA bindings")
        result[flavor]=dict(root=generator.GRAPHS[flavor][0],modules=modules,kcall_table=table,
                            control_probe_rva=probe_rva,
                            bindings=bindings,packages=packages,kernel_sha256=record["files"]["kernel.elf"])
    return result


def write(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2)+"\n")


def inventory(directory, exclude="manifest.json"):
    require(not any(p.is_symlink() for p in directory.rglob("*")), "E04 bundle contains symlink")
    return {p.relative_to(directory).as_posix(): sha(p) for p in sorted(directory.rglob("*"))
            if p.is_file() and p.relative_to(directory).as_posix() != exclude}


def legacy_compilation_inputs(files):
    files = compilation_files(files)
    return {name: h for name,h in files.items() if not name.startswith("experiments/")
            or name.startswith("experiments/support/transaction-driver/")
            or name in {"experiments/support/runner/control_build.py", "experiments/support/runner/build_storage.py",
                        "experiments/support/runner/process_budget.py", "experiments/support/runner/performance_host.py"}}


def compilation_inputs(files, *, root=None, included=()):
    from compile_policy import select
    return select(legacy_compilation_inputs(files), root=root, inventory=files, included=included)


def request_artifacts(build_directory, workload, binding):
    directory = Path(build_directory).resolve() / "artifacts"
    record = check_cache(directory)
    require(workload in OPTIONS["guests"] and binding in OPTIONS["bindings"], "unknown E04 artifact configuration")
    def item(name):
        return dict(path=str(directory/name), sha256=record["files"][name])
    modules, activated = [], set()
    if binding != "mandatory":
        # The invalid-result probe replaces CALL_ENTER's no-reentry module;
        # installing a fifth module would test pool exhaustion before invocation.
        removed = {"without_reentry":91,"without_topology":92,"without_shape":93,"without_effect":94,
                   "invalid_return":91}.get(binding)
        for name, module_id, artifact_id, errors, _ in GUARDS:
            if module_id == removed or (module_id == 95 and binding != "invalid_return"):
                continue
            codes = sorted(set(errors) - activated)
            activated.update(codes)
            modules.append(dict(artifact_id=artifact_id, input=item(name+".txar"), error_codes=codes,
                                kcall_ids=[4] if module_id==94 else [], system_hooks=[]))
    return dict(kernel=item("kernel.elf"), symbols=item("kernel-symbols.txt"),
                guest_bpa=item(workload+"-"+binding+".bpa"), security_modules=modules)


def check_cache(directory):
    record = json.loads((directory / "manifest.json").read_text())
    require(record["recipe"] == RECIPE and recipe_matches(record["options"], OPTIONS), "wrong E04 cache recipe")
    require(record.get("protocol_adapter") == protocol_identity(record["options"]),
            "E04 protocol differs from frozen compiler configuration")
    require(record["files"] == inventory(directory), "E04 cache incomplete or corrupted")
    required = {"driver", "rust_bpa_pack", "symbol-tools/bin/llvm-nm", "kernel.elf", "kernel-symbols.txt", "capabilities.json", "packages.json"}
    required |= {f"{flavor}-{binding}.bpa" for flavor in OPTIONS["guests"] for binding in OPTIONS["bindings"]}
    required |= {name+".txar" for name,*_ in GUARDS}
    require(required <= record["files"].keys()
            and all(os.access(directory/name, os.X_OK) for name in ("driver", "rust_bpa_pack", "symbol-tools/bin/llvm-nm")),
            "E04 products missing")
    tool = record["tools"]["linker"]["e04-llvm-nm"]
    require(record["files"]["symbol-tools/bin/llvm-nm"] == tool["sha256"]
            and all(record["files"].get("symbol-tools/lib/"+name) == value["sha256"]
                    for name, value in tool["libraries"].items()),
            "E04 packaged symbol reader differs from pinned toolchain")
    require(record["key"] == cache_key(RECIPE,record["inputs"],record["tools"],record["options"],record["layout"]), "E04 cache identity differs")
    require(record["commands"] and all(c["result"][0] == 0 and c["result"][2] == "finished" for c in record["commands"]), "E04 build interrupted")
    verify_origin(directory, record)
    return record


def check_build(directory):
    directory = Path(directory)
    record = json.loads((directory / "build.json").read_text())
    require(record["schema"] == "txplane.control-build.v1" and record["files"] == inventory(directory, "build.json"), "E04 build changed")
    source = verify_provenance(directory)
    origin = check_cache(directory / "artifacts")
    expected = (compilation_inputs(source["files"], included=included_inputs(origin))
                if 'compiler_input_policy' in origin else legacy_compilation_inputs(source["files"]))
    require(origin["inputs"] == expected
            and origin["layout"] == {n:source["layout"][n] for n in origin["inputs"]}, "E04 build/source mismatch")
    require(origin["tools"] == tool_identity(json.loads((directory/"toolchains.json").read_text())), "E04 toolchain mismatch")
    require(json.loads((directory/"build-options.json").read_text()) == origin["options"],
            "E04 resolved build options changed")
    return record


def build(root, output):
    root, output = Path(root).resolve(), Path(output).resolve()
    require(not output.exists(), "new E04 build directory required")
    with exclusive():
        started=time.monotonic()
        output.mkdir(parents=True)
        files = source_identity(root)
        source = record_source(root, output, files)
        env = os.environ | dict(CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0",
            GEN_CONTRACT_META_NO_INSTALL="1", GEN_CONTRACT_META_LOCKED="1", RISCV_TOOLCHAIN_MODE="check", PYTHONDONTWRITEBYTECODE="1")
        commands = []
        def command(argv, cwd=root, overrides=None):
            index = len(commands)
            argv = list(map(str,argv))
            log = output / f"command-{index:03}.log"
            print("E04 BUILD", index, *argv, flush=True)
            stderr = log.with_suffix('.stderr')
            with log.open("xb") as stream, stderr.open("xb") as err:
                result = run(argv, cwd=cwd, env=configured_environment(root, argv, env | (overrides or {}), cwd=cwd), stdout=stream,stderr=err,timeout=1800)
            commands.append(dict(argv=argv,cwd=str(cwd),environment=overrides or {},result=result,log=log.name,stderr=stderr.name))
            write(output/"commands.json", commands)
            require(result[0] == 0 and result[2] == "finished", f"E04 build failed ({result[2]}/{result[0]}): {log}, {stderr}")
            return log
        command([sys.executable,"-B",root/"scripts/build_tools/check-build-toolchains.py","--output",output/"toolchains.json"])
        report = json.loads((output/"toolchains.json").read_text())
        require(report["status"] == "PASS", "E04 toolchain preflight failed")
        report["linker"]["e04-llvm-nm"] = pinned_symbol_tool(report)
        write(output/"toolchains.json", report)
        tools = tool_identity(report)
        inputs = compilation_inputs(files, root=root)
        policy = input_metadata(inputs, legacy_compilation_inputs(files))
        layout = {n:source["layout"][n] for n in inputs}
        options = configured_options(root, OPTIONS)
        write(output/"build-options.json", options)
        key = cache_key(RECIPE,inputs,tools,options,layout)
        shared = coordination_root(root)/"experiments/results"
        cache = shared/"build-cache"/RECIPE/key
        # The symbol reader affects the sealed artifact recipe but does not
        # compile Rust. Keep compiler reuse keyed to the compilation tools.
        compiler_tools = dict(tools, linker={k:v for k,v in tools["linker"].items() if k != "e04-llvm-nm"})
        compiler = shared/"compiler-cache"/RECIPE/cache_key(RECIPE,{},compiler_tools,options)
        metadata = report["toolchains"]["metadata"]
        env.update(GEN_CONTRACT_META_RUSTC=metadata["rustc"]["path"], GEN_CONTRACT_META_CARGO=metadata["cargo"]["path"],
            GEN_CONTRACT_META_BUILD_TARGET_DIR=str(compiler/"metadata"), RUST_BPA_PACK_BUILD_TARGET_DIR=str(compiler/"packer"))
        spec = importlib.util.spec_from_file_location("e04_guests",root/"contract-examples/txplane_control_security/generate.py")
        generator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generator)
        reuse = importer(cache, check_cache, inputs, layout, tools, options, policy)
        with artifact_cache(cache,check_cache,reuse=reuse) as (products,hit):
            if not hit:
                require(shutil.disk_usage(output).free >= 8*1024**3,"E04 first build requires 8 GiB free")
                nm = package_symbol_tool(report["linker"]["e04-llvm-nm"], products)
                command(["cargo","build","--offline","--locked","--release","--manifest-path",root/"experiments/support/transaction-driver/Cargo.toml",
                         "--features","control-experiment","--bin","txplane-control-driver"], overrides={"CARGO_TARGET_DIR":str(compiler/"host"),
                         "CARGO_PROFILE_RELEASE_LTO":"true","CARGO_PROFILE_RELEASE_CODEGEN_UNITS":"1"})
                shutil.copy2(compiler/"host/release/txplane-control-driver",products/"driver")
                caplog=command([products/"driver","--capabilities"])
                write(products/"capabilities.json",json.loads(caplog.read_text()))
                # The independent control oracle consumes real SEV1 ordinals.
                # Include this diagnostic feature in both commands and OPTIONS/cache identity.
                command(["make","-C",root/"kernel","ABI_SUITE=7","FEATURES="+OPTIONS["kernel_features"],f"CARGO_TARGET_DIR={compiler/'kernel'}",f"KERNEL_ELF={products/'kernel.elf'}","all"])
                log=command([nm,"-S","-C",compiler/"kernel/riscv32im-unknown-none-elf/release-lto/minikernel"])
                shutil.copyfile(log,products/"kernel-symbols.txt")
                pack=root/"sdk-and-tools/tools/source/rust_bpa_pack/run-in-tree.sh"
                packages={}
                with tempfile.TemporaryDirectory(prefix="e04-build-",dir=output) as temporary:
                    work=Path(temporary)
                    for flavor in OPTIONS["guests"]:
                        workspace=work/flavor
                        members=generator.materialize(root,workspace,flavor)
                        shutil.copyfile(root/f"contract-examples/txplane_control_security/{flavor}.lock",workspace/"Cargo.lock")
                        command(["cargo","metadata","--offline","--locked","--format-version","1"],workspace)
                        for member in members:
                            command(["make","-f",root/"contract-examples/txplane_foundation_acceptance/module_artifacts.mk",
                                     f"PROJECT_NAME={member.name}",f"SDK_ROOT={root/'sdk-and-tools'}",f"MAKEFILE_DIR={member}/",
                                     f"CARGO_TARGET_DIR={compiler/'guest'/flavor}",
                                     "GEN_CONTRACT_META="+shlex.join(["sh",str(root/"sdk-and-tools/tools/source/gen_contract_meta/run-in-tree.sh"),
                                          "--target-dir",str(compiler/"guest-metadata")]),
                                     "CARGO_FLAGS=--offline --locked","artifacts"],member)
                        shutil.copyfile(workspace/"Cargo.lock",products/(flavor+".lock"))
                        shutil.copyfile(workspace/"composition.json", products/(flavor+"-composition.json"))
                        for binding in OPTIONS["bindings"]:
                            selected=generator.bind_guards(workspace,work/(flavor+"-"+binding),flavor,binding)
                            name=flavor+"-"+binding+".bpa"
                            command(["sh",pack,"pack",*[v for m in selected for v in ("--module",m)],"-o",products/name])
                            command(["sh",pack,"verify","-i",products/name])
                            packages[flavor+"-"+binding]=dict(path=name,sha256=sha(products/name),workload=flavor,guards=binding)
                    build_guards(root,work/"guards",products,compiler,command)
                shutil.copy2(compiler/"packer/debug/rust_bpa_pack",products/"rust_bpa_pack")
                write(products/"packages.json",packages)
                require(source_identity(root)==files and source_layout(root,files)==source["layout"],"source changed during E04 build")
                for path in output.glob("command-*"):
                    if path.suffix in ('.log', '.stderr'):
                        shutil.copyfile(path, products/path.name)
                write(products/"manifest.json",dict(recipe=RECIPE,key=key,inputs=inputs,layout=layout,tools=tools,
                    compiler_input_policy=policy,
                    options=options,protocol_adapter=protocol_identity(options),commands=commands,files=inventory(products)))
            check_cache(products)
            shutil.copytree(products,output/"artifacts")
        require(source_identity(root)==files and source_layout(root,files)==source["layout"],"source changed while binding E04 artifacts")
        require(configured_options(root, OPTIONS) == options, "E04 compiler configuration changed during build")
        write(output/"build.json",dict(schema="txplane.control-build.v1",recipe=RECIPE,cache_key=key,cache_hit=hit,
              source_mode="live-read-only",elapsed_seconds=time.monotonic()-started,files=inventory(output,"build.json"),science_pass=False))
        return check_build(output)


def build_guards(root, work, products, compiler, command):
    """Compile the existing T9 guards with generated manifests, no source copy."""
    source=root/"contract-examples/txplane_t9_serial_callback"
    work.mkdir(parents=True)
    shutil.copytree(source/".cargo",work/".cargo")
    shutil.copyfile(source/"rust-toolchain.toml",work/"rust-toolchain.toml")
    (work/"Cargo.toml").write_text('[workspace]\nresolver="2"\nmembers='+json.dumps([n for n,*_ in GUARDS])+'''
[profile.release]
panic="abort"
opt-level="z"
lto=true
codegen-units=1
''')
    # include!(../../../fixture_codes.rs) in each original module stays in its
    # original source file; only the generated Cargo manifest is relocated.
    for name,*_ in GUARDS:
        module=work/name
        module.mkdir()
        (module/"Cargo.toml").write_text(f'''[package]
name="{name}"
version="0.1.0"
edition="2021"
[lib]
path="{source}/security-modules/{name}/src/lib.rs"
crate-type=["cdylib"]
[dependencies]
txplane-security-sdk={{path="{root}/sdk-and-tools/crates/txplane-security-sdk"}}
t9-validation-contracts={{path="{source}/contracts"}}
''')
        (module/"build.rs").write_text('fn main() {\n' +
            f'println!("cargo:rustc-link-arg=-T{root}/contract-examples/txplane_t7_entryprobe_v2/.platform/txplane-security.ld");\n'+
            'println!("cargo:rustc-link-arg=-Wl,-e,security_hook_entry");\n'+
            f'println!("cargo:rustc-link-arg=-Wl,-soname,lib{name}.so");\n}}\n')
    shutil.copyfile(root/"contract-examples/txplane_control_security/guards.lock",work/"Cargo.lock")
    command(["cargo","metadata","--offline","--locked","--format-version","1"],work)
    shutil.copyfile(work/"Cargo.lock",products/"guards.lock")
    target=root/"contract-examples/txplane_t7_reentry_pair/.platform/riscv32im-unknown-linux-musl.json"
    command(["cargo","build","--release","--offline","--locked","--target",target,"--target-dir",compiler/"guards"],work)
    pack=["cargo","run","--offline","--locked","--quiet","--manifest-path",root/"sdk-and-tools/Cargo.toml",
          "--target-dir",compiler/"security-pack","-p","txplane-kernel-module","--bin","txplane-security-pack","--"]
    for name,module_id,_,errors,hook in GUARDS:
        command([*pack,"pack","--input",compiler/f"guards/riscv32im-unknown-linux-musl/release/lib{name}.so",
                 "--output",products/(name+".txar"),"--module-id",module_id,"--hook-mask",hook,"--stack-budget",1024,
                 *[v for code in errors for v in ("--error-code",code)]],root/"sdk-and-tools")
        command([*pack,"verify",products/(name+".txar")],root/"sdk-and-tools")
