"""Build existing T7 assembly guards into the E05 private build directory."""
from pathlib import Path
import json
import shutil
import subprocess


def build(root, workspace, bundle, command):
    root, workspace, bundle = map(Path, (root, workspace, bundle))
    source = root / "sdk-and-tools/security-modules"
    destination = workspace / "security-assembly"
    destination.mkdir(parents=True, exist_ok=True)
    # Assembly .include is relative to cwd. Copy only immutable source inputs;
    # all object/ELF output lives under the private build workspace.
    for name in ("argument_constraint_guard.S", "fault_guard.S", "security_hook_v4_asm.inc", "module.ld"):
        shutil.copyfile(source/name, destination/name)
    shutil.copytree(source/"generated", destination/"generated", dirs_exist_ok=True)
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], cwd=root, text=True).strip()
    host = next(line.split(": ", 1)[1] for line in subprocess.check_output(
        ["rustc", "-vV"], cwd=root, text=True).splitlines() if line.startswith("host:"))
    linker = Path(sysroot)/"lib/rustlib"/host/"bin/rust-lld"
    cases = {"argument_constraint_fib": ("argument_constraint_guard.S", "security_hook_argument_constraint_guard",
                ["TXPLANE_ARGUMENT_MIN=0", "TXPLANE_ARGUMENT_MAX=20", "TXPLANE_ARGUMENT_SELECTOR=2"]),
             **{name: ("fault_guard.S", "security_hook_fault_guard", [f"TXPLANE_FAULT_KIND={mode}"])
                for name, mode in (("invalid_decision",1),("invalid_error_code",2),("stack_overflow",3),("gas_loop",4))}}
    for name, (assembly, entry, definitions) in cases.items():
        obj = destination/(name+".o")
        commands=[["riscv64-unknown-elf-as", "-march=rv32im", "-mabi=ilp32",
                   *[part for value in definitions for part in ("--defsym",value)], "-o", str(obj), assembly],
                  [str(linker), "-flavor", "gnu", "-m", "elf32lriscv", "-shared", "-Bsymbolic", "--no-relax",
                   "-T", "module.ld", "--entry="+entry, "-o", str(bundle/("sec-"+name+".elf")), str(obj)]]
        from component_reuse import acquire,record_commands,sha
        def produce():
            for argv in commands:command(argv,cwd=destination)
        audit='sec-'+name+'-compiler.json'
        acquire(root,'e05-assembly-guard',[],dict(name=name,
            commands=[[v.replace(str(destination),'<workspace>').replace(str(bundle),'<products>') for v in a] for a in commands],
            assembly_inputs={p.relative_to(destination).as_posix():sha(p) for p in destination.rglob('*')
                             if p.is_file() and p.suffix in ('.S','.inc','.ld')},
            assembler=sha(shutil.which('riscv64-unknown-elf-as')),linker=sha(linker)),
            {'guard.elf':bundle/('sec-'+name+'.elf'),'compiler.json':bundle/audit},
            lambda:record_commands(bundle,audit,produce),report=json.loads((bundle/'toolchains.json').read_text()),
            extra=('sdk-and-tools/security-modules',),receipt=bundle/('sec-'+name+'-reuse.json'))
