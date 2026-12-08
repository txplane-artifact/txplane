"""Symbol-only rebuild: accept symbols ONLY after exact PT_LOAD byte comparison."""
import os,subprocess,shutil
from pathlib import Path
import campaign as run
import e07_bc_breakdown as bc

def ensure():
 out=run.OUT;work=run.WORK;src=work/'source';target=out/'module-symbols-full.elf'
 if target.exists():
  assert bc.loads(target)==bc.loads(out/'module-symbols.elf');return
 wrapper=Path(__file__).with_name('symbol-rustc.py');wrapper.chmod(0o755)
 env={**os.environ,'CARGO_NET_OFFLINE':'true','CARGO_PROFILE_RELEASE_LTO':'true','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1','CARGO_PROFILE_RELEASE_OPT_LEVEL':'3','CARGO_TARGET_DIR':str(work/'module-symbol-target'),'RUSTC_WRAPPER':str(wrapper)}
 command=['cargo','build','--offline','--locked','--release','--target','.platform/riscv32im-unknown-linux-musl.json']
 with run.exclusive():
  with (out/'module-symbol-build.log').open('w') as log:
   subprocess.run(command,cwd=src/'sdk-and-tools/crates/system-bpa/coin-service',env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
 candidate=work/'module-symbol-target/riscv32im-unknown-linux-musl/release/libtxplane_coin_function.so'
 assert bc.loads(candidate)==bc.loads(out/'module-symbols.elf'),'symbol-only rebuild changed executable load bytes; DO NOT USE'
 syms=bc.symbols(candidate);checksum=[r for r in syms if 'validate_payload'in r[2]];assert len(checksum)==1,'need exact checksum symbol'
 shutil.copy2(candidate,target)
 run.api.write(out/'module-symbol-build.json',dict(status='PASS',command=command,full_symbol_elf_sha256=run.api.sha(target),packed_elf_sha256=run.api.sha(out/'module-symbols.elf'),PT_LOAD_exact=True,checksum_symbols=checksum,used_for_execution=False,wrapper_sha256=run.api.sha(wrapper)))
