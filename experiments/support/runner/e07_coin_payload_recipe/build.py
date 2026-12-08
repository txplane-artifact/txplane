import os,sys,shutil,subprocess,hashlib,json,tarfile,difflib
from pathlib import Path
ROOT=Path.cwd();OUT=Path(__file__).resolve().parents[1];WORK=ROOT/'target/e07-g4'/OUT.name;SRC=WORK/'source';BUILD=OUT/'build'
sys.path.insert(0,str(ROOT/'experiments/support/runner'));import e07_coin as api
from performance_host import exclusive
ENV={**os.environ,'CARGO_NET_OFFLINE':'true','CARGO_PROFILE_RELEASE_LTO':'true','CARGO_PROFILE_RELEASE_CODEGEN_UNITS':'1','CARGO_PROFILE_RELEASE_OPT_LEVEL':'3','CARGO_TARGET_DIR':str(WORK/'host-target')}
commands=[]
def run(name,args,cwd=SRC,env=None):
 print('START',name,flush=True)
 log=WORK/(name+'.log')
 if log.exists():log.rename(WORK/(name+'-previous-'+str(log.stat().st_mtime_ns)+'.log'))
 with log.open('w') as stream:r=subprocess.run(args,cwd=cwd,env=env or ENV,stdout=stream,stderr=subprocess.STDOUT)
 commands.append(dict(name=name,argv=args,returncode=r.returncode,log=str(log)));api.write(OUT/'build-results.json',commands)
 if r.returncode:raise RuntimeError(f'{name}: {log}')
 print('PASS',name,flush=True)
def main():
 BUILD.mkdir(exist_ok=True)
 with exclusive():
  run('coin-unit',['cargo','test','--offline','--locked','-p','txplane-coin','--lib','--','--test-threads=1'])
  run('abi-unit',['cargo','test','--offline','--locked','-p','txplane_abi','--lib','coin::basic','--','--test-threads=1'])
  for name,features in [('off','software-mmu-only'),('diagnostic','software-mmu-only,workload-measurement')]:
   run('host-'+name,['cargo','build','--offline','--locked','--release','-p','txplane-chain','--features',features,'--bin','txplane-contract-runner'])
   shutil.copy2(WORK/'host-target/release/txplane-contract-runner',BUILD/('driver-'+name))
  child={k:v for k,v in ENV.items() if k!='CARGO_TARGET_DIR'}
  run('runtime-abi',['make','runtime-abi','GEN_CONTRACT_META='+str(SRC/'sdk-and-tools/tools/source/gen_contract_meta/run-in-tree.sh')],SRC/'sdk-and-tools/crates',child)
  run('user',['make','MODULES=modules/basic_probe','all','verify-bpa'],SRC/'contract-examples/txplane_coin_acceptance',child)
  shutil.copy2(SRC/'contract-examples/txplane_coin_acceptance/out/txplane_coin_acceptance.bpa',BUILD/'user.bpa')
  run('module',['make','all'],SRC/'sdk-and-tools/crates/system-bpa/coin-service',child)
  shutil.copy2(SRC/'sdk-and-tools/crates/system-bpa/coin-service/target/coin-function.txar',BUILD/'coin-function.txar')
  for route,location in [('A','kernel-builtin'),('B','host-reference'),('C','kernel-module')]:
   run('kernel-'+route,['make','FUNCTION_LOCATION='+location,'all','check-layout'],SRC/'kernel',{**ENV,'CARGO_TARGET_DIR':str(WORK/'kernel-target')})
   dest=BUILD/route;dest.mkdir(exist_ok=True);shutil.copy2(SRC/'kernel/kernel.elf',dest/'kernel.elf')
   # Preserve exact unstripped symbols, verified by PT_LOAD during diagnostic analysis.
   candidates=[p for p in (WORK/'kernel-target/riscv32im-unknown-none-elf/release-lto/deps').glob('minikernel-*') if p.is_file() and p.read_bytes()[:4]==b'\x7fELF']
   candidates.sort(key=lambda p:p.stat().st_mtime_ns,reverse=True)
   if candidates:shutil.copy2(candidates[0],BUILD/(route+'-symbols.elf'))
  files={str(p.relative_to(BUILD)):dict(sha256=api.sha(p),bytes=p.stat().st_size) for p in BUILD.rglob('*') if p.is_file() and p.name!='manifest.json'}
  freeze=api.read_json(OUT/'freeze.json');patch=[];changed={}
  for n,h in freeze['source_files'].items():
   if api.sha(SRC/n)!=h:
    changed[n]=api.sha(SRC/n);patch.extend(difflib.unified_diff((ROOT/n).read_text().splitlines(True),(SRC/n).read_text().splitlines(True),fromfile='a/'+n,tofile='b/'+n))
  (OUT/'experiment.patch').write_text(''.join(patch));api.write(OUT/'source-changes.json',changed)
  api.write(BUILD/'manifest.json',dict(files=files,source_files={str(p.relative_to(SRC)):api.sha(p) for p in SRC.rglob('*.rs') if '/target/' not in str(p.relative_to(SRC))},commands=commands,experimental=True))
 print('BUILD COMPLETE',flush=True)
if __name__=='__main__':main()
