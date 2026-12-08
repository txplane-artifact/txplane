"""Capture the exact built experiment before applying any measurement overlay."""
import tarfile,difflib,sys,json,shutil
from pathlib import Path
ROOT=Path.cwd();OUT=Path(__file__).resolve().parents[1];WORK=ROOT/'target/e07-g4'/OUT.name;SRC=WORK/'source';BUILD=OUT/'build'
sys.path.insert(0,str(ROOT/'experiments/support/runner'));import e07_coin as api
m=api.read_json(BUILD/'manifest.json');freeze=api.read_json(OUT/'freeze.json')
for n,h in m['source_files'].items():assert api.sha(SRC/n)==h,n
patch=[];changed={}
for n,h in freeze['source_files'].items():
 assert api.sha(ROOT/n)==h,n
 if api.sha(SRC/n)!=h:
  changed[n]=api.sha(SRC/n);patch.extend(difflib.unified_diff((ROOT/n).read_text().splitlines(True),(SRC/n).read_text().splitlines(True),fromfile='a/'+n,tofile='b/'+n))
(OUT/'experiment.patch').write_text(''.join(patch));api.write(OUT/'source-changes.json',changed)
with tarfile.open(WORK/'source-after.tar.gz','w:gz') as t:
 for n in freeze['source_files']:t.add(SRC/n,arcname=n,recursive=False)
logs=OUT/'build-logs';logs.mkdir(exist_ok=False)
for p in WORK.glob('*.log'):shutil.copy2(p,logs/p.name)
api.write(OUT/'source-archives.json',dict(before=dict(path=str(WORK/'source-before.tar.gz'),sha256=api.sha(WORK/'source-before.tar.gz')),after=dict(path=str(WORK/'source-after.tar.gz'),sha256=api.sha(WORK/'source-after.tar.gz')),patch_sha256=api.sha(OUT/'experiment.patch'),built_source_manifest_sha256=api.sha(BUILD/'manifest.json'),rust_sources_verified=len(m['source_files'])))
print('EXACT SOURCE CAPTURE PASS',len(changed))
