"""Create an isolated source tree; production sources and sealed artifacts are read-only."""
import sys,json,tarfile,subprocess,shutil,hashlib,difflib,re
from pathlib import Path
ROOT=Path.cwd();OUT=Path(__file__).resolve().parents[1];WORK=ROOT/'target/e07-g4'/OUT.name;SRC=WORK/'source'
sys.path.insert(0,str(ROOT/'experiments/support/runner'));import e07_coin as api

def edit(name,fn):
 p=SRC/name;a=p.read_text();b=fn(a);assert a!=b,name;p.write_text(b)

def main():
 WORK.mkdir(parents=True,exist_ok=False);SRC.mkdir()
 names=[]
 for name in subprocess.check_output(['git','ls-files','-co','--exclude-standard'],text=True).splitlines():
  p=ROOT/name
  if name == 'sdk-and-tools/crates/system-bpa/runtime.sha256':
   names.append(name)
  elif p.is_file() and (p.suffix in ('.rs','.toml','.lock','.py','.sh','.ld','.json','.mk','.S','.c','.h') or p.name in ('Makefile','makefile')) and (name.startswith(('common/','kernel/','vm/','chain/','sdk-and-tools/','contract-examples/','experiments/support/','scripts/')) or '/' not in name):names.append(name)
 original={n:api.sha(ROOT/n) for n in names}
 for n in names:
  p=SRC/n;p.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(ROOT/n,p)
 abi_releases = Path('common/txplane_abi/releases')
 shutil.copytree(ROOT/abi_releases, SRC/abi_releases, dirs_exist_ok=True)
 seals={}
 for n in ('kernel/kernel.elf','target/release/txplane-contract-runner'):
  if (ROOT/n).is_file():seals[n]=api.sha(ROOT/n)
 api.write(OUT/'freeze.json',dict(source_files=original,seals=seals,head=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()))
 with tarfile.open(WORK/'source-before.tar.gz','w:gz') as t:
  for n in names:t.add(SRC/n,arcname=n,recursive=False)
 def basic(s):
  s=s.replace('Self::Mint|Self::Split=>40,','Self::Mint=>40,\n            Self::Split=>40+8+1640,\n            Self::Join=>64+8+1640,').replace('Self::Join|Self::Burn|Self::Transfer=>64,','Self::Burn|Self::Transfer=>64,')
  s=s.replace('Split { coin: Uid, amount: u64 },',"Split { coin: Uid, amount: u64, extension: &'a [u8] },").replace('Join { target: Uid, source: Uid },',"Join { target: Uid, source: Uid, extension: &'a [u8] },")
  s=s.replace('Self::Mint { .. } | Self::Split { .. } => 40,','Self::Mint { .. } => 40,\n            Self::Split { extension, .. } => 40+extension.len(),\n            Self::Join { extension, .. } => 64+extension.len(),').replace('Self::Join { .. } | Self::Burn { .. } | Self::Transfer { .. } => 64,','Self::Burn { .. } | Self::Transfer { .. } => 64,')
  s=s.replace('coin: uid(0)?,\n                amount: amount(bytes)?,','coin: uid(0)?,\n                amount: amount(bytes)?,\n                extension: extension(bytes,40)?,',1)
  s=s.replace('target: uid(0)?,\n                source: uid(32)?,','target: uid(0)?,\n                source: uid(32)?,\n                extension: extension(bytes,64)?,',1)
  s=s.replace('| Self::Split { coin, amount }','| Self::Split { coin, amount, .. }').replace('Self::Join {\n                target: first,\n                source: second,','Self::Join {\n                target: first,\n                source: second, ..')
  # Append extension after the fixed business request; Register remains unchanged.
  needle='        Some(len)';assert needle in s
  s=s.replace(needle,'''        match self {
            Self::Split { extension, .. } => output[40..len].copy_from_slice(extension),
            Self::Join { extension, .. } => output[64..len].copy_from_slice(extension),
            _=>{},
        }
'''+needle,1)
  # All lengths are exact. Checksum validation runs in shared business code, not the decoder.
  s+='''\nfn extension(bytes: &[u8], base: usize) -> Option<&[u8]> {
    if bytes.len()==base {return Some(&[]);}
    let ext=bytes.get(base..)?;
    let n=word(ext,0)? as usize;
    (n<=1640 && ext.len()==8+n).then_some(ext)
}\n'''
  return s
 edit('common/txplane_abi/src/protocol/stable_v1/records/coin/basic.rs',basic)
 # Add empty extensions to legacy constructors, including tests. Pattern arms handled separately.
 for name in ['common/txplane_abi/src/protocol/stable_v1/records/coin/basic.rs','common/txplane_coin/src/tests.rs','common/txplane_coin/src/native.rs','kernel/src/coin/host.rs','sdk-and-tools/crates/txplane-runtime/src/call/coin_service.rs']:
  p=SRC/name;s=p.read_text()
  s=re.sub(r'Request::(Split|Join)\s*\{([^{}]*)\}',lambda m:m.group(0) if '..' in m[2] or 'extension' in m[2] else 'Request::'+m[1]+' {'+m[2].rstrip().rstrip(',')+', extension: &[] }',s)
  if name.endswith('host.rs'):s=s.replace('Request::Join { target, source, extension: &[] }','Request::Join { target, source, .. }')
  p.write_text(s)
 def core(s):
  s=s.replace('Request::Split { coin, amount }','Request::Split { coin, amount, extension }').replace('Request::Join { target, source }','Request::Join { target, source, extension }')
  s=s.replace('Request::Split { coin, amount, extension } => {','Request::Split { coin, amount, extension } => {\n            validate_payload(extension)?;').replace('Request::Join { target, source, extension } => {','Request::Join { target, source, extension } => {\n            validate_payload(extension)?;')
  s+='''\n// Experiment-only additive checksum: consumes every payload byte; not authentication.
#[inline(never)]
fn validate_payload(extension: &[u8]) -> Result<()> {
    if extension.is_empty() {return Ok(());}
    if extension.len()<8 {return Err(INVALID);}
    let n=u32::from_le_bytes(extension[..4].try_into().unwrap()) as usize;
    if n>1640 || extension.len()!=8+n {return Err(INVALID);}
    let expected=u32::from_le_bytes(extension[4..8].try_into().unwrap());
    let sum=extension[8..].iter().fold(0u32,|a,b|a.wrapping_add(u32::from(*b)));
    if sum!=expected {return Err(INVALID);}
    Ok(())
}\n'''
  return s
 edit('common/txplane_coin/src/lib.rs',core)
 edit('kernel/src/coin.rs',lambda s:s.replace('const REQUEST_CAPACITY: usize = 4 + kernel_abi::selected_suite::coin::MAX_METADATA_BYTES;','const REQUEST_CAPACITY: usize = 1712; // isolated payload experiment; registration validation unchanged'))
 # Payload helper shared by raw G4 USER and SDK composition wrappers. No global state.
 helper='''
    /// Experimental request suffix: length, expected additive checksum, payload.
    pub fn experiment_payload_call(service:u32, body:&[u8], output:&mut [u8], length:u32, batch:u32, fault:u32) -> usize {
        if length==u32::MAX {
            return crate::call::invoke_function_dynamic(service,body,output).unwrap();
        }
        assert!(length<=1640);
        let mut bytes=alloc::vec![0u8;body.len()+8+length as usize];
        bytes[..body.len()].copy_from_slice(body);
        let ext=&mut bytes[body.len()..];
        ext[..4].copy_from_slice(&length.to_le_bytes());
        // Independent closed-form expected sum; the service actually folds payload bytes.
        let residue=(batch.wrapping_add(3))&255;
        let mut expected=0u32;
        for i in 0..length {expected=expected.wrapping_add((i.wrapping_mul(17).wrapping_add(residue))&255);}
        ext[4..8].copy_from_slice(&(expected ^ u32::from(fault==1)).to_le_bytes());
        for (i,b) in ext[8..].iter_mut().enumerate(){*b=(i as u32).wrapping_mul(17).wrapping_add(batch).wrapping_add(3) as u8;}
        if fault==2 {ext[..4].copy_from_slice(&(length+1).to_le_bytes());}
        if fault==3 && length>0 {ext[8]^=1;}
        let n=if fault==4 {bytes.len()-1} else {bytes.len()};
        crate::call::invoke_function_dynamic(service,&bytes[..n],output).unwrap()
    }
    pub fn split_with_payload(&mut self, amount:u64, length:u32, batch:u32) -> Self {
        let mut request=[0u8;40];request[..32].copy_from_slice(&self.id.to_address().0);request[32..].copy_from_slice(&amount.to_le_bytes());
        let mut response=[0u8;80];assert_eq!(Self::experiment_payload_call(0x434f0104,&request,&mut response,length,batch,0),80);
        let (_,balance)=Coin::from_native(&response[40..]).destruct();self.balance=balance;
        Coin::from_native(&response[..40])
    }
    pub fn join_with_payload(&mut self, child:Self, length:u32, batch:u32) {
        let mut request=[0u8;64];request[..32].copy_from_slice(&self.id.to_address().0);request[32..].copy_from_slice(&child.id.to_address().0);
        let mut response=[0u8;40];assert_eq!(Self::experiment_payload_call(0x434f0105,&request,&mut response,length,batch,0),40);
        let (_,balance)=Coin::from_native(&response).destruct();self.balance=balance;child.destruct();
    }
'''
 edit('sdk-and-tools/crates/txplane-runtime/src/coin.rs',lambda s:s.replace('impl Coin {','impl Coin {\n'+helper,1))
 def user(s):
  s=s.replace('pub fn g4_run(operation: u32, count: u32, batch: u32) -> u32 {','''pub fn g4_run(operation: u32, count: u32, batch: u32) -> u32 {
        let length=if count & 0x80000000 != 0 {(count>>16)&0x7fff} else {u32::MAX};
        let count=count & 0xffff;
        let fault=operation>>8;let operation=operation&255;''')
  s=s.replace('txplane_runtime::call::invoke_function_dynamic(service,&request[..size],&mut output[..capacity]).unwrap();','''if matches!(operation,2|3|10|11) {
                txplane_runtime::coin::Coin::experiment_payload_call(service,&request[..size],&mut output[..capacity],length,batch,if i+1==count {fault} else {0});
            } else {txplane_runtime::call::invoke_function_dynamic(service,&request[..size],&mut output[..capacity]).unwrap();}''')
  s=s.replace('pub fn split_join_reuse(operation: u32, count: u32, batch: u32) -> u32 {','''pub fn split_join_reuse(operation: u32, count: u32, batch: u32) -> u32 {
        let length=if count & 0x80000000 != 0 {(count>>16)&0x7fff} else {u32::MAX};let count=count&0xffff;''')
  s=s.replace('base.split(1,&mut ctx)','base.split_with_payload(1,length,batch)').replace('base.join(child);','base.join_with_payload(child,length,batch);')
  # Double consume must use the same large request too, not just the default ABI.
  s=s.replace('txplane_runtime::call::invoke_function_dynamic(0x434f0105,&request,&mut [0;40]).unwrap();','Coin::experiment_payload_call(0x434f0105,&request,&mut [0;40],length,batch,0);')
  return s
 edit('contract-examples/txplane_coin_acceptance/modules/basic_probe/src/lib.rs',user)
 def runner(s):
  s=s.replace('resource_limit:u64, diagnostic:bool,','resource_limit:u64, diagnostic:bool,\n    #[serde(default)] payload_bytes:Option<u32>,\n    #[serde(default)] payload_fault:u32,')
  s=s.replace('|| r.warmup_transactions>2','|| r.payload_bytes.is_some_and(|n|n>1640) || r.payload_fault>4 || (r.payload_fault!=0 && r.payload_bytes.is_none())\n        || r.warmup_transactions>2')
  s=s.replace('let payload=[r.operation.to_le_bytes(),r.count.to_le_bytes(),batch.to_le_bytes()].concat();','''let encoded_count=r.payload_bytes.map_or(r.count,|n|0x80000000 | (n<<16) | r.count);
        let payload=[(r.operation | (r.payload_fault<<8)).to_le_bytes(),encoded_count.to_le_bytes(),batch.to_le_bytes()].concat();''')
  s=s.replace('"operation":r.operation,"count":r.count,"diagnostic":r.diagnostic,','"operation":r.operation,"count":r.count,"diagnostic":r.diagnostic,"payload_bytes":r.payload_bytes,"payload_fault":r.payload_fault,')
  return s
 edit('chain/txplane-chain/src/workloads/coin_sequence.rs',runner)
 p=SRC/'common/txplane_coin/src/tests.rs';p.write_text(p.read_text()+(OUT/'reproduce/payload-tests.rs').read_text())
 patch=[];changed={}
 for n,h in original.items():
  if api.sha(SRC/n)!=h:
   changed[n]=api.sha(SRC/n);patch.extend(difflib.unified_diff((ROOT/n).read_text().splitlines(True),(SRC/n).read_text().splitlines(True),fromfile='a/'+n,tofile='b/'+n))
 (OUT/'experiment.patch').write_text(''.join(patch));api.write(OUT/'source-changes.json',changed)
 api.write(OUT/'protocol.json',dict(status='PREDECLARED',routes=list('ABC'),payload_lengths=[0,256,512,1024,1536,1640],counts=[1,8],blocks=10,steady=100,warmup=2,cold=1,cpu=3,checksum='wrapping u32 byte sum; expected checksum in request; not authentication',suffix_bytes=8,max_packet=2048,split_packet='296+L',join_packet='408+L',max_payload=1640,production_abi_unchanged=True,original_matrix_unchanged=True,statistics='Full transaction median and mean; paired whole-block bootstrap 10000 seed0; keep all tails; no promised crossover',semantic_lengths=[0,1024,1640],scenarios=list(range(20,28)),rollback_versions=[21,22],negative_faults={1:'wrong checksum',2:'wrong length',3:'mutated first payload byte',4:'truncated request'}))
 print('SETUP PASS',len(changed),flush=True)
if __name__=='__main__':main()
