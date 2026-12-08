//! Identity-only ELF metadata. Never resolves symbols or callable addresses.
use txplane_abi::suite::stable_v1::hook::{provider::*,borrowed::*};

fn word(b:&[u8],i:usize)->Result<u32,String> { b.get(i..i.checked_add(4).ok_or("word overflow")?).and_then(|s|s.try_into().ok()).map(u32::from_le_bytes).ok_or_else(||"truncated ELF word".into()) }
fn half(b:&[u8],i:usize)->Result<usize,String> {b.get(i..i+2).and_then(|s|s.try_into().ok()).map(u16::from_le_bytes).map(usize::from).ok_or_else(||"truncated ELF half".into())}
fn range(b:&[u8],offset:u32,size:u32)->Result<&[u8],String> {let end=offset.checked_add(size).ok_or("ELF section overflow")?;b.get(offset as usize..end as usize).ok_or_else(||"ELF section outside file".into())}
/// Reject ambiguous/aliased names and non-file-backed metadata. Sectionless
/// legacy images are supported only when the caller permits absent metadata.
pub fn unique_metadata_section<'a>(elf:&'a[u8],name:&str)->Result<Option<&'a[u8]>,String> {
 if elf.len()<52 || &elf[..7]!=b"\x7fELF\x01\x01\x01" || half(elf,18)?!=243 || word(elf,20)?!=1 {return Err("expected ELF32 little-endian RISC-V".into())}
 let off=word(elf,32)?;let stride=half(elf,46)?;let count=half(elf,48)?;let names=half(elf,50)?;
 if count==0 {return if off==0 && names==0 {Ok(None)} else {Err("extended/invalid section table unsupported".into())}}
 if stride!=40 || names==0 || names>=count {return Err("invalid section header geometry".into())}
 let table=range(elf,off,u32::try_from(count.checked_mul(stride).ok_or("section table overflow")?).map_err(|_|"section table overflow")?)?;
 let ns=&table[names*40..(names+1)*40];if word(ns,4)?!=3{return Err("section name table must be STRTAB".into())}
 let strings=range(elf,word(ns,16)?,word(ns,20)?)?;let mut found=None;
 for sh in table.chunks_exact(40).skip(1) {
  let ni=word(sh,0)? as usize;let tail=strings.get(ni..).ok_or("section name offset outside STRTAB")?;
  let end=tail.iter().position(|&b|b==0).ok_or("unterminated section name")?;
  if &tail[..end]!=name.as_bytes(){continue}
  if found.is_some(){return Err(format!("duplicate metadata section {name}"))}
  let flags=word(sh,8)?;let align=word(sh,32)?;let offset=word(sh,16)?;
  if word(sh,4)?!=1 || flags&5!=0 || align<4 || !align.is_power_of_two() || offset%4!=0 || word(sh,24)?!=0 || word(sh,28)?!=0 || !matches!(word(sh,36)?,0|4|8|64) {return Err(format!("invalid metadata section attributes {name}"))}
  found=Some(range(elf,offset,word(sh,20)?)?);
 }
 Ok(found)
}
#[derive(Debug,Clone)]
pub struct ValidatedBuiltinExports {pub exports:Vec<BuiltinSecurityExportV1>,pub error_codes:Vec<u32>}
/// `config_byte_limit` is the selected common Profile's configuration budget.
pub fn parse_builtin_exports(elf:&[u8],config_byte_limit:u32)->Result<ValidatedBuiltinExports,String> {
 let rows=unique_metadata_section(elf,BUILTIN_EXPORT_SECTION)?;let errors=unique_metadata_section(elf,BUILTIN_ERROR_SECTION)?;
 match (rows,errors) { (None,None)=>return Ok(ValidatedBuiltinExports{exports:vec![],error_codes:vec![]}), (Some(_),Some(_))=>{}, _=>return Err("builtin export/error directory pair incomplete".into()) }
 validate_builtin_export_bytes(rows.unwrap(),errors.unwrap(),config_byte_limit)
}
pub fn validate_builtin_export_bytes(rows:&[u8],errors:&[u8],config_byte_limit:u32)->Result<ValidatedBuiltinExports,String> {
 if rows.len()%64!=0 || errors.len()%4!=0 {return Err("partial builtin metadata row".into())}
 let error_codes:Vec<u32>=errors.chunks_exact(4).map(|c|u32::from_le_bytes(c.try_into().unwrap())).collect();
 if error_codes.contains(&0){return Err("zero builtin error code".into())}
 let mut covered=vec![false;error_codes.len()];
 let mut exports=Vec::new();let mut ids=std::collections::BTreeSet::new();
 for bytes in rows.chunks_exact(64) {
  let row=BuiltinSecurityExportV1::from_le_bytes(bytes).ok_or("invalid builtin export shape/reserved/version")?;
  if !ids.insert(row.module_id) {return Err("duplicate builtin ModuleID".into())}
  if row.config_max_bytes>config_byte_limit || (row.config_max_bytes!=0 && row.config_schema_version==0) {return Err("builtin config budget/schema invalid".into())}
  let end=row.error_code_first.checked_add(row.error_code_count).ok_or("builtin error range overflow")? as usize;
  let codes=error_codes.get(row.error_code_first as usize..end).ok_or("builtin error range outside directory")?;
  if codes.iter().any(|&c|c==0) || codes.windows(2).any(|p|p[0]>=p[1]) {return Err("builtin errors must be nonzero sorted unique".into())}
  for used in &mut covered[row.error_code_first as usize..end]{*used=true;}
  exports.push(row);
 }
 if covered.iter().any(|&used|!used){return Err("orphan builtin errors".into())}
 Ok(ValidatedBuiltinExports{exports,error_codes})
}
/// V4 requires exactly one 8-byte event/needs declaration. V3 absence keeps its
/// historical semantics; a declaration is never silently used to upgrade V3.
pub fn parse_module_fact_needs(elf:&[u8],hook_mask:u32,required:bool)->Result<Option<u32>,String> {
 let Some(bytes)=unique_metadata_section(elf,MODULE_FACTS_SECTION)? else {return if required {Err("V4 module missing fact declaration".into())} else {Ok(None)}};
 if !required{return Err("fact declaration requires explicit V4 module ABI".into())}
 if bytes.len()!=8{return Err("fact declaration must be exactly 8 bytes".into())}
 let event=word(bytes,0)?;let facts=word(bytes,4)?;
 let (hook,allowed)=match event {1=>(1,CALL_FACTS),2=>(2,KCALL_FACTS),3=>(4,EFFECT_FACTS),_=>return Err("unknown fact event".into())};
 if hook_mask!=hook || facts&!allowed!=0 || !valid_fact_requirements(hook,facts){return Err("fact event/mask inconsistent with module hooks".into())}
 Ok(Some(facts))
}
#[cfg(test)] mod tests {
 use super::*;
 fn row()->BuiltinSecurityExportV1 {BuiltinSecurityExportV1{version:1,row_size:64,module_id:91,rule_contract_version:1,hook_mask:1,fact_mask:0,semantic_position:1,error_code_count:1,..Default::default()}}
 fn elf_sections(sections:&[(&str,Vec<u8>)])->Vec<u8>{
  let count=sections.len()+2;let mut b=vec![0u8;52+40*count];b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");b[18..20].copy_from_slice(&243u16.to_le_bytes());b[20..24].copy_from_slice(&1u32.to_le_bytes());b[32..36].copy_from_slice(&52u32.to_le_bytes());b[46..48].copy_from_slice(&40u16.to_le_bytes());b[48..50].copy_from_slice(&(count as u16).to_le_bytes());b[50..52].copy_from_slice(&1u16.to_le_bytes());
  let mut names=vec![0u8];let mut offsets=Vec::new();for(n,_)in sections {offsets.push(names.len() as u32);names.extend(n.as_bytes());names.push(0)}
  let no=b.len() as u32;b.extend(&names);let mut set=|at:usize,v:u32|{b[at..at+4].copy_from_slice(&v.to_le_bytes())};set(52+40+4,3);set(52+40+16,no);set(52+40+20,names.len() as u32);
  for (i,(_,data)) in sections.iter().enumerate(){while b.len()%4!=0{b.push(0)}let off=b.len() as u32;b.extend(data);let sh=52+(i+2)*40;for(o,v)in [(0,offsets[i]),(4,1),(16,off),(20,data.len() as u32),(32,4)]{b[sh+o..sh+o+4].copy_from_slice(&v.to_le_bytes())}}
  b
 }
 #[test] fn elf_unique_bounds_and_facts_strict(){
  let data=[1u32.to_le_bytes(),0u32.to_le_bytes()].concat();let e=elf_sections(&[(MODULE_FACTS_SECTION,data.clone())]);assert_eq!(parse_module_fact_needs(&e,1,true).unwrap(),Some(0));assert!(parse_module_fact_needs(&e,1,false).is_err());assert!(parse_module_fact_needs(&e,2,true).is_err());
  assert!(parse_module_fact_needs(&elf_sections(&[(MODULE_FACTS_SECTION,data.clone()),(MODULE_FACTS_SECTION,data)]),1,true).is_err());
  let mut e=e.clone();e[52+80+16..52+80+20].copy_from_slice(&u32::MAX.to_le_bytes());assert!(parse_module_fact_needs(&e,1,true).is_err());
  assert!(parse_module_fact_needs(&elf_sections(&[]),1,true).is_err());
 }
 #[test] fn current_release_exports_do_not_fallback_to_previous(){
  let row=row().to_le_bytes().to_vec();let old=elf_sections(&[(BUILTIN_EXPORT_SECTION,row),(BUILTIN_ERROR_SECTION,77u32.to_le_bytes().to_vec())]);assert_eq!(parse_builtin_exports(&old,0).unwrap().exports[0].module_id,91);
  let new=elf_sections(&[]);assert!(parse_builtin_exports(&new,0).unwrap().exports.is_empty());
 }
 #[test] fn strict_export_rows_and_error_bounds(){let r=row();let b=r.to_le_bytes();assert!(validate_builtin_export_bytes(&b,&77u32.to_le_bytes(),0).is_ok());assert!(validate_builtin_export_bytes(&b[..63],&[],0).is_err());assert!(validate_builtin_export_bytes(&[b,b].concat(),&77u32.to_le_bytes(),0).is_err());assert!(validate_builtin_export_bytes(&b,&[],0).is_err());assert!(validate_builtin_export_bytes(&b,&0u32.to_le_bytes(),0).is_err());}
 #[test] fn reserved_kind_config_overflow_rejected(){for r in [BuiltinSecurityExportV1{reserved:[1,0,0],..row()},BuiltinSecurityExportV1{semantic_position:99,..row()},BuiltinSecurityExportV1{error_code_first:u32::MAX,error_code_count:2,..row()},BuiltinSecurityExportV1{config_max_bytes:1,config_schema_version:1,..row()},BuiltinSecurityExportV1{hook_mask:8,..row()}]{assert!(validate_builtin_export_bytes(&r.to_le_bytes(),&77u32.to_le_bytes(),0).is_err())}}
}
