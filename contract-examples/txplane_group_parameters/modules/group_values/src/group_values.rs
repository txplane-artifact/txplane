use txplane_runtime::string::String;
#[txplane_runtime::entry_value(id=2,version=1)]
struct Order {id:u32,name:String}
#[txplane_runtime::entry_value(id=1,version=2)]
struct WrongVersion{price:u32,quantity:u32}

#[txplane_runtime::entry_value(id=1,version=1)]
struct Patch {price:u32,quantity:u32}
#[txplane_runtime::entry_value(id=3,version=1)]
struct Batch {base:u32,values:Vec<u32>}
use txplane_runtime::{call,fail,vector::Vec};
#[txplane_runtime::group_export(module=group_values)]
fn callback(values:Vec<u32>)->u32{values.iter().fold(0,|a,b|a.wrapping_add(*b))}
#[txplane_runtime::entry(module=group_values)]
fn root(values:Vec<u32>)->u32{
    let expected=callback(values.clone());let result=txplane_runtime::group_call!(group_peer::sum(values));
    if callback(values)!=expected||result!=expected{fail(0xE501,b"group caller value corrupted");}result
}
#[txplane_runtime::entry(module=group_values)]
fn relay(values:Vec<u32>)->u32{
    let expected=values.iter().fold(0u32,|a,b|a.wrapping_add(*b));let result=txplane_runtime::group_call!(group_peer::twice(values));
    if values.iter().fold(0u32,|a,b|a.wrapping_add(*b))!=expected||result!=expected{fail(0xE502,b"reentrant group value corrupted");}result
}
#[txplane_runtime::entry(module=group_values)]
fn mixed(base:u32,values:Vec<u32>)->u32{txplane_runtime::group_call!(group_peer::mixed(base,values))}
#[txplane_runtime::entry(module=group_values)]
fn repeat(values:Vec<u32>)->u32{let mut out=0;for _ in 0..8{out=txplane_runtime::group_call!(group_peer::sum(values));}out}
#[txplane_runtime::entry(module=group_values)]
fn rollback(values:Vec<u32>)->u32{let _=txplane_runtime::group_call!(group_peer::sum(values));fail(0xE503,b"group parent rollback")}
#[txplane_runtime::entry(module=group_values)]
fn bad(which:u32)->u32{
    let payload:&[u8]=if which>=20{match which{20=>&[1,255],21=>&[128,0],22=>&[2,0],23=>&[0,0],_=>&[]}}else if which>=10{&[0;8]}else{match which{0=>&[],1=>&[128,0],2=>&[1],3=>&[0,0],4=>&[129,8],_=>&[0]}};
    let mut bytes=txplane_runtime::group::packet(if which>=20{TEXT_SIGNATURE}else if which>=10{PATCH_BAD_SIGNATURES[(which-10)as usize]}else{SIGNATURE});bytes.extend_from_slice(payload);bytes[36..40].copy_from_slice(&(payload.len()as u32).to_le_bytes());
    if which==5{bytes[0]=0;}if which==6{bytes[4]^=1;}if which==7{bytes[36]=2;}
    let len=if which==8{16385}else{bytes.len()as u32};let ptr=if which==9{0}else{bytes.as_ptr()as u32};
    let _=call::emit_event(3,b"group.parent",b"discard");
    // IDs are canonical: mixed=0, sum=1, twice=2.
    call::invoke_group_words(if which>=20{named_import("group_peer::text")}else if which>=10{named_import("group_peer::value")}else{sum_import()},[ptr,len,0,0])as u32
}
#[txplane_runtime::group_export(module=group_values)]
fn value_callback(value:Patch)->u32 {value.price.wrapping_add(value.quantity)}
#[txplane_runtime::entry(module=group_values)]
fn value(value:Patch)->u32 {
    if value.price==u32::MAX&&value.quantity==u32::MAX {return txplane_runtime::group_call!(group_peer::value(WrongVersion{price:0,quantity:0}));}
    txplane_runtime::group_call!(group_peer::value(value))
}
#[txplane_runtime::entry(module=group_values)]
fn value_relay(value:Patch)->u32 {let expected=value.price.wrapping_add(value.quantity);let out=txplane_runtime::group_call!(group_peer::value_twice(value));if value.price.wrapping_add(value.quantity)!=expected{fail(0xE507,b"struct caller corrupt");}out}
#[txplane_runtime::entry(module=group_values)]
fn batch(value:Batch)->u32 {txplane_runtime::group_call!(group_peer::batch(value))}
#[txplane_runtime::group_export(module=group_values)]
fn text_callback(value:String)->u32{value.length()as u32}
#[txplane_runtime::entry(module=group_values)]
fn text(value:String)->u32{let length=value.length();let result=txplane_runtime::group_call!(group_peer::text(value));if value.length()!=length{fail(0xE510,b"string caller corrupted");}result}
#[txplane_runtime::entry(module=group_values)]
fn text_relay(value:String)->u32{let length=value.length();let result=txplane_runtime::group_call!(group_peer::text_twice(value));if value.length()!=length{fail(0xE511,b"string callback corrupted");}result}
#[txplane_runtime::entry(module=group_values)]
fn order(value:Order)->u32{txplane_runtime::group_call!(group_peer::order(value))}
txplane_runtime::txplane_domain_entry!(module="group_values",entries{0=>root(Vec<u32>),1=>relay(Vec<u32>),2=>mixed(u32,Vec<u32>),3=>repeat(Vec<u32>),4=>rollback(Vec<u32>),5=>bad(u32),6=>value(Patch),7=>value_relay(Patch),8=>batch(Batch),9=>text(String),10=>order(Order),11=>text_relay(String)});

const SIGNATURE:[u8;32]=[115, 44, 189, 116, 130, 242, 96, 9, 145, 192, 31, 138, 151, 140, 37, 244, 39, 80, 1, 158, 60, 111, 9, 16, 104, 240, 127, 167, 29, 83, 71, 152];

fn sum_import()->u32{named_import("group_peer::sum")}
fn named_import(target:&str)->u32 {for entry in env!("TXPLANE_GROUP_IMPORTS").split(';'){if let Some((name,id))=entry.rsplit_once('='){if name==target{return id.parse().unwrap();}}}fail(0xE506,b"sum import missing")}

const PATCH_BAD_SIGNATURES:[[u8;32];3]=[[92, 130, 105, 57, 92, 131, 21, 117, 123, 13, 114, 167, 245, 170, 19, 200, 180, 26, 216, 173, 215, 165, 58, 96, 127, 109, 123, 9, 153, 233, 163, 92], [61, 233, 4, 232, 152, 244, 236, 34, 133, 129, 29, 92, 227, 213, 37, 33, 63, 56, 8, 203, 149, 40, 15, 173, 0, 168, 159, 64, 93, 169, 17, 11], [90, 93, 241, 49, 254, 216, 39, 249, 253, 92, 136, 69, 70, 98, 103, 152, 78, 162, 85, 67, 86, 8, 218, 48, 145, 143, 123, 96, 91, 145, 168, 126]];

const TEXT_SIGNATURE:[u8;32]=[114, 42, 168, 209, 14, 58, 63, 141, 211, 66, 18, 210, 245, 181, 212, 103, 29, 132, 112, 253, 20, 90, 220, 194, 199, 143, 33, 195, 1, 144, 97, 99];
