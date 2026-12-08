use txplane_runtime::string::String;
#[txplane_runtime::entry_value(id=2,version=1)]
struct Order {id:u32,name:String}

#[txplane_runtime::entry_value(id=1,version=1)]
struct Patch {price:u32,quantity:u32}
#[txplane_runtime::entry_value(id=3,version=1)]
struct Batch {base:u32,values:Vec<u32>}
use txplane_runtime::{call,fail,vector::Vec};
#[txplane_runtime::group_export(module=group_peer)]
fn sum(values:Vec<u32>)->u32{let _=call::emit_event(3,b"group.vec",b"executed");values.iter().fold(0,|a,b|a.wrapping_add(*b))}
#[txplane_runtime::group_export(module=group_peer)]
fn mixed(base:u32,values:Vec<u32>)->u32{base.wrapping_add(sum(values))}
#[txplane_runtime::group_export(module=group_peer)]
fn twice(values:Vec<u32>)->u32{
    let expected=values.iter().fold(0u32,|a,b|a.wrapping_add(*b));let mut result=0;
    for _ in 0..2{result=txplane_runtime::group_call!(group_values::callback(values));if result!=expected{fail(0xE504,b"group callback result");}}
    if sum(values)!=expected{fail(0xE505,b"callee value corrupted");}result
}
#[txplane_runtime::entry(module=group_peer)]fn boot()->u32{0}
#[txplane_runtime::group_export(module=group_peer)]
fn value(value:Patch)->u32 {value.price.wrapping_add(value.quantity)}
#[txplane_runtime::group_export(module=group_peer)]
fn value_twice(value:Patch)->u32 {let a=txplane_runtime::group_call!(group_values::value_callback(value));let b=txplane_runtime::group_call!(group_values::value_callback(value));if a!=b{fail(0xE508,b"struct callback mismatch");}b}
#[txplane_runtime::group_export(module=group_peer)]
fn batch(value:Batch)->u32 {value.values.iter().fold(value.base,|a,b|a.wrapping_add(*b))}
#[txplane_runtime::group_export(module=group_peer)]
fn text(value:String)->u32{value.length()as u32}
#[txplane_runtime::group_export(module=group_peer)]
fn text_twice(value:String)->u32{let a=txplane_runtime::group_call!(group_values::text_callback(value));let b=txplane_runtime::group_call!(group_values::text_callback(value));if a!=b||b!=value.length()as u32{fail(0xE512,b"string callee corrupted");}b}
#[txplane_runtime::group_export(module=group_peer)]
fn order(value:Order)->u32{value.id.wrapping_add(value.name.length()as u32)}
txplane_runtime::txplane_domain_entry!(module="group_peer",entries{0=>boot()});
